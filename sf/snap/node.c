/*
 * sf/snap/node — multi-level snapshot tree: node lifecycle, block registry,
 * page-key<->host, ramstore, owner resolution. Impl truth:
 *   tools/sf/doc/design/snapshot-tree.md「差分存储」「owner 解析」(结构与 resolve 的当前契约).
 *
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/queue.h"
#include "qemu/crc32c.h"
#include "exec/cpu-common.h"
#include "system/memory.h"
#include "system/address-spaces.h"
#include "system/ramblock.h"
#include "system/ramlist.h"
#include "sf/snap/node.h"
#include "sf/snap/backing.h"    /* hand back table entries on destroy */
#include "sf/snap/tripwire.h"   /* disarm on root teardown */
#include "sf/snap/persist.h"    /* sf_snap_tag_bind: a mint spends the standing tag claim */
#include "sf/control/config.h"   /* vm.worker_id / snap.store_verify */
#include "sf/control/channel.h"  /* SF_CTL_NO_ID: the reserved all-ones id */
#if defined(__x86_64__)
#include <immintrin.h>
#endif

/*
 * Store crc over iovecs — stream-identical to iov_crc32c(0, ...), but hardware
 * SSE4.2 when available (~8 GB/s vs the ~0.4 GB/s byte-table crc32c; a GB-scale
 * tidb root store costs seconds soft — 人类拍板 2026-07-18:硬件化,open 侧校验
 * snap.store_verify=0 可跳,校验/seal 都打印耗时).
 */
#if defined(__x86_64__)
__attribute__((target("sse4.2")))
static uint32_t sf_store_crc_sse42(const struct iovec *iov, size_t cnt)
{
    uint64_t c = 0;   /* mirror qemu crc32c(0, …): state seeds at 0, final XOR */

    for (size_t i = 0; i < cnt; i++) {
        const uint8_t *p = iov[i].iov_base;
        size_t n = iov[i].iov_len;

        for (; n >= 8; p += 8, n -= 8) {
            uint64_t q;
            memcpy(&q, p, 8);
            c = _mm_crc32_u64(c, q);
        }
        for (; n; p++, n--) {
            c = _mm_crc32_u8((uint32_t)c, *p);
        }
    }
    return (uint32_t)c ^ 0xffffffffu;
}
#endif

static uint32_t sf_store_crc(const struct iovec *iov, size_t cnt)
{
#if defined(__x86_64__)
    if (__builtin_cpu_supports("sse4.2")) {
        return sf_store_crc_sse42(iov, cnt);
    }
#endif
    return iov_crc32c(0, iov, cnt);
}

/* 校验耗时必须可见(人类要求):一行 stderr,带体量与吞吐。 */
static void sf_store_crc_report(const char *what, const char *path,
                                uint64_t bytes, int64_t us)
{
    fprintf(stderr, "sf-store: %s crc %s: %.0f MB in %.1f ms (%.1f GB/s)\n",
            what, path ? path : "?", bytes / 1e6, us / 1e3,
            us ? bytes / 1e3 / us : 0);
}

SfSnapNode  *sf_active;
SfBlockDesc *sf_blocks;
size_t       sf_n_blocks;

static uint32_t g_next_local;        /* per-current-worker local id counter */
static uint32_t g_worker_id;         /* injected worker slot (vm.worker_id) */
static bool g_id_inited;             /* env read once */

/* selftest fault injection: sf_resolve skips the node with this id (0xFFFFFFFF
 * = none). Test-only — production never sets it. */
static uint32_t g_inject_skip_node = 0xFFFFFFFFU;

void sf_resolve_inject_skip_node(uint32_t node_id)
{
    g_inject_skip_node = node_id;
}

bool sf_node_inject_skipped(const SfSnapNode *n)
{
    return n && n->id == g_inject_skip_node;
}

/* ---- Node seq registry (SfPageRef node names) ----------------------------
 * seq -> node, so a page ref survives everything that moves a store: promote
 * replaces node->ram wholesale, cold-start maps a different file. Slot 0 is
 * reserved for SF_REF_NONE. Released slots are pushed on a free list and reused,
 * which keeps the table proportional to the LIVE tree rather than to how many
 * nodes the process has ever minted (a long run deletes whole branches). */
static SfSnapNode **g_seq_tab;
static uint32_t      g_seq_cap;
static uint32_t      g_seq_next = 1;
static uint32_t     *g_seq_free;      /* stack of released slots */
static uint32_t      g_seq_free_n, g_seq_free_cap;

void sf_node_seq_register(SfSnapNode *n)
{
    if (g_seq_free_n) {
        n->seq = g_seq_free[--g_seq_free_n];
    } else {
        if (g_seq_next >= g_seq_cap) {
            g_seq_cap = g_seq_cap ? g_seq_cap * 2 : 256;
            g_seq_tab = g_renew(SfSnapNode *, g_seq_tab, g_seq_cap);
        }
        n->seq = g_seq_next++;
    }
    g_seq_tab[n->seq] = n;
}

void sf_node_seq_release(SfSnapNode *n)
{
    if (!n->seq || n->seq >= g_seq_cap || g_seq_tab[n->seq] != n) {
        return;   /* never registered, or already released */
    }
    g_seq_tab[n->seq] = NULL;
    if (g_seq_free_n == g_seq_free_cap) {
        g_seq_free_cap = g_seq_free_cap ? g_seq_free_cap * 2 : 256;
        g_seq_free = g_renew(uint32_t, g_seq_free, g_seq_free_cap);
    }
    g_seq_free[g_seq_free_n++] = n->seq;
    n->seq = 0;
}

SfSnapNode *sf_ref_node(SfPageRef r)
{
    uint32_t s = SF_REF_SEQ(r);
    return (s && s < g_seq_cap) ? g_seq_tab[s] : NULL;
}

uint8_t *sf_ref_page(SfPageRef r, SfPageKey key)
{
    SfSnapNode *n = sf_ref_node(r);

    if (!n) {
        return NULL;
    }
    if (!n->parent) {
        return sf_rootstore_page(&n->ram, key);   /* root: by key, idx unused */
    }
    return n->ram.data ? n->ram.data +
                         (size_t)SF_REF_IDX(r) * qemu_real_host_page_size()
                       : NULL;
}

/* Worker 0 reserves local 0 for the root (root.id == SF_ROOT_ID == 0); a non-zero
 * worker's local counter starts at 0 since its root is the shared worker-0 node. */
static void sf_id_reset_local(void)
{
    g_next_local = (g_worker_id == 0) ? 1u : 0u;
}

static void sf_id_init_once(void)
{
    if (g_id_inited) {
        return;
    }
    g_id_inited = true;
    /* Range is enforced by the config table (vm.worker_id .max), i.e. at
     * startup and for every run — not only the ones that mint a node id. */
    g_worker_id = sf_config()->worker_id;
    sf_id_reset_local();
}

void sf_node_set_worker_id(uint32_t wid)
{
    if (wid > SF_ID_MAX_WORKER) {
        error_report("sf: worker id must be in 0..255, got %u", wid);
        abort();
    }
    g_worker_id = wid;
    g_id_inited = true;      /* an explicit setter wins over the env default */
    sf_id_reset_local();
}

uint32_t sf_node_worker_id(void)
{
    sf_id_init_once();
    return g_worker_id;
}

void sf_node_observe_id(uint32_t id)
{
    sf_id_init_once();
    /* Only this worker's own ids advance its local counter; ids from other
     * workers (e.g. a cold-started base branched off another worker) don't. */
    if (SF_ID_WORKER(id) == g_worker_id) {
        uint32_t local = SF_ID_LOCAL(id);
        if (local >= g_next_local) {
            g_next_local = local + 1;
        }
    }
}

/* The id sf_node_new WILL assign to the next non-root child (peek, no advance).
 * The snapshot path bakes this into the vcpu %rax before capture so snapshot()
 * returns the node id uniformly — live, restore-return, and cold-start resume. */
uint32_t sf_node_peek_next_id(void)
{
    sf_id_init_once();
    return SF_ID(g_worker_id, g_next_local);
}

/* ---- Node tree ---- */

SfSnapNode *sf_node_new(SfSnapNode *parent)
{
    SfSnapNode *n = g_new0(SfSnapNode, 1);
    sf_id_init_once();
    if (parent == NULL) {
        n->id = SF_ROOT_ID;             /* shared main-tree root, reserved 0 */
    } else {
        /* local_id is 24 bits (SF_ID_MAX_LOCAL). Without this, mask wrap in
         * SF_ID() would reuse early ids and corrupt the tree (roadmap I.2
         * defer). Worker 255's last local additionally lands on the all-ones
         * id that the control pipe and the checkpoint readback reserve for
         * "no id / error" (SF_CTL_NO_ID). Fail loud on both. */
        if (g_next_local > SF_ID_MAX_LOCAL ||
            SF_ID(g_worker_id, g_next_local) == SF_CTL_NO_ID) {
            error_report("sf: local_id overflow worker=%u next=%u max=%u "
                         "(>16M nodes/worker, or the reserved all-ones id; "
                         "refuse wrap)",
                         g_worker_id, g_next_local, SF_ID_MAX_LOCAL);
            abort();
        }
        n->id = SF_ID(g_worker_id, g_next_local++);
    }
    n->parent = parent;
    n->depth = parent ? parent->depth + 1 : 0;
    n->state = SF_SNAP_TEMP;
    sf_node_seq_register(n);
    QLIST_INIT(&n->children);
    n->ram.fd = -1;
    if (parent) {
        QLIST_INSERT_HEAD(&parent->children, n, sibling);
    }
    /* THE mint point, so it is where a standing tag claim is spent (sf/snap/persist.h
     * 「the opaque (tag -> node) table」). Loading a persisted tree does not come
     * through here — those nodes already carry whatever the manifest recorded. */
    sf_snap_tag_bind(n->id);
    return n;
}

static void sf_node_destroy_rec(SfSnapNode *n)
{
    SfSnapNode *child, *tmp;

    /* post-order: free children first */
    QLIST_FOREACH_SAFE(child, &n->children, sibling, tmp) {
        sf_node_destroy_rec(child);
    }
    /* root (parent == NULL) is never on a sibling list, so QLIST_REMOVE would
     * deref its NULL le_prev; only unlink nodes that have a parent. */
    if (n->parent) {
        QLIST_REMOVE(n, sibling);
    }
    sf_backing_forget(n);      /* give back any table entry this node still owns */
    sf_node_seq_release(n);
    sf_ramstore_destroy(&n->ram);
    g_free(n->prev);
    g_free(n->dev.stream);       /* NULL when absent, dropped, or capture failed */
    if (n->dev.have) {
        sf_replay_tables_destroy(&n->dev.tables);
        n->dev.have = false;
    }
    g_free(n);
}

void sf_node_destroy(SfSnapNode *n)
{
    if (!n) {
        return;
    }
    /* Tearing down the root (no parent) ends the snapshot tree → disarm the
     * tripwire (no snapshot RAM to protect anymore). */
    if (n->parent == NULL) {
        sf_tripwire_arm(false);
        sf_snap_tracker_disarm();   /* end KVM tracking + free the restore store */
    }
    sf_node_destroy_rec(n);
}

static SfSnapNode *sf_tree_root(void)
{
    SfSnapNode *n = sf_active;
    if (!n) {
        return NULL;
    }
    while (n->parent) {
        n = n->parent;
    }
    return n;
}

static SfSnapNode *sf_root_of(SfSnapNode *n)
{
    if (!n) {
        return NULL;
    }
    while (n->parent) {
        n = n->parent;
    }
    return n;
}

static SfSnapNode *sf_node_find_rec(SfSnapNode *root, uint32_t id)
{
    SfSnapNode *child, *hit;

    if (root->id == id) {
        return root;
    }
    QLIST_FOREACH(child, &root->children, sibling) {
        hit = sf_node_find_rec(child, id);
        if (hit) {
            return hit;
        }
    }
    return NULL;
}

SfSnapNode *sf_node_find(uint32_t id)
{
    SfSnapNode *root = sf_tree_root();
    return root ? sf_node_find_rec(root, id) : NULL;
}

SfSnapNode *sf_node_lca(SfSnapNode *a, SfSnapNode *b)
{
    if (!a || !b) {
        return NULL;
    }
    /* align depths */
    while (a->depth > b->depth) { a = a->parent; }
    while (b->depth > a->depth) { b = b->parent; }
    while (a != b) { a = a->parent; b = b->parent; }
    return a;
}

/* ---- Block registry / key<->host ---- */

int sf_blocks_enumerate(Error **errp)
{
    RAMBlock *block;
    size_t cap = 0, n = 0;
    SfBlockDesc *descs = NULL;
    uint64_t root_off = 0;

    sf_blocks_destroy();

    WITH_RCU_READ_LOCK_GUARD() {
        RAMBLOCK_FOREACH(block) {
            if (!block->host || !block->used_length) {
                continue;
            }
            if (n == cap) {
                cap = cap ? cap * 2 : 8;
                descs = g_renew(SfBlockDesc, descs, cap);
            }
            descs[n].host = block->host;
            descs[n].len = block->used_length;
            descs[n].root_off = root_off;
            g_strlcpy(descs[n].idstr, block->idstr ? block->idstr : "",
                      sizeof(descs[n].idstr));
            root_off += descs[n].len;
            n++;
        }
    }

    if (n == 0) {
        error_setg(errp, "no RAMBlocks with a host mapping to snapshot");
        g_free(descs);
        return -EINVAL;
    }
    sf_blocks = descs;
    sf_n_blocks = n;
    return 0;
}

uint64_t sf_blocks_root_len(void)
{
    uint64_t total = 0;
    for (size_t i = 0; i < sf_n_blocks; i++) {
        total += sf_blocks[i].len;
    }
    return total;
}

void sf_blocks_destroy(void)
{
    g_free(sf_blocks);
    sf_blocks = NULL;
    sf_n_blocks = 0;
}

bool sf_host_to_key_safe(void *host_page, SfPageKey *out)
{
    size_t psize = qemu_real_host_page_size();

    for (size_t i = 0; i < sf_n_blocks; i++) {
        SfBlockDesc *b = &sf_blocks[i];
        if (host_page >= b->host &&
            (uint8_t *)host_page < (uint8_t *)b->host + b->len) {
            uint64_t off = (uint8_t *)host_page - (uint8_t *)b->host;
            *out = SF_KEY((uint32_t)i, off / psize);
            return true;
        }
    }
    return false;
}

/* Host address of guest-physical @gpa. Page-aligned inputs → aligned output,
 * and the result is the SAME host pointer save/restore walks (sf_key_to_host +
 * sf_blocks[i].host), because memory_region_get_ram_ptr returns the RAMBlock's
 * host base — so it feeds straight into sf_shm_register. Promoted here from
 * selftest.c (its old static) so sf/shm.c, sf/snap/cold.c and selftest share
 * one implementation. */
void *sf_gpa_to_host(hwaddr gpa)
{
    MemoryRegionSection s = memory_region_find(get_system_memory(), gpa, 1);
    void *host = NULL;

    if (s.mr) {
        if (memory_region_is_ram(s.mr)) {
            host = memory_region_get_ram_ptr(s.mr) + s.offset_within_region;
        }
        memory_region_unref(s.mr);
    }
    return host;
}

uint8_t *sf_key_to_host(SfPageKey key)
{
    size_t psize = qemu_real_host_page_size();
    uint32_t bid = SF_KEY_BLOCK(key);
    uint64_t pfn = SF_KEY_PFN(key);
    uint64_t off;

    if (bid >= sf_n_blocks) {
        return NULL;
    }
    off = pfn * psize;
    if (off >= sf_blocks[bid].len) {
        return NULL;
    }
    return (uint8_t *)sf_blocks[bid].host + off;
}

/* ---- Ramstore ---- */

int sf_ramstore_create_anon(SfRamStore *s, uint32_t n_pages)
{
    size_t psize = qemu_real_host_page_size();

    memset(s, 0, sizeof(*s));
    s->backing = SF_BACKING_ANON;
    s->fd = -1;
    s->n_pages = n_pages;
    if (n_pages == 0) {
        s->hdr = NULL;
        s->index = NULL;
        s->data = NULL;
        return 0;
    }
    s->hdr = g_new0(SfStoreHdr, 1);
    s->index = g_new(SfPageKey, n_pages);
    s->data = g_malloc((size_t)n_pages * psize);   /* g_* abort on OOM */
    return 0;
}

void sf_ramstore_destroy(SfRamStore *s)
{
    if (s->backing == SF_BACKING_FILE) {
        /* open store: hdr/index/data point into the mmap; creator store (方案Y):
         * hdr/index live in the staging block, data in the read view. */
        if (s->map_base && s->map_len) {
            munmap(s->map_base, s->map_len);
        }
        g_free(s->stage);
        if (s->fd >= 0) {
            close(s->fd);
        }
    } else {
        g_free(s->data);
        g_free(s->index);
        g_free(s->hdr);
    }
    g_free(s->path);
    memset(s, 0, sizeof(*s));
    s->fd = -1;
}

/* Layout offsets (node.h): index 8-aligned after hdr, data page-aligned so a
 * MAP_SHARED data region page-shares across workers (plan 07 §4). */
static size_t sf_store_index_off(void)
{
    return ROUND_UP(sizeof(SfStoreHdr), 8);
}
static size_t sf_store_data_off(uint32_t n_pages)
{
    size_t psize = qemu_real_host_page_size();
    return ROUND_UP(sf_store_index_off() + (size_t)n_pages * sizeof(SfPageKey), psize);
}
static size_t sf_store_map_len(uint32_t n_pages)
{
    return sf_store_data_off(n_pages) + (size_t)n_pages * qemu_real_host_page_size();
}

/* Point hdr/index/data into a contiguous mapping @base of a store with n_pages. */
static void sf_store_map_ptrs(SfRamStore *s, void *base, uint32_t n_pages)
{
    s->map_base = base;
    s->hdr = (SfStoreHdr *)base;
    s->index = n_pages ? (SfPageKey *)((uint8_t *)base + sf_store_index_off()) : NULL;
    s->data = n_pages ? (uint8_t *)base + sf_store_data_off(n_pages) : NULL;
}

int sf_ramstore_create_file(SfRamStore *s, uint32_t n_pages, const char *path,
                            Error **errp)
{
    size_t map_len = sf_store_map_len(n_pages);
    void *base;
    int fd;

    memset(s, 0, sizeof(*s));
    s->backing = SF_BACKING_FILE;
    s->fd = -1;
    s->n_pages = n_pages;

    fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_ramstore_create_file: open %s", path);
        return -1;
    }
    if (ftruncate(fd, map_len) < 0) {
        error_setg_errno(errp, errno, "sf_ramstore_create_file: ftruncate");
        close(fd);
        return -1;
    }
    /*
     * 方案Y (plan 2026-07-17-03): the file is mapped READ-ONLY + MAP_PRIVATE;
     * data reaches it via pwrite (sf_ramstore_pwrite_*), hdr+index live in an
     * anon staging block sealed in with one pwrite. No VM_SHARED mapping ever
     * exists => writeback mkclean of store pages walks zero shared VMAs =>
     * zero mmu_notifier broadcasts into KVM (and no per-page write faults on a
     * fresh mapping). Reads through the private view see pwritten content: we
     * never write via the mapping, so no CoW ever detaches it from the page
     * cache. hdr/index for THIS process read from the staging block.
     */
    base = mmap(NULL, map_len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) {
        error_setg_errno(errp, errno, "sf_ramstore_create_file: mmap");
        close(fd);
        return -1;
    }
    s->fd = fd;
    s->map_len = map_len;
    s->path = g_strdup(path);
    s->map_base = base;
    s->stage = g_malloc0(sf_store_data_off(n_pages));
    s->hdr = (SfStoreHdr *)s->stage;
    s->index = n_pages ? (SfPageKey *)((uint8_t *)s->stage + sf_store_index_off())
                       : NULL;
    s->data = n_pages ? (uint8_t *)base + sf_store_data_off(n_pages) : NULL;
    s->hdr->magic = SF_STORE_MAGIC;
    s->hdr->version = SF_STORE_VERSION;
    s->hdr->n_pages = n_pages;
    s->hdr->page_size = (uint32_t)qemu_real_host_page_size();
    s->hdr->crc32c = 0;   /* filled by seal */
    return 0;
}

/* One raw pwrite loop under all three writers (short writes + >2G chunking). */
static int sf_store_pwrite_raw(int fd, uint64_t off, const void *buf, uint64_t len,
                               const char *who, Error **errp)
{
    const uint8_t *p = buf;

    while (len) {
        size_t chunk = MIN(len, (uint64_t)1 << 30);
        ssize_t w = pwrite(fd, p, chunk, (off_t)off);

        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            error_setg_errno(errp, errno, "%s: pwrite", who);
            return -1;
        }
        p += w; off += w; len -= w;
    }
    return 0;
}

int sf_ramstore_pwrite_pages(SfRamStore *s, uint32_t i0, uint8_t *const *srcs,
                             uint32_t cnt, Error **errp)
{
    static uint8_t *zeros;
    size_t psize = qemu_real_host_page_size();
    uint64_t off = sf_store_data_off(s->n_pages) + (uint64_t)i0 * psize;
    struct iovec iov[256];
    uint32_t k = 0;

    if (!s->stage) {
        error_setg(errp, "sf_ramstore_pwrite_pages: not a creator file store");
        return -1;
    }
    if (!zeros) {
        zeros = g_malloc0(psize);   /* NULL src = key without RAM host: file zeros */
    }
    while (k < cnt) {
        uint32_t nb = MIN(cnt - k, (uint32_t)ARRAY_SIZE(iov));

        for (uint32_t j = 0; j < nb; j++) {
            iov[j].iov_base = srcs[k + j] ? srcs[k + j] : zeros;
            iov[j].iov_len = psize;
        }
        for (uint32_t done = 0; done < nb; ) {
            ssize_t w = pwritev(s->fd, iov + done, nb - done, (off_t)off);

            if (w < 0) {
                if (errno == EINTR) {
                    continue;
                }
                error_setg_errno(errp, errno, "sf_ramstore_pwrite_pages: pwritev");
                return -1;
            }
            /* Whole-page multiples only (page-sized iovecs; short writes land on
             * page boundaries for regular files — anything else is fail-loud). */
            if ((size_t)w % psize) {
                error_setg(errp, "sf_ramstore_pwrite_pages: torn pwritev (%zd)", w);
                return -1;
            }
            done += (uint32_t)((size_t)w / psize);
            off += (uint64_t)w;
        }
        k += nb;
    }
    return 0;
}

int sf_ramstore_pwrite_contig(SfRamStore *s, uint32_t i0, const uint8_t *buf,
                              uint32_t cnt, Error **errp)
{
    size_t psize = qemu_real_host_page_size();

    if (!s->stage) {
        error_setg(errp, "sf_ramstore_pwrite_contig: not a creator file store");
        return -1;
    }
    return sf_store_pwrite_raw(s->fd,
                               sf_store_data_off(s->n_pages) + (uint64_t)i0 * psize,
                               buf, (uint64_t)cnt * psize,
                               "sf_ramstore_pwrite_contig", errp);
}

int sf_rootstore_pwrite(SfRamStore *s, uint64_t off, const void *buf,
                        uint64_t len, Error **errp)
{
    if (s->backing != SF_BACKING_FILE || s->fd < 0) {
        error_setg(errp, "sf_rootstore_pwrite: not a file-backed root store");
        return -1;
    }
    return sf_store_pwrite_raw(s->fd, off, buf, len, "sf_rootstore_pwrite", errp);
}

int sf_ramstore_seal(SfRamStore *s, Error **errp)
{
    size_t off = sizeof(SfStoreHdr);   /* crc covers everything after the hdr */
    size_t data_off = sf_store_data_off(s->n_pages);

    if (s->backing != SF_BACKING_FILE || !s->stage) {
        error_setg(errp, "sf_ramstore_seal: not a creator file store");
        return -EINVAL;
    }
    /* crc streams staging (index+pad, zeros match the never-written file pad)
     * then the data region via the read view (pages hot from our own pwrites);
     * byte-identical to the old contiguous [off, map_len) pass. One iov stream,
     * NOT two chained crc32c() calls — crc32c() final-XORs its return, so a
     * naive chain corrupts the stream (caught by selftest F). */
    struct iovec iov[2] = {
        { .iov_base = (uint8_t *)s->stage + off, .iov_len = data_off - off },
        { .iov_base = s->data,                   .iov_len = s->map_len - data_off },
    };
    int64_t t0 = g_get_monotonic_time();
    s->hdr->crc32c = sf_store_crc(iov, s->n_pages ? 2 : 1);
    sf_store_crc_report("seal", s->path, s->map_len - off,
                        g_get_monotonic_time() - t0);
    if (sf_store_pwrite_raw(s->fd, 0, s->stage, data_off,
                            "sf_ramstore_seal", errp) < 0) {
        return -1;
    }
    if (fdatasync(s->fd) < 0) {   /* durability: was msync on the shared map */
        error_setg_errno(errp, errno, "sf_ramstore_seal: fdatasync");
        return -1;
    }
    return 0;
}

int sf_ramstore_open_file(SfRamStore *s, const char *path, Error **errp)
{
    size_t off = sizeof(SfStoreHdr);
    struct stat st;
    void *base;
    SfStoreHdr *hdr;
    size_t want;
    uint32_t crc;
    int fd;

    memset(s, 0, sizeof(*s));
    s->backing = SF_BACKING_FILE;
    s->fd = -1;

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_ramstore_open_file: open %s", path);
        return -1;
    }
    if (fstat(fd, &st) < 0 || (size_t)st.st_size < sizeof(SfStoreHdr)) {
        error_setg(errp, "sf_ramstore_open_file: %s too small / stat failed", path);
        close(fd);
        return -1;
    }
    base = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) {   /* private: mkclean skips non-shared VMAs (方案Y) */
        error_setg_errno(errp, errno, "sf_ramstore_open_file: mmap");
        close(fd);
        return -1;
    }
    hdr = base;
    want = sf_store_map_len(hdr->n_pages);
    if (hdr->magic != SF_STORE_MAGIC || hdr->version != SF_STORE_VERSION ||
        hdr->page_size != qemu_real_host_page_size() ||
        (size_t)st.st_size != want) {
        error_setg(errp, "sf_ramstore_open_file: bad magic/version/page/size "
                   "(size %zu want %zu)", (size_t)st.st_size, want);
        munmap(base, st.st_size);
        close(fd);
        return -1;
    }
    /* snap.store_verify=0 跳过 crc 校验(magic/version/size 检查保留)——测试期默认
     * 全验;跳过档给延迟敏感的量产跑(人类拍板 2026-07-18)。 */
    if (sf_config()->store_verify) {
        struct iovec iov = { .iov_base = (uint8_t *)base + off,
                             .iov_len = want - off };
        int64_t t0 = g_get_monotonic_time();
        crc = sf_store_crc(&iov, 1);
        sf_store_crc_report("verify", path, want - off,
                            g_get_monotonic_time() - t0);
        if (crc != hdr->crc32c) {
            error_setg(errp, "sf_ramstore_open_file: crc mismatch (%08x vs %08x)",
                       crc, hdr->crc32c);
            munmap(base, st.st_size);
            close(fd);
            return -1;
        }
    }
    s->fd = fd;
    s->map_len = want;
    s->n_pages = hdr->n_pages;
    s->path = g_strdup(path);
    sf_store_map_ptrs(s, base, hdr->n_pages);
    return 0;
}

int sf_rootstore_create_anon(SfRamStore *s)
{
    uint64_t len = sf_blocks_root_len();

    memset(s, 0, sizeof(*s));
    s->backing = SF_BACKING_ANON;
    s->fd = -1;
    s->map_len = len;
    s->data = len ? g_malloc(len) : NULL;
    return 0;
}

int sf_rootstore_create_file(SfRamStore *s, const char *path, Error **errp)
{
    uint64_t len = sf_blocks_root_len();
    void *base;
    int fd;

    memset(s, 0, sizeof(*s));
    s->backing = SF_BACKING_FILE;
    s->fd = -1;
    s->map_len = len;

    fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_rootstore_create_file: open %s", path);
        return -1;
    }
    if (ftruncate(fd, len) < 0) {
        error_setg_errno(errp, errno, "sf_rootstore_create_file: ftruncate");
        close(fd);
        return -1;
    }
    /* 方案Y: read-only private view; writes go via sf_rootstore_pwrite (no
     * shared writable mapping => zero mkclean/mmu_notifier broadcasts). */
    base = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) {
        error_setg_errno(errp, errno, "sf_rootstore_create_file: mmap");
        close(fd);
        return -1;
    }
    s->fd = fd;
    s->data = base;
    s->map_base = base;
    s->path = g_strdup(path);
    return 0;
}

int sf_rootstore_open_file(SfRamStore *s, const char *path, Error **errp)
{
    uint64_t len = sf_blocks_root_len();
    struct stat st;
    void *base;
    int fd;

    memset(s, 0, sizeof(*s));
    s->backing = SF_BACKING_FILE;
    s->fd = -1;

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_rootstore_open_file: open %s", path);
        return -1;
    }
    if (fstat(fd, &st) < 0 || (uint64_t)st.st_size != len) {
        error_setg(errp, "sf_rootstore_open_file: %s size mismatch", path);
        close(fd);
        return -1;
    }
    base = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) {   /* private: mkclean skips non-shared VMAs (方案Y) */
        error_setg_errno(errp, errno, "sf_rootstore_open_file: mmap");
        close(fd);
        return -1;
    }
    s->fd = fd;
    s->data = base;
    s->map_base = base;
    s->map_len = len;
    s->path = g_strdup(path);
    return 0;
}

int sf_rootstore_seal(SfRamStore *s, Error **errp)
{
    if (s->backing != SF_BACKING_FILE || !s->map_base) {
        error_setg(errp, "sf_rootstore_seal: not a file-backed root store");
        return -EINVAL;
    }
    if (s->fd < 0 || fdatasync(s->fd) < 0) {   /* 方案Y: was msync on shared map */
        error_setg_errno(errp, errno, "sf_rootstore_seal: fdatasync");
        return -1;
    }
    return 0;
}

uint8_t *sf_rootstore_page(const SfRamStore *s, SfPageKey key)
{
    size_t psize = qemu_real_host_page_size();
    uint32_t bid = SF_KEY_BLOCK(key);
    uint64_t off;

    if (!s || !s->data || bid >= sf_n_blocks) {
        return NULL;
    }
    off = sf_blocks[bid].root_off + SF_KEY_PFN(key) * psize;
    if (off >= s->map_len || off + psize > s->map_len) {
        return NULL;
    }
    return s->data + off;
}

int sf_key_cmp(const void *a, const void *b)
{
    SfPageKey ka = *(const SfPageKey *)a, kb = *(const SfPageKey *)b;
    return (ka > kb) - (ka < kb);
}

int sf_ramstore_lookup(const SfRamStore *s, SfPageKey key)
{
    if (!s->index || s->n_pages == 0) {
        return -1;
    }
    SfPageKey *hit = bsearch(&key, s->index, s->n_pages, sizeof(SfPageKey),
                             sf_key_cmp);
    return hit ? (int)(hit - s->index) : -1;
}

/*
 * Owner resolution (design §3): walk dst up to root; at each node with an index,
 * bsearch for the key; first hit is the ≤dst nearest owner's data page. If none
 * along the chain owns it, fall through to the root shadow (engine-owned).
 */
uint8_t *sf_resolve(SfSnapNode *dst, SfPageKey key)
{
    size_t psize = qemu_real_host_page_size();

    for (SfSnapNode *n = dst; n; n = n->parent) {
        if (sf_node_inject_skipped(n)) {
            continue;   /* test injection: pretend this layer owns nothing */
        }
        int idx = sf_ramstore_lookup(&n->ram, key);
        if (idx >= 0 && n->ram.data) {
            return n->ram.data + (size_t)idx * psize;
        }
    }
    /* root兜底: prefer the root node's backing. The dirty engine borrows the
     * same slices for restore, so there is no second root shadow on M3 paths. */
    SfSnapNode *root = sf_root_of(dst);
    return sf_rootstore_page(root ? &root->ram : NULL, key);
}

bool sf_snap_have_snapshot(void)
{
    return sf_active != NULL;
}
