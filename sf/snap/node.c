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
#include "qemu/cutils.h"   /* buffer_is_zero: the root backing leaves zero pages as holes */
#include "qemu/madvise.h"  /* snap.root_thp / snap.root_populate shape the source mapping */
#include "exec/cpu-common.h"
#include "system/memory.h"
#include "system/address-spaces.h"
#include "system/ramblock.h"
#include "system/ramlist.h"
#include "sf/snap/node.h"
#include "sf/snap/backing.h"    /* hand back table entries on destroy */
#include "sf/snap/tripwire.h"   /* disarm on root teardown */
#include "sf/snap/persist.h"    /* sf_snap_tag_minted: a mint is what `sf_tag <value>` names */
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

/* root.ram is the restore SOURCE: 55% of the pages a restore copies are read
 * through this one read-only private mapping of the tmpfs file
 * (sf_rootstore_open_file, the cold-start path every worker takes). Two knobs
 * shape that mapping, both off by default (plan 2026-09-01-01):
 *  - snap.root_thp:      MADV_HUGEPAGE, so the tmpfs page cache backing this
 *    file can hand out 2 MiB folios. Needs the mount to say huge=advise (that
 *    policy is the mount's, not the host shmem_enabled sysfs, which only rules
 *    the internal shmem mount) — without it the advice is inert, not an error.
 *    The folios are page-cache state, SHARED between every process mapping the
 *    same base, so this is not an A/B you can run twice in one batch.
 *  - snap.root_populate: MADV_POPULATE_READ, moving every first-touch file
 *    fault of this range out of the arm loop and into open time. It also reads
 *    the file's holes, and reading a hole in shmem allocates a page, so a
 *    hole-punched root.ram grows to its apparent size the first time.
 * Order matters: HUGEPAGE before POPULATE, or the populate faults 4K and the
 * advice has nothing left to grow. */
static void sf_store_src_prep(uint8_t *p, size_t len, const char *path)
{
    bool thp = sf_config()->root_thp, pop = sf_config()->root_populate;
    int64_t t0;

    if (!p || !len || (!thp && !pop)) {
        return;
    }
    t0 = g_get_monotonic_time();
    if (thp) {
        qemu_madvise(p, len, QEMU_MADV_HUGEPAGE);
    }
    if (pop && madvise(p, len, MADV_POPULATE_READ) != 0) {
        error_report("sf-store: MADV_POPULATE_READ %s: %s", path, strerror(errno));
    }
    fprintf(stderr, "sf-store: srcmap %s: thp=%d populate=%d %.0f MB in %.1f ms\n",
            path ? path : "?", thp, pop, len / 1e6,
            (g_get_monotonic_time() - t0) / 1e3);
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

/* The id the NEXT snapshot will carry (peek, no advance). No active tree yet means
 * that snapshot mints the root, whose id is reserved — hence the SF_ROOT_ID arm; a
 * child gets this worker's next local id.
 * Two consumers, one definition: the snapshot path bakes it into the vcpu %rax before
 * the capture (so snapshot() returns the node id uniformly — live, restore-return and
 * cold-start resume), and sf/shm.c publishes it to the guest before every resume. */
uint32_t sf_node_peek_next_id(void)
{
    if (!sf_active) {
        return SF_ROOT_ID;
    }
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
    QLIST_INIT(&n->children);
    n->ram.fd = -1;
    n->ram.s0 = SF_SLOT_NONE;
    if (parent) {
        QLIST_INSERT_HEAD(&parent->children, n, sibling);
    }
    /* THE mint point, so it is what `sf_tag <value>` with no `node=` names (sf/snap/
     * persist.h 「the opaque (tag -> node) table」). Loading a persisted tree does not
     * come through here — those nodes already carry whatever tags.log recorded. */
    sf_snap_tag_minted(n->id);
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
    sf_backing_forget(n);      /* drop the versions naming this node's copies */
    sf_ramstore_destroy(&n->ram);   /* hands the slot range back */
    g_free(n->lazy.dir);
    g_free(n->bloom);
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
            /* Page-aligned per block, so block-order byte offset == dense page
             * index × page: root.ram IS slots [0,N) laid out in order. */
            root_off += ROUND_UP(descs[n].len, qemu_real_host_page_size());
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
    sf_slots_init();   /* dense page space + the slot VA reservation */
    return 0;
}

uint64_t sf_blocks_root_len(void)
{
    uint64_t total = 0;
    for (size_t i = 0; i < sf_n_blocks; i++) {
        total += ROUND_UP(sf_blocks[i].len, qemu_real_host_page_size());
    }
    return total;
}

void sf_blocks_destroy(void)
{
    sf_slots_destroy();   /* the tree is already gone: nothing holds a slot */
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

int sf_ramstore_create_anon(SfRamStore *s, SfSnapNode *owner, uint32_t n_pages)
{
    Error *err = NULL;

    memset(s, 0, sizeof(*s));
    s->backing = SF_BACKING_ANON;
    s->fd = -1;
    s->n_pages = n_pages;
    s->s0 = SF_SLOT_NONE;
    if (n_pages == 0) {
        return 0;
    }
    s->s0 = sf_slots_alloc(owner, n_pages, false);
    if (s->s0 == SF_SLOT_NONE) {
        return -1;
    }
    s->data = sf_slots_map_anon(s->s0, n_pages, &err);
    if (!s->data) {
        error_report_err(err);
        sf_slots_free(s->s0, n_pages);
        s->s0 = SF_SLOT_NONE;
        return -1;
    }
    return 0;
}

void sf_ramstore_destroy(SfRamStore *s)
{
    if (s->map_base && s->map_len) {
        /* the root's slots [0,N) back to reserved */
        sf_slots_free(0, (uint32_t)(s->map_len / qemu_real_host_page_size()));
    }
    if (s->s0 != SF_SLOT_NONE && s->n_pages) {
        sf_slots_free(s->s0, s->n_pages);  /* free list, or back to reserved */
    }
    g_free(s->stage);
    if (s->backing == SF_BACKING_FILE && s->fd >= 0) {
        close(s->fd);
    }
    g_free(s->path);
    memset(s, 0, sizeof(*s));
    s->fd = -1;
    s->s0 = SF_SLOT_NONE;
}

/* Layout offsets (sf-store.h): index 8-aligned after hdr, data page-aligned so a
 * MAP_SHARED data region page-shares across workers (plan 07 §4). The 8-align is
 * an expression over sizeof(SfStoreHdr), never a literal — the Rust reader
 * (sf-wire store.rs SF_STORE_INDEX_OFF) computes the same one off the same struct. */
static size_t sf_store_index_off(void)
{
    return ROUND_UP(sizeof(SfStoreHdr), 8);
}
static size_t sf_store_data_off(uint32_t n_pages)
{
    size_t psize = qemu_real_host_page_size();
    return ROUND_UP(sf_store_index_off() + (size_t)n_pages * sizeof(uint32_t), psize);
}
static size_t sf_store_map_len(uint32_t n_pages)
{
    return sf_store_data_off(n_pages) + (size_t)n_pages * qemu_real_host_page_size();
}

int sf_ramstore_create_file(SfRamStore *s, SfSnapNode *owner, uint32_t n_pages,
                            const char *path, Error **errp)
{
    size_t map_len = sf_store_map_len(n_pages);
    int fd;

    memset(s, 0, sizeof(*s));
    s->backing = SF_BACKING_FILE;
    s->fd = -1;
    s->n_pages = n_pages;
    s->s0 = sf_slots_alloc(owner, n_pages, true);
    if (n_pages && s->s0 == SF_SLOT_NONE) {
        error_setg(errp, "sf_ramstore_create_file: slot space exhausted");
        return -1;
    }

    fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_ramstore_create_file: open %s", path);
        sf_slots_free(s->s0, n_pages);
        return -1;
    }
    if (ftruncate(fd, map_len) < 0) {
        error_setg_errno(errp, errno, "sf_ramstore_create_file: ftruncate");
        close(fd);
        sf_slots_free(s->s0, n_pages);
        return -1;
    }
    /*
     * 方案Y (plan 2026-07-17-03): the file is mapped READ-ONLY + MAP_PRIVATE;
     * data reaches it via pwrite (sf_ramstore_pwrite_*), hdr+page_of live in an
     * anon staging block sealed in with one pwrite. No VM_SHARED mapping ever
     * exists => writeback mkclean of store pages walks zero shared VMAs =>
     * zero mmu_notifier broadcasts into KVM (and no per-page write faults on a
     * fresh mapping). Reads through the private view see pwritten content: we
     * never write via the mapping, so no CoW ever detaches it from the page
     * cache. Only the DATA half is mapped, and it is mapped into this store's
     * slot range, so data == sf_slot_page(s0).
     */
    if (n_pages) {
        s->data = sf_slots_map_file(s->s0, n_pages, fd,
                                    sf_store_data_off(n_pages), errp);
        if (!s->data) {
            close(fd);
            sf_slots_free(s->s0, n_pages);
            return -1;
        }
    }
    s->fd = fd;
    s->path = g_strdup(path);
    s->stage = g_malloc0(sf_store_data_off(n_pages));
    s->hdr = (SfStoreHdr *)s->stage;
    s->page_of = n_pages ? (uint32_t *)((uint8_t *)s->stage + sf_store_index_off())
                         : NULL;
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

/*
 * Full-RAM write into a root backing, **all-zero pages left as holes**. Both
 * callers build a root backing from scratch (create_file ftruncate's it, then
 * writes it once), so a skipped page reads back as the zero it would have been:
 * a hole and a written zero page are indistinguishable to every reader — the
 * cold-start maps the file, the resolve reads through that mapping. What it buys
 * is disk (tmpfs: host memory): a tidb1 root is 4 GiB of which 66.6% of the 4 KiB
 * pages are zero, so the file occupies ~1.4 GiB instead of 4.
 *
 * Only valid because the file starts empty — writing zeros over content that is
 * already there would have to write them.
 */
int sf_rootstore_pwrite(SfRamStore *s, uint64_t off, const void *buf,
                        uint64_t len, Error **errp)
{
    size_t psize = qemu_real_host_page_size();
    const uint8_t *p = buf;
    uint64_t i = 0;

    if (s->backing != SF_BACKING_FILE || s->fd < 0) {
        error_setg(errp, "sf_rootstore_pwrite: not a file-backed root store");
        return -1;
    }
    while (i < len) {
        uint64_t run;

        while (i < len && buffer_is_zero(p + i, MIN(psize, len - i))) {
            i += psize;
        }
        if (i >= len) {
            break;
        }
        for (run = i; run < len && !buffer_is_zero(p + run, MIN(psize, len - run));
             run += psize) {
        }
        if (sf_store_pwrite_raw(s->fd, off + i, p + i, MIN(run, len) - i,
                                "sf_rootstore_pwrite", errp) < 0) {
            return -1;
        }
        i = run;
    }
    return 0;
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
    size_t data_len = (size_t)s->n_pages * qemu_real_host_page_size();
    struct iovec iov[2] = {
        { .iov_base = (uint8_t *)s->stage + off, .iov_len = data_off - off },
        { .iov_base = s->data,                   .iov_len = data_len },
    };
    int64_t t0 = g_get_monotonic_time();
    s->hdr->crc32c = sf_store_crc(iov, s->n_pages ? 2 : 1);
    sf_store_crc_report("seal", s->path, data_off - off + data_len,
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

/*
 * Materialize @s into @path, KEEPING its slot range: every versions[] entry and
 * every anchor delta naming one of these copies names it by slot number, so the
 * copies must stay where they are. Writes [hdr][page_of][data], seals, then
 * remaps the range onto the file — the range's addresses do not move, so the
 * store's data pointer is still valid afterwards. A store already file-backed
 * at @path (op `S` built it there) is just sealed.
 */
int sf_ramstore_to_file(SfRamStore *s, const char *path, Error **errp)
{
    size_t psize = qemu_real_host_page_size();
    uint32_t np = s->n_pages;
    size_t data_off = sf_store_data_off(np);
    size_t data_len = (size_t)np * psize;
    SfStoreHdr *hdr;
    void *stage;
    int fd;

    if (s->backing == SF_BACKING_FILE && s->path && !strcmp(s->path, path)) {
        return sf_ramstore_seal(s, errp);
    }
    fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_ramstore_to_file: open %s", path);
        return -1;
    }
    if (ftruncate(fd, sf_store_map_len(np)) < 0) {
        error_setg_errno(errp, errno, "sf_ramstore_to_file: ftruncate");
        close(fd);
        return -1;
    }
    stage = g_malloc0(data_off);
    hdr = stage;
    hdr->magic = SF_STORE_MAGIC;
    hdr->version = SF_STORE_VERSION;
    hdr->n_pages = np;
    hdr->page_size = (uint32_t)psize;
    for (uint32_t i = 0; i < np; i++) {
        uint32_t pg = sf_slot_page_of(s->s0 + i);

        memcpy((uint8_t *)stage + sf_store_index_off() + (size_t)i * sizeof(pg),
               &pg, sizeof(pg));
    }
    if (np && sf_store_pwrite_raw(fd, data_off, s->data, data_len,
                                  "sf_ramstore_to_file", errp) < 0) {
        goto fail;
    }
    {
        struct iovec iov[2] = {
            { .iov_base = (uint8_t *)stage + sizeof(SfStoreHdr),
              .iov_len = data_off - sizeof(SfStoreHdr) },
            { .iov_base = s->data, .iov_len = data_len },
        };
        hdr->crc32c = sf_store_crc(iov, np ? 2 : 1);
    }
    if (sf_store_pwrite_raw(fd, 0, stage, data_off, "sf_ramstore_to_file",
                            errp) < 0) {
        goto fail;
    }
    if (fdatasync(fd) < 0) {
        error_setg_errno(errp, errno, "sf_ramstore_to_file: fdatasync");
        goto fail;
    }
    /* The slot range keeps its anon pages: they hold exactly what the file now
     * does, and a range that stays anon goes back to the free list when the
     * node dies. */
    if (s->fd >= 0) {
        close(s->fd);
    }
    g_free(s->stage);
    g_free(s->path);
    s->backing = SF_BACKING_FILE;
    s->fd = fd;
    s->path = g_strdup(path);
    s->stage = stage;
    s->hdr = hdr;
    s->page_of = np ? (uint32_t *)((uint8_t *)stage + sf_store_index_off()) : NULL;
    return 0;

fail:
    g_free(stage);
    close(fd);
    return -1;
}

int sf_ramstore_open_file(SfRamStore *s, SfSnapNode *owner, const char *path,
                          Error **errp)
{
    size_t off = sizeof(SfStoreHdr);
    size_t psize = qemu_real_host_page_size();
    struct stat st;
    SfStoreHdr hdr;
    uint8_t *head = NULL;   /* [page_of][pad], read out of the file */
    size_t head_len, data_len, want;
    int fd;

    memset(s, 0, sizeof(*s));
    s->backing = SF_BACKING_FILE;
    s->fd = -1;
    s->s0 = SF_SLOT_NONE;

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_ramstore_open_file: open %s", path);
        return -1;
    }
    if (fstat(fd, &st) < 0 ||
        pread(fd, &hdr, sizeof(hdr), 0) != (ssize_t)sizeof(hdr)) {
        error_setg(errp, "sf_ramstore_open_file: %s too small / stat failed", path);
        close(fd);
        return -1;
    }
    want = sf_store_map_len(hdr.n_pages);
    if (hdr.magic != SF_STORE_MAGIC || hdr.version != SF_STORE_VERSION ||
        hdr.page_size != psize || (size_t)st.st_size != want) {
        error_setg(errp, "sf_ramstore_open_file: bad magic/version/page/size "
                   "(size %zu want %zu)", (size_t)st.st_size, want);
        close(fd);
        return -1;
    }
    head_len = sf_store_data_off(hdr.n_pages) - off;
    data_len = (size_t)hdr.n_pages * psize;
    head = g_malloc(head_len ? head_len : 1);
    if (pread(fd, head, head_len, off) != (ssize_t)head_len) {
        error_setg_errno(errp, errno, "sf_ramstore_open_file: read index");
        goto fail;
    }
    s->s0 = sf_slots_alloc(owner, hdr.n_pages, true);
    if (hdr.n_pages && s->s0 == SF_SLOT_NONE) {
        error_setg(errp, "sf_ramstore_open_file: slot space exhausted");
        goto fail;
    }
    if (hdr.n_pages) {
        s->data = sf_slots_map_file(s->s0, hdr.n_pages, fd,
                                    sf_store_data_off(hdr.n_pages), errp);
        if (!s->data) {
            goto fail;
        }
    }
    /* snap.store_verify=0 跳过 crc 校验(magic/version/size 检查保留)——测试期默认
     * 全验;跳过档给延迟敏感的量产跑(人类拍板 2026-07-18)。 */
    if (sf_config()->store_verify) {
        struct iovec iov[2] = {
            { .iov_base = head,    .iov_len = head_len },
            { .iov_base = s->data, .iov_len = data_len },
        };
        int64_t t0 = g_get_monotonic_time();
        uint32_t crc = sf_store_crc(iov, hdr.n_pages ? 2 : 1);

        sf_store_crc_report("verify", path, head_len + data_len,
                            g_get_monotonic_time() - t0);
        if (crc != hdr.crc32c) {
            error_setg(errp, "sf_ramstore_open_file: crc mismatch (%08x vs %08x)",
                       crc, hdr.crc32c);
            goto fail;
        }
    }
    /* The page numbers join the global array at this store's slot range — that
     * is where every lookup reads them, and it is what makes a copy addressable
     * by slot number alone. */
    for (uint32_t i = 0; i < hdr.n_pages; i++) {
        size_t at = sf_store_index_off() - off + (size_t)i * sizeof(uint32_t);
        uint32_t pg;

        memcpy(&pg, head + at, sizeof(pg));
        if (pg >= sf_backing_n_pages()) {
            error_setg(errp, "sf_ramstore_open_file: %s page %u out of range "
                       "(N=%zu) — tree built against a different RAM layout",
                       path, pg, sf_backing_n_pages());
            goto fail;
        }
        sf_slot_set_page_of(s->s0 + i, pg);
    }
    s->fd = fd;
    s->n_pages = hdr.n_pages;
    s->path = g_strdup(path);
    g_free(head);
    if (owner) {
        sf_bloom_build(owner);
    }
    return 0;

fail:
    g_free(head);
    if (s->s0 != SF_SLOT_NONE) {
        sf_slots_free(s->s0, hdr.n_pages);
        s->s0 = SF_SLOT_NONE;
    }
    close(fd);
    return -1;
}

int sf_rootstore_create_anon(SfRamStore *s)
{
    Error *err = NULL;

    memset(s, 0, sizeof(*s));
    s->backing = SF_BACKING_ANON;
    s->fd = -1;
    s->s0 = SF_SLOT_NONE;   /* the root owns slots [0,N) by identity */
    s->data = sf_slots_map_root(-1, &err);
    if (!s->data) {
        error_report_err(err);
        return -1;
    }
    s->map_base = s->data;
    s->map_len = sf_blocks_root_len();
    return 0;
}

/* A fresh, empty root.ram of the root's length (sparse pwrite relies on it
 * starting empty). The caller maps it. */
static int sf_rootstore_open_new(const char *path, Error **errp)
{
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);

    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_rootstore: open %s", path);
        return -1;
    }
    if (ftruncate(fd, sf_blocks_root_len()) < 0) {
        error_setg_errno(errp, errno, "sf_rootstore: ftruncate %s", path);
        close(fd);
        return -1;
    }
    return fd;
}

int sf_rootstore_create_file(SfRamStore *s, const char *path, Error **errp)
{
    uint64_t len = sf_blocks_root_len();
    void *base;
    int fd;

    memset(s, 0, sizeof(*s));
    s->backing = SF_BACKING_FILE;
    s->fd = -1;
    s->s0 = SF_SLOT_NONE;   /* the root owns slots [0,N) by identity */
    s->map_len = len;

    fd = sf_rootstore_open_new(path, errp);
    if (fd < 0) {
        return -1;
    }
    /* 方案Y: read-only private view; writes go via sf_rootstore_pwrite (no
     * shared writable mapping => zero mkclean/mmu_notifier broadcasts). */
    base = sf_slots_map_root(fd, errp);
    if (!base) {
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
    s->s0 = SF_SLOT_NONE;   /* the root owns slots [0,N) by identity */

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
    base = sf_slots_map_root(fd, errp);   /* private: mkclean skips it (方案Y) */
    if (!base) {
        close(fd);
        return -1;
    }
    sf_store_src_prep(base, len, path);
    s->fd = fd;
    s->data = base;
    s->map_base = base;
    s->map_len = len;
    s->path = g_strdup(path);
    return 0;
}

int sf_rootstore_to_file(SfRamStore *s, const char *path, Error **errp)
{
    SfRamStore fs = {
        .backing = SF_BACKING_FILE, .s0 = SF_SLOT_NONE,
        .data = s->data, .map_base = s->map_base, .map_len = s->map_len,
    };

    fs.fd = sf_rootstore_open_new(path, errp);
    if (fs.fd < 0) {
        return -1;
    }
    /* Written out of the current mapping BEFORE the file is mapped over it. */
    if (sf_rootstore_pwrite(&fs, 0, s->data, s->map_len, errp) < 0 ||
        sf_rootstore_seal(&fs, errp) < 0 || !sf_slots_map_root(fs.fd, errp)) {
        close(fs.fd);
        return -1;
    }
    if (s->fd >= 0) {
        close(s->fd);
    }
    g_free(s->path);
    fs.path = g_strdup(path);
    *s = fs;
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

/*
 * Owner resolution (design §3): the copy of @key that @dst sees. One blocked
 * Bloom test per level, a bsearch only where the filter says maybe, and the
 * root's own copy when nobody on the chain claimed the page.
 */
uint8_t *sf_resolve(SfSnapNode *dst, SfPageKey key)
{
    size_t p;

    if (!dst || !sf_key_to_pidx(key, &p)) {
        return NULL;
    }
    return sf_slot_page(sf_version_walk(dst, (uint32_t)p, NULL).slot);
}

bool sf_snap_have_snapshot(void)
{
    return sf_active != NULL;
}
