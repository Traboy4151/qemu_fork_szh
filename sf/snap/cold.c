/*
 * sf/snap/cold — cold-start sequence for a persisted M3 tree.
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "system/runstate.h"
#include "system/kvm.h"
#include "sf/snap/cold.h"
#include "sf/snap/node.h"
#include "sf/snap/persist.h"
#include "sf/snap/tripwire.h"
#include "sf/shm.h"
#include "sf/kvm_tsc.h"
#include "sf/control/config.h"   /* snap.prefault / snap.cold_allow_any_rip */

/*
 * Prefault host pages for root.ram (MAP_SHARED restore source), ancestor
 * diff stores, and live MAP_PRIVATE RAM after cold remap+restore.
 * Hypothesis (plan 07-10-01 维 A): first-window high pf_taken is host-side
 * cold EPT/first-touch after cold-start; warming these mappings may crush r1 pf.
 * Opt-in: snap.prefault=diff|store|live. Touches only; no semantic change.
 */
static void sf_prefault_span(void *p, size_t len)
{
    size_t psz = qemu_real_host_page_size();
    volatile uint8_t acc = 0;
    uint8_t *base = p;

    if (!base || len == 0) {
        return;
    }
    for (size_t off = 0; off < len; off += psz) {
        acc += base[off];
    }
    /* Prevent the compiler from deleting the walk. */
    if (acc == 0xff && len == 1) {
        asm volatile("" ::: "memory");
    }
}

static void sf_prefault_ramstore(const SfRamStore *s)
{
    if (!s) {
        return;
    }
    if (s->map_base && s->map_len) {
        sf_prefault_span(s->map_base, s->map_len);
        return;
    }
    /* ANON / partial: touch data payload if present. */
    if (s->data && s->n_pages) {
        sf_prefault_span(s->data,
                         (size_t)s->n_pages * qemu_real_host_page_size());
    }
}

static void sf_prefault_after_cold_start(SfSnapNode *target)
{
    /*
     * Prefault restore *sources* (snap.prefault):
     *   diff   — ancestor **diff** stores only (skip root.ram)
     *   store  — root.ram + diffs (smoke: full root thrash, r1 worse)
     *   live   — + live MAP_PRIVATE (known harmful in smoke)
     * Rationale: 6GiB root touch washes host cache → r1 wall/pf explode; diffs are
     * small (schema/prefix tens of MB) and are the MAP_SHARED COW parents of interest.
     */
    SfPrefault mode = sf_config()->prefault;
    size_t n_store = 0;
    int n_nodes = 0;
    bool do_root = mode >= SF_PREFAULT_STORE;
    bool do_live = mode == SF_PREFAULT_LIVE;

    if (mode == SF_PREFAULT_OFF) {
        return;
    }

    for (SfSnapNode *n = target; n; n = n->parent) {
        bool is_root = (n->parent == NULL);
        if (is_root && !do_root) {
            continue;
        }
        sf_prefault_ramstore(&n->ram);
        n_nodes++;
        if (n->ram.map_len) {
            n_store += n->ram.map_len;
        } else if (n->ram.n_pages) {
            n_store += (size_t)n->ram.n_pages * qemu_real_host_page_size();
        }
    }

    size_t n_live = 0;
    if (do_live) {
        for (size_t i = 0; i < sf_n_blocks; i++) {
            sf_prefault_span(sf_blocks[i].host, (size_t)sf_blocks[i].len);
            n_live += (size_t)sf_blocks[i].len;
        }
    }
    fprintf(stderr,
            "sf-prefault: store=%zuMiB nodes=%d live=%zuMiB mode=%s\n",
            n_store / (1024 * 1024), n_nodes, n_live / (1024 * 1024),
            do_live ? "live" : do_root ? "store" : "diff");
}

/* Store copy of the shm region, overlay first: a two-dir worker that has
 * persisted its own copy overrides the common base's, one that has not yet
 * inherits it. NULL = neither dir has it. Caller frees. */
static char *sf_shm_store_lookup(const char *overlay, const char *base)
{
    char *path;

    if (overlay) {
        path = sf_shm_path(overlay);
        if (g_file_test(path, G_FILE_TEST_IS_REGULAR)) {
            return path;
        }
        g_free(path);
    }
    path = sf_shm_path(base);
    if (g_file_test(path, G_FILE_TEST_IS_REGULAR)) {
        return path;
    }
    g_free(path);
    return NULL;
}

/*
 * Rebuild the shm region for this process: the block MAP_PRIVATE remap
 * (sf_cold_remap_live_ram) just clobbered its memfd backing (M1 §8 order ①), and
 * a worker that cold-starts never ran sf_shm_setup, so it has no region at all.
 *
 * Both halves come from constants plus the store file, no manifest record:
 *   where — SF_SHM_GPA is a compile-time constant (the guest's memmap= window is
 *           literal too), so sf_gpa_to_host resolves the host address directly;
 *   how big — shm.buf holds exactly the experiment segment, so the whole region is
 *           ROUND_UP(SF_SHM_EXP_OFF + file length).
 * The seed is the three segments: a freshly stamped HEADER (QEMU is its only
 * source, and building it into the seed leaves no window where the region reads
 * magic == 0), a zeroed framework control segment (its consume-and-clear
 * instructions must not cross time), and the stored experiment segment.
 *
 * fail-loud (07-29-01 T4): every tree is expected to carry the region, so a
 * missing or unusable store copy is a broken tree, not a case to skip. Silently
 * leaving the plain excluded page hands the worker root.ram's stale bytes.
 */
static int sf_cold_rebuild_shm(const char *overlay, const char *base, Error **errp)
{
    size_t psize = qemu_real_host_page_size();
    void *host = sf_gpa_to_host(SF_SHM_GPA);
    gchar *content = NULL;
    uint8_t *seed;
    uint64_t size;
    gsize len = 0;
    char *path;
    int ret;

    path = sf_shm_store_lookup(overlay, base);
    if (!path) {
        error_setg(errp, "sf_cold_start: no shm store copy (shm.buf) under %s%s%s",
                   base, overlay ? " or " : "", overlay ? overlay : "");
        return -1;
    }
    if (!g_file_get_contents(path, &content, &len, NULL)) {
        error_setg(errp, "sf_cold_start: read %s", path);
        g_free(path);
        return -1;
    }
    size = ROUND_UP(SF_SHM_EXP_OFF + (uint64_t)len, psize);
    if (!len || size > SF_SHM_MAX_SIZE || !host ||
        !sf_gpa_to_host(SF_SHM_GPA + size - 1)) {
        error_setg(errp, "sf_cold_start: %s is %zu bytes ⇒ a %" PRIu64
                   "-byte region at gpa 0x%x, which is not in RAM / outside the "
                   "memmap= window (%u)", path, (size_t)len, size, SF_SHM_GPA,
                   SF_SHM_MAX_SIZE);
        g_free(content);
        g_free(path);
        return -1;
    }
    seed = g_malloc0(size);
    sf_shm_fill_header(seed, (uint32_t)size);
    memcpy(seed + SF_SHM_EXP_OFF, content, len);
    sf_shm_register((uint64_t)(uintptr_t)host, size);
    ret = sf_shm_remap(seed, true, errp);
    if (ret == 0) {
        /* One word survives the zeroing: the tree's exec capability. It is not an
         * instruction crossing time (that is what the zeroing is for) but a fact
         * about the guest binary frozen in this tree, and the guest cannot restamp
         * it — a cold-started worker parks with zero guest instructions executed,
         * which is exactly when the host wants to read it. Overlay first, then the
         * common base, same precedence as the shm store copy above. */
        uint32_t cap = overlay ? sf_snap_read_exec_cap(overlay) : 0;

        sf_shm_write_exec_cap(cap ? cap : sf_snap_read_exec_cap(base));
    }
    g_free(seed);
    g_free(content);
    g_free(path);
    return ret;
}

static int sf_cold_remap_live_ram(int fd, Error **errp)
{
    for (size_t i = 0; i < sf_n_blocks; i++) {
        SfBlockDesc *b = &sf_blocks[i];
        void *p;

        if (munmap(b->host, b->len) != 0) {
            error_setg_errno(errp, errno, "sf_cold_start: munmap block %zu", i);
            return -1;
        }
        p = mmap(b->host, b->len, PROT_READ | PROT_WRITE | PROT_EXEC,
                 MAP_PRIVATE | MAP_FIXED, fd, b->root_off);
        if (p == MAP_FAILED) {
            error_setg_errno(errp, errno, "sf_cold_start: mmap block %zu", i);
            return -1;
        }
        if (p != b->host) {
            error_setg(errp, "sf_cold_start: mmap block %zu returned %p want %p",
                       i, p, b->host);
            return -1;
        }
    }
    return 0;
}

/* See sf_cold_loaded_tree: the base dir of the last tree this process loaded. */
static char *sf_cold_tree;

const char *sf_cold_loaded_tree(void)
{
    return sf_cold_tree;
}

int sf_cold_start(const char *common_dir, const char *private_dir,
                  uint32_t dst_id, bool skip_checkpoint_outl, Error **errp)
{
    SfSnapNode *loaded = NULL;
    SfSnapNode *target;
    char *root_path = NULL;
    char *ref = NULL;         /* common base derived from a private manifest */
    const char *base_dir;     /* holds root.ram + the common tree */
    const char *overlay_dir;  /* private overlay grafted onto base, or NULL */
    int fd = -1;
    int ret = -1;

    /*
     * Resolve base (common, read-only, has root.ram) vs overlay (private,
     * worker-writable) dirs (plan 04 §2.2). Cases:
     *   common set        → base=common, overlay=private (if distinct)
     *   only private set  → follow its manifest 'common' ref if present,
     *                       else it is a self-contained single-dir tree.
     */
    if (common_dir && *common_dir) {
        base_dir = common_dir;
        overlay_dir = (private_dir && *private_dir &&
                       strcmp(private_dir, common_dir)) ? private_dir : NULL;
    } else if (private_dir && *private_dir) {
        ref = sf_snap_read_common_ref(private_dir);
        base_dir = ref ? ref : private_dir;
        overlay_dir = ref ? private_dir : NULL;
    } else {
        error_setg(errp, "sf_cold_start: missing snapshot dir");
        return -EINVAL;
    }

    if (sf_active) {
        SfSnapNode *root = sf_active;
        while (root->parent) {
            root = root->parent;
        }
        sf_node_destroy(root);   /* root teardown disarms the tracker */
        sf_active = NULL;
    }
    sf_blocks_destroy();
    if (sf_blocks_enumerate(errp) < 0) {
        return -1;
    }

    root_path = g_build_filename(base_dir, "root.ram", NULL);
    fd = open(root_path, O_RDONLY);
    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_cold_start: open %s", root_path);
        goto out;
    }

    /* Reset devices before sf_snap_load reparses .dev streams into live device
     * state. This mirrors stock loadvm's snapshot-load reset boundary. */
    qemu_system_reset(SHUTDOWN_CAUSE_SNAPSHOT_LOAD);

    if (sf_cold_remap_live_ram(fd, errp) < 0) {
        goto out;
    }
    if (sf_snap_load(base_dir, &loaded, errp) < 0) {
        goto out;
    }
    /* Graft the worker's private overlay (its parents resolve into the common
     * tree just loaded) before we look up the restore target — dst_id may be a
     * private node (plan 04 §2.2). */
    if (overlay_dir && sf_snap_load_overlay(overlay_dir, loaded, errp) < 0) {
        goto out;
    }
    /* Rebuild the NO_RESTORE region (registration + memfd backing + content)
     * before restore: the region is registered once per process by sf_shm_setup()
     * at machine_done, which a cold-starting worker never runs, and the block
     * remap above blew away any existing backing (plan 04 §2.4 order ①). Without
     * it the worker has no excluded region and restore rolls back its experiment
     * segment (§4.2-3). */
    if (sf_cold_rebuild_shm(overlay_dir, base_dir, errp) < 0) {
        goto out;
    }
    if (sf_rootstore_open_file(&loaded->ram, root_path, errp) < 0) {
        goto out;
    }
    if (sf_snap_tracker_arm(loaded, errp) < 0) {
        goto out;
    }

    sf_active = loaded;
    loaded = NULL; /* active tree now owns it */

    target = sf_node_find(dst_id);
    if (!target) {
        error_setg(errp, "sf_cold_start: target id %u not found", dst_id);
        goto out;
    }
    if (sf_snap_restore(dst_id, NULL, errp) < 0) {
        goto out;
    }
    if (skip_checkpoint_outl && kvm_enabled() &&
        sf_kvm_skip_checkpoint_outl(first_cpu) < 0) {
        /* Production guests are snapshotted at 0x520 checkpoint outl. Experimental
         * smoke (e.g. tsc-scale after cold-start) may snapshot mid-userspace;
         * snap.cold_allow_any_rip skips the RIP check (resume at snapshotted PC). */
        if (sf_config()->cold_allow_any_rip) {
            warn_report("snap.cold_allow_any_rip: resume at non-checkpoint RIP");
        } else {
            error_setg(errp, "sf_cold_start: restored checkpoint RIP is invalid");
            goto out;
        }
    }
    /* Dim-A: warm host pages before the guest resumes from the cold-start
     * landing site (opt-in). */
    sf_prefault_after_cold_start(target);
    sf_tripwire_arm(true);
    g_free(sf_cold_tree);
    sf_cold_tree = g_strdup(base_dir);   /* base_dir may be @ref, freed below */
    ret = 0;

out:
    if (ret < 0 && loaded) {
        sf_snap_free_loaded(loaded);
    }
    if (fd >= 0) {
        close(fd);
    }
    g_free(root_path);
    g_free(ref);
    return ret;
}
