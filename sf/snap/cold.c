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
#include "sf/snap/exclude.h"
#include "sf/kvm_tsc.h"

/*
 * Prefault host pages for root.ram (MAP_SHARED restore source), ancestor
 * diff stores, and live MAP_PRIVATE RAM after cold remap+restore.
 * Hypothesis (plan 07-10-01 维 A): first-window high pf_taken is host-side
 * cold EPT/first-touch after cold-start; warming these mappings may crush r1 pf.
 * Opt-in: SF_PREFAULT=1 (or "on"/"yes"). Touches only; no semantic change.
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
    const char *e = getenv("SF_PREFAULT");
    size_t n_store = 0;
    int n_nodes = 0;

    if (!e || !*e || !strcmp(e, "0") || !strcmp(e, "off") || !strcmp(e, "no")) {
        return;
    }

    /*
     * Prefault restore *sources*. Modes (SF_PREFAULT=):
     *   diff | 1 | on | yes  — ancestor **diff** stores only (default; skip root.ram)
     *   store | all-store    — root.ram + diffs (smoke: full root thrash, r1 worse)
     *   live | all           — + live MAP_PRIVATE (known harmful in smoke)
     * Rationale: 6GiB root touch washes host cache → r1 wall/pf explode; diffs are
     * small (schema/prefix tens of MB) and are the MAP_SHARED COW parents of interest.
     */
    bool do_root = !strcmp(e, "store") || !strcmp(e, "all-store")
                   || !strcmp(e, "live") || !strcmp(e, "all");
    bool do_live = !strcmp(e, "live") || !strcmp(e, "all");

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
            n_store / (1024 * 1024), n_nodes, n_live / (1024 * 1024), e);
}

/* Store copy of buf @buf_id, overlay first: a two-dir worker that has persisted
 * its own buffer overrides the common base's, one that has not yet inherits it.
 * NULL = neither dir has it. Caller frees. */
static char *sf_buf_store_lookup(const char *overlay, const char *base,
                                 uint32_t buf_id)
{
    char *path;

    if (overlay) {
        path = sf_buf_path(overlay, buf_id);
        if (g_file_test(path, G_FILE_TEST_IS_REGULAR)) {
            return path;
        }
        g_free(path);
    }
    path = sf_buf_path(base, buf_id);
    if (g_file_test(path, G_FILE_TEST_IS_REGULAR)) {
        return path;
    }
    g_free(path);
    return NULL;
}

/*
 * Re-establish the memfd backing of registered buffers after the block
 * MAP_PRIVATE remap (sf_cold_remap_live_ram) clobbered them (M1 §8 order ①).
 * Driven by the exclude table just rebuilt by sf_exclude_reload. A memfd dies
 * with the process that made it, so content comes from the persist store
 * (<dir>/bufs/<buf_id>.buf, written by sf_snap_promote) — that store IS the
 * cross-time channel.
 *
 * fail-loud (07-29-01 T4): the manifest's exclude table already says which bufs
 * this tree has, so a missing or short store file is a broken tree, not a case
 * to skip. The old "no file → leave the plain excluded page" silently handed the
 * worker root.ram's stale bytes.
 */
static int sf_cold_remap_bufs(const char *overlay, const char *base, Error **errp)
{
    size_t n = sf_exclude_count();

    for (size_t i = 0; i < n; i++) {
        uint64_t host, size;
        uint32_t buf_id;
        gchar *content = NULL;
        gsize len = 0;
        char *path;
        int ret;

        if (!sf_exclude_get(i, &host, &size, &buf_id)) {
            continue;
        }
        path = sf_buf_store_lookup(overlay, base, buf_id);
        if (!path) {
            error_setg(errp, "sf_cold_start: buf %u in the exclude table has no "
                       "store copy under %s%s%s", buf_id, base,
                       overlay ? " or " : "", overlay ? overlay : "");
            return -1;
        }
        if (!g_file_get_contents(path, &content, &len, NULL)) {
            error_setg(errp, "sf_cold_start: read %s", path);
            g_free(path);
            return -1;
        }
        if (len != size) {
            error_setg(errp, "sf_cold_start: %s is %zu bytes, buf %u is %" PRIu64,
                       path, (size_t)len, buf_id, size);
            g_free(content);
            g_free(path);
            return -1;
        }
        ret = sf_buf_remap(host, size, buf_id, content, true, errp);
        g_free(content);
        g_free(path);
        if (ret < 0) {
            return -1;
        }
    }
    return 0;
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
    /* Rebuild the NO_RESTORE table from the manifest before restore. The table
     * is built once per process by sf_param_setup() at machine_done; a worker
     * that cold-starts into an existing snapshot never runs that path, so
     * without this reload its exclude table is empty and restore rolls back its
     * task buffer (§4.2-3). */
    if (sf_exclude_reload(base_dir, errp) < 0) {
        goto out;
    }
    /* Re-establish registered buffers' memfd backing AFTER the block remap above
     * blew them away (plan 04 §2.4 order ①), filling them from the store. */
    if (sf_cold_remap_bufs(overlay_dir, base_dir, errp) < 0) {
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
         * SF_COLD_ALLOW_ANY_RIP=1 skips the RIP check (resume at snapshotted PC). */
        if (getenv("SF_COLD_ALLOW_ANY_RIP")) {
            warn_report("SF_COLD_ALLOW_ANY_RIP: resume at non-checkpoint RIP");
        } else {
            error_setg(errp, "sf_cold_start: restored checkpoint RIP is invalid");
            goto out;
        }
    }
    /* Dim-A: warm host pages before first guest race window (opt-in). */
    sf_prefault_after_cold_start(target);
    sf_tripwire_arm(true);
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
