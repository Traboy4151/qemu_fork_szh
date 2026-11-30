/*
 * sf/snap/restore — top-level snapshot save/restore for the multi-level tree.
 * 当前契约:research/archive/sf-arch/restore.md「stock loadvm 到 sf hot restore 的删减矩阵」
 * (restore 为什么这样安全)+ tools/sf/doc/design/snapshot-tree.md「落盘布局」(save 落盘与树结构)。
 * T1 (行为不变闸): only the root node exists; RAM/device still
 * delegate to the existing dirty engine + preparse/replay. The delta-restore
 * resolve path (sf_resolve) is implemented in node.c and exercised by the
 * root-creation self-check; T2/T3 put it on the hot path.
 *
 * Clock semantics are split per-path (preserved exactly from the M0-S spike):
 *  - HMP path: caller wraps vm_stop/vm_start; vm_start fires the runstate
 *    handlers (kvmclock KVM_SET_CLOCK, vapic). The core here does NOT touch
 *    kvmclock/vapic.
 *  - terminal CHECKPOINT path: no vm_start, so sf_apply_clock_tail() explicitly
 *    re-anchors kvmclock + reactivates vapic after the core.
 * The TSC forced rewind (sf_kvm_refreeze_tsc) is common-core (both paths need
 * it; vm_start does not do it). See sf/kvm_tsc.h + ARCHITECTURE §4.4.
 *
 * Caller owns quiescence (HMP vm_stop crutch, or the vcpu CHECKPOINT boundary).
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#ifdef __x86_64__
#include <immintrin.h>
#endif
#include <sys/resource.h>   /* getrusage: perf.rusage 的 minflt(观测面自报,D28) */
#include "qapi/error.h"
#include "qemu/thread.h"
#include "qemu/bitmap.h"
#include "qemu/error-report.h"
#include "monitor/monitor.h"
#include "system/runstate.h"
#include "system/hw_accel.h"
#include "system/kvm.h"
#include "hw/core/cpu.h"
#include "hw/i386/kvm/clock.h"
#include "hw/i386/vapic.h"
#include "hw/nvram/fw_cfg.h"
#include "migration/vmstate.h"
#include "sf/kvm_tsc.h"
#include "sf/track/tracker.h"
#include "sf/vmstate_replay/preparse.h"
#include "sf/vmstate_replay/replay.h"
#include "sf/snap/node.h"
#include "sf/snap/disk.h"
#include "sf/snap/backing.h"   /* the resident owner_active table */
#include "sf/perf/stacks.h"   /* sf_stacks_ident_flush: identity cache is per-timeline */
#include "sf/shm.h"
#include "sf/snap/persist.h"   /* sf_snap_promote (op `S` durable snapshot) */
#include "sf/control/config.h" /* sf_config: snap_dir = the root backing dir */
#include "sf/snap/tripwire.h"
#include "sf/perf/hwcounters.h"   /* per-round guest/host hw counters (perf.restore_time) */
#include "sf/perf/intel.h"
#include "sf/sf.h"          /* sf_skip_tsc (defined here); sf_vcpu_stats */

/* ---- timing probe (perf.restore_time) ---- */
static bool sf_timing(void)
{
    return sf_config()->restore_time;
}
static uint64_t sf_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ---- 每操作的内存足迹(perf.rusage;观测面 = 引擎自报,D28)----
 * `minflt` = 这一次 save/restore 期间 QEMU 进程新吃的次缺页(restore 把页搬回去时的 refault、
 * save 新分配的影子页都在里面),`rss_kb` = 常驻集的净变化。两个读数一律取在**该操作全部时戳
 * 之外**(第一个 sf_now_ns 之前、最后一个之后),所以采集自身不落进任何一个桶 —— 判决口径要的
 * 是引擎附加开销,采集不能把它抬高(tools/sf/doc/usage/perf-metrics.md)。
 * 旋钮关 = 一个 syscall 都不做、字段一个都不印(读的人看见字段就是真按了旋钮)。 */
typedef struct { long minflt; long rss_kb; } SfMemStat;

static SfMemStat sf_memstat_read(void)
{
    SfMemStat m = { 0, 0 };
    struct rusage ru;
    char buf[64];
    int fd;

    if (getrusage(RUSAGE_SELF, &ru) == 0) {
        m.minflt = ru.ru_minflt;
    }
    /* 常驻集只有 /proc 说得出(getrusage 那边只有峰值 ru_maxrss,做不成差值)。statm 第二个数
     * 就是 resident,单位是页。 */
    fd = open("/proc/self/statm", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        unsigned long total, rss_pages;
        if (n > 0) {
            buf[n] = '\0';
            if (sscanf(buf, "%lu %lu", &total, &rss_pages) == 2) {
                m.rss_kb = (long)(rss_pages * qemu_real_host_page_size() / 1024);
            }
        }
        close(fd);
    }
    return m;
}

/* 差值印成 sf-time 行尾那一小段;`on` 假 = 空串(字段不出现)。 */
static void sf_memstat_fmt(char *out, size_t cap, bool on, SfMemStat a, SfMemStat b)
{
    if (!on) {
        out[0] = '\0';
        return;
    }
    snprintf(out, cap, " minflt=%ld rss_kb=%ld", b.minflt - a.minflt, b.rss_kb - a.rss_kb);
}
/* Absolute wall clock (epoch us). Puts every worker process's per-round samples
 * and the host-side perf/amd_df timelines on ONE axis: the relative axis rebuilt
 * by accumulating restore+gaw per worker cannot cancel cold-start launch skew
 * (~3.3s across C=64), which biases any steady-window cut. MONOTONIC would align
 * workers but not the runner's epoch-ms marks (timeline.jsonl / perf_t0.ms).
 * us not ns: the row parser stores f64, and epoch ns exceeds its 53-bit mantissa. */
static uint64_t sf_now_real_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000;
}
/* Thread CPU clock: advances only while this thread is on-CPU. Concurrent
 * oversubscription: wall includes preemption; thread-cputime is the cost
 * attribution mirror of guest_active_cpu (see arch/perf-metrics.md §1). */
static uint64_t sf_now_thread_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
/* Pure guest-mode CPU time summed over vCPU threads, in ns. Reads gtime
 * (field 43 of /proc/self/task/<tid>/stat) — the kernel's separate accounting
 * of non-root guest execution. Within a KVM_RUN bracket, guest_active_cpu =
 * gtime(pure guest) + in-kernel KVM exit handling (npf/dirty/mmu) + halt-poll
 * spin; so guest_active_cpu - guest_only - halt_poll isolates the "kvm 相关逻辑".
 * Tick-resolution (USER_HZ): noisy per-round, exact once aggregated over a wave.
 * ponytail: /proc read on the restore boundary (not the guest hot path); returns
 * 0 if unreadable, which the runner surfaces as "gtime not populated". */
static uint64_t sf_restore_guest_time_ns(void)
{
    static long hz;
    if (hz == 0) {
        hz = sysconf(_SC_CLK_TCK);
    }
    if (hz <= 0) {
        return 0;
    }
    uint64_t ticks = 0;
    CPUState *cpu;
    CPU_FOREACH(cpu) {
        char path[64], buf[1024];
        snprintf(path, sizeof(path), "/proc/self/task/%d/stat", cpu->thread_id);
        FILE *f = fopen(path, "re");
        if (!f) {
            continue;
        }
        size_t got = fread(buf, 1, sizeof(buf) - 1, f);
        fclose(f);
        if (got == 0) {
            continue;
        }
        buf[got] = '\0';
        /* comm (field 2) may hold spaces/parens; skip past its closing ')'. */
        char *p = strrchr(buf, ')');
        if (!p) {
            continue;
        }
        int field = 2;  /* ')' closed comm; next token is field 3 (state) */
        char *save = NULL;
        for (char *tok = strtok_r(p + 1, " ", &save); tok;
             tok = strtok_r(NULL, " ", &save)) {
            if (++field == 43) {  /* guest_time */
                ticks += strtoull(tok, NULL, 10);
                break;
            }
        }
    }
    return ticks * (1000000000ULL / (uint64_t)hz);
}

static bool sf_restore_exec_base_valid;
static uint64_t sf_restore_last_guest_active_wall_ns;
static uint64_t sf_restore_last_guest_active_cpu_ns;
static uint64_t sf_restore_last_pf_taken;
static uint64_t sf_restore_last_pf_taken_cyc;   /* sf pf-timing: whole NPF handler TSC cyc */
static uint64_t sf_restore_last_pf_fast_cyc;    /* sf pf-timing: fast_page_fault TSC cyc */
static uint64_t sf_restore_last_exit_all_cyc;   /* sf exit-timing: all svm exit handlers */
static uint64_t sf_restore_last_exit_npf_cyc;   /* sf exit-timing: NPF exit class */
static uint64_t sf_restore_last_exit_io_cyc;    /* sf exit-timing: IOIO(PIO) exit class */
static uint64_t sf_restore_last_halt_wait_ns;
static uint64_t sf_restore_last_halt_poll_ns;
static uint64_t sf_restore_last_guest_time_ns;
/* Per-round hw counters (perf.restore_time). Guest group spans the guest-run interval
 * (last restore → this restore); host group is read t2→t3 around the memcpy.
 * Lazy-opened on the first timed restore, on the vCPU thread. */
static SfHwGroup *sf_hw_guest;  /* {insns,cycles,DRAM} guest-run interval */
static SfHwGroup *sf_hw_host;   /* {DRAM,L3,cross-CCX} restore-memcpy miss hierarchy */
static SfIntelPmu *sf_hw_intel;
static bool sf_hw_tried;
static SfHwCounts sf_restore_last_hw_guest;

/* ---- test knobs (teeth for the phase1.5 gates) ---- */
bool sf_skip_tsc(void)   /* exposed for the terminal snapshot path's refreeze */
{
    return sf_config()->fault_inject_cp_skip_tsc;
}
static bool sf_skip_kvmclock(void)
{
    return sf_config()->fault_inject_cp_skip_kvmclock;
}

/* ---- device-table helpers (moved from sf.c) ---- */

static void *sf_find_opaque(const SfReplayTables *t, const char *name)
{
    for (size_t i = 0; i < t->n_posts; i++) {
        if (!strcmp(t->posts[i].vmsd->name, name)) {
            return t->posts[i].opaque;
        }
    }
    return NULL;
}

static bool sf_name_in(const char *name, const char * const *allowed)
{
    for (size_t i = 0; allowed[i]; i++) {
        if (!strcmp(name, allowed[i])) {
            return true;
        }
    }
    return false;
}

/*
 * Hot-profile guard: the minimal in-kernel restore set (ARCHITECTURE §4.4) is
 * only correct for the microvm device set actually enumerated. Refuse to snapshot
 * an unverified set so a vmstate drift doesn't silently break restore. Returns
 * true iff @t (may be NULL when preparse failed) is the supported profile.
 */
static bool sf_validate_hot_profile(Monitor *mon, const SfReplayTables *t)
{
    static const char * const allowed_pre[] = {
        "apic", "cpu_common", "kvmclock", "serial", NULL,
    };
    static const char * const allowed_post[] = {
        "apic", "fw_cfg/acpi_mr", "cpu_common", "cpu", "kvm-tpr-opt",
        "ioapic", "serial", "globalstate", NULL,
    };
    CPUState *cpu;
    size_t ncpus = 0;

    if (!t) {
        return true;   /* device preparse failed (best-effort); RAM still usable */
    }

    CPU_FOREACH(cpu) {
        ncpus++;
    }
    if (ncpus != 1) {
        monitor_printf(mon, "sf: hot-profile guard failed: expected 1 vCPU, "
                       "saw %zu\n", ncpus);
        return false;
    }

    for (size_t i = 0; i < t->n_gets; i++) {
        const SfGet *g = &t->gets[i];
        if (strcmp(g->vmsd_name, "fpreg") ||
            strcmp(g->field->name, "tmp") ||
            strcmp(g->info->name, "tmp")) {
            monitor_printf(mon, "sf: hot-profile guard failed: unsupported get "
                           "%s/%s info=%s at index %zu\n",
                           g->vmsd_name, g->field->name, g->info->name, i);
            return false;
        }
    }

    for (size_t i = 0; i < t->n_posts; i++) {
        const SfPost *p = &t->posts[i];
        const char *name = p->vmsd->name;

        if (p->is_pre) {
            if (!sf_name_in(name, allowed_pre)) {
                monitor_printf(mon, "sf: hot-profile guard failed: unsupported "
                               "pre_load %s at index %zu\n", name, i);
                return false;
            }
            if (!strcmp(name, "kvmclock") &&
                !kvmclock_sf_guard_clock_reliable(p->opaque)) {
                monitor_printf(mon, "sf: hot-profile guard failed: kvmclock "
                               "clock_is_reliable is false\n");
                return false;
            }
        } else if (!sf_name_in(name, allowed_post)) {
            monitor_printf(mon, "sf: hot-profile guard failed: unsupported "
                           "post_load %s at index %zu\n", name, i);
            return false;
        } else if (!strcmp(name, "kvm-tpr-opt") &&
                   !vapic_sf_guard_inactive(p->opaque)) {
            monitor_printf(mon, "sf: hot-profile guard failed: vapic is active "
                           "or has rom_state_paddr\n");
            return false;
        } else if (!strcmp(name, "fw_cfg/acpi_mr") &&
                   !fw_cfg_acpi_mr_restore_sizes_match(p->opaque)) {
            monitor_printf(mon, "sf: hot-profile guard failed: ACPI memory "
                           "region sizes differ from captured sizes\n");
            return false;
        }
    }
    return true;
}

/*
 * Root-creation self-check (teeth for the block-table / key / resolve machinery):
 * for every registered block, the host<->key round-trip must hold and root
 * owner-resolution must land on the root backing page for that host page. Cheap
 * (O(blocks)); runs only under perf.restore_time so it never weighs on a real run.
 * Failures abort the snapshot.
 */
static int sf_root_selfcheck(Monitor *mon)
{
    SfSnapNode *root = sf_active;
    while (root && root->parent) { root = root->parent; }

    for (size_t i = 0; i < sf_n_blocks; i++) {
        SfBlockDesc *b = &sf_blocks[i];
        uint8_t *host = (uint8_t *)b->host;
        SfPageKey key;
        uint8_t *back, *page;

        if (!sf_host_to_key_safe(host, &key) ||
            SF_KEY_BLOCK(key) != i || SF_KEY_PFN(key) != 0) {
            monitor_printf(mon, "sf: selfcheck FAIL block %zu host->key=%llx\n",
                           i, (unsigned long long)key);
            return -EIO;
        }
        back = sf_key_to_host(key);
        if (back != host) {
            monitor_printf(mon, "sf: selfcheck FAIL block %zu key->host mismatch\n",
                           i);
            return -EIO;
        }
        /* resolve(root, key) must land on the root backing for this host page. */
        page = sf_rootstore_page(root ? &root->ram : NULL, key);
        if (!page || sf_resolve(sf_active, key) != page) {
            monitor_printf(mon, "sf: selfcheck FAIL block %zu resolve != root "
                           "backing\n", i);
            return -EIO;
        }
    }
    return 0;
}

/* ---- restore-tracker session (plan 2026-07-08-03 R4) --------------------- *
 * One flat restore-store per snapshot tree, armed over the block registry. The
 * store holds the persistent collect∪HOT set; the snap layer adds cross-node
 * path pages at restore time. Both the store and the wp-cold plan builder
 * resolve through sf_snap_page_src (sf/snap/backing.h), with NO_RESTORE pages
 * resolving to NULL (never rolled back). */

static FlatStore      *g_snap_store;
static SfBlockReg     *g_snap_blockregs;   /* borrowed by g_snap_store */
/* Cross-node restore scratch: dense page bitmap that dedups the two LCA legs and
 * the live-dirty set into one copy per page. Allocated on the first cross
 * restore, freed at disarm — the in-place path never touches it. */
static unsigned long  *g_cross_seen;

static void sf_snap_set_active_node(SfSnapNode *node)
{
    sf_active = node;
    sf_backing_set_active(node);   /* versions[] is baselined to the active node */
    if (sf_track_active()) {
        sf_track_set_active(node);
    }
}

/* The general resolve — any target, any page. Out of line (the hot case is the
 * header inline sf_snap_page_src) and taking no stack object, so no canary. */
uint8_t *sf_snap_resolve_walk(void *target, void *host)
{
    SfPageKey key;

    if (!sf_host_to_key_safe(host, &key)) {
        return NULL;
    }
    return sf_resolve((SfSnapNode *)target, key);
}

/* What production plugs into the flat store's injected resolve (ring/full-scan
 * modes; the wp-cold builder calls sf_snap_page_src straight). */
static uint8_t *sf_snap_resolve_cb(void *target, void *host, void *user)
{
    SfSnapHot h;

    (void)user;
    sf_snap_hot_load(&h, target);
    return sf_snap_page_src(&h, host);
}

void sf_snap_tracker_disarm(void)
{
    sf_track_end();
    sf_backing_free();
    g_free(g_cross_seen);
    g_cross_seen = NULL;
    if (g_snap_store) {
        sf_flat_free(g_snap_store);
        g_snap_store = NULL;
    }
    g_free(g_snap_blockregs);
    g_snap_blockregs = NULL;
}

int sf_snap_tracker_arm(SfSnapNode *active, Error **errp)
{
    if (!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode())) {
        error_setg(errp, "KVM dirty ring not enabled "
                   "(need -accel kvm,dirty-ring-size=N, or track.mode=npt-scan)");
        return -ENOTSUP;
    }
    sf_snap_tracker_disarm();   /* idempotent: drop any prior session */

    g_snap_blockregs = g_new(SfBlockReg, sf_n_blocks);
    for (size_t i = 0; i < sf_n_blocks; i++) {
        g_snap_blockregs[i].host = sf_blocks[i].host;
        g_snap_blockregs[i].len  = sf_blocks[i].len;
    }
    /* Build the owner_active table before anything can resolve through it. Two
     * shapes reach here: a tree that is only a fresh root (production save_root,
     * selftest), and a whole tree just loaded from disk with @active = its root
     * (cold start). One derivation walk covers both. */
    sf_backing_build(active);
    /* wp-cold (Stage A) is store-less — the kernel-owned arena IS the candidate
     * store; the tracker builds the plan from it. The other modes use flat_store
     * (member/plan + ring/full-scan drain, resolve injected). */
    g_snap_store = (sf_track_mode() == SF_WP_COLD) ? NULL :
                   sf_flat_store_new(g_snap_blockregs, sf_n_blocks,
                                     sf_snap_resolve_cb, NULL, sf_track_mode(),
                                     /* <0 ("not chosen") is refused by
                                      * sf_track_validate before we get here */
                                     (size_t)MAX(sf_config()->reset_every_n, 0),
                                     sf_config()->warmup_reset);
    sf_track_begin(g_snap_blockregs, sf_n_blocks, g_snap_store);
    sf_track_set_active(active);
    return 0;
}

/* ---- RAM-only cores (selftest / building blocks; no device, no guard) ----
 * Production save/restore wrap these with device capture (T4) + clock tail.
 * Exposed so the RAM diff/delta mechanics are testable under pc KVM, where the
 * microvm hot-profile guard refuses the full preparse. */

/*
 * Where production puts the root's RAM. snap.root_backing picks the *kind* of
 * backing; the path is not separately configurable — it is always
 * <snap_dir>/root.ram, since a root that outlives the process is only useful
 * where cold-start and the N-worker share look for it (snapshot-tree.md
 * «root file-backed + seal»).
 *
 *   file (default)  root RAM pwrite'd into <snap_dir>/root.ram from creation
 *   anon            anonymous root backing; persist then costs one O(RAM) write
 *
 * anon is reachable, just slow — it is the debug path, not a fallback: with
 * `file` selected and no snap_dir there is nothing to fall back *to*, so this
 * stops rather than quietly producing a snapshot no worker can cold-start from.
 * Called from sf_snap_ram_root(), i.e. the first time a root is built — that is
 * the sole call site, so the stop lands at the first snapshot, not at startup.
 */
const char *sf_root_backing_dir(void)
{
    if (sf_config()->root_backing == SF_ROOT_BACKING_ANON) {
        return NULL;
    }
    if (!sf_config()->snap_dir[0]) {
        error_report("sf: snap.root_backing=file (the default) needs snap.dir — "
                     "the root RAM lands in <snap_dir>/root.ram.");
        error_report("sf:   set -sf snap.dir=<dir>, or ask for "
                     "-sf snap.root_backing=anon explicitly (debug only: persist "
                     "then costs a full-RAM write).");
        exit(1);
    }
    return sf_config()->snap_dir;
}

/*
 * RAM-only root: full-shadow the live RAM into the root backing, arm the restore
 * tracker over the block registry, set sf_active. No device preparse, no
 * hot-profile guard. The selftest and the production ROOT save both build on this
 * (production adds preparse+guard+kvm.tsc).
 *
 * @root_dir NULL ⇒ anonymous root backing; otherwise the root RAM is file-backed
 * at <root_dir>/root.ram from creation. Passed in rather than read from the
 * environment so the caller's policy is visible at the call site: production
 * resolves it from snap.root_backing + the configured snap_dir (sf_snap_root),
 * the selftest passes a temp dir or NULL per case.
 */
static SfSnapNode *sf_snap_ram_root_impl(const char *root_dir, Error **errp)
{
    Error *err = NULL;
    SfSnapNode *node;
    char *root_path = NULL;

    /* Drop any previous tree + tracker (root teardown disarms the tracker). */
    if (sf_active) {
        SfSnapNode *root = sf_active;
        while (root->parent) { root = root->parent; }
        sf_node_destroy(root);
        sf_active = NULL;
    }
    sf_blocks_destroy();

    if (sf_blocks_enumerate(&err) < 0) {
        error_propagate(errp, err);
        return NULL;
    }

    node = sf_node_new(NULL);
    if (root_dir && *root_dir) {
        if (g_mkdir_with_parents(root_dir, 0700) < 0) {
            error_setg_errno(errp, errno, "sf_snap_ram_root: mkdir %s", root_dir);
            sf_node_destroy(node);
            sf_blocks_destroy();
            return NULL;
        }
        root_path = g_build_filename(root_dir, "root.ram", NULL);
        if (sf_rootstore_create_file(&node->ram, root_path, &err) < 0) {
            error_propagate(errp, err);
            g_free(root_path);
            sf_node_destroy(node);
            sf_blocks_destroy();
            return NULL;
        }
        g_free(root_path);
    } else if (sf_rootstore_create_anon(&node->ram) < 0) {
        error_setg(errp, "sf_snap_ram_root: root backing allocation failed");
        sf_node_destroy(node);
        sf_blocks_destroy();
        return NULL;
    }

    /* The root backing IS the restore source (sf_resolve's root兜底 reads it).
     * FILE root (方案Y): pwrite straight from the RAM blocks — no write mapping,
     * so the full-RAM base build broadcasts zero mmu_notifier invalidates. */
    for (size_t i = 0; i < sf_n_blocks; i++) {
        SfBlockDesc *b = &sf_blocks[i];

        if (node->ram.backing == SF_BACKING_FILE) {
            if (sf_rootstore_pwrite(&node->ram, b->root_off, b->host, b->len,
                                    &err) < 0) {
                error_propagate(errp, err);
                sf_node_destroy(node);
                sf_blocks_destroy();
                return NULL;
            }
        } else {
            memcpy(node->ram.data + b->root_off, b->host, b->len);
        }
    }

    if (sf_snap_tracker_arm(node, &err) < 0) {
        error_propagate(errp, err);
        sf_node_destroy(node);
        sf_blocks_destroy();
        return NULL;
    }
    if (kvm_enabled() && current_cpu) {
        node->kvm.tsc = sf_kvm_read_tsc(current_cpu);
    }
    sf_snap_set_active_node(node);
    /* Arm the tripwire: a snapshot tree now exists, host writes to its RAM
     * must be caught. Stays armed until the tree is torn down (sf_node_destroy
     * on the root disarms). */
    sf_tripwire_arm(true);
    return node;
}

SfSnapNode *sf_snap_ram_root(const char *root_dir, Error **errp)
{
    if (sf_disk_enabled()) {
        error_setg(errp, "sf-disk: disk snapshot capture is unavailable");
        return NULL;
    }
    return sf_snap_ram_root_impl(root_dir, errp);
}

/* Anonymous RAM baseline for the managed-DMA test, never published. */
bool sf_snap_test_dma_baseline(Error **errp)
{
    assert(sf_disk_enabled() && !sf_active);
    return sf_snap_ram_root_impl(NULL, errp) != NULL;
}

/* Ascending dense page index, for the diff's own page_of segment. LSD radix,
 * one 8-bit pass per byte the max value spans (the dense space is the block
 * registry's page count, so a few-GB guest = 3 passes over a few-k array).
 * Tooth: sf/selftest/selftest.c R3 checks it byte-for-byte against qsort. */
void sf_pidx_sort(uint32_t *a, size_t n)
{
    uint32_t max = 0, *tmp, *src = a, *dst;
    unsigned passes = 0;

    if (n < 2) {
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (a[i] > max) {
            max = a[i];
        }
    }
    for (; max; max >>= 8) {
        passes++;
    }
    dst = tmp = g_new(uint32_t, n);
    for (unsigned shift = 0; shift < passes * 8; shift += 8) {
        size_t cnt[256] = {0}, sum = 0;

        for (size_t i = 0; i < n; i++) {
            cnt[(src[i] >> shift) & 0xff]++;
        }
        for (unsigned b = 0; b < 256; b++) {
            size_t c = cnt[b];
            cnt[b] = sum;
            sum += c;
        }
        for (size_t i = 0; i < n; i++) {
            dst[cnt[(src[i] >> shift) & 0xff]++] = src[i];
        }
        uint32_t *swap = src; src = dst; dst = swap;
    }
    if (src != a) {
        memcpy(a, src, n * sizeof(*a));
    }
    g_free(tmp);
}

#if defined(__x86_64__) && defined(CONFIG_AVX2_OPT)
/* Early-exit whole-page compare: 64 B per iteration, two 32 B lanes each side.
 * The compiler turns the plain memcmp-per-line form into a non-early-exiting
 * scalar 8 B xor chain (~2400 instructions/page); this stops at the first
 * differing line, which is where the win is — most differing pages differ early
 * (host microbench 531 → 253 ns/candidate, t9h). */
static bool __attribute__((target("avx2")))
sf_page_same_avx2(const uint8_t *a, const uint8_t *b, size_t psize)
{
    for (size_t o = 0; o < psize; o += 64) {
        __m256i e0 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(a + o)),
                                       _mm256_loadu_si256((const __m256i *)(b + o)));
        __m256i e1 = _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(a + o + 32)),
                                       _mm256_loadu_si256((const __m256i *)(b + o + 32)));
        if (_mm256_movemask_epi8(_mm256_and_si256(e0, e1)) != -1) {
            return false;
        }
    }
    return true;
}
#endif

static bool sf_page_same(const void *a, const void *b, size_t psize)
{
#if defined(__x86_64__) && defined(CONFIG_AVX2_OPT)
    if (__builtin_cpu_supports("avx2")) {
        return sf_page_same_avx2(a, b, psize);
    }
#endif
    return memcmp(a, b, psize) == 0;
}

/* How many 64 B lines of this page differ (snap.diff_stat only — the shape of a
 * change, dense rewrite vs scattered). Cannot stop at the first difference,
 * which is why it is not on the select path. */
static unsigned sf_diff_lines(const uint8_t *a, const uint8_t *b, size_t psize)
{
    unsigned n = 0;

    for (size_t o = 0; o < psize; o += 64) {
        n += memcmp(a + o, b + o, 64) != 0;
    }
    return n;
}

/*
 * RAM-only non-root diff: the dirtied set since the parent (the tracker's
 * persistent plan) becomes this node's diff. Copy the live pages into a fresh
 * diff store, keyed + sorted for bsearch.
 *
 * @activate (default true for the snapshot op): re-baseline the tracker to this
 * new node via set_active — reprotect + clear, so the next generation tracks dirt
 * relative to @node, not the parent. Pass false to build a diff WITHOUT switching
 * the tracked baseline (host-controlled). Does NOT set the global sf_active (the
 * caller decides — production save does, after device capture; selftest controls it).
 */
SfSnapNode *sf_snap_build_diff(SfSnapNode *parent, bool activate,
                               const char *persist_dir,
                               SfSnapDiffTiming *timing_out, Error **errp)
{
    size_t psize = qemu_real_host_page_size();
    /* snap.diff_memcmp: confirm the tracked set against the parent and drop the
     * write-same pages (~25% on tidb) — or store the whole set as-is. */
    bool do_memcmp = sf_config()->diff_memcmp;
    bool timing = timing_out != NULL;
    SfSnapNode *node;
    const SfRestorePlan *plan;
    uint32_t *pidx;      /* this node's pages, dense index, ascending */
    size_t nk = 0;
    /* Buckets: plan | memcmp | save | rebase (diff_stat is outside all four).
     * save splits again into map | copy | acct — acct is the two stretches
     * around the copy loop (page_of before it, Bloom + note_diff after). */
    uint64_t t_plan0 = 0, t_plan1 = 0, t_mc0 = 0, t_mc1 = 0;
    uint64_t t_save1 = 0, t_rebase1 = 0;
    uint64_t t_map1 = 0, t_acct1 = 0, t_copy1 = 0;
    uint64_t n_cand = 0;

    if (timing_out) {
        memset(timing_out, 0, sizeof(*timing_out));
    }
    if (!parent) {
        error_setg(errp, "sf_snap_build_diff: parent required");
        return NULL;
    }
    if (!sf_track_active()) {
        error_setg(errp, "sf_snap_build_diff: no active tracker (build root first)");
        return NULL;
    }

    /* plan = drain + plan (dirty set vs parent). */
    if (timing) { t_plan0 = sf_now_ns(); }
    /* STEP: the baseline moves from @parent to the node this call is about to
     * create, whose id sf_node_new will hand out next. */
    sf_track_drain(SF_DRAIN_EVENT_STEP, parent->id, sf_node_peek_next_id());
    plan = sf_track_plan(parent);
    if (timing) { t_plan1 = sf_now_ns(); }

    /* memcmp = key select (drop write-same) + qsort. The plan is already deduped
     * (membership bitmap), so a plain sort suffices — no uniq pass. */
    if (timing) { t_mc0 = sf_now_ns(); }
    pidx = g_new(uint32_t, plan->n ? plan->n : 1);
    for (size_t i = 0; i < plan->n; i++) {
        SfPageKey k;
        void *host = plan->pages[i].dst;
        const uint8_t *src = plan->pages[i].src;
        if (sf_shm_contains(host)) {
            continue;   /* NO_RESTORE: not diffed */
        }
        n_cand++;
        /* Diff dedup vs parent (plan 09-01 §4 D): drop pages that already equal the
         * parent — restore resolves through to the parent for them anyway, so they
         * only bloat the diff. KVM dirty = "written", not "changed", so the set
         * holds write-same pages. Correctness identical either way. */
        if (do_memcmp && src && sf_page_same(host, src, psize)) {
            continue;
        }
        size_t p;
        if (sf_host_to_key_safe(host, &k) && sf_key_to_pidx(k, &p)) {
            pidx[nk++] = (uint32_t)p;
        }
    }
    /* Ascending dense index == ascending page key (the dense space is the block
     * registry in order), so this is the same ordering the old key index had —
     * which is what lets a lookup bsearch the page_of range. */
    sf_pidx_sort(pidx, nk);
    if (timing) { t_mc1 = sf_now_ns(); }

    /* snap.diff_stat (debug, opt-in): outside the four save buckets, and AFTER the
     * select loop so that loop's memcmp bucket still reads cold pages (comparable
     * to a run with diff_stat off). */
    if (sf_config()->diff_stat) {
        uint64_t ts = sf_now_ns();
        size_t same = 0;
        uint64_t chg[4] = {0};
        for (size_t i = 0; i < plan->n; i++) {
            const uint8_t *s = plan->pages[i].src;
            unsigned nl = s ? sf_diff_lines(plan->pages[i].dst, s, psize) : 64;
            if (nl) {
                chg[nl == 1 ? 0 : nl <= 4 ? 1 : nl <= 16 ? 2 : 3]++;
            }
            same += (nl == 0);
        }
        /* memcmp_all_us = cost of one full-set compare pass over pages the select
         * loop just walked, i.e. HOT — not the cost that pass would have cold.
         * chg* = histogram over the pages that differ, by how many 64 B lines of
         * the page changed (1 / 2-4 / 5-16 / 17-64): dense rewrite vs scattered. */
        fprintf(stderr, "sf-diff-stat: parent=%u n=%zu same=%zu memcmp_all_us=%.1f "
                "chg1=%" PRIu64 " chg2_4=%" PRIu64 " chg5_16=%" PRIu64 " "
                "chg17_64=%" PRIu64 "\n",
                parent->id, plan->n, same,
                (sf_now_ns() - ts) / 1000.0, chg[0], chg[1], chg[2], chg[3]);
    }

    /* save = ramstore create + page copies. When @persist_dir is set (op `S`) the
     * store is created FILE-backed straight in nodes/<id>.ram, so pages are copied
     * host→file once here and a later sf_snap_promote seals it in place (no second
     * copy — memcpy②). @persist_dir NULL = anon store (plain `s`). */
    node = sf_node_new(parent);
    int rc;
    if (persist_dir) {
        char name[40];
        char *path;
        snprintf(name, sizeof(name), "nodes/%u.ram", node->id);
        path = g_build_filename(persist_dir, name, NULL);
        rc = sf_ramstore_create_file(&node->ram, node, (uint32_t)nk, path, errp);
        g_free(path);
    } else {
        rc = sf_ramstore_create_anon(&node->ram, node, (uint32_t)nk);
        if (rc < 0) {
            error_setg(errp, "sf_snap_build_diff: ramstore oom");
        }
    }
    if (rc < 0) {
        sf_node_destroy(node);
        g_free(pidx);
        return NULL;
    }
    if (timing) { t_map1 = sf_now_ns(); }
    /* page_of first: it is how every later reader (this function included)
     * turns one of this node's slots back into a page number. */
    for (size_t i = 0; i < nk; i++) {
        sf_slot_set_page_of(node->ram.s0 + (uint32_t)i, pidx[i]);
    }
    if (timing) { t_acct1 = sf_now_ns(); }
    if (node->ram.backing == SF_BACKING_FILE) {
        /* 方案Y: index into the staging block; page payloads pwritev'd in
         * batches STRAIGHT FROM guest RAM (256 pages/syscall, NULL host = file
         * zeros) — no write mapping, no per-page write fault, zero notifier. */
        uint8_t *srcs[256];
        size_t i = 0;

        while (i < nk) {
            size_t nb = MIN(nk - i, ARRAY_SIZE(srcs));

            for (size_t j = 0; j < nb; j++) {
                node->ram.page_of[i + j] = pidx[i + j];   /* staging → file */
                srcs[j] = sf_pidx_to_host(pidx[i + j]);
            }
            if (sf_ramstore_pwrite_pages(&node->ram, (uint32_t)i, srcs,
                                         (uint32_t)nb, errp) < 0) {
                sf_node_destroy(node);
                g_free(pidx);
                return NULL;
            }
            i += nb;
        }
    } else {
        bool nt = false;
#ifdef __x86_64__
        nt = sf_config()->save_nt;
#endif
        for (size_t i = 0; i < nk; i++) {
            uint8_t *host = sf_pidx_to_host(pidx[i]);

            if (!host) {
                continue;
            }
#ifdef __x86_64__
            if (nt) {
                sf_copy_nt(node->ram.data + i * psize, host, psize);
                continue;
            }
#endif
            memcpy(node->ram.data + i * psize, host, psize);
        }
#ifdef __x86_64__
        if (nt) {
            /* NT stores are weakly ordered: fence before anything may read the
             * copies back — the Bloom build below, a later restore from this
             * store, a promote's pwrite of it. Missing this = silently stale
             * snapshot pages, worse than a crash (same reason as the apply-side
             * fence in sf/track/tracker.c). */
            _mm_sfence();
        }
#endif
    }
    if (timing) { t_copy1 = sf_now_ns(); }
    g_free(pidx);
    sf_bloom_build(node);
    /* Grow the record under construction with every page this node is the first
     * to write since the anchor above, and — when this node becomes the
     * baseline — make its copies the versions. Pages the memcmp above dropped
     * are absent from the diff, and their versions rightly do not move. */
    sf_backing_note_diff(node, activate);
    if (timing) { t_save1 = sf_now_ns(); }

    /* Re-baseline the tracker to this new node so the next generation tracks dirt
     * relative to @node. set_active (not after_restore) so BLIND re-bases too.
     * @activate=false leaves the tracked baseline on the parent. Under wp-cold
     * this costs nothing but the assignment: the harvest just consumed the D
     * bits and live RAM equals @node, so the dirt relative to the new baseline
     * is empty by construction (tracker.c sf_track_set_active). */
    if (activate) {
        sf_track_set_active(node);
    }
    if (timing) {
        t_rebase1 = sf_now_ns();
        timing_out->plan_ns = t_plan1 - t_plan0;
        timing_out->memcmp_ns = t_mc1 - t_mc0;
        timing_out->save_ns = t_save1 - t_mc1;
        timing_out->rebase_ns = t_rebase1 - t_save1;
        timing_out->save_map_ns = t_map1 - t_mc1;
        timing_out->save_copy_ns = t_copy1 - t_acct1;
        timing_out->save_acct_ns = (t_acct1 - t_map1) + (t_save1 - t_copy1);
        timing_out->n_cand = n_cand;
    }
    return node;
}

/*
 * A2 (plan 09-03): classify each restore page's owner layer by pointer range
 * into the node chain. Buckets:
 *   root     — root store
 *   shared   — a layer whose slot range is a file view (page cache, shared
 *              across QEMUs)
 *   private  — a layer whose slot range holds this process's anon pages
 * Debug-gate only (caller gates on perf.restore_time); not on the memcpy hot path.
 */
typedef struct {
    size_t root;
    size_t shared;
    size_t private;
    size_t null_src;
} SfRestoreSrcStat;

static void sf_src_stat_one(SfSnapNode *dst, const uint8_t *src,
                            SfRestoreSrcStat *st)
{
    size_t psize = qemu_real_host_page_size();

    if (!src) {
        st->null_src++;
        return;
    }
    for (SfSnapNode *n = dst; n; n = n->parent) {
        if (!n->parent) {
            /* root: flat rootstore; span = map_len */
            if (n->ram.data && n->ram.map_len &&
                src >= n->ram.data &&
                (size_t)(src - n->ram.data) < n->ram.map_len) {
                st->root++;
                return;
            }
        } else if (n->ram.data && n->ram.n_pages) {
            size_t span = (size_t)n->ram.n_pages * psize;
            if (src >= n->ram.data && (size_t)(src - n->ram.data) < span) {
                /* By what the range maps, not by the store's backing: a P
                 * promote writes the file but keeps the anon pages. */
                if (sf_slot_file_view(n->ram.s0)) {
                    st->shared++;
                } else {
                    st->private++;
                }
                return;
            }
        }
    }
    /* unmatched pointer: treat as private (unknown owner) so totals still sum */
    st->private++;
}

static void sf_src_stat_pages(SfSnapNode *dst, const SfPlanPage *pages, size_t n,
                              SfRestoreSrcStat *st)
{
    for (size_t i = 0; i < n; i++) {
        sf_src_stat_one(dst, pages[i].src, st);
    }
}

/* ---- restore apply (RAM) -------------------------------------------------- *
 * In-place (src == dst) — R2: the tracker plan is already resolved through
 * versions[], so it is a straight memcpy of this round's dirty set.
 *
 * Cross-node (src != dst), plan 2026-08-29-03 §7. Let L = LCA(src, dst). Live
 * RAM holds what src sees for every page except the live-dirty ones, and
 * versions[] says the same. A page needs a copy exactly when what dst sees
 * differs, i.e. when it is live-dirty or when some node strictly below L owns
 * it. Four passes, in this order:
 *
 * The walk starts either at src or, when that is cheaper, at some ANCHOR — the
 * anchor layer answers "what does anchor X see" for every page X and the active
 * node disagree on (the record under construction, then one delta per hop),
 * with no enumeration of the nodes in between. Call the start point BASE and
 * L2 = LCA(BASE, dst). Four passes, in this order:
 *
 *   T leg  dst -> L2: the first node from dst upward that owns p is what dst
 *          sees, so this leg carries its own sources.
 *   A leg  BASE -> L2: what dst sees sits at or above L2, found by walking up
 *          from L2 — one Bloom test per level, a bsearch only where the filter
 *          says maybe.
 *   view   the anchor's copies for whatever the legs did not claim: a page
 *          outside both legs is one BASE and dst agree on, so the view's answer
 *          IS dst's. Nothing at all when BASE is src.
 *   dirty  live-dirty pages nothing else covered: both sides agree on the
 *          version, only RAM is wrong.
 *
 * A `seen` bitmap makes it ONE copy per distinct page, and whoever claims a
 * page first is right: the legs before the divergence set (only a leg knows
 * which copy dst sees for a page written in the stretch it walks), the lower
 * node before the higher one.
 *
 * Afterwards live RAM == dst and versions[] is dst's baseline.
 */
typedef struct {
    size_t t_pages;       /* pages the dst-side leg claimed */
    size_t a_pages;       /* pages the src-side leg claimed */
    size_t anchor_pages;  /* pages the anchor view claimed */
    size_t dirty_pages;   /* live-dirty pages nothing else had already claimed */
    size_t enum_slots;    /* slot entries the two legs read out, before dedup */
    size_t up_steps;      /* R4: nodes the up-from-L walk tested */
    SfPlanPage *scratch;  /* the applied page set, kept for the A2 source split */
    size_t n;
} SfCrossStat;

/* Read-out of the last cross restore (node.h). Kept unconditionally: a handful
 * of stores per restore, and the selftest reads it to tell the divergence-set
 * pass from leg enumeration and to check where the walk started. */
static SfCrossReadout g_last_cross;

const SfCrossReadout *sf_restore_last_cross(void)
{
    return &g_last_cross;
}

/* Claim @p for this cross restore; false = some earlier leg already had it. */
static bool sf_cross_claim(size_t p)
{
    if (test_bit(p, g_cross_seen)) {
        return false;
    }
    set_bit(p, g_cross_seen);
    return true;
}

/* Live host page for a dense index worth restoring; false = shm / not RAM. */
static bool sf_cross_page(uint32_t p, uint8_t **host_out)
{
    uint8_t *host = sf_pidx_to_host(p);

    if (!host || sf_shm_contains(host)) {
        return false;
    }
    *host_out = host;
    return true;
}

/* Apply the plan (cross-node: plus the divergence set / the two LCA legs)
 * rolling live RAM back to dst; returns the number of pages applied. @st
 * (optional, timing only) collects the cross read-out AND hands the caller the
 * scratch page set so the A2 source split does not enumerate the same thing a
 * second time — the caller frees st->scratch. */
static size_t sf_restore_apply_ram(SfSnapNode *dst, SfSnapNode *src,
                                   const SfRestorePlan *plan, SfCrossStat *st)
{
    SfSnapNode *L, *L2, *anchor, *base, *a_near;
    size_t cost = 0, lca_cost = 0, n_view = 0;
    SfPlanPage *scratch;
    size_t cap, ns = 0, nbits;
    SfCrossStat acc = {0};

    if (src == dst) {
        sf_track_apply(plan->pages, plan->n);   /* in-place fast path */
        g_last_cross = (SfCrossReadout){ .anchor_id = -1 };
        return plan->n;
    }

    L = sf_node_lca(src, dst);
    /* Start point: the cheapest candidate (sf_anchor_pick) — src itself, or an
     * anchor on either side of dst, or on another branch entirely. */
    anchor = sf_anchor_pick(dst, src, L, &cost, &lca_cost);
    base = anchor ? anchor : src;
    L2 = anchor ? sf_node_lca(anchor, dst) : L;
    a_near = sf_anchor_nearest(dst);
    if (anchor) {
        /* Its store and its ancestors' may still be on disk only: the pick just
         * made this node part of the restore. A tree that cannot open them is
         * broken, and a quiet fall back to the plain walk would hide that. Pages
         * only: dst's devices are already replayed (persist.h). */
        Error *err = NULL;

        if (sf_snap_open_path_ram(anchor, &err) < 0) {
            error_report("sf: restore start point %u: %s", anchor->id,
                         error_get_pretty(err));
            abort();
        }
    }
    /* The view is built either way: with an anchor it sources the pages the
     * legs do not claim, and without one it is still what the record under
     * construction is rebuilt from at the end. */
    n_view = sf_anchor_view_to(base == src ? a_near : anchor);

    cap = plan->n + n_view;
    for (SfSnapNode *n = dst; n != L2; n = n->parent) { cap += n->ram.n_pages; }
    for (SfSnapNode *n = base; n != L2; n = n->parent) { cap += n->ram.n_pages; }
    scratch = g_new(SfPlanPage, cap ? cap : 1);

    /* ponytail: one bitmap_zero of the whole page space per cross restore
     * (~128KiB at 4GiB of guest RAM). Cheap next to the page copies it dedups;
     * if a workload ever makes cross restores both frequent and tiny, switch to
     * a generation-stamped byte array. */
    nbits = MAX(sf_backing_n_pages(), 1);
    if (!g_cross_seen) {
        g_cross_seen = bitmap_new(nbits);
    }
    bitmap_zero(g_cross_seen, nbits);

    /* dst side: dst -> L2. First owner from dst upward IS what dst sees, so
     * this leg carries its own sources. Empty whenever dst is at or above the
     * start point on one path. */
    for (SfSnapNode *n = dst; n != L2; n = n->parent) {
        if (sf_node_inject_skipped(n)) {
            continue;   /* injection: this layer owns nothing, so it claims nothing */
        }
        for (uint32_t i = 0; i < n->ram.n_pages; i++) {
            uint32_t slot = n->ram.s0 + i;
            uint32_t p = sf_slot_page_of(slot);
            uint8_t *host;

            acc.enum_slots++;
            if (!sf_cross_page(p, &host) || !sf_cross_claim(p)) {
                continue;
            }
            scratch[ns].dst = host;
            scratch[ns].src = sf_slot_page(slot);
            ns++;
            acc.t_pages++;
            /* Same pass, one more use: a page the view never named is one the
             * old active node and the view's anchor agreed on, so the copy
             * being displaced here is that anchor's — which is exactly what
             * the record under construction wants for it. */
            sf_anchor_view_note(p, sf_version_of(p).slot);
            sf_version_set(p, slot);
        }
    }

    /* src side leg: the start point -> L2. What dst sees is at or above L2, so
     * walk up from L2. Both legs run BEFORE the view: a page written in a
     * stretch a leg walks is also in the view, and only the leg knows which
     * copy dst sees for it. */
    for (SfSnapNode *n = base; n != L2; n = n->parent) {
        for (uint32_t i = 0; i < n->ram.n_pages; i++) {
            uint32_t p = sf_slot_page_of(n->ram.s0 + i);
            uint8_t *host;
            SfVersion v;

            acc.enum_slots++;
            if (!sf_cross_page(p, &host) || !sf_cross_claim(p)) {
                continue;
            }
            v = sf_version_walk(L2, p, &acc.up_steps);
            sf_version_set(p, v.slot);
            scratch[ns].dst = host;
            scratch[ns].src = sf_slot_page(v.slot);
            ns++;
            acc.a_pages++;
        }
    }

    if (anchor) {
        /* The view is exactly the pages the anchor and the old active node
         * disagree on; whatever the legs did not claim, the anchor and dst
         * agree on. */
        const uint32_t *vp = sf_anchor_view_pages(&n_view);

        for (size_t i = 0; i < n_view; i++) {
            uint32_t p = vp[i], slot = sf_anchor_view_slot(p);
            uint8_t *host;

            if (!sf_cross_page(p, &host) || !sf_cross_claim(p)) {
                continue;
            }
            scratch[ns].dst = host;
            scratch[ns].src = sf_slot_page(slot);
            ns++;
            acc.anchor_pages++;
            sf_version_set(p, slot);
        }
    }

    /* Live-dirty pages nothing above covered: the version is the same on both
     * sides, only the RAM is wrong. */
    for (size_t i = 0; i < plan->n; i++) {
        void *host = plan->pages[i].dst;
        SfPageKey key;
        size_t p;

        if (!host || sf_shm_contains(host) ||
            !sf_host_to_key_safe(host, &key) ||
            !sf_key_to_pidx(key, &p) || !sf_cross_claim(p)) {
            continue;
        }
        scratch[ns].dst = host;
        scratch[ns].src = sf_slot_page(sf_version_of((uint32_t)p).slot);
        ns++;
        acc.dirty_pages++;
    }

    sf_track_apply(scratch, ns);
    g_last_cross = (SfCrossReadout){
        .anchor_id = anchor ? (int)anchor->id : -1,
        .t_pages = acc.t_pages, .a_pages = acc.a_pages,
        .anchor_pages = acc.anchor_pages, .enum_slots = acc.enum_slots,
        .cost = cost, .lca_cost = lca_cost,
    };
    /* versions[] is dst's baseline now, so carrying the view the rest of the
     * way onto dst's own anchor turns it into the new record under
     * construction: the pages dst still differs from that anchor on. */
    sf_anchor_view_extend(base == src ? a_near : anchor, a_near);
    sf_anchor_rebuild(dst, true);
    if (st) {
        acc.scratch = scratch;
        acc.n = ns;
        *st = acc;
    } else {
        g_free(scratch);
    }
    return ns;
}

/*
 * A2 source split for the page set just applied. Outside the ram timing window
 * (call after t3). In-place = the plan; cross = the page set apply_ram already
 * built, handed over in @cross.
 */
static void sf_src_stat_for_restore(SfSnapNode *dst, SfSnapNode *src,
                                    const SfRestorePlan *plan,
                                    const SfCrossStat *cross,
                                    SfRestoreSrcStat *st)
{
    memset(st, 0, sizeof(*st));
    if (src == dst) {
        sf_src_stat_pages(dst, plan->pages, plan->n, st);
    } else {
        sf_src_stat_pages(dst, cross->scratch, cross->n, st);
    }
}

/*
 * RAM-only delta-restore (no device, no cpu/clock tail): drain, plan, apply,
 * re-baseline, set sf_active=dst. For selftest + as the RAM core the production
 * restore wraps (production interleaves device replay between plan and apply).
 */
int sf_snap_delta_restore(uint32_t dst_id, Error **errp)
{
    SfSnapNode *src = sf_active, *dst;
    const SfRestorePlan *plan;

    if (sf_disk_enabled()) {
        error_setg(errp, "sf-disk: a disk-enabled tree cannot restore RAM alone");
        return -EINVAL;
    }
    if (!src) {
        error_setg(errp, "sf_snap_delta_restore: no active snapshot");
        return -EINVAL;
    }
    dst = (dst_id == src->id) ? src : sf_snap_find_refresh(dst_id);
    if (!dst) {
        error_setg(errp, "sf_snap_delta_restore: node id %u not found", dst_id);
        return -ENOENT;
    }
    if (dst->lazy.dir && sf_snap_open_path_ram(dst, errp) < 0) {
        return -1;
    }
    sf_track_drain(dst == src ? SF_DRAIN_EVENT_NONE : SF_DRAIN_EVENT_JUMP,
                   src->id, dst->id);
    /* Resolve the live-dirty plan against the CURRENT baseline: that is the one
     * target the backing table answers in O(1), and a cross restore recomputes
     * the sources it needs anyway (sf_restore_apply_ram). */
    plan = sf_track_plan(src);
    sf_restore_apply_ram(dst, src, plan, NULL);
    sf_track_after_restore(dst);
    sf_snap_set_active_node(dst);
    return 0;
}

/*
 * Snapshot core — ROOT (full RAM shadow + device preparse) or non-root (eager
 * diff save + device preparse), at ONE coherent instant. Caller owns quiescence.
 * Does NOT touch clocks (path-specific; see file header). Sets sf_active.
 *
 * T2 device capture = re-preparse into the node (correct, pays the preparse cost
 * per save). T4 (plan 2026-07-06-05) evolves non-root capture into the cheap
 * reverse-memcpy from live; root stays preparse (one-time table-build cost).
 *
 * 方案 B (plan 07): when @keep_stream, the captured stock vmstate stream is
 * retained in node->dev.stream so sf_snap_persist can write <id>.dev. The
 * control-channel plan makes retention the default for every snapshot, including
 * RUN: promotion/cold-start may happen after creation, and the stream is only
 * KB-scale. A future GC/promote API may explicitly drop it and mark the subtree
 * non-promotable.
 *
 * fail-loud, all three failure modes (2026-07-30). These used to warn through
 * monitor_printf(NULL, …) — which prints nowhere — and return 0, so the snapshot
 * reported ok with dev_len=0 and the breakage only surfaced much later as a
 * cold-start restoring no CPU state (RIP stuck at 0xfff0). A node without its
 * device stream cannot be promoted or cold-started into, so "RAM snapshot still
 * taken" was never a usable degraded mode. Enumerating what can inject an
 * unknown vmstate section (a build option pulling in another device, a QEMU
 * bump) is hopeless — refusing the snapshot is the context-free guard.
 */
static int sf_snap_dev_capture(SfDevCapture *dev, bool keep_stream,
                               SfSnapDevTiming *timing_out, Error **errp)
{
    Error *err = NULL;
    uint8_t *bytes;
    size_t len;
    bool timing = timing_out != NULL;
    uint64_t t0 = 0, t1 = 0, t2 = 0;

    if (timing_out) {
        memset(timing_out, 0, sizeof(*timing_out));
        t0 = sf_now_ns();
    }
    dev->have = false;
    int ret = sf_disk_enabled() ? sf_disk_capture_common(&bytes, &len, &err) :
                                 sf_device_stream_capture(&bytes, &len, &err);
    if (ret < 0) {
        error_propagate_prepend(errp, err, "device stream capture failed: ");
        return -EIO;
    }
    if (timing) { t1 = sf_now_ns(); }
    if (sf_preparse_stream(bytes, len, &dev->tables, &err) < 0) {
        g_free(bytes);
        error_propagate_prepend(errp, err, "device preparse failed: ");
        return -EIO;
    }
    if (timing) {
        t2 = sf_now_ns();
        timing_out->grab_ns = t1 - t0;
        timing_out->preparse_ns = t2 - t1;
    }
    if (!sf_validate_hot_profile(NULL, &dev->tables)) {
        sf_replay_tables_destroy(&dev->tables);
        g_free(bytes);
        error_setg(errp, "device hot-profile guard rejected the stream");
        return -EIO;
    }
    if (timing) { timing_out->hot_ns = sf_now_ns() - t2; }
    if (keep_stream) {
        dev->stream = bytes;
        dev->stream_len = len;
    } else {
        g_free(bytes);
    }
    dev->have = true;
    return 0;
}

int sf_snap_save_disk(Error **errp)
{
    SfDevCapture dev = { 0 };
    SfDiskSnapshot *disk;
    SfSnapNode *parent = sf_active;
    SfSnapNode *node;
    Error *err = NULL;
    SfSnapDevTiming dev_t = { 0 };
    bool timing = sf_config()->restore_time;
    uint64_t start = sf_now_ns();
    uint64_t ram_start;

    if (sf_snap_dev_capture(&dev, true, timing ? &dev_t : NULL, errp) < 0) {
        return -EIO;
    }
    disk = sf_disk_snapshot_seal(errp);
    if (!disk) {
        sf_replay_tables_destroy(&dev.tables);
        g_free(dev.stream);
        return -EIO;
    }

    /* The backend has pivoted and the vCPU and queue are still parked. This
     * copies the same post-drain RAM, after all retryable save stages passed. */
    ram_start = sf_now_ns();
    node = parent ? sf_snap_build_diff(parent, true, NULL, NULL, &err) :
                    sf_snap_ram_root_impl(NULL, &err);
    if (!node) {
        error_reportf_err(err, "sf-disk: RAM capture after seal for node %u: ",
                          sf_node_peek_next_id());
        exit(EXIT_FAILURE);
    }
    if (parent) {
        node->kvm.tsc = sf_kvm_read_tsc(current_cpu);
    }
    node->disk = disk;
    node->dev = dev;
    sf_snap_set_active_node(node);
    if (timing) {
        info_report("sf-disk: common-device node=%u grab_us=%.1f "
                    "preparse_us=%.1f guard_us=%.1f",
                    node->id, dev_t.grab_ns / 1000.0,
                    dev_t.preparse_ns / 1000.0, dev_t.hot_ns / 1000.0);
    }
    info_report("sf-disk: saved node=%u ram_us=%.1f save_us=%.1f", node->id,
                (sf_now_ns() - ram_start) / 1000.0, (sf_now_ns() - start) / 1000.0);
    return 0;
}

int sf_snap_save_root(const char *persist_dir,
                      const char *ro_chain, Error **errp)
{
    Error *err = NULL;
    SfSnapNode *node;
    bool timing = sf_timing();
    bool memstat = timing && sf_config()->rusage;
    SfMemStat ma = {0}, mb = {0};
    char mem_fields[64] = "";
    uint64_t ta = 0, tb = 0, tc = 0;
    SfSnapDevTiming dev_t = {0};

    /*
     * T8: the tree is no longer restricted to a chain — save() may branch off
     * the active node (build a sibling of an existing child). The data
     * structure, LCA, and delta-restore have been tree-shaped since T1; the
     * first-version chain check (plan -04 §4) is dropped now that tree selftest
     * E covers cross-sibling restore. delete() still protects the active node
     * and its ancestors.
     */
        if (memstat) { ma = sf_memstat_read(); }
        if (timing) { ta = sf_now_ns(); }
        node = sf_snap_ram_root(sf_root_backing_dir(), &err);
        if (!node) {
            error_propagate(errp, err);
            return -EIO;
        }
        if (timing) { tb = sf_now_ns(); }
        if (sf_snap_dev_capture(&node->dev, true, timing ? &dev_t : NULL, &err) < 0) {
            sf_node_destroy(node);   /* root teardown disarms the tracker */
            sf_blocks_destroy();
            sf_active = NULL;
            error_propagate_prepend(errp, err, "sf_snap_save_root: ");
            return -EIO;
        }
        if (sf_timing() && sf_root_selfcheck(NULL) < 0) {
            sf_node_destroy(node);
            sf_blocks_destroy();
            sf_active = NULL;
            error_setg(errp, "sf_snap_save_root: root selfcheck failed");
            return -EIO;
        }
        /* Op `S` on the root. snap.root_backing=file already put the RAM in <dir>/root.ram,
         * but the NODE is not in the file store yet: no manifest header, no
         * root.dev, no nodes.log record, state != PERSISTED — so a cold-start
         * worker cannot load it, and a `S` on the next layer fails its
         * "parent is persisted" check. This path used to IGNORE persist_dir and
         * still reply success (a silent no-op behind a success reply). Promote
         * here so root behaves like every other layer: one op, one landing. */
        if (persist_dir &&
            sf_snap_promote(node, persist_dir, ro_chain, errp) < 0) {
            return -EIO;
        }
        if (timing) {
            tc = sf_now_ns();
            size_t mbytes = 0;
            for (size_t i = 0; i < node->dev.tables.n_mblocks; i++) {
                mbytes += node->dev.tables.mblocks[i].size;
            }
            if (memstat) { mb = sf_memstat_read(); }
            sf_memstat_fmt(mem_fields, sizeof(mem_fields), memstat, ma, mb);
            fprintf(stderr,
                    "sf-time: snapshot root ram-shadow=%.1fus device=%.1fus "
                    "dev_grab=%.1fus dev_preparse=%.1fus dev_hot=%.1fus "
                    "(mblocks=%zu/%zuB gets=%zu posts=%zu)%s\n",
                    (tb - ta) / 1000.0, (tc - tb) / 1000.0,
                    dev_t.grab_ns / 1000.0, dev_t.preparse_ns / 1000.0,
                    dev_t.hot_ns / 1000.0,
                    node->dev.tables.n_mblocks, mbytes,
                    node->dev.tables.n_gets, node->dev.tables.n_posts, mem_fields);
        }
        monitor_printf(NULL, "sf: snapshot ok: root id=%u RAM shadowed; device %s "
                       "(mblocks=%zu gets=%zu posts=%zu)\n", node->id,
                       node->dev.have ? "ok" : "SKIPPED",
                       node->dev.tables.n_mblocks, node->dev.tables.n_gets,
                       node->dev.tables.n_posts);
        return 0;
}

/* Diff save: hangs a dirty-page diff off the active node. */
int sf_snap_save_diff(const char *persist_dir,
                      const char *ro_chain, Error **errp)
{
    Error *err = NULL;
    SfSnapNode *node;
    bool timing = sf_timing();
    bool memstat = timing && sf_config()->rusage;
    SfMemStat ma = {0}, mb = {0};
    char mem_fields[64] = "";
    uint64_t tb = 0, tc = 0;
    SfSnapDevTiming dev_t = {0};

    if (!sf_active) {
        error_setg(errp, "sf_snap_save_diff: no active node (build root first)");
        return -EINVAL;
    }
    /* T0 (plan -04 §2 step 0): capture the boundary TSC before collect. The
     * terminal caller did cpu_synchronize_state so this reflects T0; stored for
     * T4's per-node refreeze. */
    uint64_t t0_tsc = (kvm_enabled() && current_cpu) ? sf_kvm_read_tsc(current_cpu) : 0;

    if (memstat) { ma = sf_memstat_read(); }
    SfSnapDiffTiming diff_t = {0};
    node = sf_snap_build_diff(sf_active, true, persist_dir,
                              timing ? &diff_t : NULL, &err);
    if (!node) {
        error_propagate(errp, err);
        return -EIO;
    }
    node->kvm.tsc = t0_tsc;
    if (timing) { tb = sf_now_ns(); }
    /* Keep the stock vmstate stream for every snapshot. It is the only data
     * needed to re-preparse this node after a later host promote/cold-start. */
    if (sf_snap_dev_capture(&node->dev, true, timing ? &dev_t : NULL, &err) < 0) {
        sf_node_destroy(node);
        error_propagate_prepend(errp, err, "sf_snap_save_diff: ");
        return -EIO;
    }
    sf_snap_set_active_node(node);
    /* Op `S`: the diff was built straight into nodes/<id>.ram, so sf_snap_promote
     * hits its in-place-seal branch (no memcpy②) and records dev + nodes.log,
     * leaving the node PERSISTED. The root header is written by sf_snap_persist_prepare
     * when this dir stacks on read-only layers, or by the root promote when the dir is
     * a self-contained tree; this node is non-root so it just appends. */
    if (persist_dir &&
        sf_snap_promote(node, persist_dir, ro_chain, errp) < 0) {
        return -EIO;
    }
    if (timing) {
        tc = sf_now_ns();
        if (memstat) { mb = sf_memstat_read(); }
        sf_memstat_fmt(mem_fields, sizeof(mem_fields), memstat, ma, mb);
        fprintf(stderr,
                "sf-time: snapshot diff plan=%.1fus memcmp=%.1fus save=%.1fus "
                "save_map=%.1fus save_copy=%.1fus save_acct=%.1fus "
                "rebase=%.1fus device=%.1fus "
                "dev_grab=%.1fus dev_preparse=%.1fus dev_hot=%.1fus slots_reused=%u "
                "slots_pool_hit=%u cand=%" PRIu64 " "
                "(diff=%u pages, device mblocks=%zu gets=%zu posts=%zu)%s\n",
                diff_t.plan_ns / 1000.0, diff_t.memcmp_ns / 1000.0,
                diff_t.save_ns / 1000.0,
                diff_t.save_map_ns / 1000.0, diff_t.save_copy_ns / 1000.0,
                diff_t.save_acct_ns / 1000.0, diff_t.rebase_ns / 1000.0,
                (tc - tb) / 1000.0,
                dev_t.grab_ns / 1000.0, dev_t.preparse_ns / 1000.0,
                dev_t.hot_ns / 1000.0, sf_slots_last_reused(),
                sf_slots_last_pool_hit(),
                diff_t.n_cand,
                node->ram.n_pages, node->dev.tables.n_mblocks,
                node->dev.tables.n_gets, node->dev.tables.n_posts, mem_fields);
    }
    monitor_printf(NULL, "sf: snapshot ok: %s id=%u diff=%u pages; device %s "
                   "(mblocks=%zu gets=%zu posts=%zu)\n",
                   node->parent ? "diff" : "root", node->id,
                   node->ram.n_pages, node->dev.have ? "ok" : "SKIPPED",
                   node->dev.tables.n_mblocks, node->dev.tables.n_gets,
                   node->dev.tables.n_posts);
    return 0;
}

/*
 * Restore core — delta-restore (plan 2026-07-08-03 R4b): drain + persistent plan
 * (resolved to dst), device replay, apply RAM (in-place fast path, or plan ∪
 * cross-node path pages), push CPU regs + forced TSC rewind, re-baseline. Caller
 * owns quiescence + sets sf_active. Does NOT do the kvmclock/vapic tail (HMP via
 * vm_start; terminal via sf_apply_clock_tail). @debug optional.
 */
static void sf_snap_restore_core(SfSnapNode *dst, SfReplayDebug *debug)
{
    SfSnapNode *src = sf_active;
    const SfRestorePlan *plan;
    size_t n;
    size_t reprotect_pages = 0;
    bool timing = sf_timing();
    bool memstat = timing && sf_config()->rusage;
    SfMemStat ma = {0}, mb = {0};
    char mem_fields[64] = "";
    /* Wall buckets (throughput). Thread-CPU siblings for plan/ram/reprotect/restore
     * (cost attribution under preemption — plan 09-03 A1). device/cpusync/tsc
     * stay wall-only: short ioctl paths, not the bandwidth/contention story. */
    uint64_t t0 = 0, t1 = 0, t2 = 0, t3 = 0, t4 = 0;
    uint64_t c0 = 0, c1 = 0, c2 = 0, c3 = 0, c4 = 0;
    uint64_t t_start_us = 0;   /* this round's restore start, absolute (epoch us) */
    uint64_t t_cpusync = 0, t_tsc = 0, t_reprotect = 0;  /* cpusync/tsc = accum durations */
    uint64_t stat_pre_ns = 0;   /* the timing preamble's own vcpu-stat read */
    uint64_t c_reprotect = 0, ram_bg_cpu = 0;  /* ram_bg_cpu = bg apply thread CPU */
    uint64_t guest_active_wall_us = 0, guest_active_cpu_us = 0, pf_taken = 0;
    uint64_t pf_taken_cyc = 0, pf_fast_cyc = 0;  /* sf pf-timing (raw TSC cyc window delta) */
    uint64_t exit_all_cyc = 0, exit_npf_cyc = 0, exit_io_cyc = 0;  /* sf exit-timing (per-class) */
    uint64_t halt_wait_us = 0, halt_poll_us = 0, guest_only_cpu_us = 0;
    SfRestoreSrcStat src_stat = {0};
    SfCrossStat cross = {0};   /* cross-node page accounting; scratch freed below */
    SfHwCounts hw_guest = {0}, hw_rst = {0};   /* guest-run + restore-memcpy deltas */
    SfHwCounts hw_rst0 = {0};   /* restore memcpy: DRAM/L3/cross-CCX fill hierarchy */
    SfIntelPmu *intel_pmu;
    bool legacy_hw;

    /* Task-bound counters belong to the vCPU, including when cold-start
     * restores first run on the main thread. Keep setup outside timing. */
    if (timing && !sf_hw_tried && kvm_enabled() && current_cpu && sf_host_is_intel()) {
        sf_hw_intel = sf_intel_pmu_open();
        sf_hw_tried = true;
    }
    intel_pmu = current_cpu ? sf_hw_intel : NULL;
    if (intel_pmu) {
        sf_intel_pmu_end(intel_pmu, true);
    }

    if (memstat) { ma = sf_memstat_read(); }
    if (timing) {
        t0 = sf_now_ns();
        c0 = sf_now_thread_ns();
        t_start_us = sf_now_real_us();
        if (!sf_hw_tried && kvm_enabled() && current_cpu) {
            sf_hw_guest = sf_hw_open(true);
            sf_hw_host = sf_hw_open_hier();
            sf_hw_tried = true;
        }
    }
    legacy_hw = current_cpu && sf_hw_host;

    /* Step 1: drain the ring + get the persistent plan, resolved to dst. */
    if (timing) {
        uint64_t wall_now = sf_kvm_guest_active_wall_ns();
        uint64_t cpu_now = sf_kvm_guest_active_cpu_ns();
        /* One batched read of the whole vcpu stats block per vCPU. Nine separate
         * sf_kvm_vcpu_stat_sum() calls meant nine mallocs, nine preads of the
         * same block and nine linear strcmp scans of the descriptors, inside
         * every timed restore (plan 2026-09-01-01 T4 candidate 6). */
        uint64_t sv[SF_VCPU_STAT_N];
        uint64_t t_stat0 = sf_now_ns();
        sf_kvm_vcpu_stat_sum_many(sf_vcpu_stats, sv, SF_VCPU_STAT_N);
        stat_pre_ns = sf_now_ns() - t_stat0;
        uint64_t pf_now = sv[SF_STAT_PF_TAKEN];
        uint64_t pf_cyc_now = sv[SF_STAT_PF_TAKEN_CYC];
        uint64_t pf_fast_now = sv[SF_STAT_PF_FAST_CYC];
        uint64_t exit_all_now = sv[SF_STAT_EXIT_ALL_CYC];
        uint64_t exit_npf_now = sv[SF_STAT_EXIT_NPF_CYC];
        uint64_t exit_io_now = sv[SF_STAT_EXIT_IO_CYC];
        uint64_t halt_now = sv[SF_STAT_HALT_WAIT_NS];
        uint64_t poll_now = sv[SF_STAT_HALT_POLL_SUCCESS_NS] + sv[SF_STAT_HALT_POLL_FAIL_NS];
        uint64_t gtime_now = sf_restore_guest_time_ns();
        if (legacy_hw) {
            SfHwCounts hw_g_now;
            sf_hw_read(sf_hw_guest, &hw_g_now);   /* guest-run interval endpoint */
            if (sf_restore_exec_base_valid) {
                sf_hw_delta(&hw_guest, &hw_g_now, &sf_restore_last_hw_guest);
            }
            sf_restore_last_hw_guest = hw_g_now;
        }

        if (sf_restore_exec_base_valid) {
            guest_active_wall_us =
                (wall_now - sf_restore_last_guest_active_wall_ns) / 1000;
            guest_active_cpu_us =
                (cpu_now - sf_restore_last_guest_active_cpu_ns) / 1000;
            pf_taken = pf_now - sf_restore_last_pf_taken;
            pf_taken_cyc = pf_cyc_now - sf_restore_last_pf_taken_cyc;
            pf_fast_cyc = pf_fast_now - sf_restore_last_pf_fast_cyc;
            exit_all_cyc = exit_all_now - sf_restore_last_exit_all_cyc;
            exit_npf_cyc = exit_npf_now - sf_restore_last_exit_npf_cyc;
            exit_io_cyc = exit_io_now - sf_restore_last_exit_io_cyc;
            halt_wait_us = (halt_now - sf_restore_last_halt_wait_ns) / 1000;
            halt_poll_us = (poll_now - sf_restore_last_halt_poll_ns) / 1000;
            guest_only_cpu_us = (gtime_now - sf_restore_last_guest_time_ns) / 1000;
        }
        sf_restore_last_guest_active_wall_ns = wall_now;
        sf_restore_last_guest_active_cpu_ns = cpu_now;
        sf_restore_last_pf_taken = pf_now;
        sf_restore_last_pf_taken_cyc = pf_cyc_now;
        sf_restore_last_pf_fast_cyc = pf_fast_now;
        sf_restore_last_exit_all_cyc = exit_all_now;
        sf_restore_last_exit_npf_cyc = exit_npf_now;
        sf_restore_last_exit_io_cyc = exit_io_now;
        sf_restore_last_halt_wait_ns = halt_now;
        sf_restore_last_halt_poll_ns = poll_now;
        sf_restore_last_guest_time_ns = gtime_now;
        sf_restore_exec_base_valid = true;
    }
    /* Split the plan bucket: drain (harvest ioctl / ring drain + note_batch —
     * in dbit this is the O(RAM) SPTE scan) vs resolve (sf_track_plan's lazy
     * src resolve — the re-resolve tax dbit pays every round because
     * flat_clear_generation nukes the cross-round src cache). */
    uint64_t t_pre = 0, t_drain = 0;
    if (timing) {
        t_pre = sf_now_ns();
    }
    sf_track_drain(dst == src ? SF_DRAIN_EVENT_NONE : SF_DRAIN_EVENT_JUMP,
                   src->id, dst->id);
    if (timing) {
        t_drain = sf_now_ns();
    }
    /* Resolved against the CURRENT baseline (the O(1) table target), not @dst:
     * a cross restore recomputes what it needs in sf_restore_apply_ram. */
    plan = sf_track_plan(src);
    if (timing) {
        t1 = sf_now_ns();
        c1 = sf_now_thread_ns();
    }

    /* KVM_SET_LAPIC in device replay can rearm the live deadline. Retire it
     * before replay, then restore the saved deadline after the final TSC. */
    bool rewind_tsc = kvm_enabled() && !sf_skip_tsc();
    if (rewind_tsc && (dst->dev.have || dst->disk)) {
        CPUState *cpu;

        CPU_FOREACH(cpu) {
            int ret = sf_kvm_cancel_tsc_deadline(cpu);
            if (ret < 0) {
                error_report("sf: cannot cancel live TSC deadline: %s",
                             strerror(-ret));
                exit(1);
            }
        }
    }

    /* Step 2: device replay (registers; restores env->tsc etc. for step 4). */
    if (dst->dev.have && !dst->disk) {
        if (debug) {
            sf_replay_with_debug(&dst->dev.tables, debug);
        } else {
            sf_replay(&dst->dev.tables);
        }
    }
    if (timing) {
        if (intel_pmu) {
            sf_intel_pmu_begin(intel_pmu, false);
        }
        t2 = sf_now_ns();
        c2 = sf_now_thread_ns();  /* anchors ram_cpu start (device wall-only) */
        if (legacy_hw) {
            sf_hw_read_hier(sf_hw_host, &hw_rst0);
        }
    }

    /* Step 3: RAM delta-restore — plan (+ cross-node path pages) → live guest. */
    n = sf_restore_apply_ram(dst, src, plan, timing ? &cross : NULL);
    if (dst->disk) {
        if (dst->dev.have) {
            sf_replay_with_debug(&dst->dev.tables, debug);
        } else {
            Error *err = NULL;

            if (sf_preparse_stream(dst->dev.stream, dst->dev.stream_len,
                                   &dst->dev.tables, &err) < 0) {
                error_reportf_err(err, "sf-disk: apply common state of node %u: ", dst->id);
                exit(EXIT_FAILURE);
            }
            if (!sf_validate_hot_profile(NULL, &dst->dev.tables)) {
                error_report("sf-disk: device hot-profile guard rejected node %u", dst->id);
                exit(EXIT_FAILURE);
            }
            dst->dev.have = true;
        }
        sf_disk_restore_replay(dst);
    }
    if (timing) {
        if (legacy_hw) {
            SfHwCounts hw_h_now;
            sf_hw_read_hier(sf_hw_host, &hw_h_now);
            sf_hw_delta(&hw_rst, &hw_h_now, &hw_rst0);
        }
        t3 = sf_now_ns();
        c3 = sf_now_thread_ns();
        if (intel_pmu) {
            sf_intel_pmu_end(intel_pmu, false);
        }
        /* bg apply thread's CPU for this apply (0 if single-thread); folded into
         * ram_cpu AND restore_cpu so both count all apply threads, not just caller. */
        ram_bg_cpu = sf_track_last_apply_bg_cpu_ns();
        /* A2: outside ram bucket — does not pollute ram/ram_cpu. */
        sf_src_stat_for_restore(dst, src, plan, &cross, &src_stat);
    }

    /* Step 4: push the replayed CPUState into the KVM vCPU, then force the TSC
     * rewind — per-cpu order preserved (post_init writes the TSC up, refreeze
     * pulls it back). cpusync/tsc split by per-cpu accumulation so multi-vCPU
     * interleaving is unchanged vs a single loop. CPU_FOREACH (DP-A). */
    {
        CPUState *cpu;
        CPU_FOREACH(cpu) {
            uint64_t ca = timing ? sf_now_ns() : 0;
            if (rewind_tsc) {
                sf_kvm_synchronize_for_refreeze(cpu);
            } else {
                cpu_synchronize_post_init(cpu);
            }
            uint64_t cb = timing ? sf_now_ns() : 0;
            if (rewind_tsc) {
                int ret = sf_kvm_refreeze_tsc(cpu);
                if (ret < 0) {
                    error_report("sf: cannot restore TSC and deadline: %s",
                                 strerror(-ret));
                    exit(1);
                }
            }
            if (timing) {
                t_cpusync += cb - ca;
                t_tsc += sf_now_ns() - cb;
            }
        }
    }
    if (timing) {
        t4 = sf_now_ns();
        c4 = sf_now_thread_ns();
    }

    /* Step 5: re-baseline for the next generation (FULL: reset ring + clear;
     * BLIND: keep pages writable). */
    reprotect_pages = sf_track_after_restore(dst);

    /* snap.restore_delay_us (diagnostic, plan 2026-07-16-01): park the vCPU an
     * extra N us per round with an idle sleep (no CPU, no bandwidth). Equalizes
     * the guest duty cycle across tracking modes to isolate the emergent
     * "cheaper host phase => more guests running concurrently => shared-cache
     * thrash" effect from any per-mode guest mechanism. Measurement only. */
    if (sf_config()->restore_delay_us) {
        g_usleep(sf_config()->restore_delay_us);
    }

    if (timing) {
        g_autofree char *hw_fields = NULL;

        t_reprotect = sf_now_ns();
        c_reprotect = sf_now_thread_ns();
        if (memstat) { mb = sf_memstat_read(); }
        sf_memstat_fmt(mem_fields, sizeof(mem_fields), memstat, ma, mb);
        if (intel_pmu) {
            hw_fields = sf_intel_pmu_fields(intel_pmu);
        } else if (legacy_hw) {
            hw_fields = g_strdup_printf(
                " g_insns=%" PRIu64 " g_cycles=%" PRIu64 " g_dram=%" PRIu64
                " a_aperf=%" PRIu64 " a_mperf=%" PRIu64
                " r_dram=%" PRIu64 " r_l3=%" PRIu64 " r_ccx=%" PRIu64,
                hw_guest.insns, hw_guest.cycles, hw_guest.dram_fill,
                hw_guest.aperf, hw_guest.mperf, hw_rst.dram_fill, hw_rst.l3_fill, hw_rst.ccx_fill);
        }
        fprintf(stderr,
                "sf-time: restore dst=%u kind=%s t_start=%" PRIu64 "us "
                "plan=%.1fus plan_cpu=%.1fus "
                "stat_pre=%.1fus drain=%.1fus resolve=%.1fus "
                "device=%.1fus ram=%.1fus ram_cpu=%.1fus "
                "cpusync=%.1fus tsc_refreeze=%.1fus "
                "reprotect=%.1fus reprotect_cpu=%.1fus "
                "restore=%.1fus restore_cpu=%.1fus (W=%zu) reprotect_pages=%zu "
                "src_root=%zu src_shared=%zu src_private=%zu src_null=%zu "
                "guest_active_wall=%" PRIu64 "us guest_active_cpu=%" PRIu64 "us "
                "pf_taken=%" PRIu64 " "
                "pf_taken_cyc=%" PRIu64 " pf_fast_cyc=%" PRIu64 " "
                "exit_all_cyc=%" PRIu64 " exit_npf_cyc=%" PRIu64 " exit_io_cyc=%" PRIu64 " "
                "halt_wait=%" PRIu64 "us halt_poll=%" PRIu64 "us "
                "guest_only_cpu=%" PRIu64 "us%s%s\n",
                dst->id, src == dst ? "inplace" : "cross", t_start_us,
                (t1 - t0) / 1000.0, (c1 - c0) / 1000.0,
                stat_pre_ns / 1000.0,
                (t_drain - t_pre) / 1000.0, (t1 - t_drain) / 1000.0,
                (t2 - t1) / 1000.0,
                (t3 - t2) / 1000.0, (c3 - c2 + ram_bg_cpu) / 1000.0,
                t_cpusync / 1000.0, t_tsc / 1000.0,
                (t_reprotect - t4) / 1000.0, (c_reprotect - c4) / 1000.0,
                (t_reprotect - t0) / 1000.0, (c_reprotect - c0 + ram_bg_cpu) / 1000.0,
                n, reprotect_pages,
                src_stat.root, src_stat.shared, src_stat.private, src_stat.null_src,
                guest_active_wall_us, guest_active_cpu_us, pf_taken,
                pf_taken_cyc, pf_fast_cyc,
                exit_all_cyc, exit_npf_cyc, exit_io_cyc,
                halt_wait_us, halt_poll_us, guest_only_cpu_us, hw_fields ?: "", mem_fields);
        if (src != dst) {
            /* Cross-node accounting. Its own line so the restore line above
             * keeps the field set the read-out scripts parse. t/a = the two
             * legs, anchor_pages = the anchor view, dirty_only = live-dirty pages nothing else had, copied
             * = after dedup, enum_slots = slot entries both legs read out
             * before dedup, up_steps = nodes the up-from-L walk tested.
             * anchor = the anchor the walk actually started from (-1 = none,
             * i.e. both legs enumerated). cand_cost = what that start point was
             * estimated to cost in slot entries, lca_cost = what the plain LCA
             * walk would have cost — the two together say the pick was the
             * cheapest candidate and how much the anchor bought. */
            fprintf(stderr,
                    "sf-time: cross dst=%u src=%u lca_depth=%u anchor=%d "
                    "t_pages=%zu a_pages=%zu anchor_pages=%zu live_dirty=%zu "
                    "dirty_only=%zu copied=%zu enum_slots=%zu up_steps=%zu "
                    "cand_cost=%zu lca_cost=%zu\n",
                    dst->id, src->id, sf_node_lca(src, dst)->depth,
                    sf_restore_last_cross()->anchor_id,
                    cross.t_pages, cross.a_pages, cross.anchor_pages, plan->n,
                    cross.dirty_pages, cross.n, cross.enum_slots,
                    cross.up_steps,
                    sf_restore_last_cross()->cost,
                    sf_restore_last_cross()->lca_cost);
        }
        if (sf_config()->mmu_stats) {   /* hugepage vs 4K diagnostic */
            sf_kvm_vm_pagestats_dump(src == dst ? "inplace" : "cross");
        }
    }
    g_free(cross.scratch);   /* NULL unless timing kept the applied page set */
    monitor_printf(NULL, "sf: restore ok: dst=%u device=%s ram W=%zu\n",
                   dst->id, dst->dev.have ? "replayed" : "SKIPPED", n);
    if (timing && intel_pmu) {
        sf_intel_pmu_begin(intel_pmu, true);
    }
}

/*
 * Minimal-set tail (ARCHITECTURE §4.4) that vm_start's handlers used to provide.
 * Terminal path only (no vm_start here): re-anchor kvmclock (KVM_SET_CLOCK +
 * KVMCLOCK_CTRL) + reactivate vapic (TPR acceleration). After RAM rollback
 * (kvmclock re-derives from the rolled-back pvclock page). snap.fault_inject_cp_skip_kvmclock
 * omits the kvmclock re-anchor so the T-CLK gate proves teeth.
 */
static void sf_apply_clock_tail(SfSnapNode *dst)
{
    void *kc, *vp;

    if (!dst->dev.have) {
        return;
    }
    kc = sf_find_opaque(&dst->dev.tables, "kvmclock");
    vp = sf_find_opaque(&dst->dev.tables, "kvm-tpr-opt");
    if (kc && !sf_skip_kvmclock()) {
        kvmclock_sf_restore(kc);
    }
    if (vp) {
        vapic_sf_reactivate(vp);
    }
}

/* @debug (optional, NULL = normal) injects a device-replay skip so a phase1.5
 * gate can prove teeth. dst may be any node in the tree (delta-restore). */
int sf_snap_restore(uint32_t dst_id, const SfReplayDebug *debug, Error **errp)
{
    SfSnapNode *dst;

    /* snap.fault_inject_replay_skip is armed for the WHOLE run but only the guest-driven
     * path (sf_checkpoint_restore) can turn it into a @debug. Every other
     * restore reaching this funnel — host `r`, cold-start — would replay in
     * full, and so would the guest path when the token does not parse or the
     * node carries no device tables. A tooth that does not bite makes the gate
     * green for the wrong reason, so refuse the restore instead. */
    if (!debug && sf_config()->fault_inject_replay_skip[0]) {
        error_setg(errp, "sf_snap_restore: snap.fault_inject_replay_skip='%s' is armed but "
                   "this restore cannot carry it (guest-driven restores only, and "
                   "only with a parseable token on a node that has device tables)",
                   sf_config()->fault_inject_replay_skip);
        return -EINVAL;
    }
    if (!sf_active) {
        error_setg(errp, "sf_snap_restore: no snapshot (run sf_snapshot first)");
        return -EINVAL;
    }
    dst = (dst_id == sf_active->id) ? sf_active : sf_snap_find_refresh(dst_id);
    if (!dst) {
        error_setg(errp, "sf_snap_restore: node id %u not found", dst_id);
        return -ENOENT;
    }
    /* The target and its ancestors supply RAM. Only the target supplies devices. */
    if (sf_snap_open_path(dst, errp) < 0) {
        return -1;
    }
    if (sf_disk_enabled() && !sf_disk_restore_begin(dst, errp)) {
        return -1;
    }
    sf_snap_restore_core(dst, (SfReplayDebug *)debug);
    sf_apply_clock_tail(dst);
    sf_snap_set_active_node(dst);
    if (dst->disk) {
        sf_disk_restore_finish();
    }
    /* plan 2026-07-29-02 T5: the sampler's cr3 -> process cache is only valid
     * within one timeline. Guest RAM just rolled back, page tables included, so
     * a cr3 recorded before this point can belong to a different process after
     * it. Dropped here rather than at each caller because THIS is where every
     * restore path meets (gate `r`, the dump detour's return, cold start, HMP). */
    sf_stacks_ident_flush();
    return 0;
}

int sf_snap_delete(uint32_t id, Error **errp)
{
    SfSnapNode *n, *root;

    if (!sf_active) {
        error_setg(errp, "sf_snap_delete: no snapshot tree");
        return -EINVAL;
    }
    root = sf_active;
    while (root->parent) { root = root->parent; }
    if (id == root->id) {
        error_setg(errp, "sf_snap_delete: refusing to delete root");
        return -EPERM;
    }
    n = sf_node_find(id);
    if (!n) {
        error_setg(errp, "sf_snap_delete: node id %u not found", id);
        return -ENOENT;
    }
    /* active and its ancestors are undeletable (plan -04 §4). */
    for (SfSnapNode *a = sf_active; a; a = a->parent) {
        if (a == n) {
            error_setg(errp, "sf_snap_delete: refusing to delete active node "
                       "or an ancestor (id %u)", id);
            return -EPERM;
        }
    }
    /* Drop any cached src the store resolved to n, so a later node reusing n's
     * address can't collide with a stale plan_target. */
    sf_track_invalidate(n);
    sf_node_destroy(n);
    return 0;
}

static void sf_snap_tree_rec(Monitor *mon, SfSnapNode *n)
{
    SfSnapNode *child;

    monitor_printf(mon, "sf: node id=%u %s state=%d depth=%u dev=%s%s\n",
                   n->id, n->parent ? "diff" : "root", n->state, n->depth,
                   n->dev.have ? "yes" : "no",
                   (n == sf_active) ? " (ACTIVE)" : "");
    QLIST_FOREACH(child, &n->children, sibling) {
        sf_snap_tree_rec(mon, child);   /* full DFS: branches, not just leftmost */
    }
}

void sf_snap_tree(Monitor *mon)
{
    SfSnapNode *root;
    if (!sf_active) {
        monitor_printf(mon, "sf: no snapshot tree\n");
        return;
    }
    root = sf_active;
    while (root->parent) { root = root->parent; }
    sf_snap_tree_rec(mon, root);
}
