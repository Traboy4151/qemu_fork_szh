/*
 * sf/track/tracker — thin glue between the KVM dirty-ring primitives and a
 * pluggable restore store (plan 2026-07-08-03 §3.2). It owns nothing but the
 * drain buffer + the 2-thread apply worker; all policy lives in the store, all
 * protection in the store's boundary hooks. resolve is injected so the tracker
 * stays independent of the snapshot tree. Clean-room: no Nyx code.
 */
#include "qemu/osdep.h"
#include <sched.h>
#include <sys/mman.h>
#include <linux/kvm.h>
#ifdef __x86_64__
#include <immintrin.h>
#endif
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/thread.h"
#include "system/kvm.h"
#include "system/memory.h"
#include "system/address-spaces.h"
#include "sf/track/tracker.h"
#include "sf/param.h"            /* SF_PARAM_GPA/BUF_ID: the arena ignore_gfn */
#include "sf/snap/exclude.h"     /* sf_buf_fd: SF_WB_TEETH target */

static SfResolveFn       g_resolve;
static void             *g_user;
static FlatStore        *g_store;
static bool              g_armed;

/* Drain scratch: host pages read from the ring in one batch (reused). Sized to
 * the whole ring so a single drain never truncates. */
static void  **g_hostbuf;
static size_t  g_hostbuf_cap;

/* Fault injection (selftest only): a host page the drain must pretend it never
 * saw, so it never enters the store's restore set. */
static void   *g_inject_drop;

/* ---- Hybrid (wp-cold) arena state, Stage A (plan 2026-07-16-03) ------------
 * The arena is the SINGLE candidate store (SFA2): the KERNEL owns append/aging/
 * compaction. The tracker sets round/aging + fires the doorbell, then builds the
 * restore plan straight from the arena (out_idx = old scattered dirty; the
 * [new_start,new_count) segment = this round's new pages). No flat_store mirror,
 * no userspace member/mark/remap — the tracker IS the wp-cold store now. */
static uint64_t                 *g_arena;        /* mmap base (owns) */
static size_t                    g_arena_bytes;
static struct kvm_sf_arena_hdr  *g_ahdr;
static uint64_t                 *g_ava;          /* arena va[]  (candidate host VAs) */
static uint64_t                 *g_asrc;         /* arena src[] (golden ptrs; we fill) */
static uint32_t                 *g_aout;         /* arena out_idx[] (dirty old candidates) */
static size_t                    g_acap;         /* va/src/out capacity = total guest pages */
static size_t                    g_round;
static size_t                    g_aging;        /* SF_EVICT_AFTER (rounds); 0 = off */

/* wp-cold plan builder (Stage A): the tracker owns the wp-cold restore plan,
 * built from the arena each drain and returned by sf_track_plan(). */
static void                     *g_wp_target;    /* node the arena src[] is resolved to */
static SfPlanPage               *g_wp_plan;      /* built plan buffer */
static size_t                    g_wp_plan_cap;
static SfRestorePlan             g_wp_out;
static void                     *g_wp_active;    /* wp-cold current baseline node (set_active hint) */

static void sf_track_arena_init(size_t total_pages)
{
    size_t psize = qemu_real_host_page_size();
    size_t off_va = psize;                                /* hdr occupies page 0 */
    size_t off_src = off_va + total_pages * sizeof(uint64_t);
    size_t off_out = off_src + total_pages * sizeof(uint64_t);
    size_t bytes = ROUND_UP(off_out + total_pages * sizeof(uint32_t), psize);

    if (g_arena_bytes < bytes) {                          /* (re)map only on growth */
        if (g_arena) {
            sf_kvm_arena_teardown();
            munmap(g_arena, g_arena_bytes);
        }
        g_arena = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (g_arena == MAP_FAILED) {
            error_report("sf: arena mmap(%zu) failed", bytes);
            abort();
        }
        g_arena_bytes = bytes;
    }
    /* Always (re)register: sf_track_end unpins, so each arm must re-pin. */
    if (sf_kvm_arena_setup(g_arena, g_arena_bytes) < 0) {
        abort();
    }
    g_acap = total_pages;
    g_ahdr = (struct kvm_sf_arena_hdr *)g_arena;
    memset(g_ahdr, 0, sizeof(*g_ahdr));
    g_ahdr->magic = KVM_SF_ARENA_MAGIC;
    g_ahdr->cap = (uint32_t)total_pages;
    g_ahdr->out_cap = (uint32_t)total_pages;
    g_ahdr->off_va = off_va;
    g_ahdr->off_src = off_src;
    g_ahdr->off_out = off_out;
    g_ahdr->n_cand = 0;
    /* The param page is no_restore + (with a workdir) MAP_SHARED file-backed:
     * writeback legally mkcleans it -> mmu_notifier zaps its NPT leaf. It is
     * NOT part of the tracking set (restore never copies it), so the kernel
     * must neither append it as a candidate nor count its zap as spill
     * (spurious abort). Lockup root-fix, plan 2026-07-17-03. */
    g_ahdr->ignore_gfn = SF_PARAM_GPA >> 12;
    g_ava = (uint64_t *)((uint8_t *)g_arena + off_va);
    g_asrc = (uint64_t *)((uint8_t *)g_arena + off_src);
    g_aout = (uint32_t *)((uint8_t *)g_arena + off_out);

    /* Aging: evict a candidate clean for >64 rounds; SF_EVICT_AFTER=0 turns
     * eviction off. The per-round eviction cap (old SF_EVICT_PER_ROUND) is
     * retired — evict_limit=0 lets the kernel use its cap default. ponytail:
     * SF_HARVEST_EVERY skip-rounds dropped in Stage A — the kernel sptep cache
     * already makes the per-round candidate scan a deref, so skipping it to
     * copy the union instead is a net loss; re-add a kernel skip-harvest flag
     * if a future workload shows otherwise. */
    {
        const char *ea = getenv("SF_EVICT_AFTER");
        g_aging = (ea && *ea) ? strtoul(ea, NULL, 10) : 64;
    }
    g_round = 0;
    g_wp_target = NULL;
}

/* Stage A per-round doorbell (plan 2026-07-16-03). The kernel owns the candidate
 * set: we just publish round/aging into the header and fire KVM_SF_HARVEST_LIST.
 * The kernel probes every old candidate's D-bit, appends this round's new WP-
 * faulted pages, ages+compacts, and hands back out_idx (old scattered dirty) +
 * the [new_start,new_count) segment. sf_wpcold_plan() then builds the restore
 * plan straight from the arena. Every failure here is fail-loud: an incomplete
 * dirty set rolled back = silent stale, worse than a crash. */
/* SF_SPILL_TEETH=N (teeth only): right before the Nth doorbell, zap every
 * candidate's NPT leaf with an mprotect flip (RO -> RW back) — the mmu_notifier
 * invalidate fires and KVM drops the leaves, but the page CONTENT survives,
 * exactly like the real host-side zap sources (reclaim swap-out, file-page
 * drop, migration, writeback mkclean all preserve the bytes). The pre-SFA5
 * tooth used MADV_DONTNEED, which zero-fills — fine when the expected outcome
 * was an abort, but a content-destroying "zap" models no real threat and would
 * corrupt clean candidates now that the run continues. SFA5 expectation (plan
 * 2026-07-19-01): the kernel zap hook re-records every lost dirty D-bit in the
 * round bitmap, the harvest reports those (now leafless) candidates DIRTY, the
 * restore repairs them from cached src, and the run ends GREEN fp-consistent —
 * the gate asserts the tooth line + GREEN, not an abort.
 * SF_MLOCK=1 arm: first assert mlock's documented madvise-class protection on
 * ONE candidate page (MADV_DONTNEED must be rejected; probing all pages would
 * destroy content if the assertion ever failed silently). mprotect-class zaps
 * are NOT blocked by mlock, so the flip below exercises the record path in
 * that arm too. */
static void sf_spill_teeth_maybe(void)
{
    static long teeth = -2;   /* -2 = unparsed, -1 = off */
    if (teeth == -2) {
        const char *e = getenv("SF_SPILL_TEETH");
        teeth = (e && *e) ? (long)strtoul(e, NULL, 10) : -1;
    }
    if ((long)g_round == teeth && g_ahdr->n_cand) {
        size_t psize = qemu_real_host_page_size();
        const char *ml = getenv("SF_MLOCK");
        if (ml && *ml == '1') {
            if (madvise((void *)(uintptr_t)g_ava[0], psize, MADV_DONTNEED) < 0) {
                fprintf(stderr, "sf-teeth: SPILL_TEETH madvise blocked by mlock "
                        "— madvise-class zap impossible, proceeding to mprotect zap\n");
            } else {
                fprintf(stderr, "sf-teeth: SPILL_TEETH mlock FAILED to block "
                        "madvise — protection broken\n");
                abort();
            }
        }
        fprintf(stderr, "sf-teeth: SPILL_TEETH round %zu — mprotect-zapping "
                "%llu candidates (content-preserving leaf loss)\n",
                g_round, (unsigned long long)g_ahdr->n_cand);
        for (uint64_t i = 0; i < g_ahdr->n_cand; i++) {
            void *p = (void *)(uintptr_t)g_ava[i];
            if (mprotect(p, psize, PROT_READ) ||
                mprotect(p, psize, PROT_READ | PROT_WRITE)) {
                fprintf(stderr, "sf-teeth: SPILL_TEETH mprotect failed: %s\n",
                        strerror(errno));
                abort();   /* a tooth that cannot bite must not pass silently */
            }
        }
    }
}

/* SF_WB_TEETH=N (teeth only): right before the Nth doorbell, force writeback of
 * the param buf (sync_file_range on its backing fd). Back when that backing was a
 * named MAP_SHARED file this machine-replayed the 2026-07 incident trigger:
 * flusher mkclean of the one file-backed memslot page -> mmu_notifier invalidate
 * -> write mmu_lock + NPT leaf zap (measured 2026-07-29, runs/…-wbchain-ext4-01).
 *
 * The backing is a memfd now (07-29-01 T1), and this same forced writeback is the
 * positive-control-turned-negative for retiring the tooth (T5): identical syscall,
 * identical round, different backing — the chain must not appear. sync_file_range
 * itself proves nothing (it only reports success); the chain is counted
 * out-of-process by kprobes, see exp/wb-chain-probe.sh. */
static void sf_wb_teeth_maybe(void)
{
    static long teeth = -2;   /* -2 = unparsed, -1 = off */
    if (teeth == -2) {
        const char *e = getenv("SF_WB_TEETH");
        teeth = (e && *e) ? (long)strtoul(e, NULL, 10) : -1;
    }
    if ((long)g_round == teeth) {
        int fd = sf_buf_fd(SF_PARAM_BUF_ID);
        if (fd < 0) {
            error_report("sf-teeth: WB_TEETH: param buf has no memfd backing");
            abort();          /* a tooth that cannot bite must not pass silently */
        }
        if (sync_file_range(fd, 0, 0, SYNC_FILE_RANGE_WAIT_BEFORE |
                            SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER) < 0) {
            error_report("sf-teeth: WB_TEETH sync_file_range failed: %s",
                         strerror(errno));
            abort();
        }
        fprintf(stderr, "sf-teeth: WB_TEETH round %zu — param buf writeback forced "
                "(memfd backing)\n", g_round);
    }
}

static void sf_track_drain_hybrid(void)
{
    g_round++;
    g_ahdr->round = g_round;
    g_ahdr->aging = g_aging;
    g_ahdr->evict_limit = 0;   /* kernel default: cap (no per-round limit) */
    g_ahdr->flags = 0;
    /* diagnostics: bit0 (SF_HARVEST_NOFLUSH=1) skip the post-clear TLB flush,
     * INCORRECT for real runs; bit1 (SF_HARVEST_PREWARM=1) kernel read-sweeps
     * every leaf SPTE (plan 2026-07-16-01 isolation). */
    g_ahdr->pad = (getenv("SF_HARVEST_NOFLUSH") ? 1 : 0) |
                  (getenv("SF_HARVEST_PREWARM") ? 2 : 0);

    sf_spill_teeth_maybe();
    sf_wb_teeth_maybe();

    if (sf_kvm_harvest_list() < 0) {
        /* Doorbell failed: this round's hook-appended new pages sit in the
         * kernel-side tail and were never compacted into n_cand, so NO
         * userspace copy (not even the whole candidate set) covers them. */
        error_report("sf: wp-cold harvest doorbell failed — dirty set unknowable");
        abort();
    }

    if (g_ahdr->flags & KVM_SF_ARENA_FLAG_ENTFULL) {
        /* Structurally unreachable: va[] is sized to total guest pages and every
         * candidate + new page is a unique guest page, so tail never reaches cap.
         * Fail loud rather than silently drop new pages (incomplete this-round
         * rollback = silent stale). If va[] is ever bounded < total pages, replace
         * with a full-RAM whole restore + REPROTECT_ALL. */
        error_report("sf: arena ENTFULL (cap=%zu = total pages, unreachable) — "
                     "bounded-arena overflow handling not implemented", g_acap);
        abort();
    }
    /* SFA5 (plan 2026-07-19-01): zap-spill no longer aborts. A host-side zap
     * of a dirty leaf re-records the lost write in the kernel's round bitmap;
     * the harvest reports the (now leafless) candidate DIRTY through that
     * channel and the plan below restores it from its cached src — graceful
     * degradation instead of killing long runs on legal host memory
     * management (reclaim/compaction/migration). spill stays visible in the
     * DBG line as the sptep-cache invalidation diagnostic. */

    if (getenv("SF_HYBRID_DBG")) {
        fprintf(stderr, "sf-hybrid: round=%zu n_cand=%llu out_n=%llu new_start=%llu "
                "new_count=%llu tail=%llu spill=%llu host_marks=%llu flags=%u\n",
                g_round,
                (unsigned long long)g_ahdr->n_cand, (unsigned long long)g_ahdr->out_n,
                (unsigned long long)g_ahdr->new_start,
                (unsigned long long)g_ahdr->new_count,
                (unsigned long long)g_ahdr->tail,
                (unsigned long long)g_ahdr->spill,
                (unsigned long long)g_ahdr->host_marks, g_ahdr->flags);
    }
}

/* Resolve one candidate's golden src via the injected resolver (host VA -> golden
 * ptr for @target; NO_RESTORE pages resolve to NULL and are skipped on apply). */
static inline uint64_t sf_wp_resolve(void *target, uint64_t va)
{
    return (uint64_t)(uintptr_t)g_resolve(target, (void *)(uintptr_t)va, g_user);
}

/* Stage A wp-cold plan builder: build the restore plan straight from the arena.
 * src[] is resolved lazily — all of it when @target changes (cross restore), else
 * just this round's new segment (the persistent src cache the kernel carried over
 * compaction stays valid for a stable target). out_idx = old scattered dirty; the
 * [new_start,new_count) segment = this round's new pages. */
static const SfRestorePlan *sf_wpcold_plan(void *target)
{
    uint64_t n_cand = g_ahdr->n_cand, out_n = g_ahdr->out_n;
    uint64_t new_start = g_ahdr->new_start, new_count = g_ahdr->new_count;
    size_t k = 0, need;

    if (target != g_wp_target) {
        for (uint64_t i = 0; i < n_cand; i++) {
            g_asrc[i] = sf_wp_resolve(target, g_ava[i]);
        }
        g_wp_target = target;
    } else {
        for (uint64_t i = new_start; i < new_start + new_count; i++) {
            g_asrc[i] = sf_wp_resolve(target, g_ava[i]);
        }
    }

    need = out_n + new_count;
    if (g_wp_plan_cap < need) {
        g_wp_plan_cap = need ? need : 1;
        g_wp_plan = g_renew(SfPlanPage, g_wp_plan, g_wp_plan_cap);
    }

    for (uint64_t j = 0; j < out_n; j++) {
        uint32_t i = g_aout[j];
        void *dst = (void *)(uintptr_t)g_ava[i];
        if (g_inject_drop && dst == g_inject_drop) {
            continue;   /* selftest teeth: keep the dropped page out */
        }
        g_wp_plan[k].dst = dst;
        g_wp_plan[k].src = (uint8_t *)(uintptr_t)g_asrc[i];
        k++;
    }
    for (uint64_t i = new_start; i < new_start + new_count; i++) {
        void *dst = (void *)(uintptr_t)g_ava[i];
        if (g_inject_drop && dst == g_inject_drop) {
            continue;
        }
        g_wp_plan[k].dst = dst;
        g_wp_plan[k].src = (uint8_t *)(uintptr_t)g_asrc[i];
        k++;
    }
    g_wp_out.unsure_n = 0;   /* every entry is a definite this-round write (D-bit) */
    g_wp_out.pages = g_wp_plan;
    g_wp_out.n = k;
    return &g_wp_out;
}

/* Stage A wp-cold baseline switch: re-write-protect all RAM (next writes fault
 * back in as new pages) and clear the arena candidate set. In-place restore hits
 * the node==active fast path in sf_track_set_active, so this runs only on real
 * switches (snapshot create / cross restore), not every steady round. */
static void sf_wpcold_baseline_reset(void)
{
    if (sf_kvm_reprotect_all() < 0) {
        /* Failure leaves the kernel hooks DISARMED (bmap NULL): every page
         * faults back in untracked, the arena stays empty, and each round
         * rolls back an empty set = systematic silent stale. */
        error_report("sf: wp-cold REPROTECT_ALL failed — hooks disarmed");
        abort();
    }
    g_ahdr->n_cand = 0;
    g_ahdr->new_start = 0;
    g_ahdr->new_count = 0;
    g_ahdr->out_n = 0;
    g_wp_target = NULL;   /* candidate set cleared → src cache invalid */
}

void sf_track_inject_drop(void *host)
{
    g_inject_drop = host;
}

bool sf_track_active(void)
{
    /* wp-cold (Stage A) is store-less: the arena IS the candidate store. */
    return g_armed && (g_store || sf_track_mode() == SF_WP_COLD);
}

static const struct { const char *name; SfTrackMode mode; } sf_track_names[] = {
    { "wp-cold",        SF_WP_COLD        },
    { "wp-all-every-n", SF_WP_ALL_EVERY_N },
    { "npt-scan",       SF_NPT_SCAN       },
    { "wp-all",         SF_WP_ALL         },
};

const char *sf_track_mode_name(SfTrackMode m)
{
    for (size_t i = 0; i < ARRAY_SIZE(sf_track_names); i++) {
        if (sf_track_names[i].mode == m) {
            return sf_track_names[i].name;
        }
    }
    return "?";
}

SfTrackMode sf_track_mode(void)
{
    static int cached = -1;

    if (cached >= 0) {
        return cached;
    }
    const char *s = getenv("SF_DIRTY_TRACKING");
    if (!s || !*s) {
        cached = SF_WP_COLD;                 /* default; sf_track_validate() gates it */
        return cached;
    }
    for (size_t i = 0; i < ARRAY_SIZE(sf_track_names); i++) {
        if (!strcmp(s, sf_track_names[i].name)) {
            cached = sf_track_names[i].mode;
            return cached;
        }
    }
    error_report("sf: SF_DIRTY_TRACKING=%s is not a mode. One of: "
                 "wp-cold (default) | wp-all-every-n | npt-scan | wp-all", s);
    exit(1);
}

void sf_track_validate(void)
{
    SfTrackMode mode = sf_track_mode();

    if (mode == SF_WP_ALL_EVERY_N && !getenv("SF_RESET_EVERY_N")) {
        error_report("sf: SF_DIRTY_TRACKING=wp-all-every-n needs SF_RESET_EVERY_N=<N> "
                     "(reprotect every N in-place restores; N=0 = pure blind). "
                     "Pure blind's W drifts, so it has to be asked for, not defaulted.");
        exit(1);
    }

    /* Only the D-bit backends need anything of the host. */
    if (!sf_track_dbit(mode)) {
        return;
    }
    if (!kvm_enabled()) {
        error_report("sf: SF_DIRTY_TRACKING=%s is a KVM ioctl path; under TCG there "
                     "is no D-bit to harvest.", sf_track_mode_name(mode));
        error_report("sf:   under TCG select SF_DIRTY_TRACKING=wp-all "
                     "(what the selftest's TCG pass does).");
        exit(1);
    }

    int cap = kvm_check_extension(kvm_state, KVM_CAP_SF_NPT_DBIT);
    if ((cap & (KVM_SF_CAP_PRESENT | KVM_SF_CAP_TDP_MMU | KVM_SF_CAP_AD_BITS)) ==
        (KVM_SF_CAP_PRESENT | KVM_SF_CAP_TDP_MMU | KVM_SF_CAP_AD_BITS)) {
        return;
    }

    /* Report which prerequisite is missing, then stop. Degrading to a stock-KVM
     * mode would silently swap the measurement's meaning (blind's W is a union
     * over rounds, not this round's dirty set), so the choice stays the human's. */
    const char *why =
        !(cap & KVM_SF_CAP_PRESENT) ? "the sf KVM patch is not loaded"
        : !(cap & KVM_SF_CAP_TDP_MMU) ? "the TDP MMU is off (boot with kvm.tdp_mmu=1)"
        : "no usable hardware A/D bits (AMD NPT only)";
    error_report("sf: SF_DIRTY_TRACKING=%s needs the patched kernel, but %s "
                 "(KVM_CAP_SF_NPT_DBIT=0x%x).", sf_track_mode_name(mode), why, cap);
    error_report("sf:   fix it  -> vendor/linux/sf-kvm-npt-dbit/build-and-load.sh");
    error_report("sf:   or run stock KVM explicitly, e.g. "
                 "SF_DIRTY_TRACKING=wp-all-every-n SF_RESET_EVERY_N=8");
    exit(1);
}

void sf_track_begin(const SfBlockReg *blocks, size_t n_blocks,
                    SfResolveFn resolve, void *user, FlatStore *store)
{
    SfTrackMode mode = sf_track_mode();
    bool dbit = sf_track_dbit(mode);
    size_t cap;

    g_resolve = resolve;
    g_user = user;
    g_store = store;

    if (dbit) {
        /* NPT D-bit mode (plan 2026-07-14-03): pages stay writable, hardware sets
         * D on write (exit-free); the boundary drain harvests + clears D. Batch
         * sized to every guest page (worst-case all dirty). */
        size_t psize = qemu_real_host_page_size();
        cap = 0;
        for (size_t b = 0; b < n_blocks; b++) {
            cap += DIV_ROUND_UP(blocks[b].len, psize);
        }
        if (mode == SF_WP_COLD) {
            /* SFA3 (plan 2026-07-17-01): wp-cold no longer arms stock dirty
             * logging at all — new pages are direct-appended by the kernel
             * fault/host-write hooks, so there is no memslot bitmap to feed
             * and nothing for a dirty ring to steal (the old wp-cold/ring
             * incompatibility is root-fixed; a ring in the accel just idles). */
            g_armed = true;
            sf_track_arena_init(cap);
            /* Baseline discard: one doorbell to drop anything appended between
             * arena registration and now (n_cand=0). sf_track_set_active(active)
             * then REPROTECT_ALLs, which arms the hooks and defines t=0 for the
             * candidate set. */
            if (sf_kvm_harvest_list() < 0) {
                error_report("sf: wp-cold baseline doorbell failed");
                abort();
            }
            g_ahdr->n_cand = 0;
        } else {
            /* SF_DBIT1_LOG=1 (diagnostic, plan 2026-07-16-01): enable memslot
             * bitmap dirty logging under dbit=1 even though the full scan never
             * consumes it. Single-variable isolate: dbit1 vs dbit1+log pairs
             * "dirty logging active" against the same per-round D-clear+flush.
             * Correct (full scan still sees every D bit; bitmap just accrues). */
            if (!g_armed && getenv("SF_DBIT1_LOG")) {
                memory_global_dirty_log_start(GLOBAL_DIRTY_MIGRATION, &error_abort);
            }
            g_armed = true;   /* dbit=1 full-scan needs no dirty log */
        }
    } else {
        (void)blocks;      /* the store holds its own block table (host→idx); the */
        (void)n_blocks;    /* tracker works in host pointers from the ring drain. */
        cap = sf_kvm_ring_capacity();
        /* Arm KVM dirty tracking from a clean slate (idempotent within a session). */
        if (!g_armed) {
            memory_global_dirty_log_start(GLOBAL_DIRTY_MIGRATION, &error_abort);
            sf_kvm_dirty_ring_set_owned(true);
            g_armed = true;
        }
        sf_kvm_dirty_clean_slate();
    }

    /* wp-cold never drains through the host batch (arena doorbell only). */
    if (mode != SF_WP_COLD && g_hostbuf_cap < cap) {
        g_hostbuf_cap = cap;
        g_hostbuf = g_renew(void *, g_hostbuf, g_hostbuf_cap);
    }

    /* dbit=1 full-scan: discard one harvest to zero every D-bit set during boot/
     * cold-start, so the first tracked round reflects only post-arm guest writes.
     * Hybrid already discarded via the arena baseline drain above. */
    if (mode == SF_NPT_SCAN) {
        (void)sf_kvm_harvest_dbit(g_hostbuf, g_hostbuf_cap);
    }
}

void sf_track_end(void)
{
    /* Detach only; the snap layer owns the store's lifetime (sf_flat_free). */
    g_store = NULL;
    g_resolve = NULL;
    if (g_armed) {
        SfTrackMode mode = sf_track_mode();
        if (mode == SF_WP_COLD) {
            sf_kvm_arena_teardown();   /* unpin; re-armed by the next begin */
            g_free(g_wp_plan);
            g_wp_plan = NULL;
            g_wp_plan_cap = 0;
            g_wp_active = NULL;
            g_wp_target = NULL;
        } else if (!sf_track_dbit(mode)) {
            sf_kvm_dirty_ring_set_owned(false);
        }
        g_armed = false;
    }
}

/* SF_TRIPWIRE_TEETH=N (teeth only): at the Nth drain, emulate a QEMU-side
 * (userspace) write to snapshot RAM through the memory API — the path device
 * models / DMA would take (F13). It must land in invalidate_and_set_dirty and
 * trip the armed tripwire (default: abort). A silent pass = the userspace-write
 * guard is not actually armed over the e2e flow. gpa 1MiB = kernel image RAM,
 * snapshot-semantic, never NO_RESTORE-excluded. */
static void sf_tripwire_teeth_maybe(void)
{
    static long teeth = -2;   /* -2 = unparsed, -1 = off */
    static size_t drains;
    if (teeth == -2) {
        const char *e = getenv("SF_TRIPWIRE_TEETH");
        teeth = (e && *e) ? (long)strtoul(e, NULL, 10) : -1;
    }
    if (teeth < 0) {
        return;
    }
    if ((long)++drains == teeth) {
        uint64_t junk = 0xabababababababab;
        fprintf(stderr, "sf-teeth: TRIPWIRE_TEETH drain %zu — host-writing gpa 0x100000\n",
                drains);
        (void)address_space_write(&address_space_memory, 0x100000,
                                  MEMTXATTRS_UNSPECIFIED, &junk, sizeof(junk));
    }
}

void sf_track_drain(void)
{
    size_t n;
    SfTrackMode mode = sf_track_mode();

    sf_tripwire_teeth_maybe();
    if (mode == SF_WP_COLD) {   /* Stage A: store-less arena doorbell */
        sf_track_drain_hybrid();
        return;
    }
    if (!g_store) {
        return;
    }
    n = sf_track_dbit(mode) ? sf_kvm_harvest_dbit(g_hostbuf, g_hostbuf_cap)
                            : sf_kvm_drain_ring(g_hostbuf, g_hostbuf_cap);
    if (g_inject_drop) {   /* selftest: elide the injected page from the batch */
        size_t w = 0;
        for (size_t i = 0; i < n; i++) {
            if (g_hostbuf[i] != g_inject_drop) {
                g_hostbuf[w++] = g_hostbuf[i];
            }
        }
        n = w;
    }
    sf_flat_note_batch(g_store, g_hostbuf, n);
}

const SfRestorePlan *sf_track_plan(void *target)
{
    if (sf_track_mode() == SF_WP_COLD) {
        return sf_wpcold_plan(target);
    }
    return g_store ? sf_flat_plan(g_store, target) : NULL;
}

size_t sf_track_after_restore(void *target)
{
    if (sf_track_mode() == SF_WP_COLD) {
        return 0;   /* kernel owns the candidate set; nothing to reset in-place */
    }
    return g_store ? sf_flat_after_restore(g_store, target) : 0;
}

void sf_track_after_drain(void)
{
    if (g_store) {
        sf_flat_after_drain(g_store);
    }
}

uint8_t *sf_track_resolve(void *target, void *host)
{
    return g_resolve ? g_resolve(target, host, g_user) : NULL;
}

void sf_track_set_active(void *node)
{
    if (sf_track_mode() == SF_WP_COLD) {
        /* Baseline switch only (node != current): reprotect + clear the arena.
         * Steady in-place restore keeps node == g_wp_active → no reset. */
        if (node != g_wp_active) {
            sf_wpcold_baseline_reset();
            g_wp_active = node;
        }
        return;
    }
    if (g_store) {
        sf_flat_set_active(g_store, node);
    }
}

void sf_track_invalidate(void *target)
{
    if (sf_track_mode() == SF_WP_COLD) {
        if (g_wp_target == target) {
            g_wp_target = NULL;   /* force src re-resolve */
        }
        if (g_wp_active == target) {
            g_wp_active = NULL;   /* deleted node: next set_active re-bases */
        }
        return;
    }
    if (g_store) {
        sf_flat_invalidate(g_store, target);
    }
}

/* ---- apply memcpy: threads auto by CPU affinity (≥2 CPUs → caller + one
 * persistent bg worker = measured ~×2 at wide affinity, archive 2026-06-21-08;
 * pinned to 1 CPU → single-thread, bg would only time-share the core — tag
 * sf-restore-perf). SF_APPLY_THREADS=1|2 overrides. Two-pass (resolve-all in
 * plan, then memcpy-all).
 */
#ifdef __x86_64__
/* Non-temporal (streaming) stores for the destination pages, skipping the
 * write-allocate RFO read of every destination line. Default ON — production
 * is high-C where it nets races/s 1.30–1.50× (grid3); SF_APPLY_NT=0 opts out
 * for low-C diagnostic runs, where the guest-first-read tax makes it a small
 * net loss (plan 2026-07-14-02 / tag sf-restore-perf). */
static bool sf_apply_nt(void)
{
    static int cached = -1;
    if (cached < 0) {
        const char *e = getenv("SF_APPLY_NT");
        cached = !(e && *e == '0');
    }
    return cached;
}

static void sf_copy_nt(void *dst, const uint8_t *src, size_t bytes)
{
    /* bytes is a multiple of the (power-of-two ≥ 64) page size and dst is
     * page-aligned, so 16B-aligned movntdq never faults and there is no tail. */
    for (size_t off = 0; off < bytes; off += 64) {
        __m128i a = _mm_loadu_si128((const __m128i *)(src + off));
        __m128i b = _mm_loadu_si128((const __m128i *)(src + off + 16));
        __m128i c = _mm_loadu_si128((const __m128i *)(src + off + 32));
        __m128i d = _mm_loadu_si128((const __m128i *)(src + off + 48));
        _mm_stream_si128((__m128i *)((uint8_t *)dst + off), a);
        _mm_stream_si128((__m128i *)((uint8_t *)dst + off + 16), b);
        _mm_stream_si128((__m128i *)((uint8_t *)dst + off + 32), c);
        _mm_stream_si128((__m128i *)((uint8_t *)dst + off + 48), d);
    }
}
#endif

/* SF_APPLY_MERGE=1: sf_track_apply hands this function an address-sorted
 * scratch copy of the plan; coalesce dst+src-contiguous neighbours into one
 * larger copy each (experiment knob, plan 07-14-02 follow-up; default off). */
static bool sf_apply_merge(void)
{
    static int cached = -1;
    if (cached < 0) {
        const char *e = getenv("SF_APPLY_MERGE");
        cached = (e && *e == '1');
    }
    return cached;
}

static void sf_copy_slice(const SfPlanPage *pages, size_t start, size_t end)
{
    size_t psize = qemu_real_host_page_size();
    bool nt = false;
#ifdef __x86_64__
    nt = sf_apply_nt();
#endif
    if (sf_apply_merge()) {
        for (size_t i = start; i < end; ) {
            if (!pages[i].dst || !pages[i].src) {
                i++;
                continue;
            }
            size_t j = i + 1;
            while (j < end && pages[j].dst && pages[j].src &&
                   (uint8_t *)pages[j].dst ==
                       (uint8_t *)pages[i].dst + (j - i) * psize &&
                   pages[j].src == pages[i].src + (j - i) * psize) {
                j++;
            }
#ifdef __x86_64__
            if (nt) {
                sf_copy_nt(pages[i].dst, pages[i].src, (j - i) * psize);
            } else
#endif
            {
                memcpy(pages[i].dst, pages[i].src, (j - i) * psize);
            }
            i = j;
        }
    } else if (nt) {
#ifdef __x86_64__
        for (size_t i = start; i < end; i++) {
            if (pages[i].dst && pages[i].src) {
                sf_copy_nt(pages[i].dst, pages[i].src, psize);
            }
        }
#endif
    } else {
        for (size_t i = start; i < end; i++) {
            if (pages[i].dst && pages[i].src) {
                memcpy(pages[i].dst, pages[i].src, psize);
            }
        }
    }
#ifdef __x86_64__
    if (nt) {
        /* NT stores are weakly ordered: fence before anyone (vCPU, or the
         * caller joining the bg worker) may read these pages. Every apply path
         * ends in this function on its own thread, so one sfence per slice
         * covers single-thread, caller-half and worker-half (the worker fences
         * before its done-signal; the mutex hand-off orders the rest). Missing
         * this = silent stale guest pages, worse than a crash. */
        _mm_sfence();
    }
#endif
}

/* 1 = single-thread (no bg worker); 2 = dual-thread. Default auto by CPU
 * affinity: the bg half only helps if this process may run on ≥2 CPUs —
 * production workers are taskset-pinned to one logical CPU, where a second
 * apply thread just time-shares the core (measured zero wall gain, doubled
 * apply cpu; tag sf-restore-perf). SF_APPLY_THREADS=1|2 overrides. Read once. */
static int sf_apply_nthreads(void)
{
    static int cached = -1;
    if (cached < 0) {
        const char *e = getenv("SF_APPLY_THREADS");
        if (e && *e) {
            char *end = NULL;
            long v = strtol(e, &end, 10);
            if (end != e && *end == '\0' && (v == 1 || v == 2)) {
                cached = (int)v;
            }
        }
        if (cached < 0) {
            cpu_set_t set;
            cached = (sched_getaffinity(0, sizeof(set), &set) == 0 &&
                      CPU_COUNT(&set) >= 2) ? 2 : 1;
        }
    }
    return cached;
}

typedef struct {
    QemuThread thread;
    QemuMutex  mtx;
    QemuCond   cond_work;
    QemuCond   cond_done;
    const SfPlanPage *pages;
    size_t start, end;
    uint64_t cpu_ns;            /* thread-CPU spent on the last slice (for ram_cpu) */
    bool have_work, done, started;
} SfApplyWorker;

static SfApplyWorker g_worker;
static uint64_t g_last_bg_cpu_ns;   /* bg-thread CPU of the last apply (0 = single-thread) */

#define SF_APPLY_PARALLEL_MIN 2048   /* below this the handoff isn't worth it */

static uint64_t sf_thread_cpu_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

/* SF_APPLY_SIBLING=1: pin the bg apply thread to the SMT sibling of the CPU the
 * worker is pinned to, so the two apply halves land on 2 hardware threads of the
 * same physical core instead of time-sharing one. Experiment knob (memcpy is
 * memory-bound → SMT siblings share L2/mem ports, so expect little at a full
 * machine). No-op if topology can't be read. */
static void sf_apply_pin_sibling(void)
{
    int cpu = sched_getcpu();
    if (cpu < 0) {
        return;
    }
    char path[128], buf[128];
    snprintf(path, sizeof(path),
             "/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", cpu);
    FILE *f = fopen(path, "r");
    if (!f) {
        return;
    }
    int sib = -1;
    if (fgets(buf, sizeof(buf), f)) {
        for (char *p = buf; *p; ) {
            int v = (int)strtol(p, &p, 10);
            if (v != cpu) { sib = v; break; }
            while (*p == ',' || *p == '-') { p++; }
        }
    }
    fclose(f);
    if (sib >= 0) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(sib, &set);
        sched_setaffinity(0, sizeof(set), &set);
    }
}

static void *sf_apply_worker_fn(void *opaque)
{
    SfApplyWorker *w = opaque;
    if (getenv("SF_APPLY_SIBLING")) {
        sf_apply_pin_sibling();
    }
    qemu_mutex_lock(&w->mtx);
    for (;;) {
        while (!w->have_work) {
            qemu_cond_wait(&w->cond_work, &w->mtx);
        }
        const SfPlanPage *pages = w->pages;
        size_t s = w->start, e = w->end;
        qemu_mutex_unlock(&w->mtx);

        uint64_t c0 = sf_thread_cpu_ns();
        sf_copy_slice(pages, s, e);
        uint64_t slice_cpu = sf_thread_cpu_ns() - c0;

        qemu_mutex_lock(&w->mtx);
        w->cpu_ns = slice_cpu;
        w->have_work = false;
        w->done = true;
        qemu_cond_signal(&w->cond_done);
    }
    /* ponytail: never signalled to exit; lives for the process (blocked in wait). */
}

/* bg-thread CPU (ns) consumed by the most recent sf_track_apply; 0 if that apply
 * ran single-threaded (caller CPU already covers it). */
uint64_t sf_track_last_apply_bg_cpu_ns(void)
{
    return g_last_bg_cpu_ns;
}

static int sf_plan_cmp_dst(const void *a, const void *b)
{
    const SfPlanPage *pa = a, *pb = b;
    return pa->dst < pb->dst ? -1 : pa->dst > pb->dst;
}

void sf_track_apply(const SfPlanPage *pages, size_t n)
{
    SfApplyWorker *w = &g_worker;
    size_t mid;

    if (!n) {
        return;
    }
    if (sf_apply_merge()) {
        /* Address-sort a scratch copy (the store's plan order carries the
         * unsure_n carry semantics — don't touch it). Sort cost lands inside
         * the caller's ram timing window, so measurements stay honest. */
        static SfPlanPage *scratch;
        static size_t scratch_cap;
        if (n > scratch_cap) {
            scratch_cap = n * 2;
            scratch = g_renew(SfPlanPage, scratch, scratch_cap);
        }
        memcpy(scratch, pages, n * sizeof(*pages));
        qsort(scratch, n, sizeof(*scratch), sf_plan_cmp_dst);
        pages = scratch;
        if (getenv("SF_DIRTY_TRACE")) {   /* achieved merge rate (diagnostic) */
            size_t psize = qemu_real_host_page_size(), ext = 0;
            for (size_t i = 0; i < n; ) {
                size_t j = i + 1;
                while (j < n && scratch[j].dst && scratch[j].src &&
                       scratch[i].dst && scratch[i].src &&
                       (uint8_t *)scratch[j].dst ==
                           (uint8_t *)scratch[i].dst + (j - i) * psize &&
                       scratch[j].src == scratch[i].src + (j - i) * psize) {
                    j++;
                }
                ext++;
                i = j;
            }
            fprintf(stderr, "sf-apply-merge: n=%zu extents=%zu\n", n, ext);
        }
    }
    /* SF_APPLY_THREADS=1: no background thread; always single-thread memcpy. */
    if (sf_apply_nthreads() == 1 || n < SF_APPLY_PARALLEL_MIN) {
        g_last_bg_cpu_ns = 0;   /* caller-thread CPU already covers the whole apply */
        sf_copy_slice(pages, 0, n);
        return;
    }
    if (!w->started) {
        qemu_mutex_init(&w->mtx);
        qemu_cond_init(&w->cond_work);
        qemu_cond_init(&w->cond_done);
        qemu_thread_create(&w->thread, "sf-apply", sf_apply_worker_fn, w,
                           QEMU_THREAD_JOINABLE);
        w->started = true;
    }

    mid = n / 2;
    qemu_mutex_lock(&w->mtx);
    w->pages = pages; w->start = mid; w->end = n;
    w->done = false; w->have_work = true;
    qemu_cond_signal(&w->cond_work);
    qemu_mutex_unlock(&w->mtx);

    sf_copy_slice(pages, 0, mid);       /* caller does the lower half */

    qemu_mutex_lock(&w->mtx);
    while (!w->done) {
        qemu_cond_wait(&w->cond_done, &w->mtx);
    }
    g_last_bg_cpu_ns = w->cpu_ns;   /* fold bg half into ram_cpu (see restore.c) */
    qemu_mutex_unlock(&w->mtx);
}
