/*
 * sf/track/tracker — thin glue between the KVM dirty-ring primitives and a
 * pluggable restore store (plan 2026-07-08-03 §3.2). It owns nothing but the
 * drain buffer + the 2-thread apply worker; all policy lives in the store, all
 * protection in the store's boundary hooks. Clean-room: no Nyx code.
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
#include "qemu/main-loop.h"
#include "qemu/thread.h"
#include "system/kvm.h"
#include "system/memory.h"
#include "system/address-spaces.h"
#include "system/ramblock.h"     /* sf_track_arena_register: total guest pages */
#include "system/ramlist.h"
#include "sf/checkpoint.h"
#include "sf/track/tracker.h"
#include "sf/snap/node.h"
#include "sf/snap/backing.h"     /* sf_snap_page_src: the per-dirty-page resolve */
#include "sf/shm.h"              /* SF_SHM_GPA + sf_shm_len: the arena ignore range */
#include "sf/control/config.h"   /* the track.* / vm.mlock rows of the config table */

static FlatStore        *g_store;
static bool              g_armed;
/* Only device-authored pages absent from the hardware tracking path use this
 * side set; the kernel arena and its trace remain hardware-owned. BQL held. */
static GHashTable       *g_dma_pages;

/* Guest RAM registry, kept for host VA -> dense page index (track.dirty_trace). */
static const SfBlockReg *g_blocks;
static size_t            g_n_blocks;
static uint64_t         *g_blk_pgbase;   /* prefix sum of block page counts */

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
static uint32_t                 *g_aout;         /* arena out_idx[] (dirty old candidates) */
static size_t                    g_acap;         /* va/src/out capacity = total guest pages */
static size_t                    g_round;

/* wp-cold plan builder (Stage A): the tracker owns the wp-cold restore plan,
 * built from the arena each drain and returned by sf_track_plan(). */
static SfPlanPage               *g_wp_plan;      /* built plan buffer */
static size_t                    g_wp_plan_cap;
static SfRestorePlan             g_wp_out;
static void                     *g_wp_active;    /* wp-cold current baseline node (set_active hint) */

static void sf_track_arena_init(size_t total_pages)
{
    size_t psize = qemu_real_host_page_size();
    size_t off_va = psize;                                /* hdr occupies page 0 */
    size_t off_out = off_va + total_pages * sizeof(uint64_t);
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
    /* Refresh the pre-arm registration and its memslot table. */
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
    g_ahdr->off_out = off_out;
    g_ahdr->n_cand = 0;
    /* The sf-shm TEMPORARY segment is the exclusion range: restore never copies
     * it, so it is NOT part of the tracking set — the kernel must neither append
     * its pages as candidates nor count a host-side zap of one of their leaves as
     * spill. Lockup root-fix, plan 2026-07-17-03; widened from one gfn to a range
     * in 07-29-01 T2. Both ends are compile-time constants now, so this is exactly
     * the temp memfd's range. The PERSISTENT segment is deliberately outside it:
     * it is diffed and rolled back like ordinary RAM, which is what makes it ride
     * the tree. Window not established yet ⇒ sf_shm_len 0 = "none". */
    g_ahdr->ignore_base = (SF_SHM_GPA + SF_SHM_TEMP_OFF) >> 12;
    g_ahdr->ignore_n = sf_shm_len >> 12;
    g_ava = (uint64_t *)((uint8_t *)g_arena + off_va);
    g_aout = (uint32_t *)((uint8_t *)g_arena + off_out);

    /* Aging (track.evict_after, published per round below): evict a candidate
     * clean for that many rounds, 0 = never. The per-round eviction cap (old
     * SF_EVICT_PER_ROUND) is retired — evict_limit=0 lets the kernel use its cap
     * default. ponytail: SF_HARVEST_EVERY skip-rounds dropped in Stage A — the
     * kernel sptep cache already makes the per-round candidate scan a deref, so
     * skipping it to copy the union instead is a net loss; re-add a kernel
     * skip-harvest flag if a future workload shows otherwise. */
    g_round = 0;
}

/*
 * Register the arena for the whole process lifetime, from machine_init_done on
 * (sf/checkpoint.c, right after sf_track_validate) — wp-cold only.
 *
 * The kernel's 4K-leaf gate is exactly "kvm->sf_arena_kaddr != NULL":
 * kvm_mmu_hugepage_adjust() returns early when the arena is registered, so
 * every NPT fault builds a 4K leaf. Arming is a separate, later thing (the
 * fault/host-write hooks only fire once REPROTECT_ALL has published
 * sf_round_bmap), so registering this early has no other effect.
 *
 * Registering early avoids building huge leaves that REPROTECT_ALL would
 * split on the first snapshot.
 *
 * Before tracking is armed, sf_track_arena_init() replaces the registration
 * and refreshes both the slot table and the user header.
 */
void sf_track_arena_register(void)
{
    size_t psize = qemu_real_host_page_size();
    size_t cap = 0;
    RAMBlock *block;

    if (sf_track_mode() != SF_WP_COLD) {
        return;   /* other modes never register an arena — behaviour unchanged */
    }
    WITH_RCU_READ_LOCK_GUARD() {
        RAMBLOCK_FOREACH(block) {
            if (block->host && block->used_length) {
                cap += DIV_ROUND_UP(block->used_length, psize);
            }
        }
    }
    if (!cap) {
        error_report("sf: wp-cold arena registration found no guest RAM");
        abort();
    }
    sf_track_arena_init(cap);
}

/* Stage A per-round doorbell (plan 2026-07-16-03). The kernel owns the candidate
 * set: we just publish round/aging into the header and fire KVM_SF_HARVEST_LIST.
 * The kernel probes every old candidate's D-bit, appends this round's new WP-
 * faulted pages, ages+compacts, and hands back out_idx (old scattered dirty) +
 * the [new_start,new_count) segment. sf_wpcold_plan() then builds the restore
 * plan straight from the arena. Every failure here is fail-loud: an incomplete
 * dirty set rolled back = silent stale, worse than a crash. */
/* track.fault_inject_spill_at_round=N (teeth only): right before the Nth doorbell, zap every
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
 * vm.mlock arm: first assert mlock's documented madvise-class protection on
 * ONE candidate page (MADV_DONTNEED must be rejected; probing all pages would
 * destroy content if the assertion ever failed silently). mprotect-class zaps
 * are NOT blocked by mlock, so the flip below exercises the record path in
 * that arm too. */
static void sf_spill_at_round_maybe(void)
{
    if ((long)g_round == sf_config()->fault_inject_spill_at_round && g_ahdr->n_cand) {
        size_t psize = qemu_real_host_page_size();
        if (sf_config()->mlock) {
            if (madvise((void *)(uintptr_t)g_ava[0], psize, MADV_DONTNEED) < 0) {
                fprintf(stderr, "sf-teeth: fault_inject_spill_at_round madvise blocked by mlock "
                        "— madvise-class zap impossible, proceeding to mprotect zap\n");
            } else {
                fprintf(stderr, "sf-teeth: fault_inject_spill_at_round mlock FAILED to block "
                        "madvise — protection broken\n");
                abort();
            }
        }
        fprintf(stderr, "sf-teeth: fault_inject_spill_at_round fired at round %zu — mprotect-zapping "
                "%llu candidates (content-preserving leaf loss)\n",
                g_round, (unsigned long long)g_ahdr->n_cand);
        for (uint64_t i = 0; i < g_ahdr->n_cand; i++) {
            void *p = (void *)(uintptr_t)g_ava[i];
            if (mprotect(p, psize, PROT_READ) ||
                mprotect(p, psize, PROT_READ | PROT_WRITE)) {
                fprintf(stderr, "sf-teeth: fault_inject_spill_at_round mprotect failed: %s\n",
                        strerror(errno));
                abort();   /* a tooth that cannot bite must not pass silently */
            }
        }
    }
}

/* ---- track.dirty_trace: the policy-free per-round dirty record --------------
 * One record per wp-cold drain: what boundary it was, which baseline nodes it
 * ran between, the kernel's own candidate-set counters, and this round's dirty
 * hardware page set (old dirty candidates + the new-page segment). Managed
 * device DMA is merged separately into the restore plan. Page identity is the
 * dense page index (the block registry laid end to end), i.e. the numbering the
 * snapshot layer's page_of arrays and root.ram already use.
 *
 * Policy-free on purpose: the offline replayer (tools/sf/dirtytrace) re-derives
 * ANY candidate-set policy from it, so the engine never has to run one to be
 * measured (plan 2026-09-01-01 D55). Format = sf-dtrace.h (wire source
 * tools/sf/wire/src/dtrace.rs).
 */
static FILE     *g_dtrace;
static uint32_t *g_dtrace_buf;
static size_t    g_dtrace_cap;

/* host VA -> dense page index; fail-loud, a candidate outside guest RAM is a bug
 * (the kernel only ever appends guest pages). */
static uint32_t sf_dtrace_pidx(uint64_t va)
{
    size_t psize = qemu_real_host_page_size();

    for (size_t b = 0; b < g_n_blocks; b++) {
        uint64_t base = (uint64_t)(uintptr_t)g_blocks[b].host;
        if (va >= base && va < base + g_blocks[b].len) {
            return (uint32_t)(g_blk_pgbase[b] + (va - base) / psize);
        }
    }
    error_report("sf: dirty_trace: candidate VA 0x%llx outside every guest RAM block",
                 (unsigned long long)va);
    abort();
}

/* track.dirty_trace names a DIRECTORY, not a file: builder and worker QEMUs are
 * spawned with the launcher's cwd (sf/controller spawn_qemu sets none), so a
 * plain relative path would have them writing the same file. The pid in the name
 * is what keeps them apart. O_EXCL because batch products are never auto-cleaned
 * (CLAUDE.md): a re-run into a used name stops instead of overwriting evidence. */
static void sf_dtrace_open(void)
{
    const char *dir = sf_config()->dirty_trace;
    SfDtraceFileHdr hdr = {
        .magic = SF_DTRACE_MAGIC,
        .version = SF_DTRACE_VERSION,
        .page_size = (uint32_t)qemu_real_host_page_size(),
        .total_pages = g_acap,
    };
    char path[512];
    int fd;

    if (!dir[0] || sf_track_mode() != SF_WP_COLD || g_dtrace) {
        return;
    }
    snprintf(path, sizeof(path), "%s/round-trace.%d.bin", dir, (int)getpid());
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0 || !(g_dtrace = fdopen(fd, "w"))) {
        error_report("sf: track.dirty_trace: cannot create %s: %s", path, strerror(errno));
        abort();
    }
    if (fwrite(&hdr, sizeof(hdr), 1, g_dtrace) != 1) {
        error_report("sf: track.dirty_trace: header write to %s failed", path);
        abort();
    }
    fprintf(stderr, "sf-dirty-trace: writing %s\n", path);
}

static void sf_dtrace_record(SfDrainEvent ev, uint32_t src_id, uint32_t dst_id)
{
    uint64_t out_n = g_ahdr->out_n, new_start = g_ahdr->new_start;
    uint64_t new_count = g_ahdr->new_count, n = out_n + new_count;
    SfDtraceRecHdr hdr = {
        .round = (uint32_t)g_round, .event = ev, .src_id = src_id, .dst_id = dst_id,
        .n_cand = (uint32_t)g_ahdr->n_cand, .out_n = (uint32_t)out_n,
        .new_count = (uint32_t)new_count, .n_pages = (uint32_t)n,
    };
    size_t k = 0;

    if (!g_dtrace) {
        return;
    }
    if (g_dtrace_cap < n) {
        g_dtrace_cap = n;
        g_dtrace_buf = g_renew(uint32_t, g_dtrace_buf, g_dtrace_cap);
    }
    for (uint64_t j = 0; j < out_n; j++) {
        g_dtrace_buf[k++] = sf_dtrace_pidx(g_ava[g_aout[j]]);
    }
    for (uint64_t i = new_start; i < new_start + new_count; i++) {
        g_dtrace_buf[k++] = sf_dtrace_pidx(g_ava[i]);
    }
    if (fwrite(&hdr, sizeof(hdr), 1, g_dtrace) != 1 ||
        (n && fwrite(g_dtrace_buf, 4, n, g_dtrace) != n) ||
        /* flushed per record: a run normally ends with the worker QEMU killed,
         * and a half-buffered tail would silently shorten the trace. */
        fflush(g_dtrace)) {
        error_report("sf: track.dirty_trace: write failed: %s", strerror(errno));
        abort();
    }
}

static void sf_track_drain_hybrid(SfDrainEvent ev, uint32_t src_id, uint32_t dst_id)
{
    g_round++;
    g_ahdr->round = g_round;
    g_ahdr->aging = sf_config()->evict_after;
    g_ahdr->evict_limit = 0;   /* kernel default: cap (no per-round limit) */
    /* track.probe_order: which order the kernel walks the old candidates in.
     * Diagnostic — the verdict is identical for all three, only the cost (and
     * order 2's scan_anomaly watchdog) differs. evict_limit = 0 above is what
     * keeps it a pure diagnostic: rationed evictions would be order-dependent. */
    g_ahdr->probe_order = sf_config()->probe_order;
    /* track.probe_prefetch: software-prefetch distance inside the kernel's
     * judgement loop (probe_order 0 only). Diagnostic, verdict unchanged — a
     * prefetch has no architectural effect. */
    g_ahdr->prefetch_dist = sf_config()->probe_prefetch;
    g_ahdr->flags = 0;
    /* diagnostics: bit0 (track.harvest_noflush) skip the post-clear TLB flush,
     * INCORRECT for real runs; bit1 (track.harvest_prewarm) kernel read-sweeps
     * every leaf SPTE (plan 2026-07-16-01 isolation). */
    g_ahdr->pad = (sf_config()->harvest_noflush ? 1 : 0) |
                  (sf_config()->harvest_prewarm ? 2 : 0);

    sf_spill_at_round_maybe();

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

    if (sf_config()->hybrid_dbg) {
        /* The cyc_* columns are the kernel's rdtsc phase clock (KVM_SF_PH_*); the
         * unattributed rest of a doorbell is cyc_total minus the other six. */
        fprintf(stderr, "sf-hybrid: round=%zu n_cand=%llu out_n=%llu new_start=%llu "
                "new_count=%llu tail=%llu spill=%llu host_marks=%llu flags=%u "
                "probe_order=%u prefetch=%u scan_anomaly=%u cyc_prep=%llu cyc_sort=%llu "
                "cyc_judge=%llu cyc_newseg=%llu cyc_compact=%llu cyc_flush=%llu "
                "cyc_total=%llu\n",
                g_round,
                (unsigned long long)g_ahdr->n_cand, (unsigned long long)g_ahdr->out_n,
                (unsigned long long)g_ahdr->new_start,
                (unsigned long long)g_ahdr->new_count,
                (unsigned long long)g_ahdr->tail,
                (unsigned long long)g_ahdr->spill,
                (unsigned long long)g_ahdr->host_marks, g_ahdr->flags,
                g_ahdr->probe_order, g_ahdr->prefetch_dist, g_ahdr->scan_anomaly,
                (unsigned long long)g_ahdr->cyc[KVM_SF_PH_PREP],
                (unsigned long long)g_ahdr->cyc[KVM_SF_PH_SORT],
                (unsigned long long)g_ahdr->cyc[KVM_SF_PH_JUDGE],
                (unsigned long long)g_ahdr->cyc[KVM_SF_PH_NEWSEG],
                (unsigned long long)g_ahdr->cyc[KVM_SF_PH_COMPACT],
                (unsigned long long)g_ahdr->cyc[KVM_SF_PH_FLUSH],
                (unsigned long long)g_ahdr->cyc[KVM_SF_PH_TOTAL]);
    }
    sf_dtrace_record(ev, src_id, dst_id);
}

/* Stage A wp-cold plan builder: build the restore plan straight from the arena.
 * out_idx = old scattered dirty; the [new_start,new_count) segment = this round
 * new pages. Every entry resolves on the spot: that is one
 * backing-table read per page (plan 2026-08-29-03 T1), so there is no arena src
 * cache to keep and no "target moved, re-resolve all n_cand" cliff any more. */
static const SfRestorePlan *sf_wpcold_plan(void *target)
{
    uint64_t out_n = g_ahdr->out_n;
    uint64_t new_start = g_ahdr->new_start, new_count = g_ahdr->new_count;
    size_t need;
    /* Loop invariants as locals (lessons sf-engine-optimize): the stores to
     * plan[] below would otherwise force every global back through memory
     * each page. */
    const uint32_t *aout = g_aout;
    const uint64_t *ava = g_ava;
    SfPlanPage *pp;
    SfSnapHot h;
    g_autoptr(GHashTable) dma = NULL;

    need = out_n + new_count;
    if (g_dma_pages && g_hash_table_size(g_dma_pages)) {
        GHashTableIter it;
        gpointer page;

        dma = g_hash_table_new(g_direct_hash, g_direct_equal);
        g_hash_table_iter_init(&it, g_dma_pages);
        while (g_hash_table_iter_next(&it, &page, NULL)) {
            g_hash_table_add(dma, page);
        }
        need += g_hash_table_size(dma);
    }
    if (g_wp_plan_cap < need) {
        g_wp_plan_cap = need ? need : 1;
        g_wp_plan = g_renew(SfPlanPage, g_wp_plan, g_wp_plan_cap);
    }
    pp = g_wp_plan;
    sf_snap_hot_load(&h, target);

    for (uint64_t j = 0; j < out_n; j++, pp++) {
        pp->dst = (void *)(uintptr_t)ava[aout[j]];
        pp->src = sf_snap_page_src(&h, pp->dst);
    }
    for (uint64_t i = new_start; i < new_start + new_count; i++, pp++) {
        pp->dst = (void *)(uintptr_t)ava[i];
        pp->src = sf_snap_page_src(&h, pp->dst);
    }
    if (dma) {
        GHashTableIter it;
        gpointer page;

        for (SfPlanPage *p = g_wp_plan; p < pp; p++) {
            g_hash_table_remove(dma, p->dst);
        }
        g_hash_table_iter_init(&it, dma);
        while (g_hash_table_iter_next(&it, &page, NULL)) {
            pp->dst = page;
            pp->src = sf_snap_page_src(&h, page);
            pp++;
        }
    }
    if (g_inject_drop) {   /* selftest teeth: keep the dropped page out */
        SfPlanPage *w = g_wp_plan;

        for (SfPlanPage *r = g_wp_plan; r < pp; r++) {
            if (r->dst != g_inject_drop) {
                *w++ = *r;
            }
        }
        pp = w;
    }
    g_wp_out.n = pp - g_wp_plan;
    g_wp_out.pages = g_wp_plan;
    return &g_wp_out;
}

/* Stage A wp-cold ARM: write-protect all RAM once and clear the arena candidate
 * set. Write-protecting is what publishes the round bitmap, i.e. what arms the
 * kernel fault/host-write hooks, and it defines t=0 for the candidate set.
 * This is the ONLY REPROTECT_ALL of a session (plan 2026-08-29-03 T2) —
 * see sf_track_set_active for why switching the active node needs none. */
static void sf_wpcold_arm(void)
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

void sf_track_note_dma(void *host, size_t length)
{
    size_t psize = qemu_real_host_page_size();
    uintptr_t start = (uintptr_t)host;
    uintptr_t last = QEMU_ALIGN_DOWN(start + length - 1, psize);

    assert(length && bql_locked() && sf_track_active());
    for (uintptr_t addr = QEMU_ALIGN_DOWN(start, psize); addr <= last; addr += psize) {
        void *page = (void *)addr;
        SfPageKey key;

        if (sf_host_to_key_safe(page, &key) && !sf_shm_contains(page)) {
            if (!g_dma_pages) {
                g_dma_pages = g_hash_table_new(g_direct_hash, g_direct_equal);
            }
            g_hash_table_add(g_dma_pages, page);
        }
    }
}

bool sf_track_test_dma_only(void *page)
{
    uint64_t end = g_ahdr->new_start + g_ahdr->new_count;

    assert(sf_track_mode() == SF_WP_COLD && bql_locked());
    if (!g_dma_pages || !g_hash_table_contains(g_dma_pages, page)) {
        return false;
    }
    for (uint64_t i = 0; i < g_ahdr->out_n; i++) {
        if (g_ava[g_aout[i]] == (uintptr_t)page) {
            return false;
        }
    }
    for (uint64_t i = g_ahdr->new_start; i < end; i++) {
        if (g_ava[i] == (uintptr_t)page) {
            return false;
        }
    }
    return true;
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
    return (SfTrackMode)sf_config()->track_mode;
}

void sf_track_validate(void)
{
    SfTrackMode mode = sf_track_mode();

    if (mode == SF_WP_ALL_EVERY_N && sf_config()->reset_every_n < 0) {
        error_report("sf: track.mode=wp-all-every-n needs track.reset_every_n=<N> "
                     "(reprotect every N in-place restores; N=0 = pure blind). "
                     "Pure blind's W drifts, so it has to be asked for, not defaulted.");
        exit(1);
    }

    /* Only the D-bit backends need anything of the host. */
    if (!sf_track_dbit(mode)) {
        return;
    }
    if (!kvm_enabled()) {
        error_report("sf: track.mode=%s is a KVM ioctl path; under TCG there "
                     "is no D-bit to harvest.", sf_track_mode_name(mode));
        error_report("sf:   under TCG select track.mode=wp-all "
                     "(what the selftest's TCG pass does).");
        exit(1);
    }

    sf_kvm_require_caps(KVM_SF_CAP_TDP_MMU | KVM_SF_CAP_AD_BITS,
                        sf_track_mode_name(mode));
}

void sf_track_begin(const SfBlockReg *blocks, size_t n_blocks,
                    FlatStore *store)
{
    SfTrackMode mode = sf_track_mode();
    bool dbit = sf_track_dbit(mode);
    size_t cap;

    g_store = store;
    /* Borrowed for the session (the caller freezes it for the tree's lifetime),
     * with the prefix sum that makes host VA -> dense page index one add. */
    g_blocks = blocks;
    g_n_blocks = n_blocks;
    g_blk_pgbase = g_renew(uint64_t, g_blk_pgbase, n_blocks ? n_blocks : 1);
    for (size_t b = 0, acc = 0; b < n_blocks; b++) {
        g_blk_pgbase[b] = acc;
        acc += DIV_ROUND_UP(blocks[b].len, qemu_real_host_page_size());
    }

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
            /* Re-init over the presetup registration: same arena, but sized to
             * the block registry and with the hdr refreshed (the sf-shm ignore
             * range is only known once the region exists, i.e. after presetup).
             * The 4K gate has been on since machine_init_done either way. */
            sf_track_arena_init(cap);
            sf_dtrace_open();   /* needs g_acap; one file per process, re-arm reuses it */
            /* Baseline discard: one doorbell to drop anything appended between
             * arena registration and now (n_cand=0), then the one REPROTECT_ALL
             * of the session (sf_wpcold_arm) to arm the hooks and set t=0. */
            if (sf_kvm_harvest_list() < 0) {
                error_report("sf: wp-cold baseline doorbell failed");
                abort();
            }
            g_ahdr->n_cand = 0;
            sf_wpcold_arm();
        } else {
            /* track.dbit1_log (diagnostic, plan 2026-07-16-01): enable memslot
             * bitmap dirty logging under dbit=1 even though the full scan never
             * consumes it. Single-variable isolate: dbit1 vs dbit1+log pairs
             * "dirty logging active" against the same per-round D-clear+flush.
             * Correct (full scan still sees every D bit; bitmap just accrues). */
            if (!g_armed && sf_config()->dbit1_log) {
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
    g_clear_pointer(&g_dma_pages, g_hash_table_unref);
    if (g_armed) {
        SfTrackMode mode = sf_track_mode();
        if (mode == SF_WP_COLD) {
            sf_kvm_arena_teardown();   /* unpin + kernel-side disarm (bmap NULL) */
            /* Teardown also clears sf_arena_kaddr, i.e. it switches the 4K-leaf
             * gate off. Put it straight back: between a tree teardown and the
             * next arm the guest may run. Keeping the gate asserted avoids
             * rebuilding huge leaves that the next arm would split. */
            sf_track_arena_register();
            g_free(g_wp_plan);
            g_wp_plan = NULL;
            g_wp_plan_cap = 0;
            g_wp_active = NULL;
        } else if (!sf_track_dbit(mode)) {
            sf_kvm_dirty_ring_set_owned(false);
        }
        g_armed = false;
    }
}

/* snap.fault_inject_tripwire_at_drain=N (teeth only): at the Nth drain, emulate a QEMU-side
 * (userspace) write to snapshot RAM through the memory API — the path device
 * models / DMA would take (F13). It must land in invalidate_and_set_dirty and
 * trip the armed tripwire (default: abort). A silent pass = the userspace-write
 * guard is not actually armed over the e2e flow. gpa 1MiB = kernel image RAM,
 * snapshot-semantic, never NO_RESTORE-excluded. */
static void sf_tripwire_inject_at_drain_maybe(void)
{
    static size_t drains;
    int64_t at_drain = sf_config()->fault_inject_tripwire_at_drain;

    if (at_drain <= 0) {   /* drains count from 1, so 0 is the off value */
        return;
    }
    if ((int64_t)++drains == at_drain) {
        uint64_t junk = 0xabababababababab;
        fprintf(stderr, "sf-teeth: fault_inject_tripwire_at_drain fired at drain %zu "
                "— host-writing gpa 0x100000\n", drains);
        (void)address_space_write(&address_space_memory, 0x100000,
                                  MEMTXATTRS_UNSPECIFIED, &junk, sizeof(junk));
    }
}

void sf_track_drain(SfDrainEvent ev, uint32_t src_id, uint32_t dst_id)
{
    size_t n;
    SfTrackMode mode = sf_track_mode();

    sf_tripwire_inject_at_drain_maybe();
    if (mode == SF_WP_COLD) {   /* Stage A: store-less arena doorbell */
        sf_track_drain_hybrid(ev, src_id, dst_id);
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
    if (g_dma_pages) {
        GHashTableIter it;
        gpointer page;

        g_hash_table_iter_init(&it, g_dma_pages);
        while (g_hash_table_iter_next(&it, &page, NULL)) {
            if (page != g_inject_drop) {
                sf_flat_note_batch(g_store, &page, 1);
            }
        }
        g_hash_table_remove_all(g_dma_pages);
    }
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
    if (g_dma_pages) {
        g_hash_table_remove_all(g_dma_pages);
    }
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

void sf_track_set_active(void *node)
{
    if (g_dma_pages) {
        g_hash_table_remove_all(g_dma_pages);
    }
    if (sf_track_mode() == SF_WP_COLD) {
        /* Switching the active node is an ordinary round boundary (plan
         * 2026-08-29-03 T2): the candidate set and the writable leaves stay,
         * only the D bits were consumed by the harvest. No reprotect is needed
         * because "dirty relative to the NEW baseline" is empty by construction
         * at every switch point — a save has just harvested and copied live RAM
         * into the node, so RAM == node; a cross restore ends with RAM == dst,
         * and its memcpy runs on the host, which does not go through NPT and so
         * sets no D bit. */
        g_wp_active = node;
        return;
    }
    if (g_store) {
        sf_flat_set_active(g_store, node);
    }
}

void sf_track_invalidate(void *target)
{
    if (sf_track_mode() == SF_WP_COLD) {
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
 * sf-restore-perf). track.apply_threads=1|2 overrides. Two-pass (resolve-all in
 * plan, then memcpy-all).
 */
#ifdef __x86_64__
/* Non-temporal (streaming) stores for the destination pages, skipping the
 * write-allocate RFO read of every destination line. Default ON — production
 * is high-C where it nets rounds/s 1.30–1.50× (grid3); track.apply_nt=0 opts out
 * for low-C diagnostic runs, where the guest-first-read tax makes it a small
 * net loss (plan 2026-07-14-02 / tag sf-restore-perf). */
static bool sf_apply_nt(void)
{
    return sf_config()->apply_nt;
}

void sf_copy_nt(void *dst, const uint8_t *src, size_t bytes)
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

/* track.apply_prefetch: bring the head of the NEXT page in while the current one
 * is being copied. Page order is essentially random, so the hardware prefetcher
 * cannot see it coming and every page starts on a full miss; two lines one page
 * ahead is enough to cover that latency (config.c carries the microbench). The
 * destination is left alone under NT stores: they bypass the cache, so pulling
 * the destination line in is pure cost. */
static void sf_prefetch_page(const SfPlanPage *pages, size_t j, size_t end,
                             uint32_t lines, bool nt)
{
#ifdef __x86_64__
    if (j >= end || !pages[j].src) {
        return;
    }
    for (uint32_t l = 0; l < lines; l++) {
        _mm_prefetch((const char *)(pages[j].src + l * 64), _MM_HINT_T0);
        if (!nt && pages[j].dst) {
            __builtin_prefetch((uint8_t *)pages[j].dst + l * 64, 1);
        }
    }
#else
    (void)pages; (void)j; (void)end; (void)lines; (void)nt;
#endif
}

/* track.apply_merge: sf_track_apply hands this function an address-sorted
 * scratch copy of the plan; coalesce dst+src-contiguous neighbours into one
 * larger copy each (experiment knob, plan 07-14-02 follow-up; default off). */
static bool sf_apply_merge(void)
{
    return sf_config()->apply_merge;
}

static void sf_copy_slice(const SfPlanPage *pages, size_t start, size_t end)
{
    size_t psize = qemu_real_host_page_size();
    uint32_t pf = sf_config()->apply_prefetch;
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
            if (pf) {
                sf_prefetch_page(pages, j, end, pf, nt);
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
                if (pf) {
                    sf_prefetch_page(pages, i + 1, end, pf, true);
                }
                sf_copy_nt(pages[i].dst, pages[i].src, psize);
            }
        }
#endif
    } else {
        for (size_t i = start; i < end; i++) {
            if (pages[i].dst && pages[i].src) {
                if (pf) {
                    sf_prefetch_page(pages, i + 1, end, pf, false);
                }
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
 * apply cpu; tag sf-restore-perf). track.apply_threads=1|2 overrides. */
static int sf_apply_nthreads(void)
{
    cpu_set_t set;

    if (sf_config()->apply_threads) {          /* "auto"=0, "1"=1, "2"=2 */
        return (int)sf_config()->apply_threads;
    }
    return (sched_getaffinity(0, sizeof(set), &set) == 0 &&
            CPU_COUNT(&set) >= 2) ? 2 : 1;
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

/* track.apply_sibling: pin the bg apply thread to the SMT sibling of the CPU the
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
    if (sf_config()->apply_sibling) {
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
        /* Address-sort a scratch copy (the store's plan order is insertion
         * order — don't touch it). Sort cost lands inside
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
        if (sf_config()->apply_merge_trace) {   /* achieved merge rate (diagnostic) */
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
    /* track.apply_threads=1: no background thread; always single-thread memcpy. */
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
