/*
 * sf/track/flat_store — first restore-store backend (plan 2026-07-08-03 §4 +
 * 2026-07-09-01 C1 + 2026-07-10-02 warmup-reset). A persistent {dst,src} plan
 * + page-index membership bitmap for O(1) dedup. src filled lazily on plan()
 * and cached across rounds.
 * Modes (see arch/dirty-tracking.md): WP_ALL = after_restore reset_ring+clear every
 * round; WP_ALL_EVERY_N = keep writable (SF_BLIND=1); +SF_RESET_EVERY_N=N = reprotect+
 * clear every N in-place restores (n=1 ≡ WP_ALL; n=0/unset = pure blind);
 * +SF_WARMUP_RESET=K = one-shot full-reset after K in-place rounds
 * (shed cold-start first-window tax capitalised into blind union; orthogonal
 * to reset_every_n: warmup once, then periodic). Clean-room: no Nyx.
 */
#include "qemu/osdep.h"
#include "qemu/bitmap.h"
#include "system/kvm.h"
#include "sf/track/tracker.h"

typedef struct {
    SfRestoreStore    base;          /* must be first (cast target) */
    const SfBlockReg *blocks;        /* borrowed; page-index space */
    size_t            n_blocks;
    long             *blk_pgbase;    /* prefix page count per block */
    SfResolveFn       resolve;
    void             *user;
    SfTrackMode       mode;
    /* WP_ALL_EVERY_N only: 0 = pure blind (never reset in-place); N = reset_ring+clear
     * every N in-place restores (n=1 ≡ WP_ALL). Read once from SF_RESET_EVERY_N. */
    size_t            reset_every_n;
    size_t            inplace_since_reset; /* in-place after_restore count since clear */
    /* BLIND only: one-shot reset_ring+clear after K in-place rounds
     * (SF_WARMUP_RESET). 0/unset = off. Pending warmup suppresses reset_every_n
     * so both levers compose as "once @K, then every N". */
    size_t            warmup_reset_k;
    bool              warmup_reset_done;

    unsigned long    *member;        /* page-idx bitmap: in this generation's set */
    SfPlanPage       *plan;          /* insertion-ordered {dst,src} */
    size_t            n, cap, resolved_upto;
    size_t            pos;           /* n as of the last restore = unsure/net-increment split */
    void             *plan_target;   /* target the src[0..resolved_upto) resolve to */
    void             *active;        /* set_active hint (fast path == plan_target) */
    SfRestorePlan     out;           /* returned by pointer */

    /* SF_WP_COLD (variant B, plan 2026-07-14-03): the candidate set (member/
     * plan + src cache) persists like WP_ALL_EVERY_N, but each round the tracker's
     * doorbell hands us the precise dirty subset. plan() then returns a sub-plan
     * of just those, not the whole union — so we copy `this round`, not `union`,
     * without paying reprotect/refault (D-bit gives the subset exit-free). */
    size_t           *round_idx;     /* per-round dirty candidate indices */
    size_t            n_round, cap_round;
    SfPlanPage       *sub;           /* sub-plan returned when !whole_round */
    size_t            cap_sub;
    bool              whole_round;    /* copy the whole candidate set (skip/spill/overflow) */

    /* Hybrid aging/eviction (plan 2026-07-14-03 design, implemented 2026-07-16):
     * per-candidate round of last D-bit hit; candidates stale for more than
     * evict_after rounds get the arena evict bit (kernel write-protects the
     * clean ones) and are dropped + compacted in mark_round. Rate-limited to
     * evict_per_round marks per round (WP refault storm guard). Without this
     * the candidate set only grows (union since baseline) and every doorbell
     * probes it in full. SF_EVICT_AFTER=0 disables. */
    uint64_t         *last_dirty;    /* [cap] round of last dirty hit */
    uint64_t          round_no;
    size_t            evict_after;   /* SF_EVICT_AFTER (rounds); 0 = off */
    size_t            evict_per_round; /* SF_EVICT_PER_ROUND cap on marks */
    uint32_t         *mark;          /* indices marked for evict this round */
    size_t            n_mark, cap_mark;
    uint32_t         *remap;         /* scratch old->new index map (compaction) */
    size_t            cap_remap;

    /* A3/A4 debug trace (SF_DIRTY_TRACE): per steady/in-place round member plus
     * running intersection/union. FULL only (blind's member accumulates, no
     * per-round isolation). Untouched + unallocated unless enabled -> hot path
     * zero intrusion. */
    bool              dbg_on;
    size_t            dbg_rounds;
    unsigned long    *dbg_common, *dbg_union, *dbg_prev;
} FlatStore;

/* host → dense page-index. ponytail: linear over the few RAMBlocks; if this
 * ever shows up hot, emit page-idx straight from the ring's (slot,offset). */
static bool flat_host_idx(FlatStore *f, void *host, long *idxp)
{
    size_t psize = qemu_real_host_page_size();

    for (size_t b = 0; b < f->n_blocks; b++) {
        const SfBlockReg *r = &f->blocks[b];
        if (host >= r->host && (uint8_t *)host < (uint8_t *)r->host + r->len) {
            *idxp = f->blk_pgbase[b] +
                    ((uint8_t *)host - (uint8_t *)r->host) / psize;
            return true;
        }
    }
    return false;
}

static void flat_note_batch(SfRestoreStore *s, void *const *host, size_t n)
{
    FlatStore *f = (FlatStore *)s;

    for (size_t i = 0; i < n; i++) {
        long idx;
        if (!flat_host_idx(f, host[i], &idx) ||
            test_and_set_bit(idx, f->member)) {
            continue;   /* outside any block, or already in the set (dedup) */
        }
        if (f->n == f->cap) {
            f->cap = f->cap ? f->cap * 2 : 4096;
            f->plan = g_renew(SfPlanPage, f->plan, f->cap);
            f->last_dirty = g_renew(uint64_t, f->last_dirty, f->cap);
        }
        f->plan[f->n].dst = host[i];
        f->plan[f->n].src = NULL;   /* resolved lazily in plan() */
        f->last_dirty[f->n] = f->round_no;   /* noted = definitely dirty now */
        f->n++;
    }
}

static const SfRestorePlan *flat_plan(SfRestoreStore *s, void *target)
{
    FlatStore *f = (FlatStore *)s;

    if (target != f->plan_target) {   /* target changed → re-resolve all */
        f->plan_target = target;
        f->resolved_upto = 0;
    }
    /* Resolve every candidate once (persistent src cache across rounds); only
     * newly-appended candidates hit the resolve fn. */
    for (size_t i = f->resolved_upto; i < f->n; i++) {
        f->plan[i].src = f->resolve(target, f->plan[i].dst, f->user);
    }
    f->resolved_upto = f->n;

    if (f->mode == SF_WP_COLD && !f->whole_round) {
        /* Sub-plan: just this round's dirty candidates (src already cached). */
        if (f->cap_sub < f->n_round) {
            f->cap_sub = f->n_round ? f->n_round : 1;
            f->sub = g_renew(SfPlanPage, f->sub, f->cap_sub);
        }
        for (size_t k = 0; k < f->n_round; k++) {
            f->sub[k] = f->plan[f->round_idx[k]];
        }
        f->out.pages = f->sub;
        f->out.n = f->n_round;
        f->out.unsure_n = 0;   /* every entry is a definite this-round write (D-bit) */
        return &f->out;
    }
    f->out.pages = f->plan;
    f->out.n = f->n;
    /* whole set: WP_COLD whole_round = blind superset (pages may be write-same →
     * unsure, memcmp-confirmed on save); others keep the pos-split. */
    f->out.unsure_n = (f->mode == SF_WP_COLD) ? f->n : f->pos;
    return &f->out;
}

/* Hybrid seam (plan 2026-07-14-03): the tracker owns the arena + doorbell and
 * feeds results back here. get_candidates exposes the current candidate {dst,src}
 * array (the tracker mirrors dst into the arena); mark_round installs this
 * round's dirty subset (indices into that array), or requests a whole-set copy. */
void sf_flat_get_candidates(SfRestoreStore *s, SfPlanPage **pages, size_t *n)
{
    FlatStore *f = (FlatStore *)s;
    *pages = f->plan;
    *n = f->n;
}

/* Candidates whose last D-hit is more than evict_after rounds old, up to
 * evict_per_round of them. The tracker sets their arena evict bit (kernel
 * write-protects the still-clean ones); mark_round drops whichever stayed
 * clean this round. Returns the internal index list via *idx. */
size_t sf_flat_stale(SfRestoreStore *s, const uint32_t **idx)
{
    FlatStore *f = (FlatStore *)s;

    f->n_mark = 0;
    if (f->mode != SF_WP_COLD || !f->evict_after) {
        return 0;
    }
    for (size_t i = 0; i < f->n && f->n_mark < f->evict_per_round; i++) {
        if (f->round_no - f->last_dirty[i] > f->evict_after) {
            if (f->n_mark == f->cap_mark) {
                f->cap_mark = f->cap_mark ? f->cap_mark * 2 : 1024;
                f->mark = g_renew(uint32_t, f->mark, f->cap_mark);
            }
            f->mark[f->n_mark++] = (uint32_t)i;
        }
    }
    *idx = f->mark;
    return f->n_mark;
}

/* Drop the marked candidates that stayed clean this round (the kernel just
 * write-protected them, so a future write re-faults into the bitmap alarm and
 * re-enters — nothing is lost; their content == baseline since their last
 * dirty round already restored them). Compacts plan/member/last_dirty and
 * remaps this round's dirty indices to the compacted array. */
static void flat_evict_compact(FlatStore *f, const uint32_t *dirty_idx,
                               size_t n_dirty)
{
    size_t w = 0, dropped = 0, resolved_new = 0;

    if (f->cap_remap < f->n) {
        f->cap_remap = f->n;
        f->remap = g_renew(uint32_t, f->remap, f->cap_remap);
    }
    for (size_t i = 0; i < f->n; i++) {
        f->remap[i] = 0;
    }
    for (size_t m = 0; m < f->n_mark; m++) {
        uint32_t i = f->mark[m];
        if (f->last_dirty[i] != f->round_no) {   /* still clean → evicted */
            f->remap[i] = UINT32_MAX;
        }
    }
    for (size_t i = 0; i < f->n; i++) {
        if (f->remap[i] == UINT32_MAX) {
            long idx;
            if (flat_host_idx(f, f->plan[i].dst, &idx)) {
                clear_bit(idx, f->member);
            }
            dropped++;
            continue;
        }
        f->remap[i] = (uint32_t)w;
        if (i < f->resolved_upto) {
            resolved_new++;   /* kept entries keep order → resolved prefix */
        }
        f->plan[w] = f->plan[i];
        f->last_dirty[w] = f->last_dirty[i];
        w++;
    }
    f->n = w;
    f->resolved_upto = resolved_new;
    if (f->pos > w) {
        f->pos = w;
    }
    for (size_t i = 0; i < n_dirty; i++) {   /* dirty entries are never dropped */
        f->round_idx[f->n_round++] = f->remap[dirty_idx[i]];
    }
    (void)dropped;
}

void sf_flat_mark_round(SfRestoreStore *s, const uint32_t *dirty_idx,
                        size_t n_dirty, bool whole)
{
    FlatStore *f = (FlatStore *)s;

    f->round_no++;
    f->whole_round = whole;
    f->n_round = 0;
    if (whole) {
        f->n_mark = 0;   /* doorbell failed/degraded: keep every candidate */
        return;
    }
    if (f->cap_round < n_dirty) {
        f->cap_round = n_dirty ? n_dirty : 1;
        f->round_idx = g_renew(size_t, f->round_idx, f->cap_round);
    }
    for (size_t i = 0; i < n_dirty; i++) {
        f->last_dirty[dirty_idx[i]] = f->round_no;
    }
    if (f->n_mark) {
        flat_evict_compact(f, dirty_idx, n_dirty);   /* fills round_idx remapped */
        f->n_mark = 0;
        return;
    }
    for (size_t i = 0; i < n_dirty; i++) {
        f->round_idx[f->n_round++] = dirty_idx[i];
    }
}

/* A3/A4: fold this steady in-place round's member into the running common
 * (AND) / union (OR) and print, before FULL clears it. setup/build_diff/cross
 * re-baselines have target != active and are skipped at the caller, so union is
 * a steady-tail working-set view. */
static void flat_dbg_note(FlatStore *f)
{
    size_t nbits = f->blk_pgbase[f->n_blocks];
    size_t nwords = BITS_TO_LONGS(nbits);
    size_t pc_this = 0, pc_common = 0, pc_union = 0;
    size_t pc_overlap_prev = 0, pc_overlap_union = 0;

    if (f->dbg_rounds == 0) {
        memcpy(f->dbg_common, f->member, nwords * sizeof(long));
        memcpy(f->dbg_union, f->member, nwords * sizeof(long));
    } else {
        for (size_t i = 0; i < nwords; i++) {
            pc_overlap_prev += __builtin_popcountl(f->member[i] & f->dbg_prev[i]);
            pc_overlap_union += __builtin_popcountl(f->member[i] & f->dbg_union[i]);
            f->dbg_common[i] &= f->member[i];
            f->dbg_union[i] |= f->member[i];
        }
    }
    f->dbg_rounds++;
    for (size_t i = 0; i < nwords; i++) {
        pc_this += __builtin_popcountl(f->member[i]);
        pc_common += __builtin_popcountl(f->dbg_common[i]);
        pc_union += __builtin_popcountl(f->dbg_union[i]);
    }
    double union_ratio = pc_this ? (double)pc_union / (double)pc_this : 0.0;

    /* spatial clustering of this round's dirty set: run-length over consecutive
     * page indexes = ceiling for a merged/large-copy apply (the plan array is
     * drain-order, so merging would need an address-sorted view first). */
    size_t runs = 0, run_max = 0, pages_ge8 = 0, singles = 0;
    for (size_t b = find_next_bit(f->member, nbits, 0); b < nbits; ) {
        size_t e = find_next_zero_bit(f->member, nbits, b);
        size_t len = e - b;
        runs++;
        run_max = MAX(run_max, len);
        if (len >= 8) {
            pages_ge8 += len;
        }
        if (len == 1) {
            singles++;
        }
        b = find_next_bit(f->member, nbits, e);
    }

    fprintf(stderr,
            "sf-dirty-trace: round=%zu this=%zu common=%zu union=%zu "
            "overlap_prev=%zu overlap_union=%zu union_per_round=%.3f "
            "runs=%zu run_max=%zu run_mean=%.1f pages_in_runs_ge8=%zu singles=%zu\n",
            f->dbg_rounds, pc_this, pc_common, pc_union,
            pc_overlap_prev, pc_overlap_union, union_ratio,
            runs, run_max, runs ? (double)pc_this / runs : 0.0,
            pages_ge8, singles);
    memcpy(f->dbg_prev, f->member, nwords * sizeof(long));
}

static void flat_clear_generation(FlatStore *f)
{
    bitmap_zero(f->member, f->blk_pgbase[f->n_blocks]);   /* [n_blocks] = total pages */
    f->n = 0;
    f->resolved_upto = 0;
    f->pos = 0;               /* fresh generation: nothing carried, all net increment */
    f->inplace_since_reset = 0;
}

static size_t flat_after_restore(SfRestoreStore *s, void *target)
{
    FlatStore *f = (FlatStore *)s;
    size_t n_reprotect;

    if (target != f->active) {
        /* Cross restore: the active baseline is about to switch; set_active()
         * re-baselines (reprotect + clear). Nothing to do here — one reset only. */
        return 0;
    }
    /* In-place restore of the active baseline (steady loop). */
    if (f->dbg_on) {
        flat_dbg_note(f);      /* A3: fold this round's member before FULL/periodic clear */
    }
    /* D-bit modes (WP_COLD/NPT_SCAN): the drain-time harvest already cleared every
     * D-bit, and pages stay writable — no reprotect. The reset_every_n / warmup
     * levers are WP_ALL_EVERY_N (ring-mode) concepts and do not apply here. */
    if (sf_track_dbit(f->mode)) {
        if (f->mode == SF_WP_COLD) {
            /* Variant B: keep the persistent candidate set + src cache; the next
             * drain rebuilds the per-round dirty sub-plan. Nothing to clear. */
            return 0;
        }
        flat_clear_generation(f);   /* NPT_SCAN full-scan: WP_ALL-like per-round reset */
        return 0;
    }
    if (f->mode == SF_WP_ALL_EVERY_N) {
        f->inplace_since_reset++;
        /* Warmup-reset @K (plan 2026-07-10-02): one-shot full-reset after K
         * in-place rounds. Rebuilds blind baseline so cold-start first-window
         * tax is not permanently capitalised into member. While pending, skip
         * reset_every_n (compose = once @K then every N). */
        if (f->warmup_reset_k > 0 && !f->warmup_reset_done) {
            if (f->inplace_since_reset >= f->warmup_reset_k) {
                n_reprotect = sf_kvm_reset_ring();
                flat_clear_generation(f);
                f->warmup_reset_done = true;
                return n_reprotect;
            }
            f->pos = f->n;
            return 0;
        }
        /* C1 reset_every_n: every N in-place rounds reprotect + clear (n=1 ≡ FULL).
         * n=0 (default) = pure blind — keep writable, plan accumulates. */
        if (f->reset_every_n > 0 &&
            f->inplace_since_reset >= f->reset_every_n) {
            n_reprotect = sf_kvm_reset_ring();
            flat_clear_generation(f);
            return n_reprotect;
        }
        /* Keep writable + keep plan. Whole set is now carried → unsure next
         * time; notes after this are the next generation's net increment. */
        f->pos = f->n;
        return 0;
    }
    n_reprotect = sf_kvm_reset_ring();  /* WP_ALL: reprotect this round's dirty */
    flat_clear_generation(f);           /* next round ∝ this round's dirty */
    return n_reprotect;
}

static void flat_after_drain(SfRestoreStore *s)
{
    FlatStore *f = (FlatStore *)s;
    if (sf_track_dbit(f->mode)) {
        return;   /* D-bit harvest has no ring-full path */
    }
    /* Forced (ring-full): reclaim slots; keep membership (pages still in the set,
     * they will re-fault and re-note after reprotect — correctness-safe). */
    (void)sf_kvm_reset_ring();
}

static void flat_set_active(SfRestoreStore *s, void *node)
{
    FlatStore *f = (FlatStore *)s;

    if (node == f->active) {
        return;   /* same baseline, nothing to re-base */
    }
    /* Baseline switch (snapshot created, or cross restore): the tracked dirty set is
     * relative to the OLD baseline. Re-base to @node — on stock KVM that means
     * reprotect everything harvested (reset_ring) + drop the vec. FULL already
     * reprotects each in-place after_restore, so this matters most for BLIND, whose
     * only re-baseline point is the switch: without it the old baseline's dirt (and
     * one-time setup pages) leak into @node's generation and its saved diff. */
    /* D-bit mode keeps pages writable (no ring to reprotect); the next drain's
     * harvest naturally re-bases (any dirt relative to the old baseline is at
     * worst over-reported, which the save memcmp / restore rollback absorbs). */
    if (!sf_track_dbit(f->mode)) {
        (void)sf_kvm_reset_ring();
    }
    flat_clear_generation(f);
    if (f->mode == SF_WP_COLD) {
        /* Baseline switch: the candidate set is cleared, but those pages are
         * still writable (kept so from the old baseline). Re-write-protect every
         * page so the new baseline's first writes fault into the bitmap alarm —
         * else they'd take exit-free writes the empty candidate set can't see
         * (silent stale). Steady in-place restore hits the node==active fast path
         * above, so this runs only on real switches, not every round. */
        (void)sf_kvm_reprotect_all();
        f->n_round = 0;
        f->whole_round = true;
    }
    f->active = node;
}

static void flat_invalidate(SfRestoreStore *s, void *target)
{
    FlatStore *f = (FlatStore *)s;
    if (f->plan_target == target) {
        f->plan_target = NULL;
        f->resolved_upto = 0;   /* force re-resolve next plan() */
    }
}

static void flat_free(SfRestoreStore *s)
{
    FlatStore *f = (FlatStore *)s;
    g_free(f->member);
    g_free(f->plan);
    g_free(f->blk_pgbase);
    g_free(f->round_idx);
    g_free(f->sub);
    g_free(f->last_dirty);
    g_free(f->mark);
    g_free(f->remap);
    g_free(f->dbg_common);
    g_free(f->dbg_union);
    g_free(f->dbg_prev);
    g_free(f);
}

static const SfRestoreStoreOps flat_ops = {
    .note_batch    = flat_note_batch,
    .plan          = flat_plan,
    .after_restore = flat_after_restore,
    .after_drain   = flat_after_drain,
    .set_active    = flat_set_active,
    .invalidate    = flat_invalidate,
    .free          = flat_free,
    .wants_background = false,   /* blind: background reap = reprotect on stock */
};

SfRestoreStore *sf_flat_store_new(const SfBlockReg *blocks, size_t n_blocks,
                                  SfResolveFn resolve, void *user,
                                  SfTrackMode mode)
{
    size_t psize = qemu_real_host_page_size();
    FlatStore *f = g_new0(FlatStore, 1);
    long base = 0;

    f->base.ops = &flat_ops;
    f->blocks = blocks;
    f->n_blocks = n_blocks;
    f->resolve = resolve;
    f->user = user;
    f->mode = mode;
    f->whole_round = true;              /* until the first drain populates a round */
    if (mode == SF_WP_COLD) {
        /* Aging defaults: evict a candidate clean for >64 rounds, ≤1024 marks
         * per round (refault storm guard). Tunables pending a perf grid;
         * SF_EVICT_AFTER=0 turns eviction off. */
        const char *ea = getenv("SF_EVICT_AFTER");
        const char *ep = getenv("SF_EVICT_PER_ROUND");
        f->evict_after = (ea && *ea) ? strtoul(ea, NULL, 10) : 64;
        f->evict_per_round = (ep && *ep) ? strtoul(ep, NULL, 10) : 1024;
        if (!f->evict_per_round) {
            f->evict_per_round = 1024;
        }
    }
    /* SF_RESET_EVERY_N / SF_WARMUP_RESET only meaningful under WP_ALL_EVERY_N
     * (WP_ALL already resets every 1). 0 / unset = off. */
    if (mode == SF_WP_ALL_EVERY_N) {
        const char *ren = getenv("SF_RESET_EVERY_N");
        if (ren && *ren) {
            char *end = NULL;
            unsigned long v = strtoul(ren, &end, 10);
            if (end != ren && *end == '\0') {
                f->reset_every_n = (size_t)v;
            }
        }
        const char *wrk = getenv("SF_WARMUP_RESET");
        if (wrk && *wrk) {
            char *end = NULL;
            unsigned long v = strtoul(wrk, &end, 10);
            if (end != wrk && *end == '\0') {
                f->warmup_reset_k = (size_t)v;
            }
        }
    }

    /* blk_pgbase has n_blocks+1 entries: [b] = first idx of block b, [n_blocks]
     * = total page count (used to size the bitmap + clear it). */
    f->blk_pgbase = g_new(long, n_blocks + 1);
    for (size_t b = 0; b < n_blocks; b++) {
        f->blk_pgbase[b] = base;
        base += DIV_ROUND_UP(blocks[b].len, psize);
    }
    f->blk_pgbase[n_blocks] = base;
    f->member = bitmap_new(base ? base : 1);

    f->dbg_on = getenv("SF_DIRTY_TRACE") != NULL;   /* A3: opt-in, FULL diagnostic */
    if (f->dbg_on) {
        f->dbg_common = bitmap_new(base ? base : 1);
        f->dbg_union = bitmap_new(base ? base : 1);
        f->dbg_prev = bitmap_new(base ? base : 1);
    }
    return &f->base;
}
