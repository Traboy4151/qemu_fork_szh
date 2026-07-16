/*
 * sf/track — restore-set tracker (plan 2026-07-08-03).
 * Three layers: KVM primitives (accel/kvm) / thin tracker glue (tracker.c, R4) /
 * pluggable store strategy (this header's SfRestoreStoreOps; first impl flat_store.c).
 * The store is the ONLY extension point: a new strategy = a new SfRestoreStoreOps.
 * Clean-room: no Nyx code.
 */
#ifndef SF_TRACK_TRACKER_H
#define SF_TRACK_TRACKER_H

#include "qemu/osdep.h"

/* Guest RAM region registry: defines the dense page-index space + idx↔host.
 * Reuses the snap layer's block enumeration ({host,len} per RAMBlock). */
typedef struct {
    void    *host;   /* live RAMBlock host base */
    uint64_t len;    /* used_length */
} SfBlockReg;

/*
 * Resolve a live guest page's pristine restore source for target @target.
 * @host = live page; returns a pointer to its snapshot copy (owner ≤ target), or
 * NULL if it has none. Injected so the tracker/store stay independent of the
 * snapshot tree (prod wires sf_resolve; RAM-only tests wire a shadow lookup).
 * Stable for a fixed @target while its node chain lives (append-only tree).
 */
typedef uint8_t *(*SfResolveFn)(void *target, void *host, void *user);

/* Restore plan: one entry per page to roll back. src==NULL ⇒ skip (excluded /
 * outside any shadow). Two-pass (resolve all → memcpy all) is the fast path. */
typedef struct {
    void    *dst;    /* live guest page */
    uint8_t *src;    /* pristine source (from resolve), or NULL */
} SfPlanPage;

typedef struct {
    const SfPlanPage *pages;
    size_t            n;
    /* pages[0,unsure_n) = carried across a prior restore ("unsure": may already
     * equal the snapshot); pages[unsure_n,n) = this generation's net increment,
     * straight from the ring (guaranteed written). build_diff memcmp-confirms only
     * the unsure prefix (plan 2026-07-08-03/09-01 §4 D). 0 ⇒ all net increment. */
    size_t            unsure_n;
} SfRestorePlan;

/*
 * Pluggable strategy (plan §3.3). note_batch is the single funnel (ring drain /
 * ring-full / background all route here). Each hook's when+what is in its name;
 * the store itself calls sf_kvm_reset_ring / sf_kvm_protect at boundaries (the
 * tracker never touches protection).
 */
typedef struct SfRestoreStore SfRestoreStore;

typedef struct {
    /* A batch of freshly-dirtied live pages entered the restore set. */
    void (*note_batch)(SfRestoreStore *, void *const *host, size_t n);
    /* The {dst,src}[] to roll back for @target (src resolved, cached as it sees fit). */
    const SfRestorePlan *(*plan)(SfRestoreStore *, void *target);
    /* After a restore's memcpy: reset/protect + generation bookkeeping per policy.
     * Returns #pages reprotected this call (0 for pure-blind / cross-defer). */
    size_t (*after_restore)(SfRestoreStore *, void *target);
    /* After a forced/background drain (ring-full): reclaim ring slots. */
    void (*after_drain)(SfRestoreStore *);
    /* Hint: the expected restore target (target==active ⇒ fast path). */
    void (*set_active)(SfRestoreStore *, void *node);
    /* @target's node chain is being torn down: drop any cached src for it. */
    void (*invalidate)(SfRestoreStore *, void *target);
    void (*free)(SfRestoreStore *);
    bool wants_background;   /* register the QEMU background reaper hook? */
} SfRestoreStoreOps;

/* Impls embed this as their first member so (SfRestoreStore*) ↔ impl casts work. */
struct SfRestoreStore { const SfRestoreStoreOps *ops; };

/*
 * Flat store (first backend, plan §4): a persistent {dst,src} plan partitioned
 * by insertion + a page-index membership bitmap for O(1) dedup. src is filled
 * lazily and cached across rounds (only touched pages); this one structure
 * subsumes the old GHashTable src memo + dirty bitmap + HOT set.
 *  - BLIND (ALL_HOT): after_restore keeps pages writable (no reset); plan grows
 *    to the active layer's footprint, drain goes ~empty in steady state.
 *    SF_RESET_EVERY_N=N (BLIND only): every N in-place restores, reset_ring+clear
 *    (n=1 ≡ FULL; n=0/unset = pure blind). Bounds long-run W drift (random spikes).
 *    SF_WARMUP_RESET=K (BLIND only): one-shot reset_ring+clear after K in-place
 *    rounds (shed cold-start first-window tax); then policy continues. Orthogonal
 *    to reset_every_n (warmup once @K, then every N). Aggregate steady from K+1.
 *  - FULL: after_restore resets + clears; next round ∝ this round's dirty.
 */
/*
 * Dirty-tracking mode = fault scope × discovery (see tools/sf/arch/dirty-tracking.md).
 * One axis of "how much write-protection"; exit tax decreases top→bottom:
 *   SF_WP_ALL          reprotect all pages every round, fault-discover     (stock KVM)
 *   SF_WP_ALL_EVERY_N  reprotect all pages every N rounds, (re-)fault      (stock KVM)
 *                      N via SF_RESET_EVERY_N (n=1 ≡ WP_ALL, 0/unset = never = pure blind);
 *                      SF_WARMUP_RESET=K = one-shot full reprotect after K rounds.
 *   SF_NPT_SCAN        no reprotect, full NPT D-bit scan, precise          (patched KVM)
 *   SF_WP_COLD         reprotect only cold pages (eviction), NPT arena scan (patched KVM)
 * Resolved once from SF_DIRTY_DBIT (2→WP_COLD, 1→NPT_SCAN) + SF_BLIND (→WP_ALL_EVERY_N).
 */
typedef enum {
    SF_WP_ALL,
    SF_WP_ALL_EVERY_N,
    SF_NPT_SCAN,
    SF_WP_COLD,
} SfTrackMode;

SfTrackMode sf_track_mode(void);   /* env-resolved, cached */

/* D-bit backends (WP_COLD/NPT_SCAN): pages stay writable, dirty harvested via the
 * NPT D-bit ioctls — no dirty ring, no per-round reprotect. */
static inline bool sf_track_dbit(SfTrackMode m)
{
    return m == SF_WP_COLD || m == SF_NPT_SCAN;
}

SfRestoreStore *sf_flat_store_new(const SfBlockReg *blocks, size_t n_blocks,
                                  SfResolveFn resolve, void *user,
                                  SfTrackMode mode);

/* Hybrid (SF_DIRTY_DBIT=2) tracker↔flat_store seam (plan 2026-07-14-03): the
 * tracker owns the arena + drives the doorbell; flat_store keeps the persistent
 * candidate set (member/plan + src cache) and this round's dirty sub-plan.
 *  - get_candidates: current candidate {dst,src} array (tracker mirrors dst into
 *    the arena ent[]);
 *  - mark_round: install this round's dirty subset (indices into that array), or
 *    request a whole-set copy (skip round / zap-spill / arena overflow). */
void sf_flat_get_candidates(SfRestoreStore *s, SfPlanPage **pages, size_t *n);
void sf_flat_mark_round(SfRestoreStore *s, const uint32_t *dirty_idx,
                        size_t n_dirty, bool whole);
/* Aging (implemented 2026-07-16): stale-candidate indices to mark with the
 * arena evict bit this round; mark_round drops whichever stayed clean. */
size_t sf_flat_stale(SfRestoreStore *s, const uint32_t **idx);

/* ---- tracker glue (defined in tracker.c at R4; declared here for wiring) ---- */
/*
 * Fine-grained surface: production restore interleaves device replay between the
 * plan and the memcpy, and adds cross-node path pages, so it drives the steps
 * rather than a monolithic restore. RAM-only callers just do drain→plan→apply→
 * after_restore. begin arms KVM dirty tracking + a clean slate; end disarms.
 */
void sf_track_begin(const SfBlockReg *blocks, size_t n_blocks,
                    SfResolveFn resolve, void *user, SfRestoreStore *store);
void sf_track_end(void);

void sf_track_drain(void);                        /* ring → store->note_batch */
const SfRestorePlan *sf_track_plan(void *target); /* store->plan (live-dirty set) */
void sf_track_apply(const SfPlanPage *pages, size_t n);  /* memcpy; threads auto by affinity, SF_APPLY_THREADS=1|2 overrides */
uint64_t sf_track_last_apply_bg_cpu_ns(void); /* bg-thread CPU of last apply (0=single) */
size_t sf_track_after_restore(void *target);      /* store->after_restore; #reprotect */
void sf_track_after_drain(void);                  /* store->after_drain (ring-full) */
uint8_t *sf_track_resolve(void *target, void *host); /* for the snap layer's path pages */
void sf_track_set_active(void *node);
void sf_track_invalidate(void *target);
bool sf_track_active(void);                       /* is a tracker session armed? */

/* Fault injection (selftest only): drop @host from the next drains so it never
 * enters the restore set, simulating a lost dirty page. NULL disables. A correct
 * restore-correctness check must go RED when a page the guest changed is dropped. */
void sf_track_inject_drop(void *host);

#endif /* SF_TRACK_TRACKER_H */
