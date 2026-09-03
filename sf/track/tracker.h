/*
 * sf/track — restore-set tracker (plan 2026-07-08-03; devirtualized 2026-07-17).
 * Three layers: KVM primitives (accel/kvm) / tracker glue (tracker.c) / two
 * concrete discovery paths the tracker dispatches on by SfTrackMode:
 *   - wp-cold: the kernel-owned arena IS the candidate store (store-less,
 *     tracker.c builds the plan straight from it);
 *   - ring / full-scan modes: the flat store below (member bitmap + plan).
 * Clean-room: no Nyx code.
 */
#ifndef SF_TRACK_TRACKER_H
#define SF_TRACK_TRACKER_H

#include "qemu/osdep.h"
#include "sf/track/sf-dtrace.h"   /* SfDrainEvent + the trace wire format */

/* Guest RAM region registry: defines the dense page-index space + idx↔host.
 * Reuses the snap layer's block enumeration ({host,len} per RAMBlock). */
typedef struct {
    void    *host;   /* live RAMBlock host base */
    uint64_t len;    /* used_length */
} SfBlockReg;

/*
 * Resolve a live guest page's pristine restore source for target @target.
 * @host = live page; returns a pointer to its snapshot copy (owner ≤ target), or
 * NULL if it has none. Injected so the flat store stays independent of the
 * snapshot tree: production wires the snap layer's resolve, the R3 selftest
 * wires a counting shadow lookup (sf/selftest/selftest.c «flat restore-store»),
 * which is what its "resolve called once per page" teeth measure. The wp-cold
 * plan builder does NOT go through this — it resolves inline (sf_snap_page_src).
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
 * Flat store (ring / full-scan modes, plan §4): a persistent {dst,src} plan partitioned
 * by insertion + a page-index membership bitmap for O(1) dedup. src is filled
 * lazily and cached across rounds (only touched pages); this one structure
 * subsumes the old GHashTable src memo + dirty bitmap + HOT set.
 *  - wp-all-every-n: after_restore keeps pages writable (no reset); plan grows
 *    to the active layer's footprint, drain goes ~empty in steady state.
 *    track.reset_every_n=N (this mode only, mandatory): every N in-place restores,
 *    reset_ring+clear (n=1 ≡ FULL, n=0 = never = pure blind). Bounds long-run W
 *    drift (random spikes). Required rather than defaulted because pure blind
 *    drifts badly enough not to be a defensible default (human call 2026-07-23)
 *    — N=0 stays reachable, it just has to be asked for.
 *    track.warmup_reset=K (this mode only): one-shot reset_ring+clear after K
 *    in-place rounds (shed cold-start first-window tax); then policy continues.
 *    Orthogonal to reset_every_n (warmup once @K, then every N). Steady from K+1.
 *  - FULL: after_restore resets + clears; next round ∝ this round's dirty.
 */
/*
 * Dirty-tracking mode = fault scope × discovery
 * (see research/archive/sf-arch/dirty-tracking.md「两轴模型」+「四模式 + 命名(权威)」).
 * One axis of "how much write-protection"; exit tax decreases top→bottom:
 *   wp-all          reprotect all pages every round, fault-discover     (stock KVM)
 *   wp-all-every-n  reprotect all pages every N rounds, (re-)fault      (stock KVM)
 *                   N via track.reset_every_n (mandatory; n=1 ≡ wp-all);
 *                   track.warmup_reset=K = one-shot full reprotect after K rounds.
 *   npt-scan        no reprotect, full NPT D-bit scan, precise          (patched KVM)
 *   wp-cold         reprotect only cold pages (eviction), NPT arena scan (patched KVM)
 *
 * Selected by track.mode=<one of the four names above>, default wp-cold.
 * wp-all is wp-all-every-n's n=1 case semantically; it stays a separate mode
 * because it rides the KVM dirty ring directly and is the smallest code path.
 */
typedef enum {
    SF_WP_ALL,
    SF_WP_ALL_EVERY_N,
    SF_NPT_SCAN,
    SF_WP_COLD,
} SfTrackMode;

SfTrackMode sf_track_mode(void);   /* the track.mode row of the config table */
const char *sf_track_mode_name(SfTrackMode m);

/*
 * Check the selected mode against what this host can actually do, and exit(1)
 * with a copy-pasteable command if it can't. Called once from machine_init_done
 * — before any guest instruction — so a misconfigured run dies at startup
 * rather than producing numbers under a mode nobody asked for. Never degrades
 * silently: blind's W is a union, so falling back to it would quietly change
 * what the measurement means.
 */
void sf_track_validate(void);

/*
 * wp-cold only: register the kernel arena at machine_init_done, before the
 * guest's first instruction. That turns on the kernel's 4K-leaf gate for every
 * NPT fault the guest ever takes; arming (REPROTECT_ALL) still waits for the
 * first snapshot. Called right after sf_track_validate — see tracker.c for why
 * a late registration cannot work (REPROTECT_ALL write-protects leaves but does
 * not split them, so host-THP-built 2 MiB leaves survive and trip the kernel's
 * 4K-only invariant). No-op in the other modes.
 */
void sf_track_arena_register(void);

/* D-bit backends (WP_COLD/NPT_SCAN): pages stay writable, dirty harvested via the
 * NPT D-bit ioctls — no dirty ring, no per-round reprotect. */
static inline bool sf_track_dbit(SfTrackMode m)
{
    return m == SF_WP_COLD || m == SF_NPT_SCAN;
}

/* Flat-store surface (flat_store.c; opaque). wp-cold never touches it — its
 * candidate set lives in the kernel-owned arena (tracker.c). note_batch is the
 * dirty funnel (ring drain / full scan); the store calls sf_kvm_reset_ring at
 * its policy boundaries (the tracker never touches protection). */
typedef struct FlatStore FlatStore;

/* @reset_every_n / @warmup_reset are WP_ALL_EVERY_N policy (0 = off for both).
 * Passed in rather than read from the config so the caller's policy is visible
 * at the call site: production hands over track.reset_every_n /
 * track.warmup_reset, the selftest hands over the case it is exercising. */
FlatStore *sf_flat_store_new(const SfBlockReg *blocks, size_t n_blocks,
                             SfResolveFn resolve, void *user, SfTrackMode mode,
                             size_t reset_every_n, size_t warmup_reset);
/* A batch of freshly-dirtied live pages entered the restore set. */
void sf_flat_note_batch(FlatStore *f, void *const *host, size_t n);
/* The {dst,src}[] to roll back for @target (src resolved lazily, cached). */
const SfRestorePlan *sf_flat_plan(FlatStore *f, void *target);
/* After a restore's memcpy: reset/protect + generation bookkeeping per mode
 * policy. Returns #pages reprotected (0 for pure-blind / cross-defer). */
size_t sf_flat_after_restore(FlatStore *f, void *target);
/* After a forced/background drain (ring-full): reclaim ring slots. */
void sf_flat_after_drain(FlatStore *f);
/* Hint: the expected restore target (target==active ⇒ fast path). */
void sf_flat_set_active(FlatStore *f, void *node);
/* @target's node chain is being torn down: drop any cached src for it. */
void sf_flat_invalidate(FlatStore *f, void *target);
void sf_flat_free(FlatStore *f);

/* ---- tracker glue (defined in tracker.c at R4; declared here for wiring) ---- */
/*
 * Fine-grained surface: production restore interleaves device replay between the
 * plan and the memcpy, and a cross-node restore rebuilds its own page set from
 * the two LCA legs (sf/snap/restore.c), so it drives the steps
 * rather than a monolithic restore. RAM-only callers just do drain→plan→apply→
 * after_restore. begin arms KVM dirty tracking + a clean slate; end disarms.
 */
void sf_track_begin(const SfBlockReg *blocks, size_t n_blocks,
                    FlatStore *store);
void sf_track_end(void);

/*
 * What this drain is a boundary OF, in terms of the tracked baseline: the
 * candidate set's write probability jumps at exactly these events, so the
 * predictor (plan 2026-09-01-01 D55) conditions on them and track.dirty_trace
 * records them. SfDrainEvent + the id conventions are the wire definition in
 * sf-dtrace.h (source: tools/sf/wire/src/dtrace.rs); callers with no node at
 * hand (the ring-full path) pass SF_DTRACE_NO_NODE.
 * The drain itself: ring/scan → flat note_batch (wp-cold: arena doorbell).
 */
void sf_track_drain(SfDrainEvent ev, uint32_t src_id, uint32_t dst_id);
const SfRestorePlan *sf_track_plan(void *target); /* live-dirty rollback plan */
#ifdef __x86_64__
/* Non-temporal page copy: streaming stores skip the destination's write-allocate
 * RFO read. Both the restore apply (track.apply_nt) and the save (snap.save_nt)
 * copy into memory this thread never reads back. @bytes is a page multiple and
 * @dst is page-aligned. */
void sf_copy_nt(void *dst, const uint8_t *src, size_t bytes);
#endif
void sf_track_apply(const SfPlanPage *pages, size_t n);  /* memcpy; threads auto by affinity, track.apply_threads=1|2 overrides */
uint64_t sf_track_last_apply_bg_cpu_ns(void); /* bg-thread CPU of last apply (0=single) */
size_t sf_track_after_restore(void *target);      /* per-mode reset policy; #reprotect */
void sf_track_after_drain(void);                  /* ring-full slot reclaim */
void sf_track_set_active(void *node);
void sf_track_invalidate(void *target);
bool sf_track_active(void);                       /* is a tracker session armed? */

/* Fault injection (selftest only): drop @host from the next drains so it never
 * enters the restore set, simulating a lost dirty page. NULL disables. A correct
 * restore-correctness check must go RED when a page the guest changed is dropped. */
void sf_track_inject_drop(void *host);

#endif /* SF_TRACK_TRACKER_H */
