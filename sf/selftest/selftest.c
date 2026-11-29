/*
 * sf/selftest — discriminating restore-correctness selftest (design §G).
 *
 * Cases:
 *   ⑤ device replay vs stock load (positive) + neg (corrupt mblock -> RED).
 *   ④ corrupt a get-handler's captured bytes -> cross-check must go RED.
 *   ① guest changes N pages -> restore rolls every one back to the snapshot.
 *   ② drop one dirtied page in collect -> that page stays wrong (loss detected).
 *   ③ ring-full (4096 pages, 1024-entry ring): zero page loss; and skipping the
 *      ring drain must lose pages (validates the drain-then-read-bitmap design).
 *
 * RAM cases drive the real KVM path: stop -> snapshot -> run the guest briefly
 * -> stop -> collect+restore -> verify. Host writes to guest RAM don't fault
 * through KVM, so a running vcpu is the only way to populate the dirty ring —
 * hence the coupling to the dirty workload (tools/sf/test/guest/dirty.S; arch/build.md).
 *
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/qapi-types-run-state.h"
#include "qemu/bswap.h"
#include "qemu/main-loop.h"
#include "monitor/monitor.h"
#include "exec/cpu-common.h"
#include "system/memory.h"
#include "system/address-spaces.h"
#include "system/ramblock.h"
#include "system/ramlist.h"      /* RAMBLOCK_FOREACH (sf_remap_all) */
#include <sys/mman.h>
#include <unistd.h>
#include <fcntl.h>
#include "system/runstate.h"
#include <glib/gstdio.h>   /* GDir for persist-test cleanup */
#include "system/kvm.h"
#include "system/hw_accel.h"
#include "hw/core/cpu.h"
#include "migration/savevm.h"
#include "migration/qemu-file.h"
#include "sf/track/tracker.h"
#include "sf/kvm_tsc.h"
#include "sf/vmstate_replay/buffer.h"
#include "sf/vmstate_replay/preparse.h"
#include "sf/vmstate_replay/replay.h"
#include "sf/snap/node.h"
#include "sf/snap/backing.h"   /* slots / versions / anchors */
#include "sf/control/config.h"   /* sf_config_set: point snap.dir at a temp dir */
#include "sf/shm.h"
#include "sf/snap/tripwire.h"
#include "sf/snap/persist.h"
#include "sf/snap/cold.h"
#include "sf/selftest/selftest.h"

/* Must match the dirty workload (tools/sf/test/guest/dirty.S): a spin loop that
 * writes an incrementing counter into the first word of each of NPAGES pages
 * from BASE. 4096 pages > a 1024-entry ring -> exercises the ring-full path. */
#define SF_ST_BASE      0x300000
#define SF_ST_PAGE      4096
#define SF_ST_NPAGES    4096
#define SF_ST_WATCH     64      /* subset checked in the plain correctness case */

/* Experiment-segment marker of the sf-shm cold-start case ("SFRN"), and the poison
 * for the segments that must NOT come back from the store. */
#define SF_ST_SHM_MARKER  0x4e525346U
#define SF_ST_SHM_POISON  0xdeadbeefU

static uint32_t sf_rd32(hwaddr gpa)
{
    uint32_t v = 0;
    cpu_physical_memory_read(gpa, &v, sizeof(v));
    return v;
}

/* Host address of guest-physical @gpa — shared impl in sf/snap/node.c
 * (sf_gpa_to_host). Page-aligned inputs -> aligned output, matching what
 * sf_kvm_collect_dirty reports. */

/* Let the guest run for ~@ms ms so its vcpus dirty RAM, then stop again. */
static void sf_run_guest_ms(unsigned ms)
{
    if (!runstate_is_running()) {
        vm_start();
    }
    /* vcpus need the BQL to enter KVM_RUN; drop it so they actually run. */
    bql_unlock();
    g_usleep((guint64)ms * 1000);
    bql_lock();
    vm_stop(RUN_STATE_PAUSED);
}

/* Harness precheck (防呆): does the guest actively dirty the watched pages?
 * Pure read/run/read — no snapshot, no dirty tracking, leaves no state behind.
 * Tells "guest runs the dirty workload (dirty.elf)" from "idle guest",
 * so the dirty-dependent cases can abort with a clear message instead of a
 * screen of false RED when someone points sf_selftest at the wrong guest. */
static bool sf_st_guest_dirties(unsigned ms)
{
    uint32_t before[SF_ST_WATCH];

    for (uint32_t i = 0; i < SF_ST_WATCH; i++) {
        before[i] = sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE);
    }
    sf_run_guest_ms(ms);
    for (uint32_t i = 0; i < SF_ST_WATCH; i++) {
        if (sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE) != before[i]) {
            return true;
        }
    }
    return false;
}

static void report(Monitor *mon, bool *all_ok, const char *name, bool ok,
                   const char *detail)
{
    monitor_printf(mon, "sf: selftest[%s]: %s%s%s\n", name,
                   ok ? "GREEN" : "RED",
                   detail ? " — " : "", detail ? detail : "");
    if (!ok) {
        *all_ok = false;
    }
}

/* ---- R3: flat restore-store logic (plan 2026-07-08-03 §4) ----------------- *
 * KVM-free: drives the store ops directly with synthetic dirty pages + a
 * counting shadow resolve. Proves dedup, lazy+incremental src cache (resolve
 * called once per page), BLIND keeps the plan across after_restore, FULL clears.
 * BLIND path touches no KVM (runs both passes); FULL's after_restore calls
 * sf_kvm_reset_ring so its sub-check is gated to the TCG pass. */
struct sf_tst_rctx { uint8_t *region, *shadow; int calls; };
static int sf_tst_u32_cmp(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;

    return (x > y) - (x < y);
}
static uint8_t *sf_tst_resolve(void *target, void *host, void *user)
{
    struct sf_tst_rctx *c = user;
    (void)target;
    c->calls++;
    return c->shadow + ((uint8_t *)host - c->region);
}

static void sf_selftest_track(Monitor *mon, bool *all_ok)
{
    size_t psize = qemu_real_host_page_size();
    size_t N = 8;
    uint8_t *region = g_malloc(N * psize);
    uint8_t *shadow = g_malloc(N * psize);
    struct sf_tst_rctx c = { region, shadow, 0 };
    SfBlockReg blk = { region, N * psize };
    void *tgt = (void *)0x1;
    void *tgt2 = (void *)0x2;
    char buf[160];
    bool ok, full = true, rebase = true;

    FlatStore *st = sf_flat_store_new(&blk, 1, sf_tst_resolve, &c, SF_WP_ALL_EVERY_N, 0, 0);

    void *b1[] = { region + 0*psize, region + 1*psize, region + 0*psize };  /* p0 dup */
    sf_flat_note_batch(st, b1, 3);
    const SfRestorePlan *p = sf_flat_plan(st, tgt);
    ok = (p->n == 2) && (c.calls == 2) &&
         p->pages[0].dst == region && p->pages[0].src == shadow &&
         p->pages[1].dst == region + psize && p->pages[1].src == shadow + psize;

    void *b2[] = { region + 2*psize, region + 1*psize };   /* p2 new, p1 dup */
    sf_flat_note_batch(st, b2, 2);
    p = sf_flat_plan(st, tgt);
    ok = ok && (p->n == 3) && (c.calls == 3) &&            /* only +1 resolve (incremental) */
         p->pages[2].dst == region + 2*psize;

    sf_flat_after_restore(st, tgt);      /* BLIND: keep plan, no re-resolve */
    p = sf_flat_plan(st, tgt);
    ok = ok && (p->n == 3) && (c.calls == 3);
    sf_flat_free(st);

    if (!kvm_enabled()) {           /* set_active/after_restore reach sf_kvm_reset_ring */
        /* Re-baseline tooth: switching the active baseline reprotects + clears the
         * vec — BLIND's only re-base point, so the old baseline's dirt can't leak
         * into the new generation. Without a switch, BLIND keeps (tested above). */
        struct sf_tst_rctx c3 = { region, shadow, 0 };
        st = sf_flat_store_new(&blk, 1, sf_tst_resolve, &c3, SF_WP_ALL_EVERY_N, 0, 0);
        sf_flat_set_active(st, tgt);
        sf_flat_note_batch(st, b1, 3);
        bool base2 = (sf_flat_plan(st, tgt)->n == 2);
        sf_flat_set_active(st, tgt2);    /* switch baseline → reset + clear */
        bool base0 = (sf_flat_plan(st, tgt)->n == 0);
        rebase = base2 && base0;
        sf_flat_free(st);

        /* FULL in-place after_restore clears; active must be set so it counts as
         * in-place (a cross target is a no-op, deferred to set_active). */
        struct sf_tst_rctx c2 = { region, shadow, 0 };
        st = sf_flat_store_new(&blk, 1, sf_tst_resolve, &c2, SF_WP_ALL, 0, 0);
        sf_flat_set_active(st, tgt);
        sf_flat_note_batch(st, b1, 3);
        bool full1 = (sf_flat_plan(st, tgt)->n == 2);
        sf_flat_after_restore(st, tgt);  /* FULL in-place: reset + clear */
        bool full0 = (sf_flat_plan(st, tgt)->n == 0);
        full = full1 && full0;
        sf_flat_free(st);

        /* C1 reset_every_n tooth: reset_every_n=2 under BLIND keeps once then
         * clears on the 2nd in-place after_restore (≡ periodic FULL). */
        {
            struct sf_tst_rctx c5 = { region, shadow, 0 };
            st = sf_flat_store_new(&blk, 1, sf_tst_resolve, &c5,
                                   SF_WP_ALL_EVERY_N, 2, 0);
            sf_flat_set_active(st, tgt);
            sf_flat_note_batch(st, b1, 3);
            sf_flat_after_restore(st, tgt);   /* 1st: keep, n still 2 */
            bool keep1 = (sf_flat_plan(st, tgt)->n == 2);
            sf_flat_after_restore(st, tgt);   /* 2nd: reset+clear, n→0 */
            bool cleared = (sf_flat_plan(st, tgt)->n == 0);
            /* after clear, new notes form a fresh gen */
            sf_flat_note_batch(st, b1, 3);
            bool fresh2 = (sf_flat_plan(st, tgt)->n == 2);
            full = full && keep1 && cleared && fresh2;
            sf_flat_free(st);
        }

        /* warmup_reset=2: keep once, one-shot clear on 2nd, then pure-blind
         * (3rd keep; no further reset without reset_every_n). */
        {
            struct sf_tst_rctx c6 = { region, shadow, 0 };
            st = sf_flat_store_new(&blk, 1, sf_tst_resolve, &c6,
                                   SF_WP_ALL_EVERY_N, 0, 2);
            sf_flat_set_active(st, tgt);
            sf_flat_note_batch(st, b1, 3);
            sf_flat_after_restore(st, tgt);   /* 1st: keep */
            bool wkeep1 = (sf_flat_plan(st, tgt)->n == 2);
            sf_flat_after_restore(st, tgt);   /* 2nd: one-shot reset+clear */
            bool wcleared = (sf_flat_plan(st, tgt)->n == 0);
            sf_flat_note_batch(st, b1, 3);
            sf_flat_after_restore(st, tgt);   /* 3rd: pure blind, keep */
            bool wkeep3 = (sf_flat_plan(st, tgt)->n == 2);
            full = full && wkeep1 && wcleared && wkeep3;
            sf_flat_free(st);
        }
    }

    /* Page-index radix sort (sf_pidx_sort) vs qsort, byte for byte. */
    bool radix = true;
    {
        uint32_t *ra = g_new(uint32_t, 4096), *rb = g_new(uint32_t, 4096);
        GRand *rng = g_rand_new_with_seed(0x5f5f);
        for (unsigned i = 0; i < 4096; i++) {
            /* mixed magnitudes: exercises the 1-, 2- and 4-byte pass counts */
            ra[i] = g_rand_int(rng) >> (g_rand_int_range(rng, 0, 4) * 8);
        }
        memcpy(rb, ra, 4096 * sizeof(*ra));
        sf_pidx_sort(ra, 4096);
        qsort(rb, 4096, sizeof(*rb), sf_tst_u32_cmp);
        radix = memcmp(ra, rb, 4096 * sizeof(*ra)) == 0;
        g_rand_free(rng);
        g_free(ra);
        g_free(rb);
    }

    snprintf(buf, sizeof(buf), "dedup+incremental (resolves=%d) radix=%s blind-keep%s",
             c.calls, radix ? "ok" : "MISMATCH",
             kvm_enabled() ? "" : " + full-clear + rebase-switch + reset_every_n + warmup_reset");
    report(mon, all_ok, "R3 flat-store logic",
           ok && full && rebase && radix, buf);
    g_free(region);
    g_free(shadow);
}

/* ---- Device cases (④⑤) -------------------------------------------------- */

static bool sf_selftest_poke_mblocks(const SfReplayTables *t, bool skip_first)
{
    for (size_t i = 0; i < t->n_mblocks; i++) {
        memset(t->mblocks[i].ptr, 0xA5, t->mblocks[i].size);
    }
    for (size_t i = skip_first ? 1 : 0; i < t->n_mblocks; i++) {
        memcpy(t->mblocks[i].ptr, t->mblocks[i].copy, t->mblocks[i].size);
    }

    bool all_restored = true;
    for (size_t i = 0; i < t->n_mblocks; i++) {
        if (memcmp(t->mblocks[i].ptr, t->mblocks[i].copy,
                   t->mblocks[i].size) != 0) {
            all_restored = false;
        }
    }
    return all_restored;
}

static void sf_selftest_device(Monitor *mon, bool *all_ok)
{
    Error *err = NULL;
    SfReplayTables t;
    char buf[128];

    if (sf_preparse(&t, &err) < 0) {
        report(mon, all_ok, "4-5 device preparse", false, error_get_pretty(err));
        error_free(err);
        return;
    }

    /* ⑤ positive: sf_replay reconstructs the same device state as stock load. */
    bool good = sf_replay_matches_stock(&t, &err);
    report(mon, all_ok, "5 replay-vs-stock", good, good ? NULL : error_get_pretty(err));
    error_free(err);
    err = NULL;

    /* P1 positive: every recorded mblock can be poisoned and byte-restored. */
    if (good && t.n_mblocks) {
        bool restored = sf_selftest_poke_mblocks(&t, false);
        report(mon, all_ok, "P1 poke-rollback", restored,
               restored ? "all mblocks restored" : "BUG: poison remained");
    }

    /* P1 teeth: if one mblock is omitted, poison must remain observable. */
    if (good && t.n_mblocks) {
        bool restored = sf_selftest_poke_mblocks(&t, true);
        report(mon, all_ok, "P1-neg poke-skip", !restored,
               !restored ? "detected" : "BUG: omitted mblock hidden");
        sf_selftest_poke_mblocks(&t, false);
    }

    /* ⑤ neg: corrupt one mblock.copy -> the cross-check must diverge (RED). */
    if (good && t.n_mblocks && t.mblocks[0].size) {
        uint8_t *copy = t.mblocks[0].copy;
        uint8_t orig = copy[0];
        copy[0] ^= 0xFF;
        bool matched = sf_replay_matches_stock(&t, &err);
        copy[0] = orig;
        error_free(err);
        err = NULL;
        report(mon, all_ok, "5-neg mblock-corruption", !matched,
               !matched ? "detected" : "BUG: undetected");
    }

    /* M3/P1 teeth: skip one recorded mblock -> stock cross-check must diverge. */
    if (good && t.n_mblocks) {
        SfReplayDebug dbg = {
            .skip_mblock = true,
            .skip_mblock_index = 0,
        };
        bool matched = sf_replay_matches_stock_with_debug(&t, &dbg, &err);
        error_free(err);
        err = NULL;
        report(mon, all_ok, "P1-neg skip-mblock", !matched,
               !matched ? "detected" : "BUG: undetected");
    }

    /* ④: corrupt a get-handler's captured stream slice -> replay diverges. */
    if (t.n_gets && t.gets[0].captured_len) {
        uint8_t *cap = t.gets[0].captured;
        uint8_t orig = cap[0];
        cap[0] ^= 0xFF;
        bool matched = sf_replay_matches_stock(&t, &err);
        cap[0] = orig;
        error_free(err);
        err = NULL;
        snprintf(buf, sizeof(buf), "%s (%zu gets, info=%s)",
                 !matched ? "detected" : "BUG: undetected",
                 t.n_gets, t.gets[0].info->name);
        report(mon, all_ok, "4 get-handler-corruption", !matched, buf);
    } else {
        report(mon, all_ok, "4 get-handler-corruption", true,
               "SKIPPED (no get-handlers on this machine)");
    }

    if (good && t.n_gets) {
        SfReplayDebug dbg = {
            .skip_get = true,
            .skip_get_index = 0,
        };
        bool matched = sf_replay_matches_stock_with_debug(&t, &dbg, &err);
        error_free(err);
        err = NULL;
        snprintf(buf, sizeof(buf), "%s (%zu gets, info=%s)",
                 !matched ? "detected" : "BUG: undetected",
                 t.n_gets, t.gets[0].info->name);
        report(mon, all_ok, "M3-neg skip-get", !matched, buf);
    } else {
        report(mon, all_ok, "M3-neg skip-get", true,
               "SKIPPED (no get-handlers on this machine)");
    }

    if (good && t.n_posts) {
        SfReplayDebug dbg = {
            .skip_post = true,
            .skip_post_index = 0,
        };
        bool matched = sf_replay_matches_stock_with_debug(&t, &dbg, &err);
        error_free(err);
        err = NULL;
        report(mon, all_ok, "M3-neg skip-post", !matched,
               !matched ? "detected" : "BUG: undetected");
    }

    sf_replay_tables_destroy(&t);
}

/* ---- RAM cases (①②③) --------------------------------------------------- */

/* Build a fresh RAM root (full shadow + armed tracker), record watched pages,
 * run the guest, return #pages that changed. */
static uint32_t sf_snapshot_and_dirty(uint32_t *exp, uint32_t npages,
                                      unsigned run_ms, Error **errp)
{
    uint32_t changed = 0;

    if (!sf_snap_ram_root(NULL, errp)) {
        return UINT32_MAX;
    }
    for (uint32_t i = 0; i < npages; i++) {
        exp[i] = sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE);
    }
    sf_run_guest_ms(run_ms);
    for (uint32_t i = 0; i < npages; i++) {
        if (sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE) != exp[i]) {
            changed++;
        }
    }
    return changed;
}

/* In-place RAM rollback to the active node via the tracker (drain → plan →
 * 2-thread apply → re-baseline). Returns pages copied back. No device/CPU tail. */
static size_t sf_tst_rollback(void)
{
    const SfRestorePlan *p;

    sf_track_drain(SF_DRAIN_EVENT_NONE, sf_active->id, sf_active->id);
    p = sf_track_plan(sf_active);
    sf_track_apply(p->pages, p->n);
    sf_track_after_restore(sf_active);
    return p->n;
}

/* After a restore, count watched pages that did NOT return to snapshot value. */
static uint32_t sf_count_mismatch(const uint32_t *exp, uint32_t npages)
{
    uint32_t mism = 0;
    for (uint32_t i = 0; i < npages; i++) {
        if (sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE) != exp[i]) {
            mism++;
        }
    }
    return mism;
}

static void sf_selftest_ram(Monitor *mon, bool *all_ok)
{
    Error *err = NULL;
    char buf[160];
    uint32_t *exp;

    if ((!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode()))) {
        monitor_printf(mon, "sf: selftest[1-3 RAM]: SKIPPED "
                       "(need -accel kvm,dirty-ring-size=N + dirty workload)\n");
        return;
    }

    exp = g_new(uint32_t, SF_ST_NPAGES);

    /* ① correctness: every changed page rolls back to the snapshot value. */
    {
        uint32_t changed = sf_snapshot_and_dirty(exp, SF_ST_WATCH, 20, &err);
        if (changed == UINT32_MAX) {
            report(mon, all_ok, "1 rollback", false, error_get_pretty(err));
            error_free(err); err = NULL;
        } else {
            size_t copied = sf_tst_rollback();
            uint32_t mism = sf_count_mismatch(exp, SF_ST_WATCH);
            bool ok = (changed > 0) && (mism == 0);
            snprintf(buf, sizeof(buf), "%u/%u pages changed then restored, "
                     "%u still wrong, copied-back=%zu", changed, SF_ST_WATCH,
                     mism, copied);
            report(mon, all_ok, "1 rollback", ok, buf);
        }
    }

    /* ② teeth: drop one dirtied page from the drain -> it stays wrong. Inject
     * BEFORE the run so the ring-full auto-drains during it also skip the page
     * (else the page would sneak into the persistent set before the roll-back). */
    {
        void *host0 = sf_gpa_to_host(SF_ST_BASE);
        sf_track_inject_drop(host0);
        uint32_t changed = sf_snapshot_and_dirty(exp, 1, 20, &err);
        if (changed == UINT32_MAX) {
            sf_track_inject_drop(NULL);
            report(mon, all_ok, "2 dropped-page teeth", false, error_get_pretty(err));
            error_free(err); err = NULL;
        } else {
            sf_tst_rollback();
            sf_track_inject_drop(NULL);
            uint32_t mism = sf_count_mismatch(exp, 1);
            /* teeth = the injected loss is observable (page not rolled back). */
            bool ok = (changed > 0) && (mism == 1);
            snprintf(buf, sizeof(buf), "%s (page0 changed=%u, wrong-after=%u)",
                     ok ? "loss detected" : "BUG: injected loss hidden",
                     changed, mism);
            report(mon, all_ok, "2 dropped-page teeth", ok, buf);
        }
    }

    /* ③ ring-full: zero loss across 4096 pages on a 1024-entry ring. The
     *   ring-full exits during the run drain into the persistent store. */
    {
        uint32_t changed = sf_snapshot_and_dirty(exp, SF_ST_NPAGES, 30, &err);
        if (changed == UINT32_MAX) {
            report(mon, all_ok, "3 ring-full zero-loss", false, error_get_pretty(err));
            error_free(err); err = NULL;
        } else {
            sf_tst_rollback();
            uint32_t mism = sf_count_mismatch(exp, SF_ST_NPAGES);
            /* changed > ring size proves the ring-full path was exercised. */
            bool ok = (changed > 1024) && (mism == 0);
            snprintf(buf, sizeof(buf), "%u pages changed (>ring 1024), %u lost",
                     changed, mism);
            report(mon, all_ok, "3 ring-full zero-loss", ok, buf);
        }

        /* teeth: under the same ring-full pressure, drop one dirtied page ->
         * the zero-loss check must catch it (inject before the run so every
         * ring-full drain skips it too). */
        {
            void *hostK = sf_gpa_to_host(SF_ST_BASE + 100 * SF_ST_PAGE);
            sf_track_inject_drop(hostK);
            changed = sf_snapshot_and_dirty(exp, SF_ST_NPAGES, 30, &err);
            if (changed == UINT32_MAX) {
                sf_track_inject_drop(NULL);
                report(mon, all_ok, "3-neg dropped-page teeth", false,
                       error_get_pretty(err));
                error_free(err); err = NULL;
            } else {
                sf_tst_rollback();
                sf_track_inject_drop(NULL);
                uint32_t mism = sf_count_mismatch(exp, SF_ST_NPAGES);
                bool teeth = (mism >= 1);
                snprintf(buf, sizeof(buf), "%s under ring-full: %u page(s) wrong",
                         teeth ? "loss detected" : "BUG: injected loss hidden",
                         mism);
                report(mon, all_ok, "3-neg dropped-page teeth", teeth, buf);
            }

            /* Info (not gated): skipping the explicit drain flush still loses ~0
             * pages because the KVM_EXIT_DIRTY_RING_FULL exits during the run
             * already drained into the store. A naive live-ring reader would lose
             * thousands. */
            changed = sf_snapshot_and_dirty(exp, SF_ST_NPAGES, 30, &err);
            if (changed != UINT32_MAX) {
                sf_kvm_set_skip_flush(true);
                sf_tst_rollback();
                sf_kvm_set_skip_flush(false);
                uint32_t mism2 = sf_count_mismatch(exp, SF_ST_NPAGES);
                monitor_printf(mon, "sf: selftest[3-info skip-explicit-drain]: "
                               "lost %u/%u pages (ring-full exits auto-drain; "
                               "live-ring-only would lose ~%u)\n",
                               mism2, changed, changed > 1024 ? changed - 1024 : 0);
            } else {
                error_free(err); err = NULL;
            }
        }
    }

    g_free(exp);
}

/* ---- CPU-state case (⑥) ------------------------------------------------- */

/* Force CPUState to reflect the real KVM vCPU: clear vcpu_dirty so
 * cpu_synchronize_state re-reads via ioctl instead of trusting QEMU's cache
 * (which sf_replay writes into). kvm_arch_get_registers isn't visible in
 * system_ss; go through the generic hw_accel wrapper. */
static void sf_pull_vcpu_from_kvm(CPUState *cpu)
{
    cpu->vcpu_dirty = false;
    cpu_synchronize_state(cpu);
}

/* Serialize current device+CPU state into a fresh owned buffer. */
static uint8_t *sf_save_dev(size_t *len, Error **errp)
{
    QEMUFile *wf = sf_qemufile_from_buffer_output();
    if (qemu_save_device_state(wf, errp) != 0) {
        qemu_fclose(wf);
        return NULL;
    }
    const uint8_t *b;
    size_t l;
    sf_qemufile_get_output(wf, &b, &l);
    uint8_t *dup = g_memdup2(b, l);
    *len = l;
    qemu_fclose(wf);
    return dup;
}

/*
 * ⑥ CPU-state rollback. Snapshot the device+CPU stream, run the guest so CPU
 * state advances (dirty.S bumps EBX every pass; TSC advances too), then sf-
 * restore and re-serialize — reading the vCPU straight from KVM. A correct
 * restore reproduces the snapshot stream. sf_restore currently doesn't push CPU
 * state back into the vCPU (no kvm_arch_put_registers), so the restored stream
 * still carries the run-time EBX/TSC and this goes RED — the gap it guards. PC
 * alone is useless (tight loop pins it), so compare the whole CPU section via
 * the device stream.
 */
static void sf_selftest_cpu(Monitor *mon, bool *all_ok)
{
    Error *err = NULL;
    SfReplayTables t;
    CPUState *cpu = first_cpu;
    uint8_t *s_snap = NULL, *s_ran = NULL, *s_rest = NULL, *s_replay = NULL;
    size_t l_snap = 0, l_ran = 0, l_rest = 0, l_replay = 0;
    char buf[192];

    if (!kvm_enabled() || (!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode()))) {
        monitor_printf(mon, "sf: selftest[6 cpu-state]: SKIPPED "
                       "(needs KVM + dirty ring + running guest)\n");
        return;
    }
    if (sf_preparse(&t, &err) < 0) {
        report(mon, all_ok, "6 cpu-state", false, error_get_pretty(err));
        error_free(err);
        return;
    }
    if (!sf_snap_ram_root(NULL, &err)) {
        report(mon, all_ok, "6 cpu-state", false, error_get_pretty(err));
        error_free(err);
        sf_replay_tables_destroy(&t);
        return;
    }

    sf_pull_vcpu_from_kvm(cpu);
    s_snap = sf_save_dev(&l_snap, &err); error_free(err); err = NULL;

    sf_run_guest_ms(20);
    sf_pull_vcpu_from_kvm(cpu);
    s_ran = sf_save_dev(&l_ran, &err); error_free(err); err = NULL;

    /* Full sf restore path: device replay -> RAM rollback -> push CPU to KVM. */
    sf_replay(&t);
    /* Diagnostic: did sf_replay restore the QEMU CPUState? Read it back before
     * any KVM pull (vcpu_dirty still true from vm_stop, so save reads CPUState). */
    s_replay = sf_save_dev(&l_replay, &err); error_free(err); err = NULL;
    sf_tst_rollback();
    cpu_synchronize_post_init(cpu);   /* push replayed CPUState into KVM vCPU */

    sf_pull_vcpu_from_kvm(cpu);   /* read real vCPU */
    s_rest = sf_save_dev(&l_rest, &err); error_free(err); err = NULL;

    bool saved = s_snap && s_ran && s_rest && s_replay;
    bool moved = saved && (l_ran != l_snap || memcmp(s_ran, s_snap, l_snap) != 0);
    bool replay_ok = saved && l_replay == l_snap && memcmp(s_replay, s_snap, l_snap) == 0;
    bool back  = saved && l_rest == l_snap && memcmp(s_rest, s_snap, l_snap) == 0;
    snprintf(buf, sizeof(buf),
             "snap=%zuB (moved=%d replay_restored_cpustate=%d back=%d)",
             l_snap, moved, replay_ok, back);
    report(mon, all_ok, "6 cpu-state rollback", saved && moved && back, buf);

    g_free(s_snap);
    g_free(s_ran);
    g_free(s_rest);
    g_free(s_replay);
    sf_replay_tables_destroy(&t);
}

/* ---- TSC-freeze case (⑦) ----------------------------------------------- */

/*
 * ⑦ Compare ordinary and forced writes of the saved TSC. KVM's matching
 * window is relative to its last userspace write plus elapsed host time.
 * Seed that window after stopping the vCPU and rolling back RAM, then
 * replay the saved device state before pushing its TSC with post_init.
 */
static void sf_selftest_tsc(Monitor *mon, bool *all_ok)
{
    Error *err = NULL;
    SfReplayTables t;
    CPUState *cpu = first_cpu;
    char buf[224];
    /* ~30-50ms of TSC cycles at 1-3GHz: a frozen TSC sits well under this, a
     * 500ms free-run sits well over — so the threshold cleanly separates the two
     * without needing the guest's exact tsc_khz. */
    const uint64_t tol = 100000000ULL;

    if (!kvm_enabled() || (!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode()))) {
        monitor_printf(mon, "sf: selftest[7 tsc-freeze]: SKIPPED "
                       "(needs KVM + dirty ring + running guest)\n");
        return;
    }
    if (sf_preparse(&t, &err) < 0) {
        report(mon, all_ok, "7 tsc-freeze", false, error_get_pretty(err));
        error_free(err);
        return;
    }
    if (!sf_snap_ram_root(NULL, &err)) {
        report(mon, all_ok, "7 tsc-freeze", false, error_get_pretty(err));
        error_free(err);
        sf_replay_tables_destroy(&t);
        return;
    }

    uint64_t tsc_snap = sf_kvm_read_tsc(cpu);   /* T0 */

    sf_run_guest_ms(500);
    sf_tst_rollback();

    int tsc_khz = sf_kvm_read_tsc_khz(cpu);
    if (tsc_khz <= 0) {
        snprintf(buf, sizeof(buf), "KVM_GET_TSC_KHZ=%d", tsc_khz);
        report(mon, all_ok, "7 tsc-sync setup", false, buf);
        goto out;
    }
    /* 250 ms in the vCPU's own TSC units leaves 750 ms of matching margin. */
    uint64_t seed = tsc_snap + (uint64_t)tsc_khz * 250;
    gint64 seed_us = g_get_monotonic_time();
    int ret = sf_kvm_force_tsc(cpu, seed);
    if (ret < 0) {
        snprintf(buf, sizeof(buf), "cannot seed TSC matching window: %s", strerror(-ret));
        report(mon, all_ok, "7 tsc-sync setup", false, buf);
        goto out;
    }
    uint64_t seed_read = sf_kvm_read_tsc(cpu);

    /* Replay env->tsc after force_tsc changed it to the seed. */
    sf_replay(&t);
    cpu_synchronize_post_init(cpu);              /* plain KVM_SET_MSRS(TSC=T0) */
    uint64_t tsc_plain = sf_kvm_read_tsc(cpu);
    gint64 plain_us = g_get_monotonic_time() - seed_us;

    /* The fix: forced double-write. Aim at the same value we measured (tsc_snap)
     * so this isolates the KVM mechanism (does force_tsc make the guest read the
     * requested value?) from whether env->tsc was replayed exactly — the latter
     * is ⑥'s job. */
    ret = sf_kvm_force_tsc(cpu, tsc_snap);
    uint64_t tsc_forced = sf_kvm_read_tsc(cpu);

    uint64_t d_plain = tsc_plain > tsc_snap ? tsc_plain - tsc_snap
                                            : tsc_snap - tsc_plain;
    uint64_t d_forced = tsc_forced > tsc_snap ? tsc_forced - tsc_snap
                                              : tsc_snap - tsc_forced;

    uint64_t d_seed = seed_read > seed ? seed_read - seed : seed - seed_read;
    uint64_t d_match = tsc_plain > seed_read ? tsc_plain - seed_read
                                             : seed_read - tsc_plain;
    bool teeth = d_plain > tol && d_seed < tol && d_match < tol;
    bool frozen = ret == 0 && d_forced < tol;

    snprintf(buf, sizeof(buf),
             "seed_gap=250ms plain_us=%" PRIi64 " d_seed=%" PRIu64
             " d_match=%" PRIu64 " d_plain=%" PRIu64 " d_forced=%" PRIu64
             " force_rc=%d (teeth=%d frozen=%d)", plain_us, d_seed,
             d_match, d_plain, d_forced, ret, teeth, frozen);
    report(mon, all_ok, "7 tsc-freeze (forced rewind)", frozen, buf);
    report(mon, all_ok, "7-neg tsc-sync-teeth (plain swallowed)", teeth, buf);

out:
    sf_replay_tables_destroy(&t);
}

/* ---- M3 multi-level snap cases (T2/T3, plan -04 §7 cases 1-4) ------------
 * RAM-only cores (sf_snap_ram_root / build_diff / delta_restore) — no device,
 * no hot-profile guard — so they run under pc KVM like ①②③. dirty.elf writes
 * every page each pass, so we watch P0 (0x300000) and rely on it changing.
 */

/* Build a RUN diff layer on top of sf_active and make it active. */
static SfSnapNode *sf_make_layer(Monitor *mon, bool *all_ok)
{
    Error *err = NULL;
    SfSnapNode *n = sf_snap_build_diff(sf_active, true, NULL, NULL, &err);
    if (!n) {
        monitor_printf(mon, "sf: selftest[snap] build_diff FAILED: %s\n",
                       error_get_pretty(err));
        error_free(err);
        *all_ok = false;
        return NULL;
    }
    sf_active = n;
    return n;
}

/* @n more layers, each with a guest slice in front of it so it really stores the
 * working set. Returns the slots those layers hold — i.e. exactly what a leg
 * enumerating them reads out (`enum_slots`), which is what the anchor start rule
 * is there to keep small. */
static size_t sf_make_hot_layers(Monitor *mon, bool *all_ok, unsigned n)
{
    size_t slots = 0;

    for (unsigned k = 0; k < n; k++) {
        SfSnapNode *l;

        sf_run_guest_ms(2);
        l = sf_make_layer(mon, all_ok);
        if (!l) {
            return slots;
        }
        slots += l->ram.n_pages;
    }
    return slots;
}

/* Anchor-cost fixtures update the same pages while the vCPU is stopped. Feed
 * the writes through the host DMA accounting that build_diff already reads. */
static bool sf_make_fixed_layers(Monitor *mon, bool *all_ok, unsigned count)
{
    for (unsigned i = 0; i < count; i++) {
        for (unsigned p = 0; p < SF_ST_WATCH; p++) {
            void *host = sf_gpa_to_host(SF_ST_BASE + (hwaddr)p * SF_ST_PAGE);

            if (!host) {
                monitor_printf(mon, "sf: selftest[snap] fixture page %u is not RAM\n", p);
                *all_ok = false;
                return false;
            }
            stl_le_p(host, ldl_le_p(host) + 1);
            sf_track_note_dma(host, sizeof(uint32_t));
        }
        SfSnapNode *node = sf_make_layer(mon, all_ok);

        if (!node || node->ram.n_pages != SF_ST_WATCH) {
            monitor_printf(mon, "sf: selftest[snap] fixture layer %u has %u pages, expected %u\n",
                           i, node ? node->ram.n_pages : 0, SF_ST_WATCH);
            *all_ok = false;
            return false;
        }
    }
    return true;
}

/* @root_dir NULL = anonymous root (most cases); a temp dir = file-backed, for
 * the persist/cold-start cases that need a root.ram on disk. */
static bool sf_snap_root(Monitor *mon, const char *root_dir)
{
    Error *err = NULL;
    SfSnapNode *r = sf_snap_ram_root(root_dir, &err);
    if (!r) {
        monitor_printf(mon, "sf: selftest[snap] ram_root FAILED: %s\n",
                       error_get_pretty(err));
        error_free(err);
        return false;
    }
    return true;
}

static void sf_test_between_anchors(Monitor *mon, bool *all_ok,
                                    const char *name, unsigned upper_layers,
                                    unsigned lower_layers, bool prefer_upper)
{
    const unsigned tail_layers = 3;
    uint32_t expected[SF_ST_WATCH];
    Error *err = NULL;
    SfSnapNode *upper, *lower, *dst;
    size_t upper_slots = upper_layers * SF_ST_WATCH;
    size_t lower_slots = lower_layers * SF_ST_WATCH;
    size_t lower_reach, upper_delta, upper_cost, lower_cost;
    const SfCrossReadout *cr;
    uint32_t before, wrong;
    bool ok;
    char buf[512];

    if (!sf_snap_root(mon, NULL) || !sf_make_fixed_layers(mon, all_ok, 2) ||
        sf_anchor_declare(sf_active->id, &err) < 0) {
        goto fail;
    }
    upper = sf_active;
    if (!sf_make_fixed_layers(mon, all_ok, upper_layers)) {
        goto fail;
    }
    dst = sf_active;
    for (unsigned p = 0; p < SF_ST_WATCH; p++) {
        expected[p] = sf_rd32(SF_ST_BASE + (hwaddr)p * SF_ST_PAGE);
    }
    if (!sf_make_fixed_layers(mon, all_ok, lower_layers) ||
        sf_anchor_declare(sf_active->id, &err) < 0) {
        goto fail;
    }
    lower = sf_active;
    if (!sf_make_fixed_layers(mon, all_ok, tail_layers)) {
        goto fail;
    }

    /* Reaching the upper anchor reads the active-to-lower divergence record
     * plus the lower-to-upper anchor delta. The leg to dst is charged separately. */
    lower_reach = sf_anchor_view_to(lower);
    upper_delta = sf_anchor_delta_len(lower);
    upper_cost = lower_reach + upper_delta + upper_slots;
    lower_cost = lower_reach + lower_slots;
    before = sf_count_mismatch(expected, SF_ST_WATCH);
    if (sf_snap_delta_restore(dst->id, &err) < 0) {
        goto fail;
    }
    wrong = sf_count_mismatch(expected, SF_ST_WATCH);
    cr = sf_restore_last_cross();
    ok = before == SF_ST_WATCH && wrong == 0 &&
         lower_reach == SF_ST_WATCH && upper_delta == SF_ST_WATCH &&
         (prefer_upper ? upper_cost < lower_cost : lower_cost < upper_cost) &&
         cr->anchor_id == (int)(prefer_upper ? upper->id : lower->id) &&
         cr->enum_slots == (prefer_upper ? upper_slots : lower_slots) &&
         cr->cost == (prefer_upper ? upper_cost : lower_cost) &&
         cr->lca_cost == lower_slots + tail_layers * SF_ST_WATCH;
    snprintf(buf, sizeof(buf), "anchor=%d upper=%u lower=%u enum_slots=%zu "
             "upper_leg=%zu lower_leg=%zu lower_reach=%zu upper_delta=%zu "
             "upper_cost=%zu lower_cost=%zu chosen_cost=%zu lca_cost=%zu before=%u wrong=%u",
             cr->anchor_id, upper->id, lower->id, cr->enum_slots,
             upper_slots, lower_slots, lower_reach, upper_delta,
             upper_cost, lower_cost, cr->cost, cr->lca_cost, before, wrong);
    report(mon, all_ok, name, ok, buf);
    return;

fail:
    report(mon, all_ok, name, false, err ? error_get_pretty(err) : "could not build fixture");
    error_free(err);
}

static uint64_t sf_st_thread_cpu_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* Deep-chain micro-benchmark (plan 2026-08-29-03 T5), READ-OUT ONLY — no
 * verdict, it only prints. One group = one point on two independent axes:
 *   ancestor / @sibling — the restore target is below the chain (LCA = dst), or
 *     on the other leg of a fork at the root (LCA = root, both legs walked).
 *   cold / @hot — the @depth layers in between save nothing (built with the
 *     guest stopped), or each save the whole working set (a guest slice runs
 *     before every layer). Those are the two ends of the alternating walk's
 *     range: cold pages resolve in one hop, hot pages hop per layer.
 * The divergent set is the same at every depth, so a shallow/deep pair of
 * numbers within one group answers one question: does the cost follow the
 * chain length.
 */
static void sf_snap_deep_chain_bench(Monitor *mon, const char *group,
                                     unsigned depth, bool hot, bool sibling)
{
    Error *err = NULL;
    bool ok = true;
    SfSnapNode *dst, *root;
    uint64_t w0, w1, c0, c1;

    if (!sf_snap_root(mon, NULL)) {
        return;
    }
    root = sf_active;
    while (root->parent) { root = root->parent; }
    sf_run_guest_ms(20);
    dst = sf_make_layer(mon, &ok);      /* the restore target */
    if (!dst) {
        return;
    }
    if (sibling) {
        /* Stack the chain on the OTHER leg: back to root first, so the restore
         * at the end has LCA = root and walks both legs. */
        sf_snap_delta_restore(root->id, &err);
        error_free(err);
        err = NULL;
    }
    for (unsigned k = 0; k < depth; k++) {
        SfSnapNode *n;

        if (hot) {
            sf_run_guest_ms(2);   /* so this layer saves the working set too */
        }
        n = sf_snap_build_diff(sf_active, true, NULL, NULL, &err);
        if (!n) {
            error_free(err);
            return;
        }
        sf_active = n;
    }
    sf_run_guest_ms(20);       /* the divergent set, identical at every depth */
    w0 = g_get_monotonic_time();
    c0 = sf_st_thread_cpu_ns();
    sf_snap_delta_restore(dst->id, &err);
    c1 = sf_st_thread_cpu_ns();
    w1 = g_get_monotonic_time();
    error_free(err);
    monitor_printf(mon, "sf: selftest[G deep-chain %s depth=%u]: restore wall=%.1fus "
                   "restore_cpu=%.1fus (read-out only, no verdict)\n",
                   group, depth, (double)(w1 - w0), (c1 - c0) / 1000.0);
}

/* Fifth LOCATE shape (plan 2026-08-29-03 §7「待补读数」): the page is written
 * MANY times on the src leg, the dst leg never has it, and the copy the LCA sees
 * is FAR above the LCA. That is the shape the four groups above never produce —
 * in all of them the src-side answer sits at or just above the LCA — so it is
 * the one that says what the up-from-L walk costs when it has to climb.
 *
 *   root -> N1 (owns the whole working set)   <- the copy every walk must reach
 *        -> @depth silent layers              <- the climb
 *        -> L (fork)
 *             +-- T   (empty diff: the dst leg has nothing)
 *             +-- A1..A5 (a guest slice before each: every one rewrites the set)
 *
 * Verdict on correctness (T must see N1's copy), read-out on the cost.
 */
static void sf_snap_locate_far_bench(Monitor *mon, bool *all_ok, unsigned depth)
{
    Error *err = NULL;
    bool ok = true;
    SfSnapNode *n1, *lca, *t;
    uint32_t v1;
    uint64_t w0, w1, c0, c1;
    char buf[192];

    if (!sf_snap_root(mon, NULL)) {
        *all_ok = false;
        return;
    }
    sf_run_guest_ms(20);
    v1 = sf_rd32(SF_ST_BASE);
    n1 = sf_make_layer(mon, &ok);          /* owns the working set at value v1 */
    if (!n1) {
        return;
    }
    for (unsigned k = 0; k < depth; k++) { /* guest stopped => empty diffs */
        if (!sf_make_layer(mon, &ok)) {
            return;
        }
    }
    lca = sf_active;
    t = sf_make_layer(mon, &ok);           /* dst leg: empty */
    if (!t) {
        return;
    }
    sf_snap_delta_restore(lca->id, &err); error_free(err); err = NULL;
    for (unsigned k = 0; k < 5; k++) {     /* src leg: rewrites the set 5 times */
        sf_run_guest_ms(2);
        if (!sf_make_layer(mon, &ok)) {
            return;
        }
    }
    sf_run_guest_ms(20);
    w0 = g_get_monotonic_time();
    c0 = sf_st_thread_cpu_ns();
    sf_snap_delta_restore(t->id, &err); error_free(err); err = NULL;
    c1 = sf_st_thread_cpu_ns();
    w1 = g_get_monotonic_time();
    /* T's branch never wrote the page, so what T sees is N1's copy — the one
     * @depth silent layers above the fork. */
    ok = (sf_rd32(SF_ST_BASE) == v1);
    snprintf(buf, sizeof(buf), "%s depth=%u restore wall=%.1fus restore_cpu=%.1fus "
             "(got=%u want=%u)", ok ? "T sees the far copy" : "BUG: wrong copy",
             depth, (double)(w1 - w0), (c1 - c0) / 1000.0,
             sf_rd32(SF_ST_BASE), v1);
    report(mon, all_ok, "G5 locate-far (A leg rewritten, T leg empty)", ok, buf);
}

static void sf_selftest_snap(Monitor *mon, bool *all_ok)
{
    char buf[192];
    Error *err = NULL;

    if (!kvm_enabled() || (!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode()))) {
        monitor_printf(mon, "sf: selftest[snap 1-4]: SKIPPED "
                       "(needs KVM + dirty ring + running guest)\n");
        return;
    }

    /* ---- Case A: cross-layer resolve + same-layer loop + resolve teeth ---- */
    {
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; return; }
        uint32_t v0 = sf_rd32(SF_ST_BASE);
        sf_run_guest_ms(20);
        uint32_t v1 = sf_rd32(SF_ST_BASE);
        SfSnapNode *L1 = sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20);
        uint32_t v2 = sf_rd32(SF_ST_BASE);
        SfSnapNode *L2 = sf_make_layer(mon, all_ok);
        if (!L1 || !L2) { return; }

        /* cross-layer: active=L2 → restore L1 ⇒ P0 must be L1's value v1. */
        sf_snap_delta_restore(L1->id, &err); error_free(err); err = NULL;
        bool cross = (sf_rd32(SF_ST_BASE) == v1);

        /* same-layer loop: active=L1, dirty, restore L1 ⇒ P0 stays v1. */
        sf_run_guest_ms(20);
        uint32_t v3 = sf_rd32(SF_ST_BASE);
        sf_snap_delta_restore(L1->id, &err); error_free(err); err = NULL;
        bool same = (sf_rd32(SF_ST_BASE) == v1) && (v3 != v1);
        (void)v0; (void)v2;

        snprintf(buf, sizeof(buf), "cross=%d same-layer=%d (v1=%u v3=%u -> %u)",
                 cross, same, v1, v3, sf_rd32(SF_ST_BASE));
        report(mon, all_ok, "A cross+same-layer resolve", cross && same, buf);

        /* teeth: resolve skips L1 → restore L1 gives root's v0, not v1. */
        sf_resolve_inject_skip_node(L1->id);
        /* re-run to rebuild a leaf above L1 so src != dst. */
        sf_run_guest_ms(20);
        SfSnapNode *L2b = sf_make_layer(mon, all_ok);
        if (L2b) {
            sf_snap_delta_restore(L1->id, &err); error_free(err); err = NULL;
            uint32_t got = sf_rd32(SF_ST_BASE);
            bool teeth = (got != v1);
            snprintf(buf, sizeof(buf), "%s (got=%u want=%u v0=%u)",
                     teeth ? "RED detected" : "BUG: resolve skip hidden",
                     got, v1, v0);
            report(mon, all_ok, "A-neg resolve-skip teeth", teeth, buf);
        }
        sf_resolve_inject_skip_node(0xFFFFFFFFU);
    }

    /* ---- Case B: save-integrity teeth (drop a diff page) ---- */
    {
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; return; }
        uint32_t v0 = sf_rd32(SF_ST_BASE);
        void *host0 = sf_gpa_to_host(SF_ST_BASE);
        /* Drop P0 from every drain (incl. ring-full auto-drains during the run)
         * so build_diff never sees it → L1's diff omits P0. */
        sf_track_inject_drop(host0);
        sf_run_guest_ms(20);
        uint32_t v1 = sf_rd32(SF_ST_BASE);
        SfSnapNode *L1 = sf_make_layer(mon, all_ok);
        sf_track_inject_drop(NULL);
        if (!L1) { return; }
        sf_run_guest_ms(20);
        sf_snap_delta_restore(L1->id, &err); error_free(err); err = NULL;
        uint32_t got = sf_rd32(SF_ST_BASE);
        /* L1 missed P0 ⇒ restore resolves to root v0, not the saved v1. */
        bool teeth = (got != v1);
        snprintf(buf, sizeof(buf), "%s (got=%u v0=%u saved-v1=%u)",
                 teeth ? "RED detected" : "BUG: dropped page hidden",
                 got, v0, v1);
        report(mon, all_ok, "B save-integrity teeth", teeth, buf);
    }

    /* ---- Case C: multi-level undo (chain → root) ---- */
    {
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; return; }
        uint32_t v0 = sf_rd32(SF_ST_BASE);
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20); SfSnapNode *L3 = sf_make_layer(mon, all_ok);
        if (!L3) { return; }
        sf_run_guest_ms(20);
        /* restore all the way back to root ⇒ P0 == v0. */
        SfSnapNode *root = sf_active;
        while (root->parent) { root = root->parent; }
        sf_snap_delta_restore(root->id, &err); error_free(err); err = NULL;
        uint32_t got = sf_rd32(SF_ST_BASE);
        bool ok = (got == v0);
        snprintf(buf, sizeof(buf), "%s (got=%u v0=%u)",
                 ok ? "rolled back to root" : "BUG: not root value", got, v0);
        report(mon, all_ok, "C multi-level undo", ok, buf);
    }

    /* Case D (per-page HOT blind-spot) retired: HOT is subsumed by the flat
     * store's BLIND policy (whole plan kept), verified KVM-free by the R3
     * flat-store case; save-integrity teeth are Case B. */

    /* ---- Case E (T8): tree fork + cross-sibling restore + resolve teeth ---- */
    {
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; return; }
        uint32_t v0 = sf_rd32(SF_ST_BASE);
        sf_run_guest_ms(20);
        uint32_t v1 = sf_rd32(SF_ST_BASE);
        SfSnapNode *L1 = sf_make_layer(mon, all_ok);   /* branch 1: P0 = v1 */
        if (!L1) { return; }
        SfSnapNode *root = sf_active;
        while (root->parent) { root = root->parent; }

        /* back to root, build a sibling L2 (fork). */
        sf_snap_delta_restore(root->id, &err); error_free(err); err = NULL;
        sf_run_guest_ms(20);
        uint32_t v2 = sf_rd32(SF_ST_BASE);
        SfSnapNode *L2 = sf_make_layer(mon, all_ok);   /* branch 2: P0 = v2 */
        if (!L2) { return; }

        /* cross-sibling: active=L2 → restore L1 ⇒ P0 must be L1's v1 (not L2's
         * v2, not root's v0). This exercises the dst-side path union + resolve
         * walking across the fork. */
        sf_snap_delta_restore(L1->id, &err); error_free(err); err = NULL;
        bool cross = (sf_rd32(SF_ST_BASE) == v1) && (v1 != v2) && (v1 != v0);

        /* teeth: resolve skips L1 → restore L1 yields root's v0, not v1. */
        sf_snap_delta_restore(L2->id, &err); error_free(err); err = NULL; /* active=L2 */
        sf_resolve_inject_skip_node(L1->id);
        sf_snap_delta_restore(L1->id, &err); error_free(err); err = NULL;
        uint32_t got = sf_rd32(SF_ST_BASE);
        bool teeth = (got != v1);
        sf_resolve_inject_skip_node(0xFFFFFFFFU);
        (void)v2;
        snprintf(buf, sizeof(buf), "cross-sibling=%d teeth=%s (got=%u want=%u v0=%u)",
                 cross, teeth ? "RED detected" : "BUG: resolve skip hidden",
                 got, v1, v0);
        report(mon, all_ok, "E tree fork cross-sibling", cross && teeth, buf);
    }

    /* ---- Case F (plan 2026-08-29-03 T2): switching the active node costs no
     * reprotect. Window 1 pays the one arm-time REPROTECT_ALL, so every page the
     * guest writes faults in once; window 2 sits right after a
     * build_diff(activate=true) boundary and must fault ~none, because the
     * candidate set and the writable leaves survive the switch. The same case
     * shows the dirty bookkeeping did not go missing with the reprotect: write
     * then snapshot then write then restore lands back on the snapshot values.
     * wp-cold only, since the other modes reprotect by design. */
    if (sf_track_mode() == SF_WP_COLD) {
        uint32_t *exp = g_new(uint32_t, SF_ST_WATCH);
        uint64_t pf0, pf1, pf2, pf3, first, after;
        SfSnapNode *L1;
        uint32_t mism;
        bool ok;

        if (!sf_snap_root(mon, NULL)) {
            *all_ok = false;
            g_free(exp);
            return;
        }
        pf0 = sf_kvm_vcpu_stat_sum("pf_taken");
        sf_run_guest_ms(20);
        pf1 = sf_kvm_vcpu_stat_sum("pf_taken");

        L1 = sf_make_layer(mon, all_ok);   /* the active switch under test */
        if (!L1) {
            g_free(exp);
            return;
        }
        for (uint32_t i = 0; i < SF_ST_WATCH; i++) {
            exp[i] = sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE);
        }
        pf2 = sf_kvm_vcpu_stat_sum("pf_taken");
        sf_run_guest_ms(20);
        pf3 = sf_kvm_vcpu_stat_sum("pf_taken");

        sf_snap_delta_restore(L1->id, &err); error_free(err); err = NULL;
        mism = sf_count_mismatch(exp, SF_ST_WATCH);
        first = pf1 - pf0;
        after = pf3 - pf2;
        ok = (first > 0) && (after * 4 < first) && (mism == 0);
        snprintf(buf, sizeof(buf), "%s: pf first-window=%llu after-switch=%llu, "
                 "rollback-wrong=%u",
                 ok ? "candidates survived the switch" : "BUG",
                 (unsigned long long)first, (unsigned long long)after, mism);
        report(mon, all_ok, "F active-switch keeps candidates", ok, buf);
        g_free(exp);
    } else {
        monitor_printf(mon, "sf: selftest[F active-switch keeps candidates]: "
                       "SKIPPED (wp-cold only)\n");
    }

    /* ---- Case H: the anchor layer. Coming back to an anchor must land on
     * exactly its values, and must do it off the layer (anchor_pages > 0)
     * rather than by enumerating the chain. Three shapes, one per thing the
     * layer added: a plain anchor above the active node; an anchor declared on
     * a node the guest has already left; and an anchor on ANOTHER branch, which
     * the old运行期 anchor stack refused outright. ---- */
    {
        uint32_t *exp = g_new(uint32_t, SF_ST_WATCH);
        uint32_t *exp2 = g_new(uint32_t, SF_ST_WATCH);
        SfSnapNode *a1, *x, *root;
        size_t used;
        bool ok;

        if (!sf_snap_root(mon, NULL)) { *all_ok = false; g_free(exp); g_free(exp2); return; }
        root = sf_active;
        sf_run_guest_ms(20);
        a1 = sf_make_layer(mon, all_ok);              /* the anchor */
        if (!a1 || sf_anchor_declare(a1->id, &err) < 0) {
            monitor_printf(mon, "sf: selftest[H]: anchor declare FAILED: %s\n",
                           err ? error_get_pretty(err) : "no node");
            error_free(err); err = NULL;
            *all_ok = false;
            g_free(exp); g_free(exp2);
            return;
        }
        for (uint32_t i = 0; i < SF_ST_WATCH; i++) {
            exp[i] = sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE);
        }
        /* Two more layers of writes, then back to the anchor. */
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20);
        sf_snap_delta_restore(a1->id, &err); error_free(err); err = NULL;
        used = sf_restore_last_cross()->anchor_pages;
        ok = (sf_count_mismatch(exp, SF_ST_WATCH) == 0) && used > 0;
        snprintf(buf, sizeof(buf), "%s: anchor_pages=%zu wrong=%u",
                 ok ? "back on the anchor's values" : "BUG",
                 used, sf_count_mismatch(exp, SF_ST_WATCH));
        report(mon, all_ok, "H anchor restore (single)", ok, buf);

        /* H2: anchor a node the guest has already left. X is built, two more
         * layers are stacked on it, and only THEN is it declared — its delta is
         * merged out of the plain nodes in between rather than grown by the
         * writes, which is the half of the layer an active-only anchor never
         * exercised. Coming back to X must land on X's values. */
        sf_run_guest_ms(20);
        x = sf_make_layer(mon, all_ok);
        if (!x) { *all_ok = false; g_free(exp); g_free(exp2); return; }
        for (uint32_t i = 0; i < SF_ST_WATCH; i++) {
            exp2[i] = sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE);
        }
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20);
        if (sf_anchor_declare(x->id, &err) < 0) {
            monitor_printf(mon, "sf: selftest[H2]: anchor on a left node FAILED: %s\n",
                           err ? error_get_pretty(err) : "?");
            error_free(err); err = NULL;
            *all_ok = false;
            g_free(exp); g_free(exp2);
            return;
        }
        sf_snap_delta_restore(x->id, &err); error_free(err); err = NULL;
        used = sf_restore_last_cross()->anchor_pages;
        ok = (sf_count_mismatch(exp2, SF_ST_WATCH) == 0) && used > 0;
        snprintf(buf, sizeof(buf), "%s: anchor_pages=%zu wrong=%u",
                 ok ? "anchored a node already left" : "BUG",
                 used, sf_count_mismatch(exp2, SF_ST_WATCH));
        report(mon, all_ok, "H2 anchor on a non-active node", ok, buf);

        /* H3: cross-sibling. Back to the root, grow a second branch, and restore
         * onto the anchor sitting on the FIRST one. The anchor is neither an
         * ancestor nor a descendant of the active node — the shape the old
         * fail-stop refused — and it still has to come off the layer. */
        sf_snap_delta_restore(root->id, &err); error_free(err); err = NULL;
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20);
        sf_snap_delta_restore(a1->id, &err); error_free(err); err = NULL;
        used = sf_restore_last_cross()->anchor_pages;
        ok = (sf_count_mismatch(exp, SF_ST_WATCH) == 0) && used > 0 &&
             sf_restore_last_cross()->anchor_id == (int)a1->id;
        snprintf(buf, sizeof(buf), "%s: anchor=%d want=%u anchor_pages=%zu wrong=%u",
                 ok ? "onto an anchor on the other branch" : "BUG",
                 sf_restore_last_cross()->anchor_id, a1->id, used,
                 sf_count_mismatch(exp, SF_ST_WATCH));
        report(mon, all_ok, "H3 cross-sibling anchor restore", ok, buf);
        g_free(exp);
        g_free(exp2);
    }

    /* ---- Case H4/H5/H6 (plan 2026-08-29-03 §7 R4, skip-list start rule): a
     * restore starts from the CHEAPEST candidate, so a hop that would not
     * shorten the work is not taken. Three shapes: a single anchor 30 layers
     * above the target, which loses to the one layer an LCA walk would read
     * (H4); three anchors, of which the one 4 layers below the target is the
     * cheapest (H5); and an anchor one layer below the target, which beats
     * walking the whole active->target chain (H6). Each catches a rule that
     * ignores cost in a different way: always take an anchor (H4), take the
     * deepest one (H5), never look below the target (H6). ---- */
    {
        uint32_t *exp = g_new(uint32_t, SF_ST_WATCH);
        const SfCrossReadout *cr;
        SfSnapNode *a1, *a2, *dst, *top;
        size_t want;
        bool ok;

        /* H4: one shallow anchor at root+2, target = active-1. Starting there
         * would cost its divergence set plus the 30 layers down to the target;
         * the plain LCA walk costs the single layer between target and active,
         * so no anchor takes part. */
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; g_free(exp); return; }
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20);
        if (!sf_make_layer(mon, all_ok) || sf_anchor_declare(sf_active->id, &err) < 0) {
            monitor_printf(mon, "sf: selftest[H4]: anchor declare FAILED: %s\n",
                           err ? error_get_pretty(err) : "no node");
            error_free(err); err = NULL;
            *all_ok = false;
            g_free(exp);
            return;
        }
        sf_make_hot_layers(mon, all_ok, 30);
        dst = sf_active;                       /* the restore target: active-1 */
        for (uint32_t i = 0; i < SF_ST_WATCH; i++) {
            exp[i] = sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE);
        }
        sf_run_guest_ms(20);                   /* a full working set on top */
        top = sf_make_layer(mon, all_ok);
        if (!top) { *all_ok = false; g_free(exp); return; }
        want = top->ram.n_pages;
        sf_run_guest_ms(20);
        sf_snap_delta_restore(dst->id, &err); error_free(err); err = NULL;
        cr = sf_restore_last_cross();
        ok = (sf_count_mismatch(exp, SF_ST_WATCH) == 0) && want > 0 &&
             cr->anchor_id == -1 && cr->t_pages == 0 && cr->enum_slots == want;
        snprintf(buf, sizeof(buf), "%s: anchor=%d enum_slots=%zu want=%zu "
                 "t_pages=%zu wrong=%u",
                 ok ? "one layer, no anchor" : "BUG", cr->anchor_id,
                 cr->enum_slots, want, cr->t_pages,
                 sf_count_mismatch(exp, SF_ST_WATCH));
        report(mon, all_ok, "H4 a distant anchor loses to the LCA walk", ok, buf);

        /* H5: three anchors, target between the shallowest and the other two.
         * Every candidate costs one working set (its divergence set) plus one
         * per layer of leg, so the cheapest is a2 at 4 layers below the target
         * (a1 is 6 above, a3 is 7 below), and exactly the a2->target stretch
         * may be enumerated. */
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; g_free(exp); return; }
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20);
        if (!sf_make_layer(mon, all_ok) || sf_anchor_declare(sf_active->id, &err) < 0) {
            error_free(err); err = NULL; *all_ok = false; g_free(exp); return;
        }
        a1 = sf_active;                        /* anchor ABOVE the target */
        sf_make_hot_layers(mon, all_ok, 6);    /* longer than the a2 stretch, so
                                                * starting at a1 also shows up in
                                                * enum_slots, not just in the id */
        dst = sf_active;                       /* the restore target */
        for (uint32_t i = 0; i < SF_ST_WATCH; i++) {
            exp[i] = sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE);
        }
        want = sf_make_hot_layers(mon, all_ok, 4);   /* the a2->target stretch */
        if (sf_anchor_declare(sf_active->id, &err) < 0) {
            error_free(err); err = NULL; *all_ok = false; g_free(exp); return;
        }
        a2 = sf_active;                        /* closest anchor BELOW target */
        sf_make_hot_layers(mon, all_ok, 3);
        if (sf_anchor_declare(sf_active->id, &err) < 0) {     /* a3: deeper still */
            error_free(err); err = NULL; *all_ok = false; g_free(exp); return;
        }
        sf_make_hot_layers(mon, all_ok, 3);
        sf_run_guest_ms(20);
        sf_snap_delta_restore(dst->id, &err); error_free(err); err = NULL;
        cr = sf_restore_last_cross();
        /* anchor_pages is a read-out, not a verdict: this chain rewrites the
         * same working set every layer, so the a2->target stretch already
         * claims every page the divergence set would have. H/H2/H3 are where
         * the set itself is under test. */
        ok = (sf_count_mismatch(exp, SF_ST_WATCH) == 0) && want > 0 &&
             cr->anchor_id == (int)a2->id && cr->enum_slots == want;
        snprintf(buf, sizeof(buf), "%s: anchor=%d want_a2=%u (a1=%u) "
                 "enum_slots=%zu want=%zu anchor_pages=%zu wrong=%u",
                 ok ? "closest anchor below" : "BUG", cr->anchor_id, a2->id,
                 a1->id, cr->enum_slots, want, cr->anchor_pages,
                 sf_count_mismatch(exp, SF_ST_WATCH));
        report(mon, all_ok, "H5 cheapest of three anchors", ok, buf);

        /* H6: the target is ABOVE an anchor, one layer up. The hop costs the
         * divergence set plus that one layer; walking from the LCA costs the
         * whole active->target chain, which is what a rule that only ever
         * looked upward would do. Everything below the anchor comes off its
         * divergence set, so the only thing enumerated is its own layer. */
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; g_free(exp); return; }
        sf_run_guest_ms(20);
        top = sf_make_layer(mon, all_ok);      /* the restore target: root+1 */
        if (!top) { *all_ok = false; g_free(exp); return; }
        for (uint32_t i = 0; i < SF_ST_WATCH; i++) {
            exp[i] = sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE);
        }
        sf_run_guest_ms(20);
        if (!sf_make_layer(mon, all_ok) || sf_anchor_declare(sf_active->id, &err) < 0) {
            error_free(err); err = NULL; *all_ok = false; g_free(exp); return;
        }
        a2 = sf_active;                        /* the anchor, one below target */
        want = a2->ram.n_pages;                /* its own layer, and no more */
        sf_make_hot_layers(mon, all_ok, 5);
        sf_run_guest_ms(20);
        sf_snap_delta_restore(top->id, &err); error_free(err); err = NULL;
        cr = sf_restore_last_cross();
        ok = (sf_count_mismatch(exp, SF_ST_WATCH) == 0) && want > 0 &&
             cr->anchor_id == (int)a2->id && cr->enum_slots == want;
        snprintf(buf, sizeof(buf), "%s: anchor=%d want=%u enum_slots=%zu "
                 "want_slots=%zu anchor_pages=%zu wrong=%u",
                 ok ? "skipped down to the anchor" : "BUG", cr->anchor_id,
                 a2->id, cr->enum_slots, want, cr->anchor_pages,
                 sf_count_mismatch(exp, SF_ST_WATCH));
        report(mon, all_ok, "H6 target above an anchor skips to it", ok, buf);
        g_free(exp);
    }

    /* ---- Case H7..H11 (plan 2026-08-29-03 §7 R4, cost-based start point): the
     * restore starts from whichever candidate costs least — the plain LCA walk,
     * or a hop onto some live anchor's divergence set, from either side of the
     * target. Cost is in slot entries: |diverged| plus the leg that is left
     * (anchor -> target below, target -> anchor above). Five shapes, each
     * catching a different wrong rule: only-look-below (H7, H10, H11),
     * always-take-an-anchor (H8, H9), and take-the-nearest-anchor (H11). ---- */
    {
        uint32_t *exp = g_new(uint32_t, SF_ST_WATCH);
        const SfCrossReadout *cr;
        SfSnapNode *a, *a_lo, *a_up, *dst, *top;
        size_t want, lo_leg, up_leg;
        bool ok;

        /* H7: hot chain, anchor at root+2, target 5 layers BELOW it. Starting
         * from the anchor costs its divergence set plus those 5 layers; the
         * plain LCA walk costs the whole 35-layer chain below the target. */
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; g_free(exp); return; }
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20);
        if (!sf_make_layer(mon, all_ok) || sf_anchor_declare(sf_active->id, &err) < 0) {
            monitor_printf(mon, "sf: selftest[H7]: anchor declare FAILED: %s\n",
                           err ? error_get_pretty(err) : "no node");
            error_free(err); err = NULL; *all_ok = false; g_free(exp); return;
        }
        a = sf_active;                              /* the anchor, at root+2 */
        want = sf_make_hot_layers(mon, all_ok, 5);  /* the anchor -> target leg */
        dst = sf_active;
        for (uint32_t i = 0; i < SF_ST_WATCH; i++) {
            exp[i] = sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE);
        }
        sf_make_hot_layers(mon, all_ok, 30);        /* what an LCA walk would read */
        sf_run_guest_ms(20);
        sf_snap_delta_restore(dst->id, &err); error_free(err); err = NULL;
        cr = sf_restore_last_cross();
        ok = (sf_count_mismatch(exp, SF_ST_WATCH) == 0) && want > 0 &&
             cr->anchor_id == (int)a->id && cr->enum_slots == want;
        snprintf(buf, sizeof(buf), "%s: anchor=%d want=%u enum_slots=%zu "
                 "want_slots=%zu cost=%zu lca_cost=%zu wrong=%u",
                 ok ? "hopped onto the anchor above" : "BUG", cr->anchor_id,
                 a->id, cr->enum_slots, want, cr->cost, cr->lca_cost,
                 sf_count_mismatch(exp, SF_ST_WATCH));
        report(mon, all_ok, "H7 target below an anchor starts from it", ok, buf);

        /* H8: same chain and same anchor, target = active-1. The anchor is now
         * 35 layers away while the LCA is one: the cheapest start is neither
         * anchor nor divergence set, just the one layer between them. */
        sf_make_hot_layers(mon, all_ok, 30);
        dst = sf_active;
        for (uint32_t i = 0; i < SF_ST_WATCH; i++) {
            exp[i] = sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE);
        }
        sf_run_guest_ms(20);
        top = sf_make_layer(mon, all_ok);
        if (!top) { *all_ok = false; g_free(exp); return; }
        want = top->ram.n_pages;
        sf_run_guest_ms(20);
        sf_snap_delta_restore(dst->id, &err); error_free(err); err = NULL;
        cr = sf_restore_last_cross();
        ok = (sf_count_mismatch(exp, SF_ST_WATCH) == 0) && want > 0 &&
             cr->anchor_id == -1 && cr->t_pages == 0 && cr->enum_slots == want;
        snprintf(buf, sizeof(buf), "%s: anchor=%d enum_slots=%zu want=%zu "
                 "t_pages=%zu cost=%zu lca_cost=%zu wrong=%u",
                 ok ? "one layer, straight from the LCA" : "BUG", cr->anchor_id,
                 cr->enum_slots, want, cr->t_pages, cr->cost, cr->lca_cost,
                 sf_count_mismatch(exp, SF_ST_WATCH));
        report(mon, all_ok, "H8 far anchor loses to the plain LCA walk", ok, buf);

        /* H9/H10 have the same page set at every layer and opposite costs. */
        sf_test_between_anchors(mon, all_ok,
                                "H9 between two anchors, cheaper one is below",
                                6, 2, false);
        sf_test_between_anchors(mon, all_ok,
                                "H10 between two anchors, cheaper one is above",
                                2, 6, true);

        /* H11: cheapest, not nearest. The lower anchor is ONE layer below the
         * target but that layer holds a whole working set; the upper one is
         * four layers above, across layers the guest never ran through, so its
         * leg is empty and its divergence set is the same working set. Cost
         * decides: |div| + 0 beats |div| + one working set, even though the
         * loser is the nearer anchor by every layer count. */
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; g_free(exp); return; }
        sf_run_guest_ms(20); sf_make_layer(mon, all_ok);
        sf_run_guest_ms(20);
        if (!sf_make_layer(mon, all_ok) || sf_anchor_declare(sf_active->id, &err) < 0) {
            error_free(err); err = NULL; *all_ok = false; g_free(exp); return;
        }
        a_up = sf_active;
        up_leg = 0;
        for (int k = 0; k < 4; k++) {           /* cold layers: the guest is stopped */
            SfSnapNode *c = sf_make_layer(mon, all_ok);
            if (!c) { *all_ok = false; g_free(exp); return; }
            up_leg += c->ram.n_pages;
        }
        dst = sf_active;                        /* the target: last of the cold run */
        for (uint32_t i = 0; i < SF_ST_WATCH; i++) {
            exp[i] = sf_rd32(SF_ST_BASE + (hwaddr)i * SF_ST_PAGE);
        }
        lo_leg = sf_make_hot_layers(mon, all_ok, 1);   /* one FAT layer below dst */
        if (sf_anchor_declare(sf_active->id, &err) < 0) {
            error_free(err); err = NULL; *all_ok = false; g_free(exp); return;
        }
        a_lo = sf_active;                       /* the nearest anchor by layers */
        sf_make_hot_layers(mon, all_ok, 3);
        sf_run_guest_ms(20);
        sf_snap_delta_restore(dst->id, &err); error_free(err); err = NULL;
        cr = sf_restore_last_cross();
        ok = (sf_count_mismatch(exp, SF_ST_WATCH) == 0) && lo_leg > up_leg &&
             cr->anchor_id == (int)a_up->id && cr->enum_slots == up_leg;
        snprintf(buf, sizeof(buf), "%s: anchor=%d want_up=%u (nearer lo=%u) "
                 "enum_slots=%zu up_leg=%zu lo_leg=%zu cost=%zu lca_cost=%zu wrong=%u",
                 ok ? "cheapest, not nearest" : "BUG", cr->anchor_id,
                 a_up->id, a_lo->id, cr->enum_slots, up_leg, lo_leg,
                 cr->cost, cr->lca_cost, sf_count_mismatch(exp, SF_ST_WATCH));
        report(mon, all_ok, "H11 cheapest start beats the nearest anchor", ok, buf);
        g_free(exp);
    }

    /* ---- Case I (plan 2026-08-29-03 §7): versions[] is a lazy cache. Forget
     * every entry (what a cold start starts from) and the next ask must find
     * the copy by walking up from active — Bloom test per level, bsearch where
     * it says maybe. The page under test is owned SEVERAL layers up, so an
     * up-walk that stops early (or answers "the root") gives the wrong value. */
    {
        SfSnapNode *l1;
        uint32_t v1, got;
        bool ok;

        if (!sf_snap_root(mon, NULL)) { *all_ok = false; return; }
        uint32_t v0 = sf_rd32(SF_ST_BASE);
        sf_run_guest_ms(20);
        v1 = sf_rd32(SF_ST_BASE);
        l1 = sf_make_layer(mon, all_ok);      /* the only node that owns P0 */
        if (!l1) { return; }
        sf_make_layer(mon, all_ok);           /* guest stopped => empty diffs */
        sf_make_layer(mon, all_ok);
        sf_backing_forget_versions();         /* everything unknown again */
        sf_run_guest_ms(20);                  /* dirty P0 away from v1 */
        sf_tst_rollback();                    /* in-place: resolves through the fill */
        got = sf_rd32(SF_ST_BASE);
        ok = (got == v1) && (v1 != v0);
        snprintf(buf, sizeof(buf), "%s (got=%u want=%u v0=%u)",
                 ok ? "lazy fill found the owner 3 layers up" : "BUG",
                 got, v1, v0);
        report(mon, all_ok, "I lazy version fill (Bloom up-walk)", ok, buf);
    }

    /* ---- G (plan 2026-08-29-03 T5): deep-chain micro-benchmark. Read-out only
     * (no verdict — the verdict is the plan's): same divergent set, chain depth
     * 10 vs 300 between src and dst, in four groups (cold/hot × ancestor/
     * sibling). The cold groups say whether the cost follows the depth; the hot
     * ones say what it costs when every layer on the path stores the whole
     * working set, i.e. when the legs have depth × |set| indices to enumerate. */
    sf_snap_deep_chain_bench(mon, "cold-ancestor", 10,  false, false);
    sf_snap_deep_chain_bench(mon, "cold-ancestor", 300, false, false);
    sf_snap_deep_chain_bench(mon, "hot-ancestor",  10,  true,  false);
    sf_snap_deep_chain_bench(mon, "hot-ancestor",  300, true,  false);
    sf_snap_deep_chain_bench(mon, "cold-sibling",  10,  false, true);
    sf_snap_deep_chain_bench(mon, "cold-sibling",  300, false, true);
    sf_snap_deep_chain_bench(mon, "hot-sibling",   10,  true,  true);
    sf_snap_deep_chain_bench(mon, "hot-sibling",   300, true,  true);
    sf_snap_locate_far_bench(mon, all_ok, 10);
    sf_snap_locate_far_bench(mon, all_ok, 300);
}

/* ---- M3 NO_RESTORE + tripwire (T5, plan 2026-07-06-06 §3 case 7) -------- */

static void sf_selftest_tripwire(Monitor *mon, bool *all_ok)
{
    char buf[192];
    Error *err = NULL;
    void *host0;
    uint32_t v0, h = 0xDEADBEEFu;

    if (!kvm_enabled() || (!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode()))) {
        monitor_printf(mon, "sf: selftest[7 NO_RESTORE+tripwire]: SKIPPED "
                       "(needs KVM + dirty ring)\n");
        return;
    }

    host0 = sf_gpa_to_host(SF_ST_BASE);

    /* ---- (a) excluded page: host write does NOT trip; restore keeps host val ---- */
    {
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; return; }
        v0 = sf_rd32(SF_ST_BASE);
        sf_shm_clear();
        sf_shm_register((uint64_t)(uintptr_t)host0, SF_ST_PAGE);

        sf_tripwire_reset_count();
        cpu_physical_memory_write(SF_ST_BASE, &h, sizeof(h));   /* host write via API */
        bool no_trip = (sf_tripwire_count() == 0);              /* excluded → 放行 */

        sf_snap_delta_restore(sf_active->id, &err); error_free(err); err = NULL;
        uint32_t got = sf_rd32(SF_ST_BASE);
        bool kept = (got == h) && (h != v0);                    /* not rolled back */
        snprintf(buf, sizeof(buf), "no-trip=%d kept-host=%d (got=%u H=%u v0=%u)",
                 no_trip, kept, got, h, v0);
        report(mon, all_ok, "7a NO_RESTORE exempt+keep", no_trip && kept, buf);
        sf_shm_clear();
    }

    /* ---- (b) host write to snapshot RAM trips;摘钩子 → 静默通过(牙齿) ---- */
    {
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; return; }
        sf_shm_clear();   /* P0 NOT excluded now */
        sf_tripwire_reset_count();
        cpu_physical_memory_write(SF_ST_BASE, &h, sizeof(h));
        bool tripped = (sf_tripwire_count() >= 1);

        /* teeth: disable the hook → the same write goes undetected (proves the
         * tripwire itself is what catches it). */
        sf_tripwire_inject_disable(true);
        sf_tripwire_reset_count();
        cpu_physical_memory_write(SF_ST_BASE, &h, sizeof(h));
        bool silent = (sf_tripwire_count() == 0);
        sf_tripwire_inject_disable(false);

        snprintf(buf, sizeof(buf), "tripped=%d silent-when-disabled=%d",
                 tripped, silent);
        report(mon, all_ok, "7b tripwire teeth", tripped && silent, buf);
    }

    /* ---- (c) exclude registered mid-chain: old diff has the page, restore
     *      still must NOT roll it back (接入点 2 牙齿) ---- */
    {
        if (!sf_snap_root(mon, NULL)) { *all_ok = false; return; }
        v0 = sf_rd32(SF_ST_BASE);
        sf_run_guest_ms(20);
        uint32_t v1 = sf_rd32(SF_ST_BASE);
        SfSnapNode *L1 = sf_make_layer(mon, all_ok);   /* L1's diff contains P0 */
        if (!L1) { return; }
        sf_shm_clear();
        sf_shm_register((uint64_t)(uintptr_t)host0, SF_ST_PAGE); /* register mid-chain */

        sf_run_guest_ms(20);
        uint32_t v2 = sf_rd32(SF_ST_BASE);
        sf_snap_delta_restore(L1->id, &err); error_free(err); err = NULL;
        uint32_t got = sf_rd32(SF_ST_BASE);
        /* excluded ⇒ P0 not rolled back ⇒ stays live v2, not L1's v1. */
        bool kept = (got == v2) && (v2 != v1);
        snprintf(buf, sizeof(buf), "%s (got=%u v2=%u v1=%u)",
                 kept ? "excluded overrides old diff" : "BUG: rolled back old diff",
                 got, v2, v1);
        report(mon, all_ok, "7c mid-chain exclude", kept, buf);
        sf_shm_clear();
    }
}

/* ---- R3 spike (plan 2026-07-06-07 §3): EPT rebuild after RAM remap -------- */
bool sf_r3_spike_run(Monitor *mon, hwaddr gpa)
{
    size_t psize = qemu_real_host_page_size();
    Error *err = NULL;
    char buf[256];

    if (!kvm_enabled() || (!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode()))) {
        monitor_printf(mon, "sf-r3: SKIPPED (needs KVM + dirty ring)\n");
        return false;
    }
    void *host = sf_gpa_to_host(gpa);
    if (!host) {
        monitor_printf(mon, "sf-r3: gpa 0x%" HWADDR_PRIx " not in RAM\n", gpa);
        return false;
    }

    /* Start dirty logging so the post-remap guest write is trackable. */
    if (!sf_snap_ram_root(NULL, &err)) {
        monitor_printf(mon, "sf-r3: snapshot failed: %s\n", error_get_pretty(err));
        error_free(err);
        return false;
    }
    /* Snapshot the page before remap (also what we write to the file). */
    g_autofree uint8_t *before = g_malloc(psize);
    memcpy(before, host, psize);

    /* File holding the page contents; remap it MAP_PRIVATE|MAP_FIXED over the
     * exact host page. This is the Nyx cold-start move (shadow_memory.c:299). */
    char tmpl[] = "/tmp/sf_r3_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        monitor_printf(mon, "sf-r3: mkstemp failed: %s\n", strerror(errno));
        return false;
    }
    unlink(tmpl);
    if (write(fd, before, psize) != (ssize_t)psize) {
        monitor_printf(mon, "sf-r3: write failed\n");
        close(fd);
        return false;
    }
    lseek(fd, 0, SEEK_SET);

    if (munmap(host, psize) != 0) {
        monitor_printf(mon, "sf-r3: munmap failed: %s\n", strerror(errno));
        close(fd);
        return false;
    }
    void *p = mmap(host, psize, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_FIXED, fd, 0);
    if (p != host) {
        monitor_printf(mon, "sf-r3: mmap MAP_FIXED returned %p (want %p): %s\n",
                       p, host, strerror(errno));
        close(fd);
        return false;
    }

    /* QEMU's host view now sees the file mapping. If KVM's mmu-notifier fired,
     * the EPT entry for this GPA was invalidated; the next guest access rebuilds
     * it to the new physical page. Run the guest — if the notifier did NOT fire,
     * the guest access to this page hits a stale EPT → SIGSEGV/corruption → the
     * process crashes here (R3 FAIL, observed by the caller). */
    uint32_t pre = sf_rd32(gpa);
    sf_run_guest_ms(60);
    uint32_t post = sf_rd32(gpa);
    sf_track_drain(SF_DRAIN_EVENT_NONE, sf_active->id, sf_active->id);
    uint64_t collected = sf_track_plan(sf_active)->n;

    bool survived = true;   /* we're here → guest did not crash */
    bool advanced = (post != pre);          /* guest write reached the new page */
    bool tracked = (collected > 0);         /* dirty ring saw the write */
    snprintf(buf, sizeof(buf),
             "survived=%d advanced=%d tracked=%d (pre=%u post=%u collected=%llu)",
             survived, advanced, tracked, pre, post,
             (unsigned long long)collected);
    monitor_printf(mon, "sf-r3: %s\n", buf);
    report(mon, NULL, "R3 remap EPT-rebuild", survived && advanced && tracked, buf);

    close(fd);
    return survived && advanced && tracked;
}

/* ---- R3-full (plan 2026-07-06-07 §3): whole-RAM scale-up of the R3 spike ----
 * Cold-start step 2 at full scale: remap EVERY guest RAM block to a dump file
 * with munmap+mmap(MAP_PRIVATE|MAP_FIXED) — the Nyx shadow_memory.c:299-306
 * loop. R3 proved one page rebuilds EPT; this proves the whole-RAM loop. Pause
 * the guest, dump each block's live host memory to a tmp file (block-id order =
 * root.ram layout), enable dirty logging, swap every block to its file slice,
 * resume, and require the guest to survive + advance (a write reaches a
 * CoW-private page) + the dirty ring to track it. Destructive: leaves guest RAM
 * file-mapped (CoW); the VM keeps running on the mapping, but a later sf
 * snapshot/restore would mix file-backed live RAM with the pre-remap shadow —
 * reset the VM after spiking. */
bool sf_remap_all_run(Monitor *mon)
{
    Error *err = NULL;
    char buf[256];
    RAMBlock *block;
    struct { void *host; uint64_t len; uint64_t off; } *r;
    int n = 0;
    uint64_t total = 0, off = 0;
    char tmpl[] = "/tmp/sf_remap_all_XXXXXX";
    int fd;
    uint8_t *file_map;
    uint32_t pre, post;
    uint64_t collected;
    bool survived, advanced, tracked;

    if (!kvm_enabled() || (!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode()))) {
        monitor_printf(mon, "sf-remap-all: SKIPPED (needs KVM + dirty ring)\n");
        return false;
    }

    /* Pause the guest before touching its RAM — a whole-RAM remap while running
     * would unmap the code the vcpu is executing. */
    if (runstate_is_running()) {
        vm_stop(RUN_STATE_PAUSED);
    }

    /* Collect blocks + file offsets (block-id order = root.ram layout, same as
     * sf_persist_root_ram / sf_blocks_enumerate). */
    RAMBLOCK_FOREACH(block) {
        if (!block->host || !block->used_length) {
            continue;
        }
        n++;
        total += block->used_length;
    }
    if (n == 0) {
        monitor_printf(mon, "sf-remap-all: no RAM blocks\n");
        return false;
    }
    r = g_new(typeof(*r), n);
    n = 0;
    RAMBLOCK_FOREACH(block) {
        if (!block->host || !block->used_length) {
            continue;
        }
        r[n].host = block->host;
        r[n].len = block->used_length;
        r[n].off = off;
        off += block->used_length;
        n++;
    }

    /* Dump live RAM → tmp file via a writable shared mapping, then drop it so
     * only the per-block MAP_PRIVATE remaps reference the file. */
    fd = mkstemp(tmpl);
    if (fd < 0) {
        monitor_printf(mon, "sf-remap-all: mkstemp failed: %s\n", strerror(errno));
        g_free(r);
        return false;
    }
    unlink(tmpl);
    if (ftruncate(fd, (off_t)total) != 0) {
        monitor_printf(mon, "sf-remap-all: ftruncate failed: %s\n", strerror(errno));
        close(fd);
        g_free(r);
        return false;
    }
    file_map = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (file_map == MAP_FAILED) {
        monitor_printf(mon, "sf-remap-all: dump mmap failed: %s\n", strerror(errno));
        close(fd);
        g_free(r);
        return false;
    }
    for (int i = 0; i < n; i++) {
        memcpy(file_map + r[i].off, r[i].host, r[i].len);
    }
    munmap(file_map, total);

    /* Enable KVM dirty logging so post-remap writes are tracked. The memslot's
     * userspace address is unchanged (MAP_FIXED keeps it); KVM logs by GPA. */
    if (!sf_snap_ram_root(NULL, &err)) {
        monitor_printf(mon, "sf-remap-all: snapshot failed: %s\n",
                       error_get_pretty(err));
        error_free(err);
        close(fd);
        g_free(r);
        return false;
    }

    /* The swap: each block's host range → its file slice, MAP_PRIVATE|MAP_FIXED.
     * KVM memslot is already registered; the mmu-notifier rebuilds EPT to the
     * file-backed pages on next guest access (R3 proved this for one page; this
     * loop is the whole-RAM version). */
    for (int i = 0; i < n; i++) {
        if (munmap(r[i].host, r[i].len) != 0) {
            monitor_printf(mon, "sf-remap-all: munmap block %d failed: %s\n",
                           i, strerror(errno));
            close(fd);
            g_free(r);
            return false;
        }
        void *p = mmap(r[i].host, r[i].len,
                       PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_FIXED, fd, r[i].off);
        if (p == MAP_FAILED) {
            monitor_printf(mon, "sf-remap-all: mmap block %d failed: %s\n",
                           i, strerror(errno));
            close(fd);
            g_free(r);
            return false;
        }
    }

    /* Reaching here means the remap didn't crash the process. Now run the guest:
     * if EPT did NOT rebuild for some block, the vcpu faults on a stale mapping
     * → SIGSEGV here (survived=false, observed by the caller as a crash). */
    pre = sf_rd32(SF_ST_BASE);
    sf_run_guest_ms(60);
    post = sf_rd32(SF_ST_BASE);
    sf_track_drain(SF_DRAIN_EVENT_NONE, sf_active->id, sf_active->id);
    collected = sf_track_plan(sf_active)->n;

    survived = true;            /* we're here → no stale-EPT crash */
    advanced = (post != pre);   /* guest write reached a CoW-private page */
    tracked = (collected > 0);  /* dirty ring saw the write(s) */
    snprintf(buf, sizeof(buf),
             "survived=%d advanced=%d tracked=%d (blocks=%d total=%lluB "
             "pre=%u post=%u collected=%llu)",
             survived, advanced, tracked, n, (unsigned long long)total,
             pre, post, (unsigned long long)collected);
    monitor_printf(mon, "sf-remap-all: %s\n", buf);
    report(mon, NULL, "R3-full remap all-blocks",
           survived && advanced && tracked, buf);

    close(fd);
    g_free(r);
    return survived && advanced && tracked;
}

/* ---- ramstore FILE backing round-trip (T6 persistence, plan 07 §2) ----
 * Pure host-side (no guest/KVM): create a file-backed store, fill index+data,
 * seal, reopen read-only, verify byte-for-byte + lookup. Teeth: a corrupted
 * payload byte on disk must be rejected by the crc check on open. */
static void sf_selftest_ramstore_file(Monitor *mon, bool *all_ok)
{
    char buf[192];
    Error *err = NULL;
    const uint32_t n = 4;
    size_t psize = qemu_real_host_page_size();
    uint32_t pages[4] = { 0, 5, 42, 100 };   /* dense page indices, ascending */
    SfRamStore w, r;
    SfSnapNode probe = {0};   /* lookup reads only ram.s0/n_pages */
    char *dir = g_dir_make_tmp("sf-ramstore-XXXXXX", NULL);
    char *path;

    /* The store's pages live in the tree's slot space. Under TCG nothing has
     * built a tree yet, so enumerate the blocks (which is what stands the slot
     * space up); after the snap cases it is already there and stays. */
    if (sf_backing_n_pages() == 0 && sf_blocks_enumerate(&err) < 0) {
        report(mon, all_ok, "F ramstore-file", false, error_get_pretty(err));
        error_free(err);
        return;
    }
    if (!dir) {
        report(mon, all_ok, "F ramstore-file", false, "g_dir_make_tmp failed");
        return;
    }
    path = g_build_filename(dir, "node.ram", NULL);

    if (sf_ramstore_create_file(&w, NULL, n, path, &err) < 0) {
        report(mon, all_ok, "F ramstore-file", false, error_get_pretty(err));
        error_free(err);
        goto out;
    }
    {
        uint8_t *tmp = g_malloc(psize);

        for (uint32_t i = 0; i < n; i++) {
            w.page_of[i] = pages[i];               /* staging block (方案Y) */
            sf_slot_set_page_of(w.s0 + i, pages[i]);
            memset(tmp, 0xA0 + i, psize);
            if (sf_ramstore_pwrite_contig(&w, i, tmp, 1, &err) < 0) {
                report(mon, all_ok, "F ramstore-file", false,
                       error_get_pretty(err));
                error_free(err);
                g_free(tmp);
                sf_ramstore_destroy(&w);
                goto out;
            }
        }
        g_free(tmp);
    }
    if (sf_ramstore_seal(&w, &err) < 0) {
        report(mon, all_ok, "F ramstore-file", false, error_get_pretty(err));
        error_free(err);
        sf_ramstore_destroy(&w);
        goto out;
    }
    sf_ramstore_destroy(&w);   /* drop the writable mapping; file persists */

    if (sf_ramstore_open_file(&r, NULL, path, &err) < 0) {
        report(mon, all_ok, "F ramstore-file", false, error_get_pretty(err));
        error_free(err);
        goto out;
    }
    bool ok = (r.n_pages == n);
    probe.ram = r;
    for (uint32_t i = 0; ok && i < n; i++) {
        ok = (sf_slot_page_of(r.s0 + i) == pages[i]) &&
             (r.data[(size_t)i * psize] == (uint8_t)(0xA0 + i)) &&
             (sf_store_lookup(&probe, pages[i]) == (int)i) &&
             (sf_slot_page(r.s0 + i) == r.data + (size_t)i * psize);
    }
    sf_ramstore_destroy(&r);
    snprintf(buf, sizeof(buf), "reopen n=%u page_of+data+lookup+slot match=%d",
             n, ok);
    report(mon, all_ok, "F ramstore-file roundtrip", ok, buf);

    /* teeth: flip an index byte on disk (offset = 8-aligned after hdr) → crc
     * rejects. snap.store_verify is off by default (opening a store must stay a
     * header read + mmap), and this teeth IS the crc, so it turns the switch on
     * for its own open and puts it back. */
    {
        int fd = open(path, O_RDWR);
        uint8_t bad = 0xFF;
        bool rejected = false;
        bool verify_was = sf_config()->store_verify;
        sf_config_set("snap.store_verify", "1", NULL);
        if (fd >= 0 && pwrite(fd, &bad, 1, ROUND_UP(sizeof(SfStoreHdr), 8)) == 1) {
            close(fd);
            SfRamStore bad_r;
            rejected = (sf_ramstore_open_file(&bad_r, NULL, path, &err) < 0);
            if (!rejected) {
                sf_ramstore_destroy(&bad_r);
            }
            error_free(err);
            err = NULL;
        } else if (fd >= 0) {
            close(fd);
        }
        sf_config_set("snap.store_verify", verify_was ? "1" : "0", NULL);
        snprintf(buf, sizeof(buf), "corrupt-byte rejected=%d", rejected);
        report(mon, all_ok, "F-neg ramstore-file crc teeth", rejected, buf);
    }

out:
    unlink(path);
    rmdir(dir);
    g_free(path);
    g_free(dir);
}

/* ---- tree persist/load round-trip (T6, plan 07 §1) ---- *
 * Build root→L1→L2 (dirtied pages), persist to a tmpdir, load into a fresh tree,
 * and require the loaded chain (ids/parents) + each diff store (index+data) to
 * match the live tree byte-for-byte. Teeth: a corrupted manifest is rejected.
 * Needs KVM + dirty ring (to build diffs). */
static bool sf_store_eq(const SfRamStore *a, const SfRamStore *b)
{
    size_t psize = qemu_real_host_page_size();
    if (a->n_pages != b->n_pages) {
        return false;
    }
    if (a->n_pages == 0) {
        return true;
    }
    for (uint32_t i = 0; i < a->n_pages; i++) {
        if (sf_slot_page_of(a->s0 + i) != sf_slot_page_of(b->s0 + i)) {
            return false;
        }
    }
    return memcmp(a->data, b->data, (size_t)a->n_pages * psize) == 0;
}

static void sf_rmrf_persist_dir(const char *dir)
{
    char *nodes = g_build_filename(dir, "nodes", NULL);
    GDir *d = g_dir_open(nodes, 0, NULL);
    char *p;

    if (d) {
        const char *name;
        while ((name = g_dir_read_name(d))) {
            p = g_build_filename(nodes, name, NULL);
            unlink(p);
            g_free(p);
        }
        g_dir_close(d);
    }
    rmdir(nodes);
    g_free(nodes);
    p = g_build_filename(dir, "manifest.json", NULL); unlink(p); g_free(p);
    p = g_build_filename(dir, "nodes.log", NULL); unlink(p); g_free(p);
    p = g_build_filename(dir, "root.ram", NULL); unlink(p); g_free(p);
    p = g_build_filename(dir, "root.dev", NULL); unlink(p); g_free(p);
    p = g_build_filename(dir, "node.dev", NULL); unlink(p); g_free(p);
    rmdir(dir);
}

/* Count nodes in a loaded subtree (crash-tail teeth: verify the truncated tail
 * was dropped but the rest of the log survived). */
static size_t sf_count_nodes(SfSnapNode *n)
{
    size_t cnt = 1;
    SfSnapNode *c;
    QLIST_FOREACH(c, &n->children, sibling) {
        cnt += sf_count_nodes(c);
    }
    return cnt;
}

static void sf_selftest_persist(Monitor *mon, bool *all_ok)
{
    char buf[192];
    Error *err = NULL;
    SfSnapNode *L1, *L2, *root, *lroot = NULL, *lL1, *lL2;
    char *dir;

    if (!kvm_enabled() || (!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode()))) {
        monitor_printf(mon, "sf: selftest[persist]: SKIPPED (needs KVM + dirty ring)\n");
        return;
    }

    dir = g_dir_make_tmp("sf-persist-XXXXXX", NULL);
    if (!dir) { report(mon, all_ok, "G persist", false, "g_dir_make_tmp failed"); return; }

    if (!sf_snap_root(mon, dir)) {
        *all_ok = false;
        goto out;
    }

    sf_run_guest_ms(20); L1 = sf_make_layer(mon, all_ok);
    sf_run_guest_ms(20); L2 = sf_make_layer(mon, all_ok);
    if (!L1 || !L2) { goto out; }
    root = sf_active;
    while (root->parent) { root = root->parent; }

    if (sf_snap_persist(root, dir, NULL, &err) < 0) {
        report(mon, all_ok, "G persist", false, error_get_pretty(err));
        error_free(err); goto out;
    }
    if (sf_snap_load(dir, &lroot, &err) < 0) {
        report(mon, all_ok, "G persist", false, error_get_pretty(err));
        error_free(err); goto out;
    }

    lL1 = QLIST_FIRST(&lroot->children);
    lL2 = lL1 ? QLIST_FIRST(&lL1->children) : NULL;
    /* A load reads records and nothing else (persist.h「按需开 store」), so the
     * stores this compares have to be opened first — which is also the only way
     * a store's bytes get checked against what was written. */
    if (lL2 && sf_snap_open_path_ram(lL2, &err) < 0) {
        report(mon, all_ok, "G persist", false, error_get_pretty(err));
        error_free(err); err = NULL;
    }
    bool ok = lL1 && lL2 &&
              lroot->id == root->id && lL1->id == L1->id && lL2->id == L2->id &&
              lL1->parent == lroot && lL2->parent == lL1 &&
              lroot->lazy.dir && lL1->lazy.dir && lL2->lazy.dir &&
              sf_store_eq(&lL1->ram, &L1->ram) && sf_store_eq(&lL2->ram, &L2->ram);
    snprintf(buf, sizeof(buf), "chain+stores match=%d (L1=%up L2=%up)",
             ok, L1->ram.n_pages, L2->ram.n_pages);
    report(mon, all_ok, "G persist roundtrip", ok, buf);
    snprintf(buf, sizeof(buf), "root-file-backed=%d path=%s",
             root->ram.backing == SF_BACKING_FILE,
             root->ram.path ? root->ram.path : "(null)");
    report(mon, all_ok, "G root-file-backed", root->ram.backing == SF_BACKING_FILE,
           buf);
    sf_snap_free_loaded(lroot);
    lroot = NULL;

    /* promote 的 connected-prefix 规则(父链每一节的 .ram 都在盘上才让写):牙要咬在一棵
     * **没 persist 过**的树上——一棵 persist 过的树祖先全是 file-backed,规则天然满足,
     * 牙就咬空了。所以这里另起一棵树、一次都不 persist,直接按 L2 → root → L1 → L2 的
     * 次序 promote。*/
    {
        char *pdir = g_dir_make_tmp("sf-promote-XXXXXX", NULL);
        SfSnapNode *pload = NULL, *proot = NULL, *pL1 = NULL, *pL2 = NULL;
        bool rejected = false, root_ok = false, promote_ok = false;

        if (!pdir) {
            report(mon, all_ok, "G promote", false, "g_dir_make_tmp failed");
        } else {
            do {
                if (!sf_snap_root(mon, pdir)) { *all_ok = false; break; }
                sf_run_guest_ms(20); pL1 = sf_make_layer(mon, all_ok);
                sf_run_guest_ms(20); pL2 = sf_make_layer(mon, all_ok);
                if (!pL1 || !pL2) { break; }
                proot = sf_active;
                while (proot->parent) { proot = proot->parent; }

                rejected = (sf_snap_promote(pL2, pdir, NULL, &err) < 0);
                error_free(err); err = NULL;
                root_ok = (sf_snap_promote(proot, pdir, NULL, &err) == 0);
                error_free(err); err = NULL;
                promote_ok = rejected && root_ok &&
                     sf_snap_promote(pL1, pdir, NULL, &err) == 0 &&
                     sf_snap_promote(pL2, pdir, NULL, &err) == 0 &&
                     sf_snap_load(pdir, &pload, &err) == 0;
                error_free(err); err = NULL;
                if (promote_ok) {
                    SfSnapNode *ldL1 = QLIST_FIRST(&pload->children);
                    SfSnapNode *ldL2 = ldL1 ? QLIST_FIRST(&ldL1->children) : NULL;
                    promote_ok = ldL1 && ldL2 &&
                                 QLIST_EMPTY(&ldL2->children) &&
                                 pload->id == proot->id &&
                                 ldL1->id == pL1->id &&
                                 ldL2->id == pL2->id &&
                                 proot->state == SF_SNAP_PERSISTED &&
                                 pL1->state == SF_SNAP_PERSISTED &&
                                 pL2->state == SF_SNAP_PERSISTED &&
                                 pL1->ram.backing == SF_BACKING_FILE &&
                                 pL2->ram.backing == SF_BACKING_FILE;
                }
            } while (0);
            snprintf(buf, sizeof(buf),
                     "disconnected=%d root=%d chain+file-backed=%d",
                     rejected, root_ok, promote_ok);
            report(mon, all_ok, "G promote connected-prefix", promote_ok, buf);
            if (pload) {
                sf_snap_free_loaded(pload);
            }
            error_free(err);
            err = NULL;
            sf_rmrf_persist_dir(pdir);
            g_free(pdir);
        }
    }

    /* teeth: clobber the manifest's first byte → load must fail. */
    {
        char *mpath = g_build_filename(dir, "manifest.json", NULL);
        int fd = open(mpath, O_RDWR);
        bool rejected = false;
        SfSnapNode *bad = NULL;
        if (fd >= 0 && pwrite(fd, "X", 1, 0) == 1) {
            close(fd);
            rejected = (sf_snap_load(dir, &bad, &err) < 0);
            if (!rejected) { sf_snap_free_loaded(bad); }
            error_free(err); err = NULL;
        } else if (fd >= 0) {
            close(fd);
        }
        g_free(mpath);
        snprintf(buf, sizeof(buf), "corrupt-manifest rejected=%d", rejected);
        report(mon, all_ok, "G-neg persist manifest teeth", rejected, buf);
    }

    /* G 加分叉牙齿: root→A→{B,C} 兄弟,promote A/B/C 后 cold-start(B)/(C) marker
     * 各命中、互不丢失。旧单路径 manifest 全量重写会丢兄弟 → cold-start(B) 找不
     * 到 B 节点而失败;append-log 每次只追加自己一行,兄弟俱在。 */
    {
        char *fdir = g_dir_make_tmp("sf-fork-XXXXXX", NULL);
        if (!fdir) {
            report(mon, all_ok, "G fork promote siblings", false,
                   "g_dir_make_tmp failed");
        } else {
            SfSnapNode *froot = NULL, *fA = NULL, *fB = NULL, *fC = NULL;
            uint32_t b_id = 0, c_id = 0, vB = 0, vC = 0;
            bool prom_ok = true, cold_b = false, cold_c = false, fok = true;
            do {
                bool rok = sf_snap_root(mon, fdir);
                if (!rok) { *all_ok = false; fok = false; break; }
                sf_run_guest_ms(20);
                fA = sf_make_layer(mon, all_ok);
                if (!fA) { fok = false; break; }
                froot = sf_active;
                while (froot->parent) { froot = froot->parent; }
                /* B: child of A, marker = vB */
                sf_run_guest_ms(20);
                vB = sf_rd32(SF_ST_BASE);
                fB = sf_make_layer(mon, all_ok);
                if (!fB) { fok = false; break; }
                /* C: sibling of B under A, distinct marker vC */
                sf_snap_delta_restore(fA->id, &err); error_free(err); err = NULL;
                sf_run_guest_ms(20);
                vC = sf_rd32(SF_ST_BASE);
                fC = sf_make_layer(mon, all_ok);
                if (!fC) { fok = false; break; }
                b_id = fB->id; c_id = fC->id;

                if (sf_snap_promote(froot, fdir, NULL, &err) < 0) {
                    prom_ok = false; error_free(err); err = NULL; break;
                }
                if (sf_snap_promote(fA, fdir, NULL, &err) < 0) {
                    prom_ok = false; error_free(err); err = NULL; break;
                }
                if (sf_snap_promote(fB, fdir, NULL, &err) < 0) {
                    prom_ok = false; error_free(err); err = NULL; break;
                }
                if (sf_snap_promote(fC, fdir, NULL, &err) < 0) {
                    prom_ok = false; error_free(err); err = NULL; break;
                }
                /* Every store a cold-start reads needs its shm.buf (T3b S6/S7:
                 * the region's size and content live only in that file). */
                if (sf_shm_save(fdir) < 0) {
                    prom_ok = false; break;
                }
                if (sf_cold_start(fdir, NULL, b_id, false, &err) < 0) {
                    error_free(err); err = NULL; break;
                }
                cold_b = (sf_rd32(SF_ST_BASE) == vB);
                if (!cold_b) { break; }
                if (sf_cold_start(fdir, NULL, c_id, false, &err) < 0) {
                    error_free(err); err = NULL; break;
                }
                cold_c = (sf_rd32(SF_ST_BASE) == vC);
            } while (0);
            bool fteeth = fok && prom_ok && cold_b && cold_c && (vB != vC);
            snprintf(buf, sizeof(buf),
                     "prom=%d coldB=%d coldC=%d vB=%u vC=%u",
                     prom_ok, cold_b, cold_c, vB, vC);
            report(mon, all_ok, "G fork promote siblings (cold-start B/C)",
                   fteeth, buf);
            sf_rmrf_persist_dir(fdir);
            g_free(fdir);
        }
    }

    /* G 崩溃尾行恢复: 读端跳过残行,下一次 promote 接在最后一条完整记录后。 */
    {
        char *cdir = g_dir_make_tmp("sf-crash-XXXXXX", NULL);
        if (!cdir) {
            report(mon, all_ok, "G crash tail-drop", false,
                   "g_dir_make_tmp failed");
        } else {
            SfSnapNode *croot = NULL, *cL1 = NULL, *cL2 = NULL, *cL3 = NULL;
            bool cok = true, dropped = false, appended = false;
            size_t cn = 0;
            do {
                bool rok = sf_snap_root(mon, cdir);
                if (!rok) { *all_ok = false; cok = false; break; }
                sf_run_guest_ms(20); cL1 = sf_make_layer(mon, all_ok);
                if (!cL1) { cok = false; break; }
                sf_run_guest_ms(20); cL2 = sf_make_layer(mon, all_ok);
                if (!cL2) { cok = false; break; }
                sf_run_guest_ms(20); cL3 = sf_make_layer(mon, all_ok);
                if (!cL3) { cok = false; break; }
                croot = sf_active;
                while (croot->parent) { croot = croot->parent; }
                if (sf_snap_promote(croot, cdir, NULL, &err) < 0) {
                    cok = false; error_free(err); err = NULL; break;
                }
                if (sf_snap_promote(cL1, cdir, NULL, &err) < 0) {
                    cok = false; error_free(err); err = NULL; break;
                }
                if (sf_snap_promote(cL2, cdir, NULL, &err) < 0) {
                    cok = false; error_free(err); err = NULL; break;
                }
                /* Append a half line (no newline) — a crash mid-append. */
                char *lp = g_build_filename(cdir, "nodes.log", NULL);
                int lfd = open(lp, O_WRONLY | O_APPEND);
                g_free(lp);
                if (lfd < 0) { cok = false; break; }
                const char *half = "999 0 4 3 12345";
                if (write(lfd, half, strlen(half)) < 0) {
                    close(lfd); cok = false; break;
                }
                close(lfd);

                SfSnapNode *loaded = NULL;
                if (sf_snap_load(cdir, &loaded, &err) < 0) {
                    error_free(err); err = NULL; break;
                }
                cn = sf_count_nodes(loaded);
                sf_snap_free_loaded(loaded);
                dropped = (cn == 3);   /* root + L1 + L2; half-line tail dropped */
                loaded = NULL;
                if (sf_snap_promote(cL3, cdir, NULL, &err) < 0 ||
                    sf_snap_promote(cL3, cdir, NULL, &err) < 0 ||
                    sf_snap_load(cdir, &loaded, &err) < 0) {
                    error_free(err); err = NULL; break;
                }
                cn = sf_count_nodes(loaded);
                appended = (cn == 4);
                sf_snap_free_loaded(loaded);
            } while (0);
            snprintf(buf, sizeof(buf), "dropped=%d appended=%d nodes=%zu (want 4)",
                     dropped, appended, cn);
            report(mon, all_ok, "G crash tail-drop (half line dropped)",
                   cok && dropped && appended, buf);
            sf_rmrf_persist_dir(cdir);
            g_free(cdir);
        }
    }

out:
    sf_rmrf_persist_dir(dir);
    g_free(dir);
}

/* ---- cold-start equivalence (selftest 8, HMP/debug-core path) ------------
 * RAM-visible half of the cold-start contract: persist a file-backed root tree,
 * compare hot restore(X) with sf_cold_start(dir, X). Device-stream end-to-end
 * is covered later by the microvm selftest-8 rig; this case exercises the
 * destructive core sequence: reset → root.ram MAP_PRIVATE remap → load manifest
 * and diff stores → restore target → restart dirty tracking.
 */
static void sf_selftest_cold_start(Monitor *mon, bool *all_ok)
{
    char buf[192];
    Error *err = NULL;
    SfSnapNode *L1, *L2, *root;
    uint64_t shm_host, shm_size;
    uint8_t *hx;
    char *dir;
    uint32_t v1, hot, cold, l2_id;

    if (!kvm_enabled() || (!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode()))) {
        monitor_printf(mon, "sf: selftest[cold-start 8]: SKIPPED "
                       "(needs KVM + dirty ring)\n");
        return;
    }

    dir = g_dir_make_tmp("sf-cold-XXXXXX", NULL);
    if (!dir) {
        report(mon, all_ok, "8 cold-start", false, "g_dir_make_tmp failed");
        return;
    }

    if (!sf_snap_root(mon, dir)) {
        *all_ok = false;
        goto out;
    }

    sf_run_guest_ms(20);
    v1 = sf_rd32(SF_ST_BASE);
    L1 = sf_make_layer(mon, all_ok);
    sf_run_guest_ms(20);
    L2 = sf_make_layer(mon, all_ok);
    if (!L1 || !L2) {
        goto out;
    }
    l2_id = L2->id;
    root = sf_active;
    while (root->parent) {
        root = root->parent;
    }
    /* §4.2-3 + T3b teeth: the TEMPORARY segment must survive persist → cold-start
     * with its experiment zone flowing from the store's shm.buf, while the engine's
     * own openings in it (run parameters, traffic zone) do NOT. The window lives at
     * the fixed SF_SHM_GPA and is memfd-backed by sf_shm_setup — the same path
     * production takes, since those constants plus shm.buf are all cold-start has
     * to rebuild the temporary segment from. */
    if (!sf_shm_get(&shm_host, &shm_size)) {
        report(mon, all_ok, "8 shm window armed", false,
               "no sf-shm window — does guest RAM cover SF_SHM_GPA?");
        goto out;
    }
    hx = (uint8_t *)(uintptr_t)shm_host;
    /* Written AFTER the root snapshot, so root.ram holds the pre-write value:
     * reading this back post cold-start proves the content came from the store,
     * not from the restored RAM. */
    *(uint32_t *)(hx + SF_SHM_TEMP_EXP_OFF) = SF_ST_SHM_MARKER;

    if (sf_snap_persist(root, dir, NULL, &err) < 0) {
        report(mon, all_ok, "8 cold-start", false, error_get_pretty(err));
        error_free(err);
        goto out;
    }
    /* The store copy is written HERE, explicitly — no longer a side effect of
     * promote (T3b S6: in production this is the exit hook). */
    if (sf_shm_save(dir) < 0) {
        report(mon, all_ok, "8 shm save", false, "sf_shm_save failed (see stderr)");
        goto out;
    }

    if (sf_snap_delta_restore(L1->id, &err) < 0) {
        report(mon, all_ok, "8 hot-restore baseline", false, error_get_pretty(err));
        error_free(err);
        goto out;
    }
    hot = sf_rd32(SF_ST_BASE);
    /* Poison the engine's own openings in the LIVE temporary segment, after the
     * save. The store copy holds neither of them, so cold start must come back with
     * freshly stamped run parameters and a zeroed traffic zone. Either poison
     * surviving means it seeded the segment from the file at offset 0 (the openings
     * as a second source of truth / the whole segment stored) or inherited the
     * still-open memfd instead of re-seeding from the store. */
    *(uint32_t *)(hx + SF_SHM_TSC_KHZ_OFF) = SF_ST_SHM_POISON;  /* run parameters */
    *(uint32_t *)(hx + SF_SHM_REQ_OFF) = SF_ST_SHM_POISON;      /* traffic zone */

    if (sf_cold_start(dir, NULL, L1->id, false, &err) < 0) {
        report(mon, all_ok, "8 cold-start", false, error_get_pretty(err));
        error_free(err);
        goto out;
    }
    cold = sf_rd32(SF_ST_BASE);
    snprintf(buf, sizeof(buf), "hot=%u cold=%u target=%u L2=%u",
             hot, cold, v1, l2_id);
    report(mon, all_ok, "8 cold-start equivalence",
           hot == v1 && cold == hot, buf);

    /* §4.2-3 teeth: cold-start re-established both segments from compile-time
     * constants plus the store (no manifest record), and the exclusion range is the
     * temporary segment — field-wise the same range registered before persist. */
    {
        uint8_t *w = sf_gpa_to_host(SF_SHM_GPA);
        void *want = w ? w + SF_SHM_TEMP_OFF : NULL;
        uint64_t rh = 0, rs = 0;
        bool excl_ok = want && sf_shm_get(&rh, &rs) &&
                       rh == (uint64_t)(uintptr_t)want && rs == shm_size &&
                       sf_shm_contains(want) && !sf_shm_contains(w);
        snprintf(buf, sizeof(buf), "host=0x%" PRIx64 " want=%p size=%" PRIu64
                 " want=%" PRIu64 " pers-excluded=%d", rh, want, rs, shm_size,
                 (int)sf_shm_contains(w));
        report(mon, all_ok, "8 exclusion range rebuilt = the temporary segment",
               excl_ok, buf);
        /* Zone-wise: the experiment marker beats root.ram (pre-write value) and the
         * live memfd, while the run parameters come back stamped by QEMU, the
         * traffic zone comes back zeroed, and the PERSISTENT segment's layout
         * descriptor survives the preserve path. */
        uint32_t exp = *(uint32_t *)(hx + SF_SHM_TEMP_EXP_OFF);
        uint32_t khz = *(uint32_t *)(hx + SF_SHM_TSC_KHZ_OFF);
        uint32_t req = *(uint32_t *)(hx + SF_SHM_REQ_OFF);
        uint32_t magic = w ? *(uint32_t *)(w + SF_SHM_MAGIC_OFF) : 0;
        bool content_ok = exp == SF_ST_SHM_MARKER && magic == SF_SHM_MAGIC &&
                          khz != SF_ST_SHM_POISON && !req;
        snprintf(buf, sizeof(buf), "exp=0x%08x want=0x%08x magic=0x%08x want=0x%08x "
                 "khz=0x%08x req=0x%08x want=0 (0x%08x = whole segment stored / "
                 "stale memfd)", exp, SF_ST_SHM_MARKER, magic, SF_SHM_MAGIC, khz,
                 req, SF_ST_SHM_POISON);
        report(mon, all_ok,
               "8 temp experiment zone from store, engine openings re-stamped",
               content_ok, buf);
    }

    {
        bool rejected = (sf_cold_start(dir, NULL, 0x7ffffffeU, false, &err) < 0);
        snprintf(buf, sizeof(buf), "invalid-id rejected=%d", rejected);
        report(mon, all_ok, "8-neg cold-start bad-id teeth", rejected, buf);
        error_free(err);
        err = NULL;
    }

out:
    /* The region stays registered: like production, every cold-start from here on
     * rebuilds it, and the cases below need it to write their own shm.buf. */
    sf_rmrf_persist_dir(dir);
    g_free(dir);
}

/* ---- layered read-only/private cold-start (S3 闸①, plan 2026-07-11-04 §2.2) -----
 * Build a worker-0 base (root + C1) and persist it to a dir of its own; then, as a
 * non-zero worker, branch a PRIVATE layer P1 off C1 and persist it as a layer on top
 * (ro_chain = that dir). A cold-start given BOTH must graft P1 onto the loaded base
 * tree and restore P1's exact RAM.
 * Teeth: (a) the write dir must NOT hold the layer below it (no root.ram, no C1.ram)
 * — proves the skip; (b) a private id that was never persisted is rejected.
 */
static void sf_selftest_cold_start_layered(Monitor *mon, bool *all_ok)
{
    char buf[192];
    Error *err = NULL;
    SfSnapNode *C1, *P1, *root;
    char *cdir = NULL, *pdir = NULL, *p_root = NULL, *p_cnode = NULL;
    uint32_t v_p1, hot, cold, c1_id, p1_id;

    if (!kvm_enabled() || (!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode()))) {
        monitor_printf(mon, "sf: selftest[cold-start-layered]: SKIPPED "
                       "(needs KVM + dirty ring)\n");
        return;
    }

    cdir = g_dir_make_tmp("sf-base-XXXXXX", NULL);
    pdir = g_dir_make_tmp("sf-private-XXXXXX", NULL);
    if (!cdir || !pdir) {
        report(mon, all_ok, "layered cold-start", false, "g_dir_make_tmp failed");
        goto out;
    }

    if (!sf_snap_root(mon, cdir)) {
        *all_ok = false;
        goto out;
    }

    /* Base layer: worker 0 (default). root + one base diff layer C1. */
    sf_run_guest_ms(20);
    C1 = sf_make_layer(mon, all_ok);
    if (!C1) {
        goto out;
    }
    c1_id = C1->id;
    root = sf_active;
    while (root->parent) {
        root = root->parent;
    }
    if (sf_snap_persist(root, cdir, NULL, &err) < 0) {
        report(mon, all_ok, "layered base persist", false, error_get_pretty(err));
        error_free(err);
        goto out;
    }
    /* The bottom layer carries the shm store copy; the layer on top does not
     * (cold-start looks top-down and falls back to it — T3b S6/gate E). */
    if (sf_shm_save(cdir) < 0) {
        report(mon, all_ok, "layered base shm save", false, "see stderr");
        goto out;
    }

    /* Private layer P1: a non-zero worker slot branches off the base C1. */
    sf_node_set_worker_id(1);
    sf_run_guest_ms(20);
    P1 = sf_make_layer(mon, all_ok);
    if (!P1) {
        goto out;
    }
    p1_id = P1->id;
    v_p1 = sf_rd32(SF_ST_BASE);
    if (SF_ID_WORKER(p1_id) != 1) {
        report(mon, all_ok, "layered private is worker!=0", false, "worker==0");
        goto out;
    }
    /* Layered persist: everything already on disk below is skipped → only P1 written. */
    if (sf_snap_persist(root, pdir, cdir, &err) < 0) {
        report(mon, all_ok, "layered private persist", false, error_get_pretty(err));
        error_free(err);
        goto out;
    }

    /* Teeth (a): the layer below must not have been copied into snap_dir. */
    {
        char cname[32];
        p_root = g_build_filename(pdir, "root.ram", NULL);
        snprintf(cname, sizeof(cname), "nodes/%u.ram", c1_id);
        p_cnode = g_build_filename(pdir, cname, NULL);
        bool no_root = !g_file_test(p_root, G_FILE_TEST_EXISTS);
        bool no_cnode = !g_file_test(p_cnode, G_FILE_TEST_EXISTS);
        snprintf(buf, sizeof(buf), "no_root.ram=%d no_base_node=%d",
                 no_root, no_cnode);
        report(mon, all_ok, "layered private skips the layer below",
               no_root && no_cnode, buf);
    }

    /* Hot baseline, then move RAM away so cold-start must reconstruct P1. */
    hot = v_p1;
    if (sf_snap_delta_restore(c1_id, &err) < 0) {
        report(mon, all_ok, "layered hot baseline", false, error_get_pretty(err));
        error_free(err);
        goto out;
    }

    if (sf_cold_start(cdir, pdir, p1_id, false, &err) < 0) {
        report(mon, all_ok, "layered cold-start", false, error_get_pretty(err));
        error_free(err);
        goto out;
    }
    cold = sf_rd32(SF_ST_BASE);
    snprintf(buf, sizeof(buf), "hot=%u cold=%u P1=%u C1=%u", hot, cold, p1_id, c1_id);
    report(mon, all_ok, "layered cold-start equivalence", cold == hot, buf);

    /* Teeth (b): a private id never persisted must be rejected. */
    {
        bool rejected = (sf_cold_start(cdir, pdir, SF_ID(1, 99), false,
                                       &err) < 0);
        snprintf(buf, sizeof(buf), "missing-private rejected=%d", rejected);
        report(mon, all_ok, "layered missing-private teeth", rejected, buf);
        error_free(err);
        err = NULL;
    }

out:
    sf_node_set_worker_id(0);   /* restore default slot for later tests */
    g_free(p_root);
    g_free(p_cnode);
    if (cdir) {
        sf_rmrf_persist_dir(cdir);
        g_free(cdir);
    }
    if (pdir) {
        sf_rmrf_persist_dir(pdir);
        g_free(pdir);
    }
}

/* ---- device stream persist/reparse round-trip (T6 方案 B, plan 07 §1) --------
 * The pc-testable half of device-stream persistence: capture a stock vmstate
 * stream, persist it to a file, read it back, re-preparse, and require the
 * rebuilt replay tables to equal the originals ("流留住 + 重解析出的表 == 原表").
 * Teeth: a corrupted stream is rejected by sf_preparse_stream's framing check.
 *
 * Why this is TCG-only and tree-less: sf_preparse_stream re-loads device state
 * into the live VM, which under KVM asserts (kvm_put_apicbase) — same constraint
 * as ④⑤, so run under TCG. And sf_snap_persist needs the root RAM shadow
 * (sf_snap_ram_root → KVM dirty ring), unavailable under TCG. So the full
 * sf_snap_persist/load .dev integration is verified at microvm cold start
 * (selftest 8, deferred); this case verifies the stream+reparse mechanics that
 * underpin it, using the real sf_device_stream_capture + sf_preparse_stream.
 */
static bool sf_tables_eq(const SfReplayTables *a, const SfReplayTables *b)
{
    if (a->n_mblocks != b->n_mblocks || a->n_gets != b->n_gets ||
        a->n_posts != b->n_posts) {
        return false;
    }
    for (size_t i = 0; i < a->n_mblocks; i++) {
        const SfMblock *x = &a->mblocks[i], *y = &b->mblocks[i];
        if (x->size != y->size ||
            (x->size && memcmp(x->copy, y->copy, x->size) != 0)) {
            return false;
        }
    }
    for (size_t i = 0; i < a->n_gets; i++) {
        const SfGet *x = &a->gets[i], *y = &b->gets[i];
        if (x->info != y->info || x->field != y->field || x->size != y->size ||
            x->captured_len != y->captured_len ||
            strcmp(x->vmsd_name, y->vmsd_name) ||
            (x->captured_len && memcmp(x->captured, y->captured, x->captured_len))) {
            return false;
        }
    }
    for (size_t i = 0; i < a->n_posts; i++) {
        const SfPost *x = &a->posts[i], *y = &b->posts[i];
        if (x->vmsd != y->vmsd || x->is_pre != y->is_pre ||
            x->version_id != y->version_id) {
            return false;
        }
    }
    return true;
}

/* ---- durable snapshot skips memcpy② (selftest S7.4) --------------------------
 * Op `S` builds a snapshot's diff straight into its file store, so the later promote
 * seals in place (no second full copy). Prove it with numbers: a plain s+P copies the
 * whole diff (sf_promote_copy_bytes > 0), while S copies nothing (== 0). Then check the
 * S node is PERSISTED+file-backed and cold-starts back to the same RAM. */
static void sf_selftest_durable_snapshot(Monitor *mon, bool *all_ok)
{
    char buf[192];
    Error *err = NULL;
    char *dir;
    SfSnapNode *root, *n_sp, *n_s;
    uint64_t bytes_sp, bytes_s;
    uint32_t v_ref, v_cold;

    if (!kvm_enabled() || (!sf_kvm_dirty_ring_enabled() && !sf_track_dbit(sf_track_mode()))) {
        monitor_printf(mon, "sf: selftest[S durable-snapshot]: SKIPPED "
                       "(needs KVM + dirty ring)\n");
        return;
    }
    dir = g_dir_make_tmp("sf-Sdur-XXXXXX", NULL);
    if (!dir) {
        report(mon, all_ok, "S durable-snapshot", false, "g_dir_make_tmp failed");
        return;
    }

    /* Root via `S` itself (sf_snap_save with a persist_dir) — NOT s + a separate
     * P. That path used to ignore persist_dir and still return success, leaving
     * the root out of the file store; every later durable snapshot then failed
     * its "parent is persisted" check. Teeth: if the root does not actually land,
     * the two promotes below fail with "parent 0 is not persisted", and the
     * PERSISTED assertion right here fails first. */
    /* This one goes through the production path, which takes its root backing
     * dir from the live config (snap.root_backing=file ⇒ <snap_dir>/root.ram),
     * so point snap_dir at the temp dir for the duration. */
    if (sf_config_set("snap.dir", dir, &err) < 0) {
        report(mon, all_ok, "S durable-snapshot root-via-S", false,
               error_get_pretty(err));
        error_free(err); goto out;
    }
    if (sf_snap_save_root(dir, NULL, &err) < 0) {
        sf_config_set("snap.dir", "", NULL);
        report(mon, all_ok, "S durable-snapshot root-via-S", false,
               error_get_pretty(err));
        error_free(err); goto out;
    }
    sf_config_set("snap.dir", "", NULL);
    root = sf_active;
    if (!root || root->state != SF_SNAP_PERSISTED) {
        report(mon, all_ok, "S durable-snapshot root-via-S", false,
               "root not PERSISTED after S");
        goto out;
    }

    /* Reference s+P: anon diff, then promote copies the whole diff (memcpy②).
     * An EMPTY diff measures nothing — 0 B copied either way — and this case
     * lands right after the cold-start ones, where one fixed guest window under
     * load can buy so little execution that nothing is dirtied. So keep building
     * until a layer is non-empty; the empty ones in between are harmless (each
     * just becomes the new active), and running out says so loudly instead of
     * reporting a vacuous 0. */
    for (int t = 0; t < 20; t++) {
        sf_st_guest_dirties(20);
        n_sp = sf_snap_build_diff(sf_active, true, NULL, NULL, &err);
        if (!n_sp) {
            report(mon, all_ok, "S durable-snapshot s+P build", false,
                   error_get_pretty(err));
            error_free(err); goto out;
        }
        sf_active = n_sp;
        if (n_sp->ram.n_pages) {
            break;
        }
    }
    if (!n_sp->ram.n_pages) {
        report(mon, all_ok, "S durable-snapshot s+P build", false,
               "guest dirtied nothing in 20 windows — the copy measurement "
               "would be vacuous, not passing it off as a result");
        goto out;
    }
    sf_promote_copy_bytes = 0;
    if (sf_snap_promote(n_sp, dir, NULL, &err) < 0) {
        report(mon, all_ok, "S durable-snapshot s+P promote", false, error_get_pretty(err));
        error_free(err); goto out;
    }
    bytes_sp = sf_promote_copy_bytes;

    /* Durable S: build straight into the file store, then promote seals in place. */
    sf_run_guest_ms(20);
    v_ref = sf_rd32(SF_ST_BASE);
    n_s = sf_snap_build_diff(sf_active, true, dir, NULL, &err);
    if (!n_s) {
        report(mon, all_ok, "S durable-snapshot S build", false, error_get_pretty(err));
        error_free(err); goto out;
    }
    sf_active = n_s;
    sf_promote_copy_bytes = 0;
    if (sf_snap_promote(n_s, dir, NULL, &err) < 0) {
        report(mon, all_ok, "S durable-snapshot S promote", false, error_get_pretty(err));
        error_free(err); goto out;
    }
    bytes_s = sf_promote_copy_bytes;

    /* MEASUREMENT: S skips the second full copy that s+P pays. */
    snprintf(buf, sizeof(buf),
             "s+P copied %llu B, S copied %llu B (S saves %llu B/durable-node)",
             (unsigned long long)bytes_sp, (unsigned long long)bytes_s,
             (unsigned long long)bytes_sp);
    report(mon, all_ok, "S durable-snapshot skips memcpy2 (S=0 < s+P)",
           bytes_s == 0 && bytes_sp > 0, buf);

    snprintf(buf, sizeof(buf), "state=%d backing=%d", n_s->state, n_s->ram.backing);
    report(mon, all_ok, "S durable-snapshot node persisted+file-backed",
           n_s->state == SF_SNAP_PERSISTED && n_s->ram.backing == SF_BACKING_FILE, buf);

    if (sf_shm_save(dir) < 0) {   /* the store this cold-start rebuilds from */
        report(mon, all_ok, "S durable-snapshot shm save", false, "see stderr");
        goto out;
    }
    if (sf_cold_start(dir, NULL, n_s->id, false, &err) < 0) {
        report(mon, all_ok, "S durable-snapshot cold-start", false, error_get_pretty(err));
        error_free(err); goto out;
    }
    v_cold = sf_rd32(SF_ST_BASE);
    snprintf(buf, sizeof(buf), "ref=%u cold=%u", v_ref, v_cold);
    report(mon, all_ok, "S durable-snapshot cold-start RAM matches", v_cold == v_ref, buf);

out:
    sf_rmrf_persist_dir(dir);
    g_free(dir);
}

static void sf_selftest_dev_stream(Monitor *mon, bool *all_ok)
{
    char buf[192];
    Error *err = NULL;
    char *dir, *path;
    uint8_t *S = NULL;
    size_t Slen = 0;
    gchar *Sback = NULL;
    gsize Sback_len = 0;
    SfReplayTables A, B;
    GError *gerr = NULL;
    bool ok;

    if (kvm_enabled()) {
        monitor_printf(mon, "sf: selftest[dev-stream]: SKIPPED under KVM "
                       "(preparse_stream re-load is KVM-unsafe; run under TCG)\n");
        return;
    }

    if (sf_device_stream_capture(&S, &Slen, &err) < 0) {
        report(mon, all_ok, "H dev-stream", false, error_get_pretty(err));
        error_free(err);
        return;
    }
    if (sf_preparse_stream(S, Slen, &A, &err) < 0) {
        report(mon, all_ok, "H dev-stream", false, error_get_pretty(err));
        error_free(err);
        g_free(S);
        return;
    }

    dir = g_dir_make_tmp("sf-devstream-XXXXXX", NULL);
    if (!dir) {
        report(mon, all_ok, "H dev-stream", false, "g_dir_make_tmp failed");
        sf_replay_tables_destroy(&A);
        g_free(S);
        return;
    }
    path = g_build_filename(dir, "node.dev", NULL);
    if (!g_file_set_contents(path, (gchar *)S, Slen, &gerr)) {
        report(mon, all_ok, "H dev-stream", false, gerr->message);
        g_error_free(gerr);
        goto out;
    }
    if (!g_file_get_contents(path, &Sback, &Sback_len, &gerr)) {
        report(mon, all_ok, "H dev-stream", false, gerr->message);
        g_error_free(gerr);
        goto out;
    }
    if (Sback_len != Slen || memcmp(Sback, S, Slen) != 0) {
        report(mon, all_ok, "H dev-stream", false, "file round-trip bytes differ");
        goto out;
    }

    if (sf_preparse_stream((const uint8_t *)Sback, Sback_len, &B, &err) < 0) {
        report(mon, all_ok, "H dev-stream", false, error_get_pretty(err));
        error_free(err);
        err = NULL;
        goto out;
    }
    ok = sf_tables_eq(&A, &B);
    snprintf(buf, sizeof(buf), "tables match=%d (mblocks=%zu gets=%zu "
             "posts=%zu stream=%zuB)", ok, A.n_mblocks, A.n_gets, A.n_posts,
             Slen);
    report(mon, all_ok, "H dev-stream reparse-eq", ok, buf);
    sf_replay_tables_destroy(&B);

    /* teeth: clobber the first stream byte to an invalid section type →
     * sf_preparse_stream must reject it (framing), proving the reparse has
     * teeth rather than silently accepting garbage. */
    {
        int fd = open(path, O_RDWR);
        bool rejected = false;
        if (fd >= 0) {
            uint8_t bad = 0xFF;  /* not QEMU_VM_EOF(0) nor QEMU_VM_SECTION_FULL(1) */
            if (pwrite(fd, &bad, 1, 0) == 1) {
                gchar *clob = NULL;
                gsize clen = 0;
                if (g_file_get_contents(path, &clob, &clen, NULL)) {
                    SfReplayTables T;
                    rejected = (sf_preparse_stream((const uint8_t *)clob, clen,
                                                   &T, &err) < 0);
                    if (!rejected) {
                        sf_replay_tables_destroy(&T);
                    }
                    error_free(err);
                    err = NULL;
                }
                g_free(clob);
            }
            close(fd);
        }
        snprintf(buf, sizeof(buf), "corrupt-stream rejected=%d", rejected);
        report(mon, all_ok, "H-neg dev-stream teeth", rejected, buf);
    }

out:
    g_free(Sback);
    g_free(path);
    sf_rmrf_persist_dir(dir);
    g_free(dir);
    sf_replay_tables_destroy(&A);
    g_free(S);
}

/* Compound id (worker_id, local_id) encoding — snapshot-tree.md «跨 worker» id 契约.
 * Pure allocator check, no RAM/KVM, runs before any active tree exists: root is
 * the reserved id 0 regardless of the worker slot; a non-root node carries the
 * injected worker_id in the high bits and a per-worker local_id in the low bits;
 * two different workers never collide. Teeth: if worker_id weren't encoded, the
 * worker-7 child's high bits would read 0, not 7. */
static void sf_selftest_compound_id(Monitor *mon, bool *all_ok)
{
    char buf[192];
    SfSnapNode *r0, *c0, *r1, *c1;
    uint32_t i_r0, i_c0, i_r1, i_c1;
    bool ok;

    sf_node_set_worker_id(0);
    r0 = sf_node_new(NULL);     /* reserved id 0 */
    c0 = sf_node_new(r0);        /* SF_ID(0, 1) */
    sf_node_set_worker_id(7);
    r1 = sf_node_new(NULL);     /* still reserved id 0 */
    c1 = sf_node_new(r1);        /* SF_ID(7, 0) */
    i_r0 = r0->id; i_c0 = c0->id; i_r1 = r1->id; i_c1 = c1->id;

    ok = i_r0 == SF_ROOT_ID && i_c0 == SF_ID(0, 1) &&
         i_r1 == SF_ROOT_ID &&
         SF_ID_WORKER(i_c1) == 7 && SF_ID_LOCAL(i_c1) == 0 &&
         i_c1 != i_c0 && i_c1 != SF_ROOT_ID;

    /* Free bare nodes without sf_node_destroy (no RAM store, no tripwire/dirty
     * side effects — safe only because no active tree exists yet). */
    g_free(c1); g_free(r1); g_free(c0); g_free(r0);
    sf_node_set_worker_id(0);

    snprintf(buf, sizeof(buf),
             "r0=%u c0=%u r1=%u c1=%u (worker=%u local=%u)",
             i_r0, i_c0, i_r1, i_c1, SF_ID_WORKER(i_c1), SF_ID_LOCAL(i_c1));
    report(mon, all_ok, "G+ compound-id encoding", ok, buf);
}

bool sf_selftest_all(Monitor *mon, Error **errp)
{
    bool all_ok = true;

    /* Tripwire: run in count mode for the whole selftest so a stray trigger
     * never aborts the process; case 7 reads the counter. */
    sf_tripwire_set_mode(false);
    sf_tripwire_reset_count();

    /* Compound-id encoding (snapshot-tree.md «跨 worker»): pure allocator check, runs
     * before any active tree exists and needs no accel. */
    sf_selftest_compound_id(mon, &all_ok);

    /* Harness guard (防呆): the RAM/resolve/save/persist/cold-start cases below
     * need a guest actively dirtying SF_ST_BASE — the dirty.elf workload.
     * Under KVM+dirty-ring an idle guest dirties 0 pages, so those cases would
     * ALL go RED for a harness reason (wrong guest), not a real bug — misleading.
     * Detect it once and abort with a pointer to the runner instead. A real
     * restore/save bug still surfaces: with the workload present pages do change,
     * the guard passes, and the cases run and catch it. TCG (④⑤ device pass, no
     * dirty ring) is unaffected. */
    if (kvm_enabled() && (sf_kvm_dirty_ring_enabled() || sf_track_dbit(sf_track_mode()))
        && !sf_st_guest_dirties(30)) {
        monitor_printf(mon, "sf: selftest: ABORT — KVM dirty ring is on but the "
                       "guest dirtied 0 pages at 0x%x in 30ms. The RAM/resolve/"
                       "save/persist cases need the dirty workload; run via "
                       "`make dirty-selftest` in tools/sf/test (binds dirty.elf). "
                       "Refusing to emit misleading RED.\n", SF_ST_BASE);
        return false;
    }

    /* Device work needs a stable state. */
    if (runstate_is_running()) {
        vm_stop(RUN_STATE_PAUSED);
    }

    /*
     * Device cross-check (④⑤) re-loads a migration stream via
     * qemu_load_device_state, which under KVM pushes CPU/apic MSRs back through
     * ioctls and is fragile to re-load into a live VM (asserts in
     * kvm_put_apicbase). It's accel-independent in spirit and validated under
     * TCG — run it there. RAM cases (①②③) need the KVM dirty ring. So a full
     * pass is two invocations: TCG for ④⑤, KVM for ①②③.
     */
    if (kvm_enabled()) {
        monitor_printf(mon, "sf: selftest[4-5 device]: SKIPPED under KVM "
                       "(run under TCG; qemu_load_device_state re-load is "
                       "KVM-unsafe)\n");
    } else {
        sf_selftest_device(mon, &all_ok);
    }
    sf_selftest_ram(mon, &all_ok);
    sf_selftest_cpu(mon, &all_ok);
    sf_selftest_tsc(mon, &all_ok);
    sf_selftest_snap(mon, &all_ok);
    sf_selftest_tripwire(mon, &all_ok);
    sf_selftest_track(mon, &all_ok);            /* R3 flat store logic; host-only */
    sf_selftest_ramstore_file(mon, &all_ok);   /* host-only; runs under TCG + KVM */
    /* The tripwire cases above register/clear their own fake ranges; put the real
     * region back, because every cold-start below rebuilds it from SF_SHM_GPA plus
     * the store's shm.buf and fails loud without it. */
    sf_shm_setup();
    sf_selftest_persist(mon, &all_ok);          /* needs KVM + dirty ring */
    sf_selftest_cold_start(mon, &all_ok);       /* needs KVM + dirty ring; destructive */
    sf_selftest_cold_start_layered(mon, &all_ok); /* S3 闸① base/private; destructive */
    sf_selftest_durable_snapshot(mon, &all_ok); /* S7.4 op S skips memcpy②; needs KVM */
    sf_selftest_dev_stream(mon, &all_ok);       /* TCG only (reparse re-load) */

    monitor_printf(mon, "sf: selftest overall: %s\n",
                   all_ok ? "GREEN (all cases as expected)" : "RED");
    return all_ok;
}
