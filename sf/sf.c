/*
 * sf/ — stalefuzz fresh-backend restore engine.
 * HMP + terminal entry points. Thin glue over the snap layer (sf/snap/) which
 * owns the multi-level snapshot tree; RAM mechanism stays in sf/track/, device
 * replay in sf/vmstate_replay/. See ../ARCHITECTURE.md (vendor/qemu/) + sf/snap/node.h.
 *
 * Clean-room: does NOT include or copy QEMU-Nyx code; Nyx is read only as
 * design reference.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "qobject/qdict.h"
#include "monitor/monitor.h"
#include "monitor/hmp.h"
#include "system/hw_accel.h"
#include "system/kvm.h"
#include "system/runstate.h"
#include "hw/core/cpu.h"
#include "hw/i386/kvm/clock.h"
#include "sf/sf.h"
#include "sf/checkpoint.h"
#include "sf/kvm_tsc.h"
#include "sf/vmstate_replay/preparse.h"
#include "sf/vmstate_replay/replay.h"
#include "sf/snap/node.h"
#include "sf/snap/cold.h"
#include "sf/snap/disk.h"
#include "sf/snap/persist.h"
#include "sf/control/config.h"
#include "sf/perf/stacks.h"
#include "sf/dump.h"
#include "sf/selftest/selftest.h"

/* ---- device-replay debug skip-knob parsing (HMP debug= / snap.fault_inject_replay_skip) ---- */

static bool sf_parse_index(const char *arg, const char *prefix, size_t *out)
{
    const char *s;
    char *end = NULL;
    guint64 v;

    if (!g_str_has_prefix(arg, prefix)) {
        return false;
    }
    s = arg + strlen(prefix);
    if (!*s) {
        return false;
    }
    v = g_ascii_strtoull(s, &end, 10);
    if (*end) {
        return false;
    }
    *out = v;
    return true;
}

static size_t sf_count_pre_posts(const SfReplayTables *t, bool is_pre)
{
    size_t n = 0;
    for (size_t i = 0; i < t->n_posts; i++) {
        if (t->posts[i].is_pre == is_pre) {
            n++;
        }
    }
    return n;
}

static bool sf_parse_restore_debug(Monitor *mon, const char *arg,
                                   const SfReplayTables *t,
                                   SfReplayDebug *debug)
{
    size_t idx = 0;

    memset(debug, 0, sizeof(*debug));
    if (!arg || !*arg) {
        return true;
    }

    if (sf_parse_index(arg, "skip-mblock=", &idx)) {
        if (idx >= t->n_mblocks) {
            monitor_printf(mon, "sf: debug skip-mblock index %zu out of range "
                           "(n=%zu)\n", idx, t->n_mblocks);
            return false;
        }
        debug->skip_mblock = true;
        debug->skip_mblock_index = idx;
        return true;
    }
    if (sf_parse_index(arg, "skip-get=", &idx)) {
        if (idx >= t->n_gets) {
            monitor_printf(mon, "sf: debug skip-get index %zu out of range "
                           "(n=%zu)\n", idx, t->n_gets);
            return false;
        }
        debug->skip_get = true;
        debug->skip_get_index = idx;
        return true;
    }
    if (sf_parse_index(arg, "skip-pre=", &idx)) {
        size_t n_pre = sf_count_pre_posts(t, true);
        if (idx >= n_pre) {
            monitor_printf(mon, "sf: debug skip-pre index %zu out of range "
                           "(n=%zu)\n", idx, n_pre);
            return false;
        }
        debug->skip_pre = true;
        debug->skip_pre_index = idx;
        return true;
    }
    if (sf_parse_index(arg, "skip-post=", &idx)) {
        size_t n_post = sf_count_pre_posts(t, false);
        if (idx >= n_post) {
            monitor_printf(mon, "sf: debug skip-post index %zu out of range "
                           "(n=%zu)\n", idx, n_post);
            return false;
        }
        debug->skip_post = true;
        debug->skip_post_index = idx;
        return true;
    }

    monitor_printf(mon, "sf: unknown debug restore knob '%s'\n", arg);
    return false;
}

/* ---- HMP entries (debug + low-freq config only) --------------------------
 * Framework control (snapshot/restore/cold-start/persist/promote) left HMP for
 * the binary pipe + startup config in control-plane v2 (plan 2026-07-11-04 §2.1,
 * S4); only these debug/config knobs remain. */

void hmp_sf_selftest(Monitor *mon, const QDict *qdict)
{
    Error *err = NULL;

    /* Self-contained: preparse/snapshot as each case needs (no prior sf_snapshot
     * required). Aggregates restore-correctness cases ①–⑤ (see sf/selftest/). */
    if (!sf_selftest_all(mon, &err)) {
        if (err) {
            monitor_printf(mon, "sf: selftest error: %s\n", error_get_pretty(err));
            error_free(err);
        }
    }
}

void hmp_sf_tree(Monitor *mon, const QDict *qdict)
{
    sf_snap_tree(mon);
}

void hmp_sf_config(Monitor *mon, const QDict *qdict)
{
    const char *key = qdict_get_try_str(qdict, "key");
    const char *val = qdict_get_try_str(qdict, "val");

    if (!key) {
        g_autofree char *table = sf_config_dump();
        monitor_printf(mon, "%s", table);
        return;
    }
    if (!val) {
        monitor_printf(mon, "sf: sf_config <key> <val> (or no args to show)\n");
        return;
    }
    Error *err = NULL;
    if (sf_config_set(key, val, &err) < 0) {
        monitor_printf(mon, "sf: config set failed: %s\n", error_get_pretty(err));
        error_free(err);
    } else {
        monitor_printf(mon, "sf: config %s=%s\n", key, val);
    }
}

/* Breakpoint triggers for the perf sampler (plan 2026-08-09-01). The verb and
 * its state live with the sampler (sf/perf/stacks.c); this is only the HMP seat.
 * `sf_trig [list] | add timer:<hz>|<addr> [<reg>:<off>:<width>]...
 * | del|enable|disable <id>|all`. */
void hmp_sf_trig(Monitor *mon, const QDict *qdict)
{
    sf_stacks_trig_cmd(mon, qdict_get_try_str(qdict, "args"));
}

/* The perf session's settings as commands (plan 2026-08-24-01 T3): the same
 * verbs an init script uses, so "configure at boot" and "configure at run time"
 * are one code path at two moments. The verbs and their state live with the
 * sampler (sf/perf/stacks.c) and the detour (sf/dump.c); these are only the HMP
 * seats.
 *
 * The verdict line matters as much as the work: these verbs report their
 * diagnostics to stderr (that is where an init script's record belongs, and the
 * script path has no monitor at all), so a controller driving them over -monitor
 * would otherwise read an empty reply for both "done" and "refused". One line
 * per command, said out loud on this side of the socket. */
void hmp_sf_perf(Monitor *mon, const QDict *qdict)
{
    monitor_printf(mon, "%s\n", sf_stacks_perf_cmd(qdict_get_try_str(qdict, "args"))
                   ? "sf_perf: ok" : "sf_perf: failed — reason on qemu stderr");
}

void hmp_sf_dump(Monitor *mon, const QDict *qdict)
{
    monitor_printf(mon, "%s\n", sf_dump_cmd(qdict_get_try_str(qdict, "args"))
                   ? "sf_dump: ok" : "sf_dump: failed — reason on qemu stderr");
}

/* The tag registration seat (sf/snap/persist.h). The value it claims goes to the next
 * snapshot this process takes and reaches disk in that node's tree manifest. */
void hmp_sf_tag(Monitor *mon, const QDict *qdict)
{
    monitor_printf(mon, "%s\n", sf_snap_tag_cmd(qdict_get_try_str(qdict, "args"))
                   ? "sf_tag: ok" : "sf_tag: failed — reason on qemu stderr");
}

/* The tree self-description seat (sf/snap/persist.h). `sf_manifest update` rewrites
 * the loaded tree's header to describe the machine now running it — the way a tree
 * built before the header carried a self-description acquires one. */
void hmp_sf_manifest(Monitor *mon, const QDict *qdict)
{
    monitor_printf(mon, "%s\n", sf_manifest_cmd(qdict_get_try_str(qdict, "args"))
                   ? "sf_manifest: ok" : "sf_manifest: failed — reason on qemu stderr");
}

/* The exit point of both EXIT paths (guest sf_cp EXIT / HMP sf_exit). See sf.h
 * for why this is a bare exit() and not a shutdown request. */
G_NORETURN void sf_exit_now(int code)
{
    exit(code);
}

/* Host abort channel (plan 2026-07-29-01 T3b S5). No reply: the process is gone
 * before the monitor could write one back, so the controller reads the exit
 * status instead. Valid in any state — a parked vcpu does not need to move. */
void hmp_sf_exit(Monitor *mon, const QDict *qdict)
{
    const char *arg = qdict_get_try_str(qdict, "code");

    sf_exit_now(arg && *arg ? (int)g_ascii_strtoll(arg, NULL, 0) : 0);
}

/* R3 spike (plan 2026-07-06-07 §3): research-only — verify EPT rebuild after a
 * MAP_PRIVATE|MAP_FIXED remap of a guest RAM page. Run under KVM with a guest
 * that writes @gpa (e.g. `sf_r3_spike 0x300000` with the dirty.elf workload).
 * A process crash means the mmu-notifier did NOT fire (R3 fails). */
void hmp_sf_r3_spike(Monitor *mon, const QDict *qdict)
{
    const char *arg = qdict_get_try_str(qdict, "gpa");
    uint64_t gpa = 0x300000;
    if (arg && *arg) {
        gpa = (uint64_t)g_ascii_strtoull(arg, NULL, 0);
    }
    sf_r3_spike_run(mon, (hwaddr)gpa);
}

/* R3-full (plan 2026-07-06-07 §3): whole-RAM scale-up of the R3 spike — remap
 * every guest RAM block to a dump file (MAP_PRIVATE|MAP_FIXED), the Nyx
 * shadow_memory.c:299-306 cold-start loop. Run under KVM + dirty ring with the
 * dirty.elf workload. Destructive (leaves guest RAM file-mapped); research. */
void hmp_sf_remap_all(Monitor *mon, const QDict *qdict)
{
    sf_remap_all_run(mon);
}

/* ---- Terminal CHECKPOINT entries (vcpu thread, no vm_stop) ---- */

/*
 * Terminal snapshot — called from the CHECKPOINT ioport handler on the vcpu
 * thread (sf/checkpoint.c). No vm_stop: the single vCPU is parked out of KVM_RUN
 * at the outl boundary. Freeze guest time across the RAM shadow so the guest
 * resumes at T0 instead of perceiving the shadow as a stall (crashes
 * lease-sensitive workloads). The TSC refreeze uses sf_skip_tsc() so the
 * phase1.5 T-TSC gate proves teeth.
 */
/* Shared snapshot core. @persist_dir != NULL (op `S`) builds the diff straight into
 * its file store and promotes it durable in one pass; NULL = plain in-RAM `s`. The
 * TSC/kvmclock rewind around the save is identical either way. Returns 0 / -1. */
static int sf_do_snapshot(const char *persist_dir, const char *ro_chain)
{
    Error *err = NULL;
    uint64_t clock0 = 0;
    uint64_t rax0 = 0;
    bool ok;

    if (sf_disk_enabled()) {
        if (!kvm_enabled()) {
            if (!sf_disk_quiesce_and_flush(&err)) {
                error_reportf_err(err, "sf-cp: snapshot FAILED: ");
                return -1;
            }
            error_setg(&err, "sf-disk: disk snapshot capture is unavailable");
        } else if (persist_dir && sf_active && sf_active->state != SF_SNAP_PERSISTED) {
            error_setg(&err, "sf-disk: parent %u is not persisted", sf_active->id);
        }
        if (err || !sf_disk_can_save(&err) || !sf_disk_quiesce_and_flush(&err)) {
            error_reportf_err(err, "sf-cp: snapshot FAILED: ");
            return -1;
        }
    }
    if (kvm_enabled()) {
        clock0 = kvmclock_sf_clock_get();
    }
    if (current_cpu) {
        cpu_synchronize_state(current_cpu);   /* env->tsc = T0 for the node capture */
        /* Bake the id-to-be into %rax BEFORE the capture, so snapshot() returns the
         * node id uniformly: live (post_init pushes env->rax back to the vcpu),
         * restore-return + cold-start (the serialized vcpu state carries it). Lets
         * the guest always-write prefix_id without first-arrival detection. Root=0. */
        if (kvm_enabled()) {
            rax0 = sf_kvm_put_rax(current_cpu, sf_node_peek_next_id());
        }
    }
    /* save() builds a child of the active node (plan -04 §2): the first
     * CHECKPOINT builds root, subsequent ones build RUN diff layers on top. */
    ok = (sf_disk_enabled() ? sf_snap_save_disk(&err) :
          sf_active ? sf_snap_save_diff(persist_dir, ro_chain, &err) :
                      sf_snap_save_root(persist_dir, ro_chain, &err)) == 0;
    if (!ok) {
        if (current_cpu && kvm_enabled()) {
            sf_kvm_put_rax(current_cpu, rax0);
        }
        fprintf(stderr, "sf-cp: snapshot FAILED: %s\n", error_get_pretty(err));
        error_free(err);
        return -1;
    }
    if (sf_disk_enabled() && persist_dir &&
        sf_snap_promote(sf_active, persist_dir, ro_chain, &err) < 0) {
        error_reportf_err(err, "sf-disk: durable save of node %u failed after seal: ",
                          sf_active->id);
        exit(EXIT_FAILURE);
    }
    if (current_cpu && kvm_enabled()) {
        if (!sf_skip_tsc()) {
            sf_kvm_synchronize_for_refreeze(current_cpu);
            int ret = sf_kvm_refreeze_tsc(current_cpu);
            if (ret < 0) {
                error_report("sf: cannot rewind snapshot TSC and deadline: %s",
                             strerror(-ret));
                exit(1);
            }
        } else {
            cpu_synchronize_post_init(current_cpu);
        }
    }
    if (clock0) {
        kvmclock_sf_clock_set(clock0);            /* rewind kvmclock to T0 */
    }
    fprintf(stderr, "sf-cp: snapshot ok (id=%u %s%s)\n",
            sf_active ? sf_active->id : 0,
            sf_active && !sf_active->parent ? "root" : "layer",
            persist_dir ? " persisted" : "");
    return 0;
}

int sf_checkpoint_snapshot(void)
{
    bool had_snapshot = sf_active != NULL;
    int ret = sf_do_snapshot(NULL, NULL);

    /* A diff save consumes the current dirty generation. Until that generation
     * can be rolled back, a failed diff cannot safely resume the guest. */
    if (ret < 0 && had_snapshot && !sf_disk_enabled()) {
        exit(EXIT_FAILURE);
    }
    return ret;
}

/* Op `S`: snapshot the current boundary straight into @dir (durable, non-root). */
int sf_checkpoint_snapshot_persist(const char *dir, const char *ro_chain)
{
    return sf_do_snapshot(dir, ro_chain);
}

/*
 * Terminal restore to an explicit node id — called from the CHECKPOINT ioport
 * handler on the vcpu thread. No vm_stop. The engine sf_snap_restore(dst_id)
 * already accepts any id; this wrapper just hands it through (the old form
 * hardcoded sf_active->id). sf_snap_restore applies device replay + RAM
 * rollback + CPU/TSC push + the explicit kvmclock/vapic tail (no vm_start
 * here). snap.fault_inject_replay_skip injects a device-replay skip to prove a gate
 * has teeth. Returns true on success, false on bad id / restore error so the
 * caller can surface a 0xFFFFFFFF readback (plan 2026-07-08 T1 §2.1).
 */
bool sf_checkpoint_restore(uint32_t id)
{
    Error *err = NULL;
    SfReplayDebug debug, *dbgp = NULL;
    const char *skip = sf_config()->fault_inject_replay_skip;

    if (!sf_snap_have_snapshot()) {
        fprintf(stderr, "sf-cp: restore with no snapshot — ignored\n");
        return false;
    }
    if (sf_active == NULL || id != sf_active->id) {
        if (sf_node_find(id) == NULL) {
            fprintf(stderr, "sf-cp: restore bad id=%u — not found\n", id);
            return false;
        }
    }
    if (skip[0] && sf_active && sf_active->dev.have) {
        if (sf_parse_restore_debug(NULL, skip, &sf_active->dev.tables, &debug)) {
            dbgp = &debug;
        } else {
            /* Not recovered from: sf_snap_restore refuses an armed-but-uncarried
             * skip below, which is the message the operator acts on. This line
             * only says WHICH of its four reasons applies. */
            fprintf(stderr, "sf-cp: snap.fault_inject_replay_skip='%s' does not parse\n", skip);
        }
    }
    sf_snap_restore(id, dbgp, &err);
    if (err) {
        fprintf(stderr, "sf-cp: restore failed: %s\n", error_get_pretty(err));
        error_free(err);
        return false;
    }
    fprintf(stderr, "sf-cp: restore applied id=%u%s%s\n", id,
            dbgp ? " skip=" : "", dbgp ? skip : "");
    return true;
}
