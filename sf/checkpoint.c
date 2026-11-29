/*
 * sf/checkpoint — guest→host CHECKPOINT channel (design: research/plans/
 * 2026-07-05-03-restore-semantics-implementation-progress.md §CHECKPOINT 通道
 * + 2026-07-07-m3-control-channel.md §5 slice 7).
 *
 * Terminal coherence mechanism (research/archive/sf-arch/clock.md「CHECKPOINT 边界」): snapshot AND restore
 * execute on the vcpu thread at an I/O-exit boundary — the guest is naturally
 * quiescent there (single vCPU, out of KVM_RUN, BQL held), so no vm_stop crutch.
 *
 * ABI (single-site rule, see design doc): the guest issues both SNAPSHOT and
 * RESTORE from ONE outl instruction address (an inline sf_cp() helper). Writing
 * a command to SF_CP_PORT triggers it; the reply (node id) goes back in %rax on
 * the same outl (KVM +a model), or via the inl readback (g_sf_cp_reply) on TCG.
 *
 * Slice 6: when a control channel is attached, a guest port write parks the
 * guest and lets the host drive. Slice 7: the guest's port-write value now
 * carries intent routed through the gate (ALLOW/DISABLE/STRICT), and a QEMU-
 * internal timeout timer can stop the guest mid-flight; the brain (state machine,
 * gate, timer, both dispatch contexts) is in sf/control/gate.c. This file is the
 * vcpu-thread entry: it hands the guest cmd value to sf_gate_boundary_enter and
 * parks in sf_gate_park_wait.
 *
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include <linux/kvm.h>       /* KVM_CAP_SF_NPT_DBIT + KVM_SF_* (sf uapi block) */
#include "qemu/module.h"
#include "qemu/main-loop.h"   /* bql_lock/bql_unlock */
#include "qemu/notify.h"
#include "system/kvm.h"         /* kvm_enabled() */
#include "system/memory.h"
#include "system/address-spaces.h"
#include "system/system.h"
#include "hw/core/cpu.h"
#include "qemu/error-report.h"
#include "system/runstate.h"     /* vm_stop/vm_start/runstate_is_running */
#include "sf/sf.h"
#include "sf/checkpoint.h"
#include "sf/control/gate.h"
#include "sf/control/config.h"   /* sf_config: startup config + boot cold-start */
#include "sf/control/init_script.h"
#include "sf/snap/cold.h"        /* sf_cold_start (boot cold-start) */
#include "sf/snap/persist.h"   /* sf_snap_check_layers: the write dir is not a layer */
#include "sf/kvm_tsc.h"        /* sf_kvm_put_rax (outl reply in %rax, Nyx-style) */
#include "sf/snap/node.h"      /* sf_active */
#include "sf/shm.h"            /* sf_shm_setup / sf_shm_stamp / sf_shm_publish_next_id */
#include "sf/track/tracker.h"  /* sf_track_validate + arena presetup at startup */
#include "sf/perf/stacks.h"    /* sf_stacks_triggers_apply / perf marks */
#include "sf/exec.h"           /* sf_exec_init: the exec detour's exit check */
#include "sf/dump.h"           /* sf_dump_site_hint / OFFER routing into the detour */

/* sf_cp reply readback for the standalone (TCG) path: snapshot/restore/cold-start
 * all return the node id now (baked into %rax before capture), so g_sf_cp_reply
 * carries the active node id. The generation counter was retired — nothing read
 * it (taskchan's park() ignores its return; the experiment dispatches on its own
 * NO_RESTORE phase, not the sf_cp return). */
static uint32_t g_sf_cp_reply;   /* last inl readback value (standalone path only) */

static uint64_t sf_cp_read(void *opaque, hwaddr addr, unsigned size)
{
    return g_sf_cp_reply;
}

/*
 * Control-channel boundary (slice 6b/7). When a channel is attached, a guest
 * port write means "reached a boundary": park the guest and let the host drive.
 * sf_gate_boundary_enter blocks on a condvar with the main loop free to receive
 * commands (gate.c), so it MUST run BQL-free; the BQL is taken only around
 * save/restore inside gate.c. Under KVM the boundary is already BQL-free
 * (lockless_io, slice 6a); under TCG the I/O path enters with the BQL held
 * (cputlb BQL_LOCK_GUARD), so drop it for the duration and restore it on exit —
 * the caller's invariant is preserved either way. The guest cmd value routes
 * through the gate; continue/restore resume, snapshot replies and loops.
 */
static void sf_control_boundary(uint64_t val)
{
    bool had_bql = bql_locked();

    if (had_bql) {
        bql_unlock();
    }
    if (!sf_gate_boundary_enter(val)) {
        sf_gate_park_wait();
    }
    /* else resume without parking: either ALLOW self-restore (run to the next
     * boundary), or the timeout timer already won the race (state is
     * STOPPED_TIMEOUT; return so the in-flight vm_stop parks the vcpu and the
     * timer's 't' stands). */
    if (had_bql) {
        bql_lock();   /* restore the caller's BQL state (TCG path) */
    }
}

uint32_t sf_cp_guest_arg(void)
{
    return kvm_enabled() ? (uint32_t)sf_kvm_get_rbx(current_cpu) : 0;
}

uint32_t sf_cp_guest_site(void)
{
    return kvm_enabled() ? (uint32_t)sf_kvm_get_rcx(current_cpu) : 0;
}

/* THE loud dead end for "the two sides do not agree on the ABI": an unknown
 * intent, or a semantic id outside the id space. Neither is a runtime state the
 * host could sensibly act on — both mean the guest binary in this tree and this
 * engine were built against different definitions, so say which and hand back a
 * reply no caller can mistake for a node id. Sets g_sf_cp_reply; the caller
 * pushes it. */
static void sf_cp_abi_mismatch(const char *what, uint32_t v)
{
    fprintf(stderr, "sf-cp: %s %u — guest and host disagree on the ABI\n", what, v);
    g_sf_cp_reply = 0xFFFFFFFFu;
}

/* Terminal state capture: the guest yields an ordinary checkpoint boundary BEFORE
 * it asks to exit — the host takes `S` there and gets a MB-sized diff node the
 * microscope reads on its main path. See tools/sf/doc/usage/control.md「exit」. */

bool sf_cp_execute_and_reply(uint32_t val)
{
    /* The region is lockless_io (see sf_cp_machine_done): under KVM this runs
     * WITHOUT the BQL so the boundary can later block on a control-channel command
     * without freezing the main loop (Nyx model). save/restore still need the BQL,
     * so take it just around them — but the TCG I/O path already holds it (cputlb
     * BQL_LOCK_GUARD), so only take it when not already held. */
    bool take_bql = !bql_locked();

    /* ABI: eax = command (val), ebx = the composite node id (RESTORE) / exit code
     * (EXIT).
     * The reply goes back in %rax on the SAME outl (Nyx +a model): no inl, no
     * second vmexit; TCG reads g_sf_cp_reply via the inl read handler instead. */
    uint32_t id = sf_cp_guest_arg();

    switch (val) {
    case SF_CP_SNAPSHOT:
        if (take_bql) { bql_lock(); }
        if (sf_checkpoint_snapshot() < 0) {
            exit(EXIT_FAILURE);
        }
        if (take_bql) { bql_unlock(); }
        /* Reply = the just-created node id (sf_active was updated in the save;
         * also baked into %rax before the capture). The driver learns the id it
         * must later restore to. */
        g_sf_cp_reply = sf_active ? sf_active->id : 0;
        /* Auto-dump: this node was minted at this boundary, whose landing site may be
         * the one this run armed (`sf_dump maps site=<id>`). No-op otherwise. WHICH
         * snapshot gets a maps is the caller's call, spelled as that site — the guest
         * has no say in it and this command's ebx is not read (dump.h). */
        sf_dump_site_hint(g_sf_cp_reply);
        break;
    case SF_CP_RESTORE: {
        /* Restore rolls the vcpu (incl. RIP) back to the snapshot outl site. The
         * baked %rax carries the node id, so the guest reads the same id back
         * whether it just snapshotted, was restored, or cold-started. */
        if (take_bql) { bql_lock(); }
        bool ok = sf_checkpoint_restore(id);
        if (take_bql) { bql_unlock(); }
        if (!ok) {
            /* A failed restore is never papered over with a guest sentinel — the
             * guest is powerless. Fail per ctl.restore_fail_policy (no RAX pushed);
             * return the policy's resume decision for the gate caller. */
            return sf_restore_fail(id, "bad id or restore engine error");
        }
        /* snapshot() returns the node id uniformly (baked into the restored vcpu
         * %rax); the restored node is now active, so reply its id (== baked). */
        g_sf_cp_reply = sf_active ? sf_active->id : id;
        break;
    }
    case SF_CP_NOP:
        /* park()/boundary probe: no save/restore. Its return is unread (taskchan
         * ignores park()'s value); reply the active node id for consistency. */
        g_sf_cp_reply = sf_active ? sf_active->id : 0;
        break;
    case SF_CP_EXIT:
        /* Does not return: the exit hooks run and the process ends with the
         * guest's code. No reply — the guest's next instruction is unreachable.
         * The hooks run on THIS vcpu thread while the main loop is still live, so
         * take the BQL first: a main-loop callback mid-flight (the stack sampler's
         * drain timer writing the same fd) would otherwise interleave with them.
         * Same lock order the snapshot/restore cases above already use. */
        if (take_bql) { bql_lock(); }
        sf_exit_now((int)id);
    default:
        sf_cp_abi_mismatch("unknown cmd", val);
        break;
    }

    if (kvm_enabled()) {
        sf_kvm_put_rax(current_cpu, g_sf_cp_reply);
    }
    /* The guest is about to run again (self-executed boundary: standalone, or a gate
     * that let this one through). Republish the next snapshot id — the save/restore
     * above is exactly what moves it. */
    sf_shm_publish_next_id();
    return true;
}

/* SF_CP_MARK (sf-cp.h): one cumulative line, straight back to the guest. Not a
 * boundary — no gate, no host, no trigger apply, no stacks mark. The label rides
 * %ebx; gclock_ns is what the guest wrote into sf-shm just before trapping. The
 * vcpu stats are the restore line's set, read under the BQL like the restore path
 * reads them (the per-fd read buffer is shared). */
static void sf_cp_mark(void)
{
    uint64_t sv[SF_VCPU_STAT_N], gclock = 0;
    uint8_t *temp = sf_shm_temp();
    struct timespec wall, cpu;
    bool take_bql = !bql_locked();

    clock_gettime(CLOCK_MONOTONIC, &wall);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpu);
    if (take_bql) { bql_lock(); }
    sf_kvm_vcpu_stat_sum_many(sf_vcpu_stats, sv, SF_VCPU_STAT_N);
    if (take_bql) { bql_unlock(); }
    if (temp) {
        memcpy(&gclock, temp + SF_SHM_MARK_GCLOCK_OFF, sizeof(gclock));
    }
    fprintf(stderr, "sf-mark: site=%u wall_ns=%" PRIu64 " vcpu_cpu_ns=%" PRIu64
            " exit_all_cyc=%" PRIu64 " exit_npf_cyc=%" PRIu64 " pf_taken=%" PRIu64
            " halt_ns=%" PRIu64 " gclock_ns=%" PRIu64 "\n",
            sf_cp_guest_arg(),
            (uint64_t)(wall.tv_sec * 1000000000LL + wall.tv_nsec),
            (uint64_t)(cpu.tv_sec * 1000000000LL + cpu.tv_nsec),
            sv[SF_STAT_EXIT_ALL_CYC], sv[SF_STAT_EXIT_NPF_CYC], sv[SF_STAT_PF_TAKEN],
            sv[SF_STAT_HALT_WAIT_NS], gclock);
}

static void sf_cp_write(void *opaque, hwaddr addr, uint64_t val, unsigned size)
{
    /* current_cpu is non-NULL only on a vcpu thread inside its exit handler —
     * the boundary property the whole mechanism depends on. */
    if (!current_cpu) {
        fprintf(stderr, "sf-cp: cmd=%" PRIu64 " on NON-VCPU-THREAD — ignored\n",
                val);
        return;
    }

    if (val == SF_CP_MARK) {
        sf_cp_mark();
        return;
    }

    /* The semantic id rides %ecx (sf/checkpoint.h). Validate it HERE, at the one
     * entry every boundary passes through, before anything else looks at this
     * boundary: an out-of-range id means the guest names sites this engine has no
     * bit for, and every downstream decision (the gate mask, the reply payload)
     * would be made against a number neither side agrees on. */
    {
        uint32_t site = sf_cp_guest_site();

        if (site >= SF_CP_SITE_MAX) {
            sf_cp_abi_mismatch("semantic id", site);
            if (kvm_enabled()) {
                sf_kvm_put_rax(current_cpu, g_sf_cp_reply);
            }
            return;
        }
    }

    /* plan 2026-08-09-01: THE trigger-change point. Every checkpoint the guest
     * yields passes through here on the vCPU thread with the vCPU parked out of
     * KVM_RUN, which is exactly what a per-vCPU debug-register ioctl needs — and
     * it gives an HMP `sf_trig` edit a definite moment rather than landing in the
     * middle of whatever was running. No-op when nothing changed. */
    sf_check_vcpu_affinity();
    sf_stacks_triggers_apply();

    /* 这条 CHECKPOINT 边界本身进事件流(标记 tag = 边界的类型码)。**装置只说"我在这里过了
     * 一次边界"**,不说这是第几次、更不说那对调用方意味着什么 —— 谁把两条标记之间读成一段
     * 什么,是读侧的事。有了它,读侧不必拿时间戳去猜边界(一次 restore 只有几 ms,时间上根本
     * 切不开),而且标记与事件同流同序,先后是确定的。 */
    sf_stacks_perf_mark(SF_MARK_CHECKPOINT);

    /* An OFFER inside the dump-window is the detour's answer, not a boundary: the
     * host asked for this work and the guest is answering, so the gate has no say
     * (a park here would strand a detour the host itself started, in every gate
     * mode). Dispatch it before the gate; it does not return to the guest's offer
     * site — the closing restore replaces the vcpu state. An OFFER with the window
     * closed falls through to the gate as the fifth guest intent (sf/control/gate.c). */
    if (val == SF_CP_OFFER && sf_dump_window_open()) {
        sf_dump_consume_offer();
        return;
    }

    /* Channel attached → the gate decides (host-driven for DISABLE/STRICT, and
     * ALLOW self-executes snapshot/restore via sf_cp_execute_and_reply from the
     * gate boundary — see gate.c). Otherwise the standalone guest-driven path
     * executes directly here. */
    if (sf_control_active()) {
        sf_control_boundary(val);
        return;
    }
    if (sf_cp_execute_and_reply(val) && sf_disk_enabled()) {
        BQL_LOCK_GUARD();
        sf_disk_resume();
    }
}

static const MemoryRegionOps sf_cp_ops = {
    .read = sf_cp_read,
    .write = sf_cp_write,
    .valid.min_access_size = 1,
    .valid.max_access_size = 4,
    .endianness = DEVICE_LITTLE_ENDIAN,
};

static MemoryRegion sf_cp_io;

/* One-shot main-loop BH (aio_bh_schedule_oneshot auto-frees it): perform the
 * configured boot cold-start once machine creation is complete (see the
 * scheduling site for why a BH, not inline). vm_stop while restoring, vm_start. */
static void sf_boot_cold_start_bh(void *opaque)
{
    const SfConfig *c = sf_config();
    Error *err = NULL;
    bool was_running = runstate_is_running();

    if (c->ro_dirs[0] == '\0' && c->snap_dir[0] == '\0') {
        error_report("sf-config: snap.cold_start_on_boot set but no "
                     "snap.ro_dirs/snap.dir");
        exit(1);
    }
    if (was_running) {
        vm_stop(RUN_STATE_RESTORE_VM);
    }
    if (sf_cold_start(c->ro_dirs, c->snap_dir, c->initial_node,
                      true, &err) < 0) {
        error_report("sf-config: boot cold-start failed: %s",
                     error_get_pretty(err));
        exit(1);
    }
    /* Backfill the sf-shm HEADER with THIS worker's scale: sf_cold_rebuild_shm
     * re-established the region with a HEADER stamped from the config as loaded;
     * stamp the worker's own scale over it so real_sleep reads it. */
    sf_shm_stamp();
    fprintf(stderr, "sf-config: boot cold-start ok ro=%s dir=%s node=%u\n",
            c->ro_dirs[0] ? c->ro_dirs : "(none)",
            c->snap_dir[0] ? c->snap_dir : "(none)", c->initial_node);
    if (was_running) {
        sf_disk_resume();
        vm_start();
    }
}

/* Every vcpu stat sf reads (order = the SF_STAT_* enum in sf/sf.h, which is how
 * the restore preamble indexes its batched read). A name the module never
 * declares reads back as 0 through sf_kvm_vcpu_stat_sum, indistinguishable from
 * a real zero, so the ones that come from the pf/exit timing instrumentation are
 * checked here instead of being believed later. */
const char *const sf_vcpu_stats[SF_VCPU_STAT_N] = {
    [SF_STAT_PF_TAKEN] = "pf_taken",
    [SF_STAT_PF_TAKEN_CYC] = "pf_taken_cyc",
    [SF_STAT_PF_FAST_CYC] = "pf_fast_cyc",
    [SF_STAT_EXIT_ALL_CYC] = "exit_all_cyc",
    [SF_STAT_EXIT_NPF_CYC] = "exit_npf_cyc",
    [SF_STAT_EXIT_IO_CYC] = "exit_io_cyc",
    [SF_STAT_HALT_WAIT_NS] = "halt_wait_ns",
    [SF_STAT_HALT_POLL_SUCCESS_NS] = "halt_poll_success_ns",
    [SF_STAT_HALT_POLL_FAIL_NS] = "halt_poll_fail_ns",
};

/*
 * The KVM side the engine was built against, checked once before the guest runs
 * an instruction (plan 2026-09-01-01 D22). Unconditional: it does not depend on
 * track.mode, because every mode reports the restore line's NPF/exit columns.
 *
 * Two failures this catches, both of which used to look like real readings: a
 * kvm.ko built from a different sf source tree than this binary (its ioctl
 * numbers and arena layout are then anyone's guess), and one without the
 * pf/exit timing instrumentation (whose counters read back as a clean 0).
 *
 * TCG has no KVM to interrogate — the selftest's TCG pass is a supported way to
 * run, so that one returns instead of dying.
 */
void sf_kvm_require_caps(unsigned int required, const char *feature)
{
    int cap = kvm_vm_ioctl(kvm_state, KVM_CHECK_EXTENSION,
                           (void *)(uintptr_t)KVM_CAP_SF_NPT_DBIT);
    const char *backend = access("/sys/module/kvm_intel", F_OK) == 0 ? "Intel/VMX" :
                          access("/sys/module/kvm_amd", F_OK) == 0 ? "AMD/SVM" :
                          "unknown";
    unsigned int ver;

    required |= KVM_SF_CAP_PRESENT;
    if (cap < 0) {
        error_report("sf: %s (%s): capability ioctl failed: %s "
                     "(required bits=0x%x version=%d)", feature, backend,
                     strerror(-cap), required, KVM_SF_PATCH_VERSION);
        exit(1);
    }
    ver = (cap & KVM_SF_CAP_VERSION_MASK) >> KVM_SF_CAP_VERSION_SHIFT;
    if (ver != KVM_SF_PATCH_VERSION || (cap & required) != required) {
        error_report("sf: %s (%s): loaded bits=0x%x version=%u, "
                     "required bits=0x%x version=%d, missing bits=0x%x",
                     feature, backend, cap, ver, required, KVM_SF_PATCH_VERSION,
                     required & ~cap);
        exit(1);
    }
}

static void sf_kvm_gate(void)
{
    if (!kvm_enabled()) {
        return;
    }
    sf_kvm_require_caps(KVM_SF_CAP_EXIT_TIMING, "KVM exit timing");
    for (size_t i = 0; i < ARRAY_SIZE(sf_vcpu_stats); i++) {
        if (!sf_kvm_vcpu_stat_exists(sf_vcpu_stats[i])) {
            error_report("sf: the loaded kvm.ko declares no vcpu stat '%s' — it is "
                         "missing the pf/exit timing instrumentation, and every "
                         "reading of that column would be a zero that means nothing.",
                         sf_vcpu_stats[i]);
            error_report("sf:   fix it -> vendor/linux/sf-kvm-npt-dbit/build-stats-modules.sh "
                         "then build-and-load.sh stats");
            exit(1);
        }
    }
}

static void sf_cp_machine_done(Notifier *n, void *unused)
{
    const SfConfig *c = sf_config();
    Error *err = NULL;

    /* The KVM side must be the one this binary was built against, whatever the
     * run is going to do. */
    sf_kvm_gate();

    /* The write dir may not also be a read-only layer — refuse to run at all rather
     * than let one dir be both (the cold-start path and every persist/`S` read the
     * same pair). Here because it is true of the whole run, not of one command. */
    if (sf_snap_check_layers(c->ro_dirs, c->snap_dir, &err) < 0) {
        error_report("sf-config: %s", error_get_pretty(err));
        exit(1);
    }

    /* The config table is already loaded (qemu_init, before the machine was
     * built); sf_control_init()->sf_gate_init() and the boot cold-start below
     * just read it. */

    /* Gate the dirty-tracking mode here — kvm_state is up, no guest instruction
     * has run yet, so an unsupported mode dies at startup instead of yielding
     * numbers under a mode nobody selected. */
    sf_track_validate();

    /* wp-cold: cover the first guest fault with the 4K-leaf gate and avoid
     * splitting huge leaves when arming at the first snapshot. */
    sf_track_arena_register();

    memory_region_init_io(&sf_cp_io, NULL, &sf_cp_ops, NULL,
                          "sf-checkpoint", SF_CP_PORT_SIZE);
    /* BQL-free dispatch: without this, prepare_mmio_access() would auto-take the
     * BQL around sf_cp_write for the duration of the access. We want the boundary
     * to run lock-free (so a control-channel wait doesn't hold the BQL) and take
     * the BQL ourselves only around save/restore (plan §5.6). */
    memory_region_enable_lockless_io(&sf_cp_io);
    memory_region_add_subregion(get_system_io(), SF_CP_PORT, &sf_cp_io);
    fprintf(stderr, "sf-cp: channel registered at port 0x%x (size %d)\n",
            SF_CP_PORT, SF_CP_PORT_SIZE);

    /* Attach the host control channel if a -chardev id "sfctl" is present; when
     * absent the port keeps its standalone guest-driven behavior. */
    sf_control_init();

    sf_exec_init();

    /* init.script: the run's sampling / dump settings, as monitor command lines (plan
     * 2026-08-24-01 T3/T7 — the stack sampler and the maps detour have no conf keys of
     * their own any more). This is the moment the whole file exists for: the vCPU has
     * never entered KVM_RUN, so a per-vCPU ioctl (breakpoint triggers) lands right here
     * instead of waiting for a checkpoint boundary. */
    sf_init_script_run();

    /* sf-shm region: on the setup/builder run (no boot cold-start) establish the
     * predefined no_restore region host-side (register + memfd remap + stamp
     * HEADER) so it persists into the base snapshot and phase2/real_sleep read
     * it. Workers (cold_start_on_boot) get the region back from the store in
     * sf_cold_rebuild_shm and the boot cold-start BH backfills its HEADER.
     * A HOST-DRIVEN cold-start (`C`) cannot be predicted here, so those workers
     * do this setup and then have it replaced by the same sf_cold_rebuild_shm
     * when the command lands — one wasted memfd, no observable difference (the
     * live remap and its fd are swapped wholesale). */
    if (!c->cold_start_on_boot) {
        sf_shm_setup();
    }
    /* exit hook ②: the experiment segment into the store on the way out (opt-in,
     * shm.save). Registered on both paths — a cold-started worker can be the
     * one producing content for the next run (T3b S6). */
    sf_shm_save_on_exit();

    /* Boot cold-start = cold-start FORM ONE, guest self-driven (research/archive/sf-arch/config-model.md
     * 「cold-start:两种形态」): no host pipe to wait for, so it runs to completion and
     * lets the guest go. Form two (a host that IS holding the pipe) sends `C` instead
     * and is handled in sf/control/gate.c — it never comes through here.
     * Schedule it on a main-loop BH rather than inline.
     * This notifier fires from qdev_machine_creation_done() BEFORE
     * register_global_state() (hw/core/machine.c) — inline cold-start would
     * re-preparse the .dev stream with the 'globalstate' VMSD not yet
     * registered ("no VMSD for section globalstate"). The BH runs after machine
     * creation completes (globalstate registered) and after autostart's vm_start,
     * running the proven vm_stop→cold_start→vm_start sequence. A few instructions
     * of -kernel boot before the BH are discarded
     * by cold_start's RAM remap; that's the intended "resume restored guest, not
     * the kernel". */
    if (c->cold_start_on_boot) {
        aio_bh_schedule_oneshot(qemu_get_aio_context(),
                                sf_boot_cold_start_bh, NULL);
    }
}

static Notifier sf_cp_notifier = { .notify = sf_cp_machine_done };

static void sf_cp_register(void)
{
    qemu_add_machine_init_done_notifier(&sf_cp_notifier);
}

type_init(sf_cp_register)
