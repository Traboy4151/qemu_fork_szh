/*
 * sf/checkpoint — guest→host CHECKPOINT channel (design: research/plans/
 * 2026-07-05-03-restore-semantics-implementation-progress.md §CHECKPOINT 通道
 * + 2026-07-07-m3-control-channel.md §5 slice 7).
 *
 * Terminal coherence mechanism (tools/sf/arch/clock.md «CHECKPOINT 边界»): snapshot AND restore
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
 * runs the parked command loop via sf_gate_recv / sf_gate_boundary_cmd.
 *
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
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
#include "sf/snap/cold.h"        /* sf_cold_start (boot cold-start) */
#include "sf/kvm_tsc.h"        /* sf_kvm_put_rax (outl reply in %rax, Nyx-style) */
#include "sf/snap/node.h"      /* sf_active */
#include "sf/shm.h"            /* sf_shm_setup / sf_shm_stamp_header */
#include "sf/track/tracker.h"  /* sf_track_validate: gate the mode at startup */
#include "sf/perf/stacks.h"    /* sf_stacks_init: guest stack sampler sink */
#include "sf/dump.h"           /* sf_dump_init / sf_dump_offer_hint: the dump detour */

/* sf_cp reply readback for the standalone (TCG) path: snapshot/restore/cold-start
 * all return the node id now (baked into %rax before capture), so g_sf_cp_reply
 * carries the active node id. The generation counter was retired — nothing read
 * it (taskchan's park() ignores its return; the scenario dispatches on its own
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
 * through the gate; continue/restore/cold-start resume, snapshot replies and
 * loops.
 */
static void sf_control_boundary(uint64_t val)
{
    bool had_bql = bql_locked();

    if (had_bql) {
        bql_unlock();
    }
    if (sf_gate_boundary_enter(val)) {
        /* Resume without parking: either ALLOW self-restore (run to next
         * boundary), or the timeout timer already won the race (state is
         * STOPPED_TIMEOUT; return so the in-flight vm_stop parks the vcpu and
         * the timer's 't' stands). */
        goto out;
    }
    for (;;) {
        SfCtlCmd cmd;
        sf_gate_recv(&cmd);             /* blocks; BQL not held */
        if (sf_gate_boundary_cmd(&cmd)) {
            break;                      /* c/r/C: resume to the next boundary */
        }
        /* else: stay parked, wait for the next command */
    }
out:
    if (had_bql) {
        bql_lock();   /* restore the caller's BQL state (TCG path) */
    }
}

uint32_t sf_cp_guest_arg(void)
{
    return kvm_enabled() ? (uint32_t)sf_kvm_get_rbx(current_cpu) : 0;
}

/* SF_EXIT_DUMP=<path>: at the guest-driven EXIT boundary, write guest RAM flat
 * in block order (== root.ram layout per the manifest) before the process ends.
 * Gives an offline reader (snapshot microscope) the terminal state — e.g. the
 * "baseline + exactly one round" state after race_loop's last round, whose
 * counter delta vs the leaf snapshot is a per-round event count. The vcpu is
 * parked at the I/O exit with the BQL held, so the image is coherent by the
 * same argument as SNAPSHOT at this boundary. Deliberately NOT in sf_exit_now:
 * the HMP sf_exit / teardown path must not dump a mid-flight guest. */
static void sf_exit_flat_dump(void)
{
    const char *path = getenv("SF_EXIT_DUMP");
    if (!path) {
        return;
    }
    if (!sf_blocks || !sf_n_blocks) {
        error_report("sf-exit-dump: no block registry (no snapshot tree?)");
        exit(1);
    }
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        error_report("sf-exit-dump: open %s: %s", path, strerror(errno));
        exit(1);
    }
    uint64_t total = 0;
    for (size_t i = 0; i < sf_n_blocks; i++) {
        const SfBlockDesc *b = &sf_blocks[i];
        uint64_t done = 0;
        while (done < b->len) {
            ssize_t w = pwrite(fd, (const char *)b->host + done,
                               b->len - done, (off_t)(b->root_off + done));
            if (w <= 0) {
                error_report("sf-exit-dump: pwrite %s block %zu off %" PRIu64
                             ": %s", path, i, done, strerror(errno));
                exit(1);
            }
            done += (uint64_t)w;
        }
        total += b->len;
    }
    if (close(fd) != 0) {
        error_report("sf-exit-dump: close %s: %s", path, strerror(errno));
        exit(1);
    }
    fprintf(stderr, "sf-exit-dump: wrote %" PRIu64 " bytes (%zu blocks) to %s\n",
            total, sf_n_blocks, path);
}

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
        sf_checkpoint_snapshot();
        if (take_bql) { bql_unlock(); }
        /* Reply = the just-created node id (sf_active was updated in the save;
         * also baked into %rax before the capture). The driver learns the id it
         * must later restore to. */
        g_sf_cp_reply = sf_active ? sf_active->id : 0;
        /* dump hint rides on THIS command's ebx (id) — no new outl site. Honored only
         * when dumping is armed, and the guest cannot tell either way (dump ends in a
         * restore back to the node just taken). Only the paths where the GUEST executes
         * the snapshot reach here (standalone + gate=ALLOW); at a host-driven boundary
         * the host asks with `D` instead. */
        if (id == SF_CP_ARG_DUMP_HINT) {
            sf_dump_offer_hint(g_sf_cp_reply);
        }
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
             * guest is powerless. Fail per SF_RESTORE_FAIL_POLICY (no RAX pushed);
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
        sf_exit_flat_dump();
        sf_exit_now((int)id);
    default:
        fprintf(stderr, "sf-cp: unknown cmd %u\n", val);
        g_sf_cp_reply = 0xFFFFFFFFu;
        break;
    }

    if (kvm_enabled()) {
        sf_kvm_put_rax(current_cpu, g_sf_cp_reply);
    }
    return true;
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
    sf_cp_execute_and_reply(val);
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

    if (c->common_dir[0] == '\0' && c->private_dir[0] == '\0') {
        error_report("sf-config: cold_start_on_boot set but no "
                     "SF_COMMON_DIR/SF_PRIVATE_DIR");
        exit(1);
    }
    if (was_running) {
        vm_stop(RUN_STATE_RESTORE_VM);
    }
    if (sf_cold_start(c->common_dir, c->private_dir, c->initial_node,
                      true, &err) < 0) {
        error_report("sf-config: boot cold-start failed: %s",
                     error_get_pretty(err));
        exit(1);
    }
    /* Backfill the sf-shm HEADER with THIS worker's scale: sf_cold_rebuild_shm
     * re-established the region with a HEADER stamped from the config as loaded;
     * stamp the worker's own scale over it so real_sleep reads it. */
    sf_shm_stamp_header();
    fprintf(stderr, "sf-config: boot cold-start ok common=%s private=%s node=%u\n",
            c->common_dir[0] ? c->common_dir : "(none)",
            c->private_dir[0] ? c->private_dir : "(none)", c->initial_node);
    if (was_running) {
        vm_start();
    }
}

static void sf_cp_machine_done(Notifier *n, void *unused)
{
    /* Read startup config first: sf_control_init()->sf_gate_init() seeds gate
     * mode + resume timeout from it, and the boot cold-start below reads it. */
    sf_config_load();

    /* Gate the dirty-tracking mode here — kvm_state is up, no guest instruction
     * has run yet, so an unsupported mode dies at startup instead of yielding
     * numbers under a mode nobody selected. */
    sf_track_validate();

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

    /* Guest stack sampler (plan 2026-07-25-01): off unless SF_STACK_HZ is set. */
    sf_stacks_init();

    /* The dump detour's arming knob (plan 07-29-01 T3). After sf_stacks_init: a
     * dump-window has to be able to reach an already-armed sampler. */
    sf_dump_init();

    /* sf-shm region: on the setup/builder run (no boot cold-start) establish the
     * predefined no_restore region host-side (register + memfd remap + stamp
     * HEADER) so it persists into the base snapshot and phase2/real_sleep read
     * it. Workers (cold_start_on_boot) get the region back from the store in
     * sf_cold_rebuild_shm and the boot cold-start BH backfills its HEADER. */
    if (!sf_config()->cold_start_on_boot) {
        sf_shm_setup();
    }
    /* exit hook ②: the scenario segment into the store on the way out (opt-in,
     * SF_SHM_SAVE). Registered on both paths — a cold-started worker can be the
     * one producing content for the next run (T3b S6). */
    sf_shm_save_on_exit();

    /* Boot cold-start (§2.3): schedule it on a main-loop BH rather than inline.
     * This notifier fires from qdev_machine_creation_done() BEFORE
     * register_global_state() (hw/core/machine.c) — inline cold-start would
     * re-preparse the .dev stream with the 'globalstate' VMSD not yet
     * registered ("no VMSD for section globalstate"). The BH runs after machine
     * creation completes (globalstate registered) and after autostart's vm_start,
     * running the proven vm_stop→cold_start→vm_start sequence. A few instructions
     * of -kernel boot before the BH are discarded
     * by cold_start's RAM remap; that's the intended "resume restored guest, not
     * the kernel". Single-dir in S1; two-dir common/private lands in S3. */
    if (sf_config()->cold_start_on_boot) {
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
