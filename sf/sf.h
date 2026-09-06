/*
 * sf/ — stalefuzz fresh-backend restore engine (M0-S spike).
 *
 * Clean-room: does NOT include or copy QEMU-Nyx code; Nyx is read only as
 * design reference. 引擎怎么运作:tools/sf/doc/README.md(标题即脊柱,往下分 usage/design)。
 *
 * This header holds sf-internal cross-module declarations. HMP entry points
 * are declared in include/monitor/hmp.h (hmp_sf_*).
 */
#ifndef SF_SF_H
#define SF_SF_H

/*
 * Terminal CHECKPOINT entry points (sf.c), called from the guest→host ioport
 * handler (sf/checkpoint.c) on the vcpu thread at an I/O-exit boundary. No
 * vm_stop — the single vCPU is already parked out of KVM_RUN with the BQL held.
 */
void sf_checkpoint_snapshot(void);
/* Op `S`: durable snapshot — build the diff straight into @dir + promote (non-root).
 * @ro_chain (the read-only layers below @dir) threads to that promote. Returns 0 / -1. */
int sf_checkpoint_snapshot_persist(const char *dir, const char *ro_chain);
/* sf_checkpoint_restore(uint32_t id) is declared in sf/checkpoint.h (it owns
 * the guest→host CHECKPOINT ABI, incl. the id-based restore contract). */

/*
 * End the process with @code, running the exit hooks (atexit ->
 * qemu_run_exit_notifiers) and nothing else. THE exit point of the EXIT boundary
 * (SF_CP_EXIT) and of HMP sf_exit.
 *
 * Deliberately not a normal shutdown: qemu_cleanup -> vm_shutdown ->
 * pause_all_vcpus is `while (!all_vcpus_paused()) qemu_cond_wait(...)`
 * (system/cpus.c:642-662) — it holds the BQL waiting for every vcpu to report
 * itself paused, and a vcpu parked in sf_gate_recv's cond_wait never reaches
 * qemu_wait_io_event to notice cpu->stop. So `quit`, system_powerdown and any
 * other cleanup-going path hang there, which is why parked instances have needed
 * a SIGKILL. exit() skips cleanup but still runs the exit notifiers, so the
 * poweroff, SIGTERM and EXIT paths all end in the same hooks.
 *
 * The cleanup this skips is empty for the current rig (no block backends, no
 * netdev/TPM/audio, no gdb/migration, console is an unbuffered -serial file:).
 * Adding a -drive/-blockdev or any write-caching backend invalidates that — then
 * skipping bdrv_close_all loses data (plan 2026-07-29-01 T3b S2).
 */
G_NORETURN void sf_exit_now(int code);

/*
 * Every vcpu stat sf reads, in the order the restore timing preamble consumes
 * them (sf/snap/restore.c reads all nine in one batch, sf/checkpoint.c's startup
 * gate proves the loaded kvm.ko declares every one of them). ONE list: a name
 * the module never declares reads back as a clean 0, so the reader may only
 * trust names the gate actually checked.
 */
enum {
    SF_STAT_PF_TAKEN, SF_STAT_PF_TAKEN_CYC, SF_STAT_PF_FAST_CYC,
    SF_STAT_EXIT_ALL_CYC, SF_STAT_EXIT_NPF_CYC, SF_STAT_EXIT_IO_CYC,
    SF_STAT_HALT_WAIT_NS, SF_STAT_HALT_POLL_SUCCESS_NS, SF_STAT_HALT_POLL_FAIL_NS,
    SF_VCPU_STAT_N,
};
extern const char *const sf_vcpu_stats[SF_VCPU_STAT_N];

/* Test knob (defined in sf/snap/restore.c): true iff SF_CP_SKIP_TSC is set, so
 * the terminal snapshot path can omit the forced TSC refreeze and the phase1.5
 * T-TSC gate proves teeth. */
bool sf_skip_tsc(void);

#endif /* SF_SF_H */
