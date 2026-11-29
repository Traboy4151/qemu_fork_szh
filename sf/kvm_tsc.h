/*
 * sf/kvm_tsc — force a host-initiated guest TSC rewind that survives KVM's
 * kvm_synchronize_tsc() "synchronizing" heuristic.
 *
 * Background (root cause, stalefuzz 2026-07-06): on a snapshot restore we push
 * the vcpu's saved regs back with cpu_synchronize_post_init() ->
 * KVM_SET_MSRS(MSR_IA32_TSC = T0). Stock KVM treats a host TSC write that lands
 * within ~1 second of the free-running value as a CPU sync-up (SMP bringup) and
 * keeps the old offset instead of rewinding (arch/x86/kvm/x86.c
 * kvm_synchronize_tsc: `synchronizing` branch reuses cur_tsc_offset). So the
 * plain write is silently dropped and the guest TSC keeps advancing at wall
 * clock while kvmclock (re-anchored by an explicit KVM_SET_CLOCK) freezes at T0
 * -> the guest sees the two clocksources skew (clocksource watchdog cs vs wd).
 *
 * sf_kvm_force_tsc() defeats the heuristic the way QEMU-Nyx did, but this is
 * stock-KVM behavior, NOT a patched sentinel: write two MSR_IA32_TSC entries in
 * one KVM_SET_MSRS. The first (a huge bogus value) poisons last_tsc_write so the
 * second (real T0) can no longer look like a sync-up and takes a fresh offset.
 * Both entries apply atomically with the vcpu parked out of KVM_RUN, so the
 * guest never observes the bogus value. Clean-room: no QEMU-Nyx code copied.
 *
 * Declared with generic CPUState so sf/ (target-agnostic) can call it; defined
 * in target/i386/kvm/kvm.c where the X86 vcpu state lives.
 */
#ifndef SF_KVM_TSC_H
#define SF_KVM_TSC_H

#include "hw/core/cpu.h"

struct kvm_sf_triggers;

/* Force the guest TSC to @value (returns 0 on success, <0 on ioctl failure). */
int sf_kvm_force_tsc(CPUState *cs, uint64_t value);

/* Read the guest TSC via KVM_GET_MSRS(MSR_IA32_TSC). */
uint64_t sf_kvm_read_tsc(CPUState *cs);

/* Effective vCPU TSC frequency in kHz, or a negative errno. */
int sf_kvm_read_tsc_khz(CPUState *cs);

/* Re-freeze: force the guest TSC to the value already replayed into CPUState
 * (env->tsc = the snapshot's T0). Call after cpu_synchronize_post_init on the
 * restore/snapshot-freeze paths so the rewind actually sticks. */
int sf_kvm_refreeze_tsc(CPUState *cs);

/* Snapshot sync defers the deadline MSR until the forced TSC write succeeds. */
void sf_kvm_synchronize_for_refreeze(CPUState *cs);

/* Clear the live deadline before LAPIC state replay can rearm it. */
int sf_kvm_cancel_tsc_deadline(CPUState *cs);

/* Put @value into the guest's %RAX and push to KVM directly (KVM_GET_REGS → rax
 * → KVM_SET_REGS). Used by the CHECKPOINT port write handler to return the
 * snapshot/restore reply on the same outl that carried the command (Nyx-style:
 * the guest reads it via a `+a` outl constraint, no inl). */
uint64_t sf_kvm_put_rax(CPUState *cs, uint64_t value);

/* Read the guest's %RBX (pull from KVM first). */
uint64_t sf_kvm_get_rbx(CPUState *cs);

/* Read the guest's %RCX (pull from KVM first) — the boundary's semantic id. */
uint64_t sf_kvm_get_rcx(CPUState *cs);

/* Read the guest's %RIP (pull from KVM first). At a PIO exit it still points AT the
 * outl; the dump detour uses it to assert the ACK site and the restored site are the
 * same instruction (sf/dump.c). */
uint64_t sf_kvm_get_rip(CPUState *cs);

/* Install this vCPU's sf breakpoint trigger set (KVM_SF_TRIGGERS, plan
 * 2026-08-09-01). Debug registers are per-CPU hardware, so this is a per-vCPU
 * ioctl and must run on that vCPU's own thread with it out of KVM_RUN — the
 * CHECKPOINT boundary. @t is in/out: KVM writes back the DR7 it programmed.
 * Same reason as the calls above for living in target/i386: kvm_vcpu_ioctl is
 * target-only, and sf/ is compiled target-agnostic. */
int sf_kvm_triggers(CPUState *cs, struct kvm_sf_triggers *t);

/* Step the vCPU past the checkpoint outl it was restored onto: verify the RIP
 * points at `outl %eax,%dx` (SF_CP_OUTL_OPCODE), then advance by SF_CP_OUTL_LEN.
 *
 * Needed by every restore issued from OUTSIDE the boundary — cold-start, and a
 * restore taken at a timeout stop. In those the vCPU is not in the I/O handler,
 * so KVM's complete_fast_pio_out never runs and resume would RE-EXECUTE the outl,
 * conjuring a boundary the guest never issued (with the restore-baked node id
 * sitting in %eax as its command word). A restore taken AT a boundary needs none
 * of this: the vCPU is inside the handler and KVM completes the PIO for it. */
int sf_kvm_skip_checkpoint_outl(CPUState *cs);

#endif /* SF_KVM_TSC_H */
