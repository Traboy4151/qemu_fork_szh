/*
 * sf/checkpoint — guest→host CHECKPOINT channel ABI.
 *
 * Authoritative for the command codes; the guest side mirrors them in exactly two
 * places — tools/sf/guest/csrc/sfabi.h (C: both static probes) and
 * tools/sf/guest/src/abi.rs (Rust). Keep them in sync.
 */
#ifndef SF_CHECKPOINT_H
#define SF_CHECKPOINT_H

/* Free I/O port just past fw_cfg's 0x510-0x51b range; unused on microvm/pc. */
#define SF_CP_PORT       0x520
#define SF_CP_PORT_SIZE  4

/* Commands written to SF_CP_PORT (outl): eax carries the command and ebx the
 * full 32-bit composite node id. Keeping them separate preserves worker_id.
 * The single-site outl address remains the terminal-restore foundation. */
#define SF_CP_NOP        0    /* boundary only (channel mode); no save/restore */
#define SF_CP_SNAPSHOT   1
#define SF_CP_RESTORE    2
/* EXIT: the guest is done — run the exit hooks and end the process, ebx = exit
 * code (see sf_exit_now). Whether it self-executes or first parks as
 * PARKED_EXIT ('q' + rc, host decides) is ctl.pause_on_exit + gate mode
 * (gate.c sf_gate_boundary_enter). It shares the single outl site: that rule
 * protects RESTORE's longjmp target, and EXIT neither returns nor touches the
 * tree. */
#define SF_CP_EXIT       3
/* Verb 4 (DUMP_ACK) retired 2026-08-03 (plan 2026-08-03-02): the dump detour's
 * answer is an OFFER issued while the dump-window is open — same staging, same
 * outl, one egress mechanism. Do NOT reuse the number: a stale guest snapshot
 * built before the retirement would still issue 4, and it must fail loud as an
 * unknown cmd, not alias into something new. */
/* OFFER: "I staged (VA,len) in the sf-shm framework control segment, come read
 * it" — guest-initiated bulk data export (arch/control-channel.md「大块数据出
 * 境」). Shares the single outl site (same reason as EXIT: no new machinery —
 * and the dump detour additionally depends on it: the detour ends in a restore
 * back to the dump node, which lands the vcpu on THIS outl, so KVM's
 * complete_fast_pio_out sees an unmoved RIP and completes the pending PIO).
 * Three consumers, routed by context:
 * - dump-window open (sf/dump.h): the detour's answer — sf_cp_write dispatches
 *   it BEFORE the gate (the framework answering itself, not guest intent); no
 *   reply, the closing restore is the answer;
 * - gate, offer.dir set + ALLOW: self-execute — lands as a file on the vcpu
 *   thread, no reply frame, no park, the guest resumes;
 * - gate, otherwise: a boundary (①b's guest-intent guard applies) that never
 *   crashes STRICT (it does not touch the state tree) — parks with SF_ST_OFFER
 *   + a fresh memfd riding the frame (SCM_RIGHTS); a plain continue is the
 *   normal close, the guest keeps running afterward (unlike EXIT). */
#define SF_CP_OFFER      5

/* SNAPSHOT's ebx: the dump hint — "this boundary is a good place to dump" (the
 * framework's dump detour, sf/dump.h). Ignored unless dumping is enabled, and honoring
 * it is invisible to the guest, so a guest must never depend on the dump happening. */
#define SF_CP_ARG_DUMP_HINT 1u

/* The guest's second sf_cp argument: %ebx — the composite node id for RESTORE,
 * the exit code for EXIT, the dump hint for SNAPSHOT. 0 under TCG (no register
 * readback). Call on the vcpu thread inside the exit handler (current_cpu). */
uint32_t sf_cp_guest_arg(void);

/* Reply the guest reads back (in %rax on KVM, inl readback on TCG): the active
 * node id for every cmd. It is baked into %rax before the snapshot capture, so
 * snapshot() returns the id uniformly whether the guest just snapshotted, was
 * restored, or cold-started — the guest can always-write its restore target with
 * no first-arrival detection. A failed restore is fatal (ctl.restore_fail_policy),
 * never a readback. */

/* Execute a guest SNAPSHOT/RESTORE/NOP on the vcpu thread and push the reply the
 * guest reads back in %rax (always the active node id). THE single shared
 * execution path: the standalone port write and
 * the gate ALLOW self-execute both call it, so a gate=ALLOW guest with the control
 * chardev attached is indistinguishable from no host. A failed restore never
 * returns a guest sentinel — it routes through sf_restore_fail (fatal per policy);
 * the return is that policy's resume decision (true = guest resumes; false = a
 * notify-policy restore failure left the vcpu parked — only the gate caller cares,
 * the standalone path always returns to KVM_RUN). */
bool sf_cp_execute_and_reply(uint32_t val);

/* Terminal restore to an explicit node id (plan 2026-07-08 T1 §2.1). The engine
 * sf_snap_restore(dst_id) already supports any id; this wrapper replaces the
 * old fixed-`sf_active->id` call. Returns true on success, false on bad id /
 * restore error (the caller routes failure through sf_restore_fail — a failed
 * restore is fatal, never a guest sentinel). */
bool sf_checkpoint_restore(uint32_t id);

#endif /* SF_CHECKPOINT_H */
