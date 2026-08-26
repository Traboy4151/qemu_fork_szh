/*
 * sf/offer — SF_CP_OFFER: guest-initiated bulk data export. Design (authoritative):
 * arch/control-channel.md「大块数据出境:SF_CP_OFFER + vCPU 线程内拷进 memfd +
 * SCM_RIGHTS 递 fd」.
 *
 *   guest stages (VA,len) in the sf-shm temporary segment's traffic zone (SF_SHM_
 *   OFFER_VA_OFF/LEN_OFF, sf/shm.h) -> outl SF_CP_OFFER (sf/checkpoint.h) -> QEMU,
 *   ON THE VCPU'S OWN THREAD (inside the outl write handler), translates the range
 *   page by page into host-address iovecs and pwritev()s them into a target fd.
 *   Two sinks, picked at the gate intercept (sf_gate_boundary_enter):
 *   - hand-off (default): a freshly built memfd -> park at a checkpoint boundary,
 *     reply SF_ST_OFFER with the memfd riding the same frame via SCM_RIGHTS ->
 *     host recvmsg's the fd, mmaps, reads, closes;
 *   - self-execute (offer.dir set + the gate mask letting this boundary through): an O_EXCL-created file
 *     <dir>/offer-n<node>-i<seq>.bin -> no reply frame, no park, the guest
 *     resumes — saves the per-round host round-trip for self-driven dump loops
 *     (arch/control-channel.md「大块数据出境」落盘落法).
 *
 * The transfer keeps NO intermediate buffer (the kernel copies guest RAM straight
 * into the target fd), which is only sound because the guest is stopped and no
 * restore can intervene — see the PRECONDITION comment on sf_offer_write_guest.
 *
 * Why this does not hit the monitor/`memsave` deadlock (control-channel.md's
 * "为什么不是 monitor 侧拉" — the translation path's cpu_synchronize_state() calls
 * run_on_cpu(), which for a monitor-thread caller queues onto the target vcpu's
 * OWN thread and blocks; a parked vcpu never drains that queue): here the caller
 * IS that vcpu's own thread, so do_run_on_cpu's qemu_cpu_is_self branch executes
 * inline — the queue is never touched.
 *
 * A bare continue is OFFER's normal close (unlike EXIT, the call site after it on
 * the guest side IS reachable) — see the ①b guest-intent guard in
 * sf/control/gate.c and the gate-mode intercept in sf_gate_boundary_enter.
 *
 * Include qemu/osdep.h before this header. Clean-room: no QEMU-Nyx code.
 */
#ifndef SF_OFFER_H
#define SF_OFFER_H

/* Handle SF_CP_OFFER at the checkpoint boundary. Must be called on the vcpu
 * thread, from sf_gate_boundary_enter's OFFER intercept, BEFORE the boundary
 * parks (it drives the park itself via sf_gate_park_offer once the memfd is
 * built). Reads (VA,len) out of the sf-shm framework control segment
 * (sf_shm_temp()); a missing region, a bogus len (0 or over the cap,
 * offer.max_bytes), an unmapped/non-RAM page in the
 * range, or a failed pwritev are all trust-boundary violations — fail-loud (exit(1)),
 * never a silent truncation or a soft protocol error the guest could mistake for
 * success. */
void sf_offer_boundary(void);

/* The exec detour's hand-off: same memfd sink as sf_offer_boundary, but empty
 * output is legal and the park state is SF_CS_PARKED_SNAPSHOT — after
 * sf_exec_park_back restores, the guest really is back at a node, and the next
 * `X`/`D` must be accepted there. */
void sf_offer_boundary_exec(void);

/* The self-execute sink (offer.dir + a let-through boundary; caller = the same OFFER intercept,
 * which then resumes the boundary itself — this one does NOT park). Same vcpu-
 * thread requirement and the same fail-loud discipline as sf_offer_boundary;
 * additionally an existing target file is a fail-stop (O_EXCL — never mix runs). */
void sf_offer_selfexec(void);

/* Building blocks for a third consumer, the dump detour (sf/dump.c — an OFFER
 * issued while the dump-window is open is the detour's answer, consumed in QEMU
 * and never parked; see checkpoint.c's pre-gate dispatch):
 * read + validate the staged (VA,len) descriptor (fail-loud exit(1) on a missing
 * region or a bogus len), and copy the range into a host buffer. Both must run on
 * the vcpu's own thread, inside the outl handler. */
/* @allow_empty: the exec detour stages len=0 for a command with no stdout (an
 * everyday case), and there a missing answer shows up as no OFFER at all rather
 * than an empty one. Everywhere else len=0 means "the guest never staged" and
 * stays fail-loud. */
void sf_offer_read_desc(uint64_t *va, uint32_t *len, bool allow_empty);
int sf_offer_read_guest(void *dst, uint64_t va, uint32_t len);

#endif /* SF_OFFER_H */
