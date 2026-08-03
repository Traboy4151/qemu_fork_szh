/*
 * sf/offer — SF_CP_OFFER: guest-initiated bulk data export. Design (authoritative):
 * arch/control-channel.md「大块数据出境:SF_CP_OFFER + vCPU 线程内拷进 memfd +
 * SCM_RIGHTS 递 fd」.
 *
 *   guest stages (VA,len) in the sf-shm framework control segment (SF_SHM_CTL_
 *   OFFER_VA_OFF/LEN_OFF, sf/shm.h) -> outl SF_CP_OFFER (sf/checkpoint.h) -> QEMU,
 *   ON THE VCPU'S OWN THREAD (inside the outl write handler), translates the range
 *   page by page into host-address iovecs and pwritev()s them into a freshly built
 *   memfd -> parks at a checkpoint boundary and replies SF_ST_OFFER with the memfd
 *   riding the same frame via SCM_RIGHTS -> host recvmsg's the fd, mmaps, reads, closes.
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
 * (sf_shm_ctl()); a missing region, a bogus len (0 or over the cap,
 * SF_OFFER_MAX_BYTES / SF_OFFER_MAX_DEFAULT), an unmapped/non-RAM page in the
 * range, or a failed pwritev are all trust-boundary violations — fail-loud (exit(1)),
 * never a silent truncation or a soft protocol error the guest could mistake for
 * success. */
void sf_offer_boundary(void);

#endif /* SF_OFFER_H */
