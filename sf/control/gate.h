/*
 * sf/control/gate — guest-agency gate + QEMU-internal timeout (M3 control-plane
 * slice 7). Design: research/plans/2026-07-07-m3-control-channel.md §3/§4/§5
 * (slice 7), arch/control-channel.md §3/§4.
 *
 * Slice 6 parked the vcpu at the CHECKPOINT boundary and let the host drive,
 * ignoring the guest's port-write value. Slice 7 gives that value meaning via the
 * gate (ALLOW/DISABLE/STRICT) and adds a timeout timer whose fire is a mid-flight
 * stop distinct from a checkpoint boundary.
 *
 * Two dispatch contexts (plan gap this file closes): the boundary dispatch runs on
 * the vcpu thread (the guest wrote the port, parked in cond_wait); the stopped
 * dispatch runs on the main loop (the timer fired vm_stop, so the vcpu is parked
 * in stock QEMU's cpu-run loop, NOT in our cond_wait — §5.6 forbids patching
 * kvm-all.c to re-route it). Both are driven by the same channel; the host sees a
 * single serialized stop reason and never the race (plan §4).
 *
 * Host-driven cold-start (`C`) starts in the main-loop context (nobody is parked)
 * and ENDS in the vcpu one: it hands the vcpu a work item that walks into the
 * ordinary park, so the host's next command is answered by the same loop that
 * answers a guest-yielded boundary.
 *
 * The state machine (below) lives here and is guarded by gate.c's private
 * sf_gate_mtx. channel.c's read callback routes a
 * parsed command by state: STOPPED_TIMEOUT -> sf_gate_stopped_cmd here;
 * PARKED_* -> condvar handoff to the vcpu boundary loop; RUNNING -> dropped.
 *
 * Include qemu/osdep.h before this header. Clean-room: no QEMU-Nyx code.
 */
#ifndef SF_CONTROL_GATE_H
#define SF_CONTROL_GATE_H

#include "sf/control/channel.h"   /* SfCtlCmd */

/* Parking state of the control plane (guarded by the channel mutex). */
typedef enum {
    SF_CS_RUNNING,            /* resume in flight, timer armed; no host cmd accepted */
    SF_CS_PARKED_CHECKPOINT,   /* vcpu at boundary cond_wait; snapshot OK; owed reply 'c' */
    SF_CS_PARKED_SNAPSHOT,     /* vcpu at boundary AT a node the host can restore back to;
                                * snapshot OK. That truth condition — not who caused the stop —
                                * is the whole meaning of the state, which is why it is the only
                                * one the dump/exec detours are driven from
                                * (arch/control-channel.md「dump 绕行」). Three ways in: a host
                                * snapshot (`s`/`S`, owed 's <id>'), the exec detour's closing
                                * restore, and the cold-start park (both owed a bare 'c' — they
                                * add no node). An ALLOW self-snapshot never reaches it: that
                                * path replies and resumes without parking. */
    SF_CS_PARKED_EXIT,         /* vcpu at boundary after guest EXIT; snapshot OK; continue = agree,
                                * exit with the guest's rc (gate.c SF_CTL_CONTINUE); owed 'q <code>' */
    SF_CS_STOPPED_TIMEOUT,     /* timer fired -> vm_stop; main-loop dispatch; snapshot rejected; owed 't' */
} SfCtlState;

/* The gate is ONE u32 mask (`ctl.gate_mask`, and the pipe verb `g`): bit i = a
 * boundary carrying semantic id i is let through — the guest self-executes it,
 * exactly as if no host were attached; bit 0 = the boundary that carries no
 * semantic id. A clear bit parks that boundary and hands it to the host.
 * Polarity 1 = let through, same as the sampler's trigger enable mask. */

/* One-time init (timer_new + defaults: ALLOW, timeout 0 = infinite). Called from
 * sf_control_init once the chardev is attached. */
void sf_gate_init(void);

/* Handle a restore failure (bad id / engine error) per ctl.restore_fail_policy.
 * A failed restore is never a guest-visible sentinel — the guest is powerless.
 *   panic  (default): error_report + abort — never returns.
 *   notify: reply SF_ST_ERROR to the host pipe, return false (caller stays
 *           parked; host decides). Without a chardev it degrades to panic.
 *   pause : request a deferred vm_stop(PAUSED), return true (the caller must
 *           leave any park loop so the vcpu re-enters KVM_RUN where the deferred
 *           stop can actually pause it — a vcpu asleep in the gate condvar is
 *           unreachable by pause_all_vcpus).
 * The return value only matters to the gate-boundary callers that run a park
 * loop; the standalone checkpoint.c path always returns to KVM_RUN and ignores
 * it. Called from every restore-failure site. */
bool sf_restore_fail(uint32_t id, const char *reason);

/* THE park: block on the condvar, execute each host command as it arrives, and
 * return when one of them resumes the guest (c/r/D). Runs on the vcpu thread
 * WITHOUT the BQL. Two callers, and they must stay literally the same stop: the
 * guest's own boundary (sf/checkpoint.c) and the cold-start park work (gate.c). */
void sf_gate_park_wait(void);
bool sf_gate_at_checkpoint(void);

/* Route a parsed command line (channel.c read callback) by state: PARKED_* ->
 * condvar handoff to the vcpu; STOPPED_TIMEOUT -> main-loop dispatch; RUNNING ->
 * drop (protocol violation), except `C` which is only accepted there. */
void sf_gate_route(const SfCtlCmd *cmd);

/* The boundary's resume exit (one of the two framework funnels in gate.c; the park
 * exit stays private — nothing outside parks a boundary). State -> RUNNING, drop the
 * owed reply, re-arm the resume timeout. Exported for sf/dump.c: after the dump
 * detour restores back to its node the guest is about to run again, and that must
 * go through the same exit as every other resume (fresh deadline included) instead
 * of a hand-copy of the three lines. Callers must NOT hold sf_gate_mtx. */
void sf_gate_resume_boundary(void);

/* ---- vcpu-thread boundary (called from sf/checkpoint.c) ---- */

/* Apply the gate to the guest's port-write value, emit the boundary's initial
 * response, and perform side effects (BQL save for ALLOW self-snapshot, BQL
 * restore for ALLOW self-restore, process exit for ALLOW EXIT — that one does
 * not return at all). Disarms the timeout timer (we reached a
 * boundary before it fired). Returns true iff the guest resumes (ALLOW self-
 * restore: sf/checkpoint.c returns); false iff parked (sf/checkpoint.c enters
 * the command loop). If the timer already won the race (state STOPPED), defers:
 * returns true so the vcpu returns and the in-flight vm_stop parks it. */
bool sf_gate_boundary_enter(uint64_t guest_cmd);

/* Park after a guest OFFER (arch/control-channel.md「大块数据出境」, sf/offer.c).
 * Same parked-checkpoint state a NOP/host-driven boundary lands in — a bare
 * continue closes it, the host may also snapshot/restore/persist/promote from
 * here — but the reply carries the offered memfd (SF_ST_OFFER) instead of the
 * bare 'c'. Called on the vcpu thread from sf_gate_boundary_enter's OFFER
 * intercept (state is already the tentative SF_CS_PARKED_CHECKPOINT claim).
 * Takes ownership of @fd: sends it then closes the sender's copy. */
void sf_gate_park_offer(uint32_t len, int fd);

/* Same frame as sf_gate_park_offer, but parks as SF_CS_PARKED_SNAPSHOT: the exec
 * detour's closing restore puts the guest back AT a node, and the next `X`/`D`
 * there must be accepted. Used only by sf_offer_boundary_exec. */
void sf_gate_park_offer_at_node(uint32_t len, int fd);

/* ---- main-loop stopped dispatch (called from channel.c read callback) ---- */

/* Execute one command in the STOPPED_TIMEOUT state. Resume-class (c/r) does
 * vm_start (+ restore under BQL first) + arm timer + return (reply is deferred to
 * the next stop). snapshot/dump -> 'e invalid-state'; persist/promote run; bad ->
 * 'e'. `C` never reaches here (RUNNING-only, see sf_gate_route). */
void sf_gate_stopped_cmd(const SfCtlCmd *cmd);

/* ---- timer + connection (main loop) ---- */

/* QEMUTimer callback: if still RUNNING (boundary didn't disarm first), vm_stop +
 * state=STOPPED_TIMEOUT + reply 't'. Serialized vs the boundary by the channel
 * mutex (plan §4: the channel never sees the race). */
void sf_gate_timer_fire(void *opaque);

/* chardev connection events (channel.c event callback). OPENED flushes the owed
 * boundary/stopped reply; CLOSED while parked/stopped re-marks it for resend. */
void sf_gate_on_connect(void);
void sf_gate_on_disconnect(void);

#endif /* SF_CONTROL_GATE_H */
