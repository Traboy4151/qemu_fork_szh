/*
 * sf/control/channel — host control channel transport (M3 control-plane).
 * Design: research/plans/2026-07-07-m3-control-channel.md §1/§2, §5.6.
 *
 * One chardev (unix socket; host = client, QEMU = endpoint) carries newline-framed
 * host commands and QEMU responses. This file is the WIRING only: chardev
 * frontend, line buffer, command parse, and the response write. The BRAIN — the
 * parking state machine, gate, timeout timer, and the two dispatch contexts —
 * lives in gate.c. The vcpu boundary (sf/checkpoint.c) parks via sf_gate_recv;
 * the chardev read callback hands a parsed line to sf_gate_route, which decides
 * whether to dispatch it on the main loop (STOPPED_TIMEOUT) or hand it to the
 * parked vcpu (PARKED_*). Attach = a -chardev with id "sfctl" exists.
 *
 * Include qemu/osdep.h before this header.
 *
 * Clean-room: no QEMU-Nyx code.
 */
#ifndef SF_CONTROL_CHANNEL_H
#define SF_CONTROL_CHANNEL_H

/* Binary pipe (v2, §2.1): fixed 5-byte command frame [op:u8][arg:u32 LE]; the
 * op byte reuses the ASCII verb letter for debuggability. gate mode + flight
 * timeout are startup config (sf/control/config.h), not pipe commands. */
typedef enum {
    SF_CTL_CONTINUE = 'c',   /* resume to next boundary */
    /* Host-driven cold-start (research/archive/sf-arch/config-model.md「cold-start:两种形态」): restore
     * this process onto the configured tree [arg=node id, 0xFFFFFFFF=snap.initial_node]
     * and park the vcpu on the boundary the snapshot was taken at — reply 'c', same
     * as any other checkpoint boundary, so the host configures (shm writes, triggers)
     * there and releases with `c`. Only valid while the guest is RUNNING (it has not
     * reached a boundary yet), which is where every driver is right after launch.
     * The other form — `snap.cold_start_on_boot`, no host pipe at all — is a boot
     * action and never comes through here. */
    SF_CTL_COLD_START = 'C',
    SF_CTL_SNAPSHOT = 's',   /* save here (RAM), stay parked; reply s <id> */
    SF_CTL_SNAPSHOT_PERSIST = 'S', /* save here straight to disk (durable, non-root);
                                    * skips promote's 2nd copy. stay parked; reply s <id> */
    SF_CTL_RESTORE  = 'r',   /* restore [arg=id, 0xFFFFFFFF=active] + resume */
    /* **Pure restore**: restore [arg=id, 0xFFFFFFFF=active] and STAY at that node —
     * the vcpu parks on the boundary that node's snapshot was taken at, having
     * executed nothing since, and the reply is a bare 'c'. So `R` lands where `s`/`S`
     * and cold-start land (SF_CS_PARKED_SNAPSHOT), and `X`/`D`/`s`/`S`/`p` are legal
     * right after it.
     *
     * The difference from `r` is only the close: `r` restores and RESUMES, so its 'c'
     * is the NEXT boundary and the guest has run one stretch by the time the host
     * hears back (that is what a restore hot loop wants). `R` hands the node back
     * untouched, which is what a host that wants to inspect or branch there wants —
     * an orchestrator putting a worker back on a parent node before it runs the next
     * child does not want to spend a guest stretch getting there
     * (`sf_controller::tree`, plan 2026-09-10-01「回到节点的停位统一为 P+0」).
     *
     * Only at a parked boundary. A mid-flight timeout stop is refused
     * (invalid-state): there is no parked vcpu to hand the node to, and resuming from
     * there needs the outl-skip dance that only makes sense for `r`. */
    SF_CTL_RESTORE_PARK = 'R',
    /* v2.1 letter swap: promote is the hot single-node op → lowercase; persist is
     * the low-frequency batch op → uppercase. Enum value IS the wire byte, so the
     * dispatch (by enum name) follows automatically. */
    SF_CTL_PROMOTE  = 'p',   /* promote [arg=id/active] to snap_dir; stay parked */
    SF_CTL_PERSIST  = 'P',   /* persist tree to configured snap_dir; stay parked */
    /* Drop node [arg=id] and its whole subtree (sf_snap_delete: root, the active
     * node and its ancestors are refused). An experiment line releases the previous
     * example's branch with it so the tree does not grow with the example count
     * (plan 2026-08-29-03 T4). Touches no vCPU state, so legal parked or stopped;
     * reply o / e. */
    SF_CTL_DELETE   = 'd',
    /* Declare the ACTIVE node an anchor (arg = its id, or SF_CTL_NO_ID for
     * "whatever is active"): "we will come back here, keep it cheap". The engine
     * then tracks the pages written since, so a later `r` back to it copies just
     * those instead of enumerating the chain (plan 2026-08-29-03 §7). Only the
     * active node can be anchored — an anchor's divergence set is built by the
     * writes that come after it, and there are none to reconstruct for a node
     * the guest already left. Touches no vCPU state, so legal parked or stopped;
     * reply o / e. */
    SF_CTL_ANCHOR   = 'A',
    /* Dump detour (sf/dump.h): drive the framework's get-one-thing-from-the-guest
     * round trip from THIS parked snapshot node. Only valid at SF_CS_PARKED_SNAPSHOT
     * — that state is what "the guest is stopped at a node we can restore it back to"
     * means. Net effect for the host is a continue (the guest dumps, the host restores
     * it back here, it runs on to the next boundary), so like `r` the reply is the
     * NEXT boundary's 'c', not an immediate ack. */
    SF_CTL_DUMP     = 'D',
    /* Perf trigger switching (sf/perf/stacks.h): arg = the ENABLE MASK, bit i =
     * registered slot i. The triggers themselves are registered by `sf_trig add`
     * (an init script line, or HMP) because a definition is heavy and rare; what crosses
     * the pipe is the cheap frequent half. Handled on the parked vCPU and pushed
     * to the hardware THERE — that is the one context a per-vCPU debug-register
     * ioctl can run in, so unlike an HMP edit this one is in effect by the time
     * the reply comes back. Stays parked; reply 'o' with the mask that actually
     * took effect (bits with no registered trigger are dropped). */
    SF_CTL_TRIG_MASK = 'm',       /* mask  = arg          (replace outright)  */
    /* The same edit as `m`, restricted to the bits the sender names. A run has
     * several parties holding triggers — the experiment's own and a tracer's —
     * and `m` makes each of them state the WHOLE mask, i.e. state the other
     * parties' bits too. Nobody knows those, so the value actually sent is
     * either a guess or a shadow copy of QEMU's state; both silently switch
     * someone else's triggers (the tracer used to send 0xffffffff and get away
     * with it only because "wide enough to include mine" happened to hold).
     * With these two, a party touches its own bits and no others. */
    SF_CTL_TRIG_MASK_OR  = '|',   /* mask |= arg          (enable these)      */
    SF_CTL_TRIG_MASK_AND = '&',   /* mask &= arg          (disable = &= ~bits)*/
    /* Gate mask (sf/control/gate.h): arg = the whole mask, bit i = boundaries
     * carrying semantic id i are let through (the guest self-executes); bit 0 =
     * boundaries with no semantic id. Same two-path shape as the trigger mask —
     * the slow path is the runtime config key `ctl.gate_mask` (so HMP `sf_config`
     * and an init script line both reach it), this is the cheap frequent half.
     * Unlike `m` there is no hardware to program and no registry to drop bits
     * against, so it is legal in every state and the reply is 'o' with the mask
     * now in effect. */
    SF_CTL_GATE_MASK = 'g',       /* mask  = arg          (replace outright)  */
    /* Exec detour (sf/exec.h): run the command the host already staged in the
     * sf-shm control segment, at THIS parked snapshot node, and put the guest back
     * here afterwards. Only valid at SF_CS_PARKED_SNAPSHOT, same reason as `D`.
     * Unlike `D` it does NOT resume: the host gets the OFFER frame ('f' + memfd)
     * and then this node's boundary reply, and the guest is parked right back here
     * — so a chunked read is N x `X` with nothing in between. */
    SF_CTL_EXEC     = 'X',
    SF_CTL_BAD      = 0,     /* unknown op */
} SfCtlCmdKind;


/* arg sentinel: "no id, use active". Safe because sf_node_new refuses to mint
 * the all-ones composite id (sf/snap/node.h «Composite node id»). */
#define SF_CTL_NO_ID 0xFFFFFFFFu

typedef struct {
    SfCtlCmdKind kind;
    bool         has_id;
    uint32_t     id;
} SfCtlCmd;

/* Response status byte (payload u32: node id for 's', SfCtlErr for 'e', else 0). */
typedef enum {
    SF_ST_CHECKPOINT = 'c',   /* parked at boundary; host decides next */
    SF_ST_TIMEOUT    = 't',   /* mid-flight timeout stop */
    SF_ST_SNAPSHOT   = 's',   /* snapshot done; payload = new node id */
    SF_ST_EXIT       = 'q',   /* guest asked to exit; payload = its exit code */
    SF_ST_OK         = 'o',   /* config-class ok (persist/promote) */
    SF_ST_ERROR      = 'e',   /* payload = SfCtlErr */
    /* OFFER reply (sf/offer.h): parked at a checkpoint boundary same as 'c', but
     * payload = the offered byte length and a memfd rides the SAME frame via
     * SCM_RIGHTS (qemu_chr_fe_set_msgfds). A bare 'c' closes it — see
     * SF_CP_OFFER (sf/checkpoint.h). */
    SF_ST_OFFER      = 'f',
} SfCtlStatus;

typedef enum {
    SF_ERR_NONE = 0,
    SF_ERR_INVALID_STATE,
    SF_ERR_NO_SNAPSHOT,
    SF_ERR_RESTORE_FAILED,
    SF_ERR_PERSIST_FAILED,
    SF_ERR_PROMOTE_FAILED,
    SF_ERR_BAD_COMMAND,
    SF_ERR_BAD_FRAME,
    SF_ERR_DUMP_NOT_ENABLED, /* `D` with no `sf_dump maps`: nowhere to put the payload */
    /* `m` asked for more enabled breakpoint triggers than there are debug
     * registers (KVM_SF_TRIG_MAX). Refused whole — arming an arbitrary four of
     * them would be a profile of something nobody asked for. */
    SF_ERR_TRIG_TOO_MANY,
    /* `d` named root, the active node or one of its ancestors. */
    SF_ERR_DELETE_REFUSED,
    /* `A` named something other than the active node (or named the root). */
    SF_ERR_ANCHOR_REFUSED,
    SF_ERR_SNAPSHOT_FAILED,
} SfCtlErr;

/* Look for the control chardev (id "sfctl") and attach handlers. Called once at
 * machine_init_done (from sf/checkpoint.c). No-op if the chardev is absent. */
void sf_control_init(void);

/* True once the control channel is attached. When false the guest CHECKPOINT port
 * keeps its standalone guest-driven behavior (sf/checkpoint.c). */
bool sf_control_active(void);

/* Send a 5-byte response frame [status:u8][payload:u32 LE]. Called from gate.c
 * (both dispatch contexts). Equivalent to sf_control_reply_fd(status, payload, -1). */
void sf_control_reply(uint8_t status, uint32_t payload);

/* Same frame, with an fd riding along via SCM_RIGHTS (@fd >= 0) — the OFFER
 * reply's memfd (sf/offer.h). @fd < 0 means "no fd", identical to
 * sf_control_reply. Caller keeps ownership of @fd (this does not close it —
 * qemu_chr_fe_set_msgfds only copies the fd value into the outgoing ancillary
 * message, sendmsg duplicates a reference for the peer, the original stays
 * open and must be closed by the caller once sent). */
void sf_control_reply_fd(uint8_t status, uint32_t payload, int fd);

#endif /* SF_CONTROL_CHANNEL_H */
