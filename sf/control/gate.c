/*
 * sf/control/gate — guest-agency gate + QEMU-internal timeout (M3 slice 7).
 * See gate.h for the two-dispatch-context design + plan §3/§4/§5.
 *
 * Threading: the state machine + the condvar handoff live here, guarded by
 * sf_gate_mtx. The vcpu boundary (sf/checkpoint.c) calls sf_gate_recv (cond_wait)
 * and the sf_gate_boundary_* deciders; the main-loop chardev read callback
 * (channel.c) calls sf_gate_route, which for a STOPPED_TIMEOUT state dispatches
 * directly (sf_gate_stopped_cmd) and for a PARKED_* state hands the cmd to the
 * vcpu via the condvar. The timer fires on the main loop and is the only path
 * that calls vm_stop; the boundary never does (plan §4.4: no vm_stop crutch at
 * the I/O-exit boundary). The boundary disarms the timer under the mutex before
 * claiming; the timer fires only if it sees state==RUNNING, so the two are
 * serialized and the channel never observes the race (plan §4).
 *
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/thread.h"
#include "qemu/main-loop.h"      /* bql_lock/bql_unlock */
#include "qemu/timer.h"
#include "qemu/error-report.h"   /* error_report */
#include "system/runstate.h"
#include "system/kvm.h"          /* kvm_enabled */
#include "hw/core/cpu.h"         /* first_cpu / async_run_on_cpu */
#include "qapi/error.h"
#include "sf/sf.h"                /* sf_checkpoint_snapshot */
#include "sf/checkpoint.h"        /* SF_CP_SNAPSHOT/RESTORE */
#include "sf/kvm_tsc.h"           /* sf_kvm_get_rip / sf_kvm_skip_checkpoint_outl */
#include "sf/shm.h"               /* sf_shm_stamp after a cold-start */
#include "sf/snap/cold.h"         /* sf_cold_start: the `C` command */
#include "sf/snap/disk.h"
#include "sf/snap/node.h"         /* sf_snap_restore / sf_active / have_snapshot */
#include "sf/snap/persist.h"      /* sf_snap_persist / promote / check_layers */
#include "sf/snap/backing.h"      /* sf_anchor_declare: the `A` command */
#include "sf/control/channel.h"   /* sf_control_reply */
#include "sf/control/config.h"    /* sf_config: default gate/timeout */
#include "sf/control/gate.h"
#include "sf/dump.h"              /* sf_dump_enabled / sf_dump_request / sf_dump_site_hint */
#include "sf/offer.h"              /* sf_offer_boundary: SF_CP_OFFER (the 5th intent) */
#include "sf/exec.h"               /* sf_exec_in_flight / sf_exec_park_back: the exec detour */
#include "sf/perf/stacks.h"        /* trigger enable mask: the verb `m` */

/* ---- sync + state (all under sf_gate_mtx) ---- */
static QemuMutex sf_gate_mtx;
static QemuCond  sf_gate_cond;
static bool      sf_gate_have_cmd;
static SfCtlCmd  sf_gate_cmd;

static SfCtlState sf_gate_state = SF_CS_RUNNING;
/* One timer per clock: a QEMUTimer's clock is fixed at creation, and
 * ctl.flight_timeout_clock is a runtime knob. Arm whichever the config names,
 * disarm both — nothing else has to know which one is live. */
static QEMUTimer *sf_gate_timer_host;    /* QEMU_CLOCK_REALTIME */
static QEMUTimer *sf_gate_timer_guest;   /* QEMU_CLOCK_VIRTUAL */
/* The gate mask + resume timeout live in sf_config() (§2.1) and are read at point of
 * use, so an HMP sf_config change takes effect on the next boundary/resume. The
 * reads race benignly with the main-loop writer (int/enum config knobs; a stale
 * value costs at most one boundary). ponytail: no lock for config knobs. */

/* Owed response at the current parked/stopped state (re-sent on reconnect).
 * sf_gate_pending_fd is -1 for every verb except OFFER — see sf_gate_flush. */
static uint8_t  sf_gate_pending_status;
static uint32_t sf_gate_pending_payload;
static int      sf_gate_pending_fd = -1;
static bool sf_gate_pending;
static bool sf_gate_connected;

/* The guest's sf_cp intent at the current boundary (SNAPSHOT/RESTORE/NOP-park).
 * Set on the vcpu thread in sf_gate_boundary_enter, read by the command loop on the
 * same thread. Two stops no guest asked for reset it to NOP: the cold-start park and
 * the exec detour's park-back (both land the vcpu somewhere by restore, so whatever
 * intent the last boundary recorded no longer describes where it stands).
 * Guards a self-driving guest whose boundary the mask parked from having its setjmp
 * assumptions silently broken (plan 2026-07-13-03 ①b). */
static uint64_t sf_gate_guest_intent;

/* The rc the guest passed to SF_CP_EXIT, kept from the moment we park as
 * PARKED_EXIT until a `c` there executes the exit with it. Same thread, same
 * discipline as sf_gate_guest_intent above: written in sf_gate_boundary_enter,
 * read by the command loop on the same vcpu thread. It exists so the host's
 * "agreed, exit" carries the GUEST's verdict — the whole point of the exit
 * boundary (arch/control-channel.md「退出边界」). */
static uint32_t sf_gate_exit_rc;

/* ---- helpers (caller holds sf_gate_mtx) ---- */

static void sf_gate_arm_locked(void)
{
    int64_t ms = sf_config()->flight_timeout_ms;
    bool guest_clock = sf_config()->flight_timeout_clock == SF_FLIGHT_CLOCK_GUEST;
    QEMUClockType clk = guest_clock ? QEMU_CLOCK_VIRTUAL : QEMU_CLOCK_REALTIME;
    QEMUTimer *t = guest_clock ? sf_gate_timer_guest : sf_gate_timer_host;

    if (ms > 0) {
        timer_mod(t, qemu_clock_get_ms(clk) + ms);
    }
}

/* Both, always: the knob can flip between an arm and the disarm that answers it,
 * and a timer left armed on the other clock would fire into a boundary that has
 * already been claimed. (Harmless — sf_gate_timer_fire no-ops unless the state is
 * RUNNING — but leaving it live is the kind of thing that is only harmless until
 * it is not.) */
static void sf_gate_disarm_locked(void)
{
    timer_del(sf_gate_timer_host);
    timer_del(sf_gate_timer_guest);
}

/* Record the owed reply (status + payload + optional fd) for the parked/stopped
 * state. @fd < 0 for every verb except OFFER; caller keeps @fd open — it is not
 * sent (and not closed) until sf_gate_flush actually writes the chardev, which
 * may be much later if the host is disconnected right now (sf_gate_on_connect
 * re-triggers the flush on reconnect, same as every other owed reply). */
static void sf_gate_owe_fd_locked(uint8_t status, uint32_t payload, int fd)
{
    sf_gate_pending_status = status;
    sf_gate_pending_payload = payload;
    sf_gate_pending_fd = fd;
    sf_gate_pending = true;
}

static void sf_gate_owe_locked(uint8_t status, uint32_t payload)
{
    sf_gate_owe_fd_locked(status, payload, -1);
}

/* Send the owed reply if connected; callable from vcpu (boundary) or main loop
 * (on_connect). Reads state under the lock, writes the chardev outside it. An
 * owed fd is only consumed (sent + closed) on the branch that actually writes —
 * a disconnected flush leaves it open and still pending for the next connect. */
static void sf_gate_flush(void)
{
    uint8_t status;
    uint32_t payload;
    int fd;
    bool go;

    qemu_mutex_lock(&sf_gate_mtx);
    go = sf_gate_pending && sf_gate_connected;
    if (go) {
        status = sf_gate_pending_status;
        payload = sf_gate_pending_payload;
        fd = sf_gate_pending_fd;
        sf_gate_pending_fd = -1;
        sf_gate_pending = false;
    }
    qemu_mutex_unlock(&sf_gate_mtx);
    if (go) {
        sf_control_reply_fd(status, payload, fd);
        if (fd >= 0) {
            close(fd);   /* our copy: SCM_RIGHTS duplicated it for the peer */
        }
    }
}

/* ---- the boundary's two framework exits (one funnel each) ----
 *
 * Every verb leaves a boundary through exactly one of these, so framework work
 * that must happen "whenever the guest stops here" / "whenever the guest is about
 * to run again" has ONE place to live instead of being hand-copied into each case
 * (the dump handoff is the first such user: sf/dump.c drives it at the SNAPSHOT
 * exits and comes back through the resume exit after its restore).
 *
 * ⚠ The two funnels must stay context-agnostic — their callers are NOT symmetric:
 *   - vcpu callers (boundary enter / the parked command loop) run with the BQL
 *     released by sf_control_boundary, and the guest was never stopped at the
 *     QEMU level;
 *   - the main-loop caller (sf_gate_stopped_resume, after a timeout vm_stop) may
 *     or may not hold the BQL (its own take_bql = !bql_locked() handles that) and
 *     has already run vm_start().
 * ⚠ And no call-accumulating function-local statics in here: this code is shared
 *   by the returns_twice outl path, and a RESTORE longjmps straight through it.
 */
static void sf_gate_park_boundary_fd(SfCtlState state, uint8_t status,
                                     uint32_t payload, int fd)
{
    /* Takes the mutex itself: callers are BQL-holding side-effect paths that must not
     * nest sf_gate_mtx under the BQL for longer than the state write. */
    qemu_mutex_lock(&sf_gate_mtx);
    sf_gate_state = state;
    sf_gate_owe_fd_locked(status, payload, fd);
    qemu_mutex_unlock(&sf_gate_mtx);
    sf_gate_flush();   /* emit this boundary's response ('c'/'s <id>'/'q <code>'/'f <len>') */
}

static void sf_gate_park_boundary(SfCtlState state, uint8_t status, uint32_t payload)
{
    sf_gate_park_boundary_fd(state, status, payload, -1);
}

void sf_gate_park_offer(uint32_t len, int fd)
{
    sf_gate_park_boundary_fd(SF_CS_PARKED_CHECKPOINT, SF_ST_OFFER, len, fd);
}

void sf_gate_park_offer_at_node(uint32_t len, int fd)
{
    sf_gate_park_boundary_fd(SF_CS_PARKED_SNAPSHOT, SF_ST_OFFER, len, fd);
}

bool sf_gate_at_checkpoint(void)
{
    QEMU_LOCK_GUARD(&sf_gate_mtx);
    return sf_gate_state == SF_CS_PARKED_CHECKPOINT;
}

void sf_gate_resume_boundary(void)
{
    if (sf_disk_enabled()) {
        BQL_LOCK_GUARD();
        sf_disk_resume();
    }
    /* THE host-driven resume: whatever the host did while the guest was parked
     * (snapshot, restore, cold-start, plain continue) may have moved the id the next
     * snapshot will carry, and the guest reads it the moment it runs again. */
    sf_shm_publish_next_id();
    qemu_mutex_lock(&sf_gate_mtx);
    sf_gate_state = SF_CS_RUNNING;
    sf_gate_pending = false;   /* no owed reply: the next stop reports this resume's outcome */
    sf_gate_arm_locked();      /* a host-set deadline applies to the coming flight too */
    qemu_mutex_unlock(&sf_gate_mtx);
}

/* ---- restore-failure policy (shared by every restore-failure site) ---- */

bool sf_restore_fail(uint32_t id, const char *reason)
{
    SfRestoreFailPolicy pol = sf_config()->restore_fail_policy;

    error_report("sf-restore: restore(id=%u) failed: %s", id, reason);

    switch (pol) {
    case SF_RFP_NOTIFY:
        /* notify needs the host pipe; without a chardev there is no one to tell,
         * so a silent continue is impossible — fall through to panic. */
        if (sf_control_active()) {
            sf_control_reply(SF_ST_ERROR, SF_ERR_RESTORE_FAILED);
            return false;   /* stay parked; host decides next */
        }
        break;
    case SF_RFP_PAUSE:
        /* A direct vm_stop from the vcpu io-exit boundary (or a timer) self-
         * deadlocks pause_all_vcpus; request it on the main loop (same pattern as
         * sf_gate_timer_fire). Return true so a gate-boundary caller leaves its
         * park loop and the vcpu re-enters KVM_RUN where the deferred stop lands. */
        qemu_system_vmstop_request_prepare();
        qemu_system_vmstop_request(RUN_STATE_PAUSED);
        return true;
    case SF_RFP_PANIC:
        break;
    }

    /* A caller that DECLARED this fatal (ctl.restore_fatal_exit_code) ends without a core: it
     * already knows what happened, so the dump is pure disk. Everyone else aborts —
     * an undeclared fatal is exactly the case a core is for. Note this leaves the
     * policy axis alone: a gate driving a fatal on purpose still runs the DEFAULT
     * restore_fail_policy, it only opts out of the dump. */
    if (sf_config()->restore_fatal_exit_code) {
        error_report("sf-restore: fatal — exit(%u) as declared by ctl.restore_fatal_exit_code "
                     "(no core; policy=panic%s)", sf_config()->restore_fatal_exit_code,
                     pol == SF_RFP_NOTIFY ? ", notify without chardev" : "");
        exit(sf_config()->restore_fatal_exit_code);
    }
    error_report("sf-restore: fatal — aborting (policy=panic%s)",
                 pol == SF_RFP_NOTIFY ? ", notify without chardev" : "");
    abort();
}

/* ---- vcpu-thread boundary primitives ---- */

/* Block until sf_gate_route hands this vcpu a command (park loop, BQL not held). */
static void sf_gate_recv(SfCtlCmd *out)
{
    qemu_mutex_lock(&sf_gate_mtx);
    while (!sf_gate_have_cmd) {
        qemu_cond_wait(&sf_gate_cond, &sf_gate_mtx);
    }
    *out = sf_gate_cmd;
    sf_gate_have_cmd = false;
    qemu_mutex_unlock(&sf_gate_mtx);
}

/* True iff snapshot is allowed at the current parked state (plan §4: only a
 * checkpoint/snapshot boundary is persistable; timeout/crash stops reject).
 * PARKED_EXIT qualifies: it is an ordinary I/O-exit boundary with the guest
 * quiescent, and a terminal snapshot there is the strongest thing the host can
 * take away from a run (T3b S5). Caller holds sf_gate_mtx. */
static bool sf_gate_snapshot_ok_locked(void)
{
    return sf_gate_state == SF_CS_PARKED_CHECKPOINT
        || sf_gate_state == SF_CS_PARKED_SNAPSHOT
        || sf_gate_state == SF_CS_PARKED_EXIT;
}

/* The 'c' payload: low 8 bits = the guest's intent at this boundary, next 8 = its
 * SEMANTIC ID, high 16 stay 0. Both halves used to be unreadable — every parked
 * boundary arrived as a naked 'c', so a guest that asked to SNAPSHOT and one that
 * merely yielded looked identical, and nothing said WHICH trap site it was. The
 * first is what pays back retiring STRICT (its whole value was catching an
 * unsanctioned self-drive); the second turns "did the guest land where I think it
 * did" from a counted-boundaries convention into an assertion on identity.
 *
 * 'f' (OFFER, payload = byte count) and 'q' (EXIT, payload = rc) have their payload
 * spoken for and cannot carry this — a registered gap, plan 2026-08-17-01 §7. */
static uint32_t sf_gate_cp_payload(uint64_t intent, uint32_t site)
{
    /* Anything outside the intent set is NOT an intent, and must not be shipped in
     * a field the host decodes as SF_CP_*. It is reachable whenever the guest writes
     * a value this engine does not know — the retired command 4, a newer guest, or a
     * probe driving 0x520 with an arbitrary number — and the standing treatment for
     * those is to park them as an ordinary checkpoint, so the reply needs a way to
     * say so. */
    uint32_t code = intent <= SF_CP_OFFER ? (uint32_t)intent
                                          : SF_CP_INTENT_UNRECOGNIZED;

    return code | ((site & 0xFFu) << 8);
}

/*
 * Apply the gate to the guest's port-write value and emit the boundary's initial
 * response. Returns true if the guest resumes (a let-through self-restore), false if it
 * stays parked. The claim (set a non-RUNNING state + disarm the timer) happens
 * under the lock first so the timer fire callback can't race-claim; the heavy
 * BQL save/restore runs outside the lock.
 */
bool sf_gate_boundary_enter(uint64_t val)
{
    uint32_t site;
    bool allow;

    qemu_mutex_lock(&sf_gate_mtx);
    if (sf_gate_state != SF_CS_RUNNING) {
        /* The timer already won (STOPPED_TIMEOUT). Defer: return so the vcpu
         * leaves the MMIO handler; the in-flight vm_stop parks it. The timer
         * already sent 't'. */
        qemu_mutex_unlock(&sf_gate_mtx);
        return true;
    }
    sf_gate_disarm_locked();            /* we reached a boundary before it fired */
    sf_gate_state = SF_CS_PARKED_CHECKPOINT;   /* tentative claim */
    sf_gate_have_cmd = false;           /* no command may predate this boundary */
    qemu_mutex_unlock(&sf_gate_mtx);

    /* The gate is one mask indexed by THIS boundary's semantic id (sf/control/gate.h):
     * bit set = let the guest drive it, bit clear = park and hand it to the host.
     * The id is already range-checked at the single entry in sf/checkpoint.c, so the
     * shift is in range. Bit 0 catches every boundary that carries no id, which is
     * what "the old global mode" collapsed to. */
    site = sf_cp_guest_site();
    allow = (sf_config()->gate_mask >> site) & 1u;

    sf_gate_guest_intent = val;   /* what the guest asked for at this boundary (①b) */
    bool resume = false;

    if (val == SF_CP_OFFER) {
        /* Guest-initiated bulk export (arch/control-channel.md「大块数据出境」):
         * the fifth guest intent. Two sinks (sf/offer.h):
         * - offer.dir set + this boundary let through: self-execute — the range lands as a file on
         *   this vcpu thread, no reply frame, no park; resume exactly like a
         *   let-through SNAPSHOT/RESTORE self-execution (the「落盘落法」: a self-driven dump
         *   loop pays no per-round host round-trip).
         * - otherwise (the mask parks this boundary, or there is no dir): park as a
         *   checkpoint like any unrecognized boundary value, just with a richer
         *   reply (status + memfd fd) instead of the bare 'c'.
         * Both read (VA,len) from the sf-shm framework control segment on this
         * vcpu thread; the ①b guest-intent guard in sf_gate_boundary_cmd already
         * treats a bare continue as OFFER's normal close (SF_CP_OFFER matches
         * none of RESTORE/EXIT/un-parked-SNAPSHOT). */
        if (sf_exec_in_flight()) {
            /* The exec detour: the sink is picked exactly as below, only the CLOSE
             * differs — restore back to the node and stay parked there (sf/exec.h).
             * Note it does NOT resume even with the bit set + offer.dir: the close axis is
             * the requester's, not the sink's. */
            if (allow && sf_config()->offer_dir[0]) {
                sf_offer_selfexec();
            } else {
                sf_offer_boundary_exec();
            }
            if (sf_exec_park_back()) {
                /* This park's own frame, by hand: the restore put the vcpu back on
                 * the node's outl, which is not a boundary crossing, so nothing else
                 * would announce the stop (sf_gate_cold_park sends its own for the
                 * same reason). Plain 'c' — 's <id>' belongs to `s`/`S`, and nothing
                 * new was added to the tree here. The state is PARKED_SNAPSHOT, so
                 * the next `X`/`D`/`s` is legal right away. Intent goes back to NOP:
                 * the guest asked for the OFFER, not for this stop. */
                sf_gate_guest_intent = SF_CP_NOP;
                /* The site is the one the restore landed on, not this OFFER's: the
                 * vcpu now sits on that node's outl, and "where does it stand" is
                 * what the host reads this field for. */
                sf_gate_park_boundary(SF_CS_PARKED_SNAPSHOT, SF_ST_CHECKPOINT,
                                      sf_gate_cp_payload(SF_CP_NOP, sf_cp_guest_site()));
            }
            return false;
        }
        if (allow && sf_config()->offer_dir[0]) {
            sf_offer_selfexec();
            sf_gate_resume_boundary();
            return true;
        }
        sf_offer_boundary();
        return false;
    }

    /* The exit boundary (arch/control-channel.md「退出边界」). Whether this run ENDS in
     * the host's hands is its own knob, `ctl.pause_on_exit`, orthogonal to the gate:
     * "who decides how this run finishes" and "who may drive control flow mid-run" are
     * two axes, and folding them into one would leave neither sayable. A boundary the
     * mask parks parks its EXIT too (a bit that says "the host drives here" cannot let
     * the guest end the run); the knob pulls a let-through boundary in as well, so both
     * then answer the same 'q' + the guest's rc and the host owns what comes next
     * (snapshot/persist here, restore back, or a bare `c` = agreed, exit with that rc).
     * A parked EXIT is not a fault: the mask only says who drives the boundary, and
     * a guest that asked to finish changed nothing behind the host's back. */
    if (val == SF_CP_EXIT && (!allow || sf_config()->pause_on_exit)) {
        sf_gate_exit_rc = sf_cp_guest_arg();
        sf_gate_park_boundary(SF_CS_PARKED_EXIT, SF_ST_EXIT, sf_gate_exit_rc);
        return false;
    }

    if (allow) {
        /* Guest agency: snapshot/restore self-execute exactly like the standalone
         * path (id/gen pushed to %rax, self-return, restore failure → policy) so a
         * guest whose boundary the mask lets through, with the chardev attached, is
         * indistinguishable from no host. Only a STOP/yield parks, so the host still
         * gets that boundary. The timer was disarmed above; begin_resume re-arms it,
         * so a host-set deadline still fires during the next spin.
         * EXIT reaches here only with ctl.pause_on_exit off (the block above took it
         * otherwise): it self-executes into exit(rc) and never returns. */
        if (val == SF_CP_SNAPSHOT || val == SF_CP_RESTORE || val == SF_CP_EXIT) {
            if (sf_cp_execute_and_reply(val)) {   /* EXIT never returns */
                sf_gate_resume_boundary();
                resume = true;
            }
            /* else: a notify-policy restore failure already replied 'e' and left
             * the vcpu parked (resume stays false → command loop). */
        } else {
            /* stop (0) or any unrecognized value: park as a checkpoint */
            sf_gate_park_boundary(SF_CS_PARKED_CHECKPOINT, SF_ST_CHECKPOINT,
                                  sf_gate_cp_payload(val, site));
        }
    } else {
        /* This boundary's bit is clear: whatever the guest asked for, it yields
         * -> 'c' and the host decides (EXIT was taken above). The payload says what
         * it asked for and where, so "yielded" and "asked to snapshot" stay apart. */
        sf_gate_park_boundary(SF_CS_PARKED_CHECKPOINT, SF_ST_CHECKPOINT,
                              sf_gate_cp_payload(val, site));
    }

    /* No trailing flush: every parking branch above went through the park exit,
     * which emits the response; the one non-parking, non-resuming path (a
     * notify-policy restore failure) already replied 'e' itself. */
    return resume;
}


/* The pipe verb `g` and the config key `ctl.gate_mask` are two doors onto ONE
 * value, so the verb goes through the config table rather than assigning the
 * field: same parse, same runtime-tier check, same "who set it" record that
 * `sf_config` with no args prints. The reply carries the mask now in effect —
 * read back out of the config, not echoed from the request, so a rejected write
 * cannot look like a successful one. */
static void sf_gate_set_mask(uint32_t mask)
{
    char buf[16];
    Error *err = NULL;

    snprintf(buf, sizeof(buf), "%u", mask);
    if (sf_config_set("ctl.gate_mask", buf, &err) < 0) {
        fprintf(stderr, "sf-gate: gate mask %u rejected: %s\n",
                mask, error_get_pretty(err));
        error_free(err);
        sf_control_reply(SF_ST_ERROR, SF_ERR_BAD_COMMAND);
        return;
    }
    sf_control_reply(SF_ST_OK, sf_config()->gate_mask);
}

/* ---- persist / promote to the configured snap_dir (host-side disk ops;
 * guest stays parked). Shared by boundary + stopped dispatch. ---- */

/* The read-only layers @dir sits on top of, or NULL when it IS the whole stack
 * (single-dir mode: snap.ro_dirs empty, the tree that built itself). Everything that
 * writes into the tree asks this, so "am I a layer, and on top of what" has one answer
 * per run — and this is where @dir appearing in the chain is caught: both keys are
 * .runtime, so an HMP sf_config after startup can still collide them. Sets *@errp and
 * returns NULL on that; callers reply SF_ST_ERROR. */
static const char *sf_gate_ro_chain(const char *dir, Error **errp)
{
    const char *ro = sf_config()->ro_dirs;

    if (sf_snap_check_layers(ro, dir, errp) < 0) {
        return NULL;
    }
    return ro[0] ? ro : NULL;
}

static void sf_gate_do_persist(void)
{
    const SfConfig *c = sf_config();
    const char *dir = c->snap_dir;
    /* Layered when this run stands on read-only layers other than its own write dir:
     * persist only what this run minted, recording the chain under it (plan 04 §2.4,
     * generalized to a stack). */
    Error *err = NULL;
    const char *ro_chain = sf_gate_ro_chain(dir, &err);
    SfSnapNode *root;

    if (err) {
        error_report("sf-gate: persist refused: %s", error_get_pretty(err));
        error_free(err);
        sf_control_reply(SF_ST_ERROR, SF_ERR_PERSIST_FAILED);
        return;
    }
    if (!dir[0]) {
        sf_control_reply(SF_ST_ERROR, SF_ERR_PERSIST_FAILED);
        return;
    }
    if (!sf_active) {
        sf_control_reply(SF_ST_ERROR, SF_ERR_NO_SNAPSHOT);
        return;
    }
    for (root = sf_active; root->parent; root = root->parent) {
        /* walk to root */
    }
    if (sf_snap_persist(root, dir, ro_chain, &err) < 0) {
        fprintf(stderr, "sf-gate: persist %s failed: %s\n",
                dir, error_get_pretty(err));
        error_free(err);
        sf_control_reply(SF_ST_ERROR, SF_ERR_PERSIST_FAILED);
        return;
    }
    sf_control_reply(SF_ST_OK, 0);
}

static void sf_gate_do_promote(const SfCtlCmd *cmd)
{
    const SfConfig *c = sf_config();
    const char *dir = c->snap_dir;
    Error *err = NULL;
    const char *ro_chain = sf_gate_ro_chain(dir, &err);
    SfSnapNode *node = cmd->has_id ? sf_node_find(cmd->id) : sf_active;

    if (err) {
        error_report("sf-gate: promote refused: %s", error_get_pretty(err));
        error_free(err);
        sf_control_reply(SF_ST_ERROR, SF_ERR_PROMOTE_FAILED);
        return;
    }
    if (!dir[0] || !node) {
        sf_control_reply(SF_ST_ERROR, SF_ERR_PROMOTE_FAILED);
        return;
    }
    if (sf_snap_promote(node, dir, ro_chain, &err) < 0) {
        fprintf(stderr, "sf-gate: promote %s failed: %s\n",
                dir, error_get_pretty(err));
        error_free(err);
        sf_control_reply(SF_ST_ERROR, SF_ERR_PROMOTE_FAILED);
        return;
    }
    sf_control_reply(SF_ST_OK, 0);
}

/* `d`: sf_snap_delete on cmd->id (whole subtree). No id → the engine's own
 * "not found" (SF_CTL_NO_ID is never minted). EPERM = refused (root / active /
 * ancestor); anything else = no such node or no tree. */
static void sf_gate_do_delete(const SfCtlCmd *cmd)
{
    Error *err = NULL;
    int rc = sf_snap_delete(cmd->id, &err);

    if (rc < 0) {
        fprintf(stderr, "sf-gate: delete %u failed: %s\n", cmd->id,
                error_get_pretty(err));
        error_free(err);
        sf_control_reply(SF_ST_ERROR, rc == -EPERM ? SF_ERR_DELETE_REFUSED
                                                   : SF_ERR_NO_SNAPSHOT);
        return;
    }
    sf_control_reply(SF_ST_OK, 0);
}

/* `A`: make a node an anchor — "we will want to come back here fast". Any node
 * already in the tree may be one (the layer is built by the application, not by
 * where the guest happens to be); no id means the active node. 'e' for an id
 * that names no node, and for one that would split the layer. */
static void sf_gate_do_anchor(const SfCtlCmd *cmd)
{
    Error *err = NULL;
    uint32_t id = cmd->has_id ? cmd->id : (sf_active ? sf_active->id
                                                     : SF_CTL_NO_ID);
    int rc;

    /* Another QEMU may have minted the node; the anchor layer is how workers
     * share checkpoints, so look for it the way a restore does. */
    sf_snap_find_refresh(id);
    rc = sf_anchor_declare(id, &err);

    if (rc < 0) {
        fprintf(stderr, "sf-gate: anchor %u failed: %s\n", id,
                error_get_pretty(err));
        error_free(err);
        sf_control_reply(SF_ST_ERROR, rc == -EINVAL ? SF_ERR_NO_SNAPSHOT
                                                    : SF_ERR_ANCHOR_REFUSED);
        return;
    }
    sf_control_reply(SF_ST_OK, 0);
}

/* One command in the boundary loop (vcpu parked). Returns true if the guest
 * resumes (c/r/D), false to stay parked. */
static bool sf_gate_boundary_cmd(const SfCtlCmd *cmd)
{
    switch (cmd->kind) {
    case SF_CTL_CONTINUE:
        /* At an EXIT boundary a continue means "agreed, go ahead and exit" — it honors
         * the intent instead of overruling it, so the old objection (the code after the
         * call is unreachable, letting the guest run on is undefined) never applies: the
         * guest is not resumed at all. No new verb: the gate already reads a command
         * against the parked state. The rc is the GUEST's, kept from the park — which is
         * exactly what HMP `sf_exit` cannot do (there the host invents the code), and why
         * that one stays a separate host-abort channel: "finished" and "the host cut it
         * short" must stay distinguishable. The BQL goes first for the same reason as the
         * self-executed EXIT in sf/checkpoint.c: the exit hooks run on this vcpu thread
         * with the main loop still live, and a main-loop callback (the stack sampler's
         * drain timer, same fd) must not interleave with them.
         *
         * ①b guest-intent guard: a bare continue must not break a self-drive guest's
         * setjmp assumptions. If the guest asked to RESTORE it expects a longjmp (its code
         * after the call is unreachable); if it asked to SNAPSHOT it expects a real node id
         * back. Reject the continue unless the host already honored the intent (a SNAPSHOT
         * leaves PARKED_SNAPSHOT). A NOP/park boundary carries no such expectation → free. */
        if (sf_gate_guest_intent == SF_CP_EXIT) {
            bql_lock();
            sf_exit_now((int)sf_gate_exit_rc);   /* never returns */
        }
        if (sf_gate_guest_intent == SF_CP_RESTORE ||
            (sf_gate_guest_intent == SF_CP_SNAPSHOT &&
             sf_gate_state != SF_CS_PARKED_SNAPSHOT)) {
            sf_control_reply(SF_ST_ERROR, SF_ERR_INVALID_STATE);
            return false;   /* stay parked; host must snapshot/restore first */
        }
        sf_gate_resume_boundary();
        return true;

    case SF_CTL_SNAPSHOT: {
        qemu_mutex_lock(&sf_gate_mtx);
        bool ok = sf_gate_snapshot_ok_locked();
        qemu_mutex_unlock(&sf_gate_mtx);
        if (!ok) {
            sf_control_reply(SF_ST_ERROR, SF_ERR_INVALID_STATE);
            return false;
        }
        bql_lock();
        int r = sf_checkpoint_snapshot();
        bql_unlock();
        if (r < 0) {
            sf_control_reply(SF_ST_ERROR, SF_ERR_SNAPSHOT_FAILED);
            return false;
        }
        /* Auto-dump if this boundary's landing site is the one `site=` armed (dump.h).
         * The window opens here and the guest answers it on the next resume, so the
         * host reads the same frames it always did. */
        sf_dump_site_hint(sf_active ? sf_active->id : 0);
        sf_gate_park_boundary(SF_CS_PARKED_SNAPSHOT, SF_ST_SNAPSHOT,
                              sf_active ? sf_active->id : 0);
        return false;
    }

    case SF_CTL_SNAPSHOT_PERSIST: {
        /* Durable snapshot: build the node straight into snap_dir + promote in
         * one pass (skips promote's 2nd copy). Works on the ROOT too: that path
         * promotes the already-file-backed RAM (zero-copy seal) plus its manifest
         * header / root.dev / nodes.log record (sf_snap_save_root). */
        const SfConfig *c = sf_config();
        const char *dir = c->snap_dir;
        Error *err = NULL;
        const char *ro_chain = sf_gate_ro_chain(dir, &err);
        if (err) {
            error_report("sf-gate: snapshot-persist refused: %s",
                         error_get_pretty(err));
            error_free(err);
            sf_control_reply(SF_ST_ERROR, SF_ERR_PERSIST_FAILED);
            return false;
        }
        qemu_mutex_lock(&sf_gate_mtx);
        bool ok = sf_gate_snapshot_ok_locked();
        qemu_mutex_unlock(&sf_gate_mtx);
        /* Same guard as plain `s`: no `|| !sf_active`, so the very first durable
         * snapshot (root, before any active node exists) goes through in one pass.
         * The caller picks save_root vs save_diff off sf_active. */
        if (!ok) {
            sf_control_reply(SF_ST_ERROR, SF_ERR_INVALID_STATE);
            return false;
        }
        if (!dir[0]) {
            sf_control_reply(SF_ST_ERROR, SF_ERR_PERSIST_FAILED);
            return false;
        }
        int r = sf_disk_enabled() ? 0 : sf_snap_persist_prepare(dir, ro_chain, &err);
        if (r == 0) {
            bql_lock();   /* ponytail: promote disk I/O runs under bql (guest parked,
                           * single-vcpu); split out if bql contention ever matters */
            r = sf_checkpoint_snapshot_persist(dir, ro_chain);
            bql_unlock();
        }
        if (r < 0) {
            if (err) {
                fprintf(stderr, "sf-gate: snapshot-persist %s failed: %s\n",
                        dir, error_get_pretty(err));
                error_free(err);
            }
            sf_control_reply(SF_ST_ERROR, SF_ERR_PERSIST_FAILED);
            return false;
        }
        sf_dump_site_hint(sf_active ? sf_active->id : 0);   /* same as `s` above */
        sf_gate_park_boundary(SF_CS_PARKED_SNAPSHOT, SF_ST_SNAPSHOT,
                              sf_active ? sf_active->id : 0);
        return false;
    }

    case SF_CTL_RESTORE: {
        uint32_t id = cmd->has_id ? cmd->id : (sf_active ? sf_active->id : 0);
        int64_t start = sf_disk_enabled() && sf_config()->restore_time
            ? qemu_clock_get_ns(QEMU_CLOCK_REALTIME) : 0;
        if (!sf_snap_have_snapshot()) {
            return sf_restore_fail(id, "no snapshot");
        }
        /* **落点就是此刻站着的这个节点、而且快照之后一条指令都没跑** ⇒ 这次 restore 就是
         * continue:没有要搬回去的页,也没有要推回去的 CPU 态。判据全用现成的状态字 ——
         * SF_CS_PARKED_SNAPSHOT 的定义就是「停在一个 host 能 restore 回来的节点上」
         * (三条入口:host `s`/`S`、exec 绕行的收尾 restore、冷启动 park;guest 跑起来之后
         * 的边界是 PARKED_CHECKPOINT,不是它)。EXIT / RESTORE 两种意图排除在外,理由同
         * SF_CTL_CONTINUE 的意图闸:那两种意图下 guest 等的不是「原地继续」。 */
        qemu_mutex_lock(&sf_gate_mtx);
        bool at_this_node = sf_gate_state == SF_CS_PARKED_SNAPSHOT
                            && sf_gate_guest_intent != SF_CP_EXIT
                            && sf_gate_guest_intent != SF_CP_RESTORE;
        qemu_mutex_unlock(&sf_gate_mtx);
        if (!sf_disk_enabled() && at_this_node && sf_active && id == sf_active->id) {
            sf_gate_resume_boundary();
            return true;
        }
        Error *err = NULL;
        bql_lock();
        int r = sf_snap_restore(id, NULL, &err);
        bql_unlock();
        if (r < 0) {
            fprintf(stderr, "sf-gate: restore %u failed: %s\n",
                    id, error_get_pretty(err));
            error_free(err);
            if (sf_disk_enabled()) {
                sf_control_reply(SF_ST_ERROR, SF_ERR_RESTORE_FAILED);
                return false;
            }
            return sf_restore_fail(id, "restore engine error");
        }
        sf_gate_resume_boundary();
        if (start) {
            info_report("sf-disk: release node=%u restore_release_us=%.1f", id,
                        (qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - start) / 1000.0);
        }
        return true;
    }

    case SF_CTL_RESTORE_PARK: {
        /* Pure restore (sf/control/channel.h): same engine call as `r`, the other
         * close — park ON the node instead of resuming off it. Everything that makes
         * this legal is already proven by the two existing restore-then-park sites:
         * the exec detour's close (sf_exec_park_back) and cold-start
         * (sf_gate_cold_park). Both park the vcpu on the restored node's outl and
         * send that park's frame BY HAND, because a restore is not a boundary
         * crossing and nothing else would announce the stop. This does the same.
         *
         * Why the pending PIO survives: the vcpu is parked INSIDE the checkpoint
         * outl's PIO exit, and the restore pushed the node's CPU state (so the RIP is
         * that node's outl, same instruction). A later `c` resumes and KVM's
         * complete_fast_pio_out retires it — exactly the path `r` and every exec
         * detour close already take. (The mid-flight timeout stop has no pending PIO,
         * which is why THAT state needs sf_kvm_skip_checkpoint_outl and why `R` is
         * refused there — see sf_gate_stopped_cmd.) */
        uint32_t id = cmd->has_id ? cmd->id : (sf_active ? sf_active->id : 0);
        if (!sf_snap_have_snapshot()) {
            return sf_restore_fail(id, "no snapshot");
        }
        Error *err = NULL;
        bql_lock();
        int r = sf_snap_restore(id, NULL, &err);
        bql_unlock();
        if (r < 0) {
            fprintf(stderr, "sf-gate: pure restore %u failed: %s\n",
                    id, error_get_pretty(err));
            error_free(err);
            if (sf_disk_enabled()) {
                sf_control_reply(SF_ST_ERROR, SF_ERR_RESTORE_FAILED);
                return false;
            }
            return sf_restore_fail(id, "restore engine error");
        }
        /* Intent NOP: no guest asked for this stop (same as cold-start's park), so a
         * later bare `c` is free. The site is the one the restore landed on — the
         * vcpu now sits on that node's outl and %ecx still carries its site id. */
        sf_gate_guest_intent = SF_CP_NOP;
        sf_gate_park_boundary(SF_CS_PARKED_SNAPSHOT, SF_ST_CHECKPOINT,
                              sf_gate_cp_payload(SF_CP_NOP, sf_cp_guest_site()));
        return false;
    }

    case SF_CTL_DUMP: {
        /* The dump detour, host-driven (sf/dump.h). Accepted ONLY at
         * PARKED_SNAPSHOT: everywhere else there is no node to come back to, so the
         * dump's guest work would stay in the measured run — fail loud rather than
         * quietly dump into the run. PARKED_EXIT/CHECKPOINT are snapshot-able but are
         * not AT a node; the just-restored position is a known blind spot (that path
         * resumes without parking, see arch/control-channel.md).
         * The intent guard closes the s-then-D hole: an `s` at PARKED_EXIT flips the
         * state to PARKED_SNAPSHOT, but resuming THIS guest runs it off the EXIT
         * outl into its exit path — the dump's OFFER never comes and the host waits
         * out its timeout. Same judge-the-intent rule as SF_CTL_CONTINUE above. */
        qemu_mutex_lock(&sf_gate_mtx);
        bool at_node = sf_gate_state == SF_CS_PARKED_SNAPSHOT
                       && sf_gate_guest_intent != SF_CP_EXIT;
        qemu_mutex_unlock(&sf_gate_mtx);
        if (!at_node || !sf_active) {
            sf_control_reply(SF_ST_ERROR, SF_ERR_INVALID_STATE);
            return false;
        }
        if (!sf_dump_enabled()) {
            sf_control_reply(SF_ST_ERROR, SF_ERR_DUMP_NOT_ENABLED);
            return false;
        }
        sf_dump_request(sf_active->id);
        /* Resume like a continue: the guest runs the dump, its answering OFFER
         * lands in sf/dump.c (checkpoint.c routes it there while the window is
         * open), which restores back to this node — the reply the host reads is
         * the next boundary's. */
        sf_gate_resume_boundary();
        return true;
    }

    case SF_CTL_EXEC: {
        /* The exec detour, always host-driven (sf/exec.h). Same state judge as `D`
         * for the same reason — there must be a node to come back to — but the close
         * differs: the guest is restored back here and PARKED, so the host reads two
         * frames (the OFFER's 'f' + fd, then this node's boundary reply) and can send
         * the next `X` straight away. No arming knob: sending the verb IS the explicit
         * act, unlike the tagged auto-dump that fires on its own. */
        qemu_mutex_lock(&sf_gate_mtx);
        bool at_node = sf_gate_state == SF_CS_PARKED_SNAPSHOT
                       && sf_gate_guest_intent != SF_CP_EXIT;
        qemu_mutex_unlock(&sf_gate_mtx);
        if (!at_node || !sf_active) {
            sf_control_reply(SF_ST_ERROR, SF_ERR_INVALID_STATE);
            return false;
        }
        sf_exec_request(sf_active->id);
        sf_gate_resume_boundary();
        return true;
    }

    case SF_CTL_PERSIST:
        sf_gate_do_persist();   /* stays parked; replies o / e */
        return false;

    case SF_CTL_PROMOTE:
        sf_gate_do_promote(cmd);
        return false;

    case SF_CTL_DELETE:
        sf_gate_do_delete(cmd);
        return false;

    case SF_CTL_ANCHOR:
        sf_gate_do_anchor(cmd);
        return false;

    case SF_CTL_TRIG_MASK:
    case SF_CTL_TRIG_MASK_OR:
    case SF_CTL_TRIG_MASK_AND: {
        /* Switch pre-registered perf triggers on/off. This runs on the parked
         * vCPU's own thread with the vCPU out of KVM_RUN, which is exactly what
         * the per-vCPU debug-register ioctl needs — so the apply happens HERE,
         * and the mask is in hardware by the time the host reads the reply. (An
         * HMP edit has no vCPU under it and only marks the registry dirty; the
         * park exit in sf_gate_park_wait pushes it before the guest resumes.)
         *
         * The three verbs are one read-modify-write with different operands
         * (see sf_stacks_trig_set_mask): `m` replaces, `|` enables the named
         * bits, `&` keeps only them. */
        uint32_t effective = 0;
        uint32_t and_mask = cmd->kind == SF_CTL_TRIG_MASK_OR  ? ~0u
                          : cmd->kind == SF_CTL_TRIG_MASK_AND ? cmd->id : 0u;
        uint32_t or_mask  = cmd->kind == SF_CTL_TRIG_MASK_AND ? 0u : cmd->id;

        switch (sf_stacks_trig_set_mask(and_mask, or_mask, &effective)) {
        case SF_TRIG_MASK_NO_SESSION:
            sf_control_reply(SF_ST_ERROR, SF_ERR_INVALID_STATE);
            return false;
        case SF_TRIG_MASK_TOO_MANY:
            sf_control_reply(SF_ST_ERROR, SF_ERR_TRIG_TOO_MANY);
            return false;
        case SF_TRIG_MASK_OK:
            break;
        }
        sf_stacks_triggers_apply();
        sf_control_reply(SF_ST_OK, effective);
        return false;
    }

    case SF_CTL_GATE_MASK:
        sf_gate_set_mask(cmd->id);
        return false;

    case SF_CTL_BAD:
    default:
        sf_control_reply(SF_ST_ERROR, SF_ERR_BAD_COMMAND);
        return false;
    }
}

void sf_gate_park_wait(void)
{
    for (;;) {
        SfCtlCmd cmd;

        sf_gate_recv(&cmd);            /* blocks; BQL not held */
        if (sf_gate_boundary_cmd(&cmd)) {
            /* Trigger edits take effect IMMEDIATELY: whatever the host changed
             * while the vCPU sat here (HMP `sf_trig add`/`enable`/`disable` from
             * the monitor thread, which can only mark the registry dirty) goes
             * into hardware before the guest gets another instruction. This is
             * the parked vCPU's own thread with the vCPU out of KVM_RUN — the
             * per-vCPU ioctl's one precondition — and it is the LAST such moment
             * of this park. Without it the edit would wait for the next boundary
             * and the sampling window would be a whole flight off.
             * No-op when nothing changed (g_trig_dirty), so `m`/`|`/`&`, which
             * already pushed above to answer with the mask that is live, pays
             * nothing here. */
            sf_stacks_triggers_apply();
            return;                    /* c/r/D: resume to the next boundary */
        }
        /* else: stay parked, wait for the next command */
    }
}

/* ---- host-driven cold-start (`C`, main loop + a park work item) ---- */

/* RIP the cold-start landed on, taken on the main loop with the VM still stopped.
 * The park work re-reads it on the vcpu thread and fails loud on a mismatch: the
 * whole point of the work-item park is that the guest executes NOTHING between
 * the restore and the host's next command, and a silent violation here is a host
 * writing shm the guest already read. */
static uint64_t sf_gate_cold_rip;

/*
 * The park itself, run by the vcpu via async_run_on_cpu. qemu_process_cpu_events
 * drains the work list before cpu_can_run, so this is the first thing the vcpu
 * does after the restore — guest instruction count zero.
 *
 * Three threading facts it is built on:
 *   - cpu_thread_is_idle() is false while the work list is non-empty, so the vcpu
 *     wakes up for this even though the cold-start left the VM stopped;
 *   - **vm_start belongs HERE, not on the main loop**: it fires the vm-change-state
 *     handlers, and the postponed dirty-log start/stop (system/memory.c defers those
 *     while the VM is stopped — our cold-start re-arms the tracker in exactly that
 *     window) goes on to kvm_dirty_ring_flush → kvm_cpu_synchronize_kick_all →
 *     **synchronous run_on_cpu**. From the main loop that waits on qemu_work_cond,
 *     which is only broadcast after this work item finishes — i.e. never, because
 *     this one parks. On the vcpu thread the same run_on_cpu runs inline
 *     (do_run_on_cpu's qemu_cpu_is_self shortcut) and nothing waits. Measured, not
 *     reasoned: it deadlocked exactly here on the first run.
 *   - cpu work runs under the BQL, and the park below waits for a host command
 *     that only the MAIN LOOP can deliver — so the BQL goes last, after vm_start.
 *     (Same reason the checkpoint MMIO region is lockless_io: a control-channel
 *     wait must not hold the BQL.) A synchronous run_on_cpu for the park itself
 *     would deadlock for the mirror-image reason: the main loop would be waiting.
 * What lands is PARKED_SNAPSHOT + a bare 'c'. The state is the literal truth of this
 * stop: sf_active IS the node just restored to and the RIP check above proves the
 * guest executed nothing since, which is exactly what gate.h's PARKED_SNAPSHOT means
 * ("stopped at a node the host can restore back to") — so `D`/`X` are legal right
 * here, next to `s`/`S`/`r`/`c`. The reply stays 'c' because no node was added ('s
 * <id>' belongs to `s`/`S`), the same pairing sf_exec_park_back uses.
 */
static void sf_gate_cold_park(CPUState *cpu, run_on_cpu_data unused)
{
    if (kvm_enabled()) {
        uint64_t rip = sf_kvm_get_rip(cpu);

        if (rip != sf_gate_cold_rip) {
            error_report("sf-cold: the guest ran before the park (rip 0x%" PRIx64
                         " != landing 0x%" PRIx64 ")", rip, sf_gate_cold_rip);
            exit(1);
        }
        fprintf(stderr, "sf-cold: parked at the restored boundary node=%u "
                "rip=0x%" PRIx64 "\n", sf_active ? sf_active->id : 0, rip);
    }
    vm_start();   /* resumes THIS vcpu, which is about to park in the loop below */
    bql_unlock();
    sf_gate_guest_intent = SF_CP_NOP;   /* no guest asked for this stop: `c` is free */
    /* Intent NOP (nobody asked), but the site is real: the restored vcpu sits on the
     * outl the snapshot was taken at, so %ecx still holds that site's id — which is
     * exactly the "where did cold-start land me" the host wants to assert. */
    sf_gate_park_boundary(SF_CS_PARKED_SNAPSHOT, SF_ST_CHECKPOINT,
                          sf_gate_cp_payload(SF_CP_NOP,
                                             kvm_enabled()
                                             ? (uint32_t)sf_kvm_get_rcx(cpu) : 0));
    sf_gate_park_wait();
    bql_lock();
}

/*
 * `C` — cold-start this process onto the configured tree and park on the boundary
 * the snapshot was taken at (research/archive/sf-arch/config-model.md「cold-start:两种形态」).
 * Main-loop dispatch: the guest is RUNNING, so there is no parked vcpu to run it,
 * and vm_stop can only be done here. The reply is the park's own 'c', emitted by
 * the work item above once the vcpu picks it up.
 */
static void sf_gate_cold_start_cmd(const SfCtlCmd *cmd)
{
    const SfConfig *c = sf_config();
    uint32_t id = cmd->has_id ? cmd->id : c->initial_node;
    bool take_bql = !bql_locked();
    Error *err = NULL;

    qemu_mutex_lock(&sf_gate_mtx);
    sf_gate_disarm_locked();   /* the deadline for the flight we are cutting short */
    qemu_mutex_unlock(&sf_gate_mtx);

    /* Same take-it-only-if-not-held pattern as sf_gate_stopped_resume: the chardev
     * read callback may or may not hold the BQL depending on the dispatch path. */
    if (take_bql) { bql_lock(); }
    vm_stop(RUN_STATE_RESTORE_VM);
    if (sf_cold_start(c->ro_dirs, c->snap_dir, id, true, &err) < 0) {
        /* A worker exists to run this tree; there is no degraded mode to fall back
         * to. Answer first so the host reads a diagnosis instead of a closed pipe. */
        error_report("sf-cold: cold-start(node=%u) failed: %s", id,
                     error_get_pretty(err));
        sf_control_reply(SF_ST_ERROR, SF_ERR_RESTORE_FAILED);
        exit(1);
    }
    /* Backfill the sf-shm HEADER with THIS process's scale: sf_cold_rebuild_shm
     * re-established the region with a HEADER stamped from the config as loaded. */
    sf_shm_stamp();
    /* Read the landing RIP while the VM is still stopped and the work list is
     * still empty (this run_on_cpu is synchronous and must not queue behind the
     * park). vm_start is the park work's job — see sf_gate_cold_park. */
    sf_gate_cold_rip = kvm_enabled() ? sf_kvm_get_rip(first_cpu) : 0;
    async_run_on_cpu(first_cpu, sf_gate_cold_park, RUN_ON_CPU_NULL);
    if (take_bql) { bql_unlock(); }
}

/* ---- main-loop stopped dispatch (after timeout) ---- */

/* Resume-class from the stopped state: vm_start (+ restore under BQL first if
 * any), transition to RUNNING, arm the timer. The reply is deferred to the next
 * stop. Returns true if a resume started. */
static bool sf_gate_stopped_resume(const SfCtlCmd *cmd)
{
    /* The chardev read callback runs in the main loop; it may or may not hold
     * the BQL depending on the dispatch path. Take the BQL only if not already
     * held (an unconditional bql_lock would assert) — same pattern as the
     * standalone sf_cp_write. Restore/cold-start + vm_start then run under it,
     * mirroring the HMP crutch (vm_stop done by the timer + restore + vm_start). */
    bool take_bql = !bql_locked();

    if (cmd->kind == SF_CTL_RESTORE) {
        if (!sf_snap_have_snapshot()) {
            sf_restore_fail(cmd->has_id ? cmd->id : 0, "no snapshot");
            return false;   /* stopped stays stopped; pause is already the state */
        }
        uint32_t id = cmd->has_id ? cmd->id : (sf_active ? sf_active->id : 0);
        Error *err = NULL;
        if (take_bql) { bql_lock(); }
        int r = sf_snap_restore(id, NULL, &err);
        if (r < 0) {
            if (take_bql) { bql_unlock(); }
            fprintf(stderr, "sf-gate: stopped restore %u failed: %s\n",
                    id, error_get_pretty(err));
            error_free(err);
            sf_restore_fail(id, "restore engine error");
            return false;   /* stopped stays stopped */
        }
        /* Step past the checkpoint outl the restore just landed on. THIS is what
         * makes a restore taken here identical, as the guest sees it, to one taken
         * at a boundary: there the vCPU sits inside the PIO exit handler and KVM's
         * complete_fast_pio_out retires the instruction on the way back in, but a
         * timeout stop left the vCPU in stock QEMU's run loop with nothing pending,
         * so resuming would RE-EXECUTE the outl — a boundary the guest never issued,
         * carrying the restore-baked node id in %eax as its command word. The guest
         * resumes after the outl with that node id in %eax, exactly as the boundary
         * path does. */
        if (kvm_enabled() && sf_kvm_skip_checkpoint_outl(first_cpu) < 0) {
            /* Same escape hatch, same reason as cold-start's: a node captured
             * mid-userspace by an experimental smoke has no outl to step over. */
            if (sf_config()->cold_allow_any_rip) {
                warn_report("snap.cold_allow_any_rip: resume at non-checkpoint RIP");
            } else {
                if (take_bql) { bql_unlock(); }
                fprintf(stderr, "sf-gate: stopped restore %u landed on a "
                        "non-checkpoint RIP\n", id);
                sf_restore_fail(id, "restored RIP is not the checkpoint outl");
                return false;
            }
        }
        /* vm_start with the BQL held (matches HMP); release before the gate
         * mutex to keep sf_gate_mtx never nested under the BQL. */
        vm_start();
        if (take_bql) { bql_unlock(); }
    } else {
        /* SF_CTL_CONTINUE: just resume. */
        vm_start();
    }
    sf_gate_resume_boundary();
    return true;
}

void sf_gate_stopped_cmd(const SfCtlCmd *cmd)
{
    switch (cmd->kind) {
    case SF_CTL_CONTINUE:
    case SF_CTL_RESTORE:
        sf_gate_stopped_resume(cmd);   /* deferred reply; stay stopped on error */
        break;

    case SF_CTL_SNAPSHOT:
    case SF_CTL_SNAPSHOT_PERSIST:
        /* timeout stop is not a persistable boundary (plan §4) */
        sf_control_reply(SF_ST_ERROR, SF_ERR_INVALID_STATE);
        break;

    case SF_CTL_TRIG_MASK:
    case SF_CTL_TRIG_MASK_OR:
    case SF_CTL_TRIG_MASK_AND:
        /* No parked vCPU here: the vCPU sits in stock QEMU's run loop, and the
         * debug-register ioctl this ends in must run on that vCPU's own thread
         * out of KVM_RUN. Taking the mask and applying it later would answer 'o'
         * for something that only lands at some unspecified later boundary —
         * the failure this whole command exists to remove. */
        sf_control_reply(SF_ST_ERROR, SF_ERR_INVALID_STATE);
        break;

    case SF_CTL_RESTORE_PARK:
    case SF_CTL_DUMP:
    case SF_CTL_EXEC:
        /* `R` joins these two for the same reason plus one of its own: a timeout stop
         * has no parked vcpu to hand the restored node to, and it is the one state
         * where a resume needs the outl skip (see sf_gate_stopped_resume) — which is
         * `r`'s business, not a stop-at-the-node's. Use `r` from here.
         *
         * Same reason, one step further: a mid-flight timeout stop is not at a node,
         * so there is nothing to restore the guest back to after the dump. `S` joins
         * the case above for the same reason it always should have: it is a known verb
         * in the wrong state, and answering 'bad-command' points the reader at the
         * wire format instead of at the state machine. */
        sf_control_reply(SF_ST_ERROR, SF_ERR_INVALID_STATE);
        break;

    case SF_CTL_PERSIST:
        sf_gate_do_persist();   /* tree serialize; valid at a timeout stop too */
        break;

    case SF_CTL_PROMOTE:
        sf_gate_do_promote(cmd);
        break;

    case SF_CTL_DELETE:
        sf_gate_do_delete(cmd);   /* tree-only op; valid at a timeout stop too */
        break;

    case SF_CTL_ANCHOR:
        sf_gate_do_anchor(cmd);   /* tree-only op; valid at a timeout stop too */
        break;

    case SF_CTL_GATE_MASK:
        /* Legal here too, unlike the trigger masks above: this one programs no
         * hardware and needs no parked vCPU — it writes a config value that the
         * next boundary reads. */
        sf_gate_set_mask(cmd->id);
        break;

    case SF_CTL_BAD:
    default:
        sf_control_reply(SF_ST_ERROR, SF_ERR_BAD_COMMAND);
        break;
    }
}

/* ---- timer + connection (main loop) ---- */

/*
 * vm_stop can't run inside a QEMUTimer callback: pause_all_vcpus ->
 * qemu_clock_enable(QEMU_CLOCK_VIRTUAL, false) waits on the VIRTUAL timer list's
 * timers_done_ev, which is only set after that list's timerlist_run_timers
 * iteration returns — i.e. after we return, when the guest-clock timer is the one
 * that fired — so a direct vm_stop here self-deadlocks. The deferral below is
 * unconditional rather than per-clock: the host-clock timer runs on another list
 * and would not deadlock, but one path through this callback is worth more than a
 * saved hop, and "which list am I on" is not a thing this code should have to know. So
 * the timer just claims the stop (state + owed 't') and defers the vm_stop to
 * the main loop via qemu_system_vmstop_request; a vm_change_state_handler
 * (sf_gate_vm_state_cb) flushes 't' once the deferred vm_stop completes and the
 * vcpu is actually parked. The boundary disarming the timer before this callback
 * runs is the only other contender; the channel mutex serializes them (plan §4).
 */
static void sf_gate_vm_state_cb(void *opaque, bool running, RunState state)
{
    bool owe;

    if (running || state != RUN_STATE_PAUSED) {
        return;
    }
    qemu_mutex_lock(&sf_gate_mtx);
    owe = (sf_gate_state == SF_CS_STOPPED_TIMEOUT) && sf_gate_pending;
    qemu_mutex_unlock(&sf_gate_mtx);
    if (owe) {
        sf_gate_flush();   /* the deferred timeout vm_stop finished -> send 't' */
    }
}

void sf_gate_timer_fire(void *opaque)
{
    qemu_mutex_lock(&sf_gate_mtx);
    if (sf_gate_state != SF_CS_RUNNING) {
        /* the boundary claimed first (disarmed) — no-op */
        qemu_mutex_unlock(&sf_gate_mtx);
        return;
    }
    sf_gate_state = SF_CS_STOPPED_TIMEOUT;
    sf_gate_owe_locked(SF_ST_TIMEOUT, 0);
    qemu_mutex_unlock(&sf_gate_mtx);

    /* Defer vm_stop to the main loop (see comment above). The owed 't' is sent
     * by sf_gate_vm_state_cb once the stop completes. */
    qemu_system_vmstop_request_prepare();
    qemu_system_vmstop_request(RUN_STATE_PAUSED);
}

void sf_gate_on_connect(void)
{
    qemu_mutex_lock(&sf_gate_mtx);
    sf_gate_connected = true;
    qemu_mutex_unlock(&sf_gate_mtx);
    sf_gate_flush();   /* if parked/stopped with an owed reply, announce it */
}

void sf_gate_on_disconnect(void)
{
    qemu_mutex_lock(&sf_gate_mtx);
    sf_gate_connected = false;
    /* Re-owe the current boundary/stopped reply so a reconnect re-sends it. */
    if (sf_gate_state != SF_CS_RUNNING) {
        sf_gate_pending = true;
    }
    qemu_mutex_unlock(&sf_gate_mtx);
}

/* ---- init (from sf_control_init, once chardev attached) ---- */

void sf_gate_init(void)
{
    qemu_mutex_init(&sf_gate_mtx);
    qemu_cond_init(&sf_gate_cond);
    sf_gate_timer_host = timer_new_ms(QEMU_CLOCK_REALTIME, sf_gate_timer_fire, NULL);
    sf_gate_timer_guest = timer_new_ms(QEMU_CLOCK_VIRTUAL, sf_gate_timer_fire, NULL);
    sf_gate_state = SF_CS_RUNNING;
    /* gate mask + timeout are read live from sf_config() (§2.1) at each
     * boundary/arm — nothing to cache here. */
    sf_gate_have_cmd = false;
    sf_gate_connected = false;
    /* Flush the owed 't' once the deferred timeout vm_stop completes. */
    qemu_add_vm_change_state_handler(sf_gate_vm_state_cb, NULL);
}

/* ---- channel.c read-callback routing (called with a parsed line) ---- */

void sf_gate_route(const SfCtlCmd *cmd)
{
    SfCtlState st;

    if (cmd->kind == SF_CTL_COLD_START) {
        /* RUNNING only — which is where every cold-start driver is right after
         * launch (the guest has not reached a boundary yet). At a park the vcpu
         * owns the boundary and a main-loop restore under it would race the parked
         * command loop; after a timeout stop the vcpu sits in stock QEMU's run
         * loop, where it would never pick up the park work. */
        qemu_mutex_lock(&sf_gate_mtx);
        st = sf_gate_state;
        qemu_mutex_unlock(&sf_gate_mtx);
        if (st == SF_CS_RUNNING) {
            sf_gate_cold_start_cmd(cmd);
        } else {
            sf_control_reply(SF_ST_ERROR, SF_ERR_INVALID_STATE);
        }
        return;
    }

    qemu_mutex_lock(&sf_gate_mtx);
    st = sf_gate_state;
    if (st == SF_CS_PARKED_CHECKPOINT || st == SF_CS_PARKED_SNAPSHOT
        || st == SF_CS_PARKED_EXIT) {
        /* hand the command to the parked vcpu via the condvar */
        sf_gate_cmd = *cmd;
        sf_gate_have_cmd = true;
        qemu_cond_signal(&sf_gate_cond);
        qemu_mutex_unlock(&sf_gate_mtx);
        return;
    }
    qemu_mutex_unlock(&sf_gate_mtx);

    if (st == SF_CS_STOPPED_TIMEOUT) {
        sf_gate_stopped_cmd(cmd);   /* main-loop dispatch */
    } else {
        /* SF_CS_RUNNING: host sent a command mid-flight — protocol violation.
         * ponytail: a hard 'e busy' reply is a deferred refinement; for now the
         * rig never sends during flight, so drop + log. */
        fprintf(stderr, "sf-gate: cmd '%d' during running — dropped\n",
                (int)cmd->kind);
    }
}
