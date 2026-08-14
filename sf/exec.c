/* sf/exec — the exec detour's close axis. Design: sf/exec.h + arch/control-channel.md. */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"        /* bql_lock/bql_unlock */
#include "qemu/notify.h"
#include "system/system.h"         /* qemu_add_exit_notifier */
#include "system/kvm.h"            /* kvm_enabled */
#include "hw/core/cpu.h"           /* current_cpu */
#include "sf/exec.h"
#include "sf/shm.h"
#include "sf/checkpoint.h"         /* sf_checkpoint_restore */
#include "sf/kvm_tsc.h"            /* sf_kvm_get_rip: the same-site invariant */
#include "sf/control/gate.h"       /* sf_restore_fail */

/* Set when the request goes out, cleared by the closing restore. Only the CLOSE
 * axis lives here — the sink is picked by the gate exactly as for any other OFFER. */
static bool g_exec_in_flight;
static uint32_t g_back_to;      /* the node the detour restores back to */
static unsigned g_execs_done;   /* console evidence: how many detours completed */

bool sf_exec_in_flight(void)
{
    return g_exec_in_flight;
}

void sf_exec_request(uint32_t node_id)
{
    uint8_t *ctl = sf_shm_ctl();
    uint32_t req = SF_SHM_CTL_REQ_EXEC, zero32 = 0, cmd_len;
    uint64_t zero64 = 0;

    if (!ctl) {
        error_report("sf-exec: no sf-shm region — the command has nowhere to live");
        exit(1);
    }
    if (g_exec_in_flight) {
        error_report("sf-exec: a detour is already in flight (node=%u)", g_back_to);
        exit(1);
    }
    /* The host stages the command itself; an empty or oversized one means the two
     * halves of "write the command, then send X" did not both happen. Refuse here
     * rather than let the guest assert on it — from the host's seat the difference
     * between "my command was dropped" and "this tree is too old to serve exec" is
     * exactly what this check keeps distinguishable. */
    memcpy(&cmd_len, ctl + SF_SHM_CTL_EXEC_CMDLEN_OFF, sizeof(cmd_len));
    if (cmd_len == 0 || cmd_len > SF_SHM_CTL_EXEC_CMD_MAX) {
        error_report("sf-exec: cmd_len=%u outside (0, %u] — stage the command before `X`",
                     cmd_len, SF_SHM_CTL_EXEC_CMD_MAX);
        exit(1);
    }
    /* Clear the OFFER descriptor first, same reasoning as the dump detour: a guest
     * that never stages an answer must fail loud on len=0, not replay the previous
     * detour's (VA,len) and look like a success. */
    memcpy(ctl + SF_SHM_CTL_OFFER_VA_OFF, &zero64, sizeof(zero64));
    memcpy(ctl + SF_SHM_CTL_OFFER_LEN_OFF, &zero32, sizeof(zero32));
    memcpy(ctl + SF_SHM_CTL_REQ_OFF, &req, sizeof(req));
    g_back_to = node_id;
    g_exec_in_flight = true;
    fprintf(stderr, "sf-exec: request out (%u bytes of command), will restore back to "
            "node=%u\n", cmd_len, node_id);
}

bool sf_exec_park_back(void)
{
    uint64_t offer_rip = 0;
    bool take_bql;

    if (!g_exec_in_flight) {
        error_report("sf-exec: park-back with no detour in flight");
        exit(1);
    }
    g_exec_in_flight = false;
    g_execs_done++;

    /* Back to the node. Same vcpu-thread restore the gate's `r` does (BQL only around
     * the engine call), and the same same-site invariant the dump detour rests on:
     * the OFFER came off the single-site checkpoint outl and the restore lands the
     * vcpu on that same outl, so KVM's complete_fast_pio_out finds the RIP unmoved
     * and completes the pending PIO itself. */
    if (kvm_enabled()) {
        offer_rip = sf_kvm_get_rip(current_cpu);
    }
    take_bql = !bql_locked();
    if (take_bql) {
        bql_lock();
    }
    bool ok = sf_checkpoint_restore(g_back_to);
    if (take_bql) {
        bql_unlock();
    }
    if (!ok) {
        /* sf_restore_fail already told the host (NOTIFY sends 'e') or killed the
         * process; either way this detour has no boundary frame to report. */
        sf_restore_fail(g_back_to, "exec detour: restore back to the exec node");
        return false;
    }
    if (kvm_enabled()) {
        uint64_t node_rip = sf_kvm_get_rip(current_cpu);
        if (offer_rip != node_rip) {
            error_report("sf-exec: the detour's OFFER came from RIP 0x%" PRIx64 " but "
                         "the node resumes at 0x%" PRIx64 " — it must be issued from "
                         "the checkpoint outl (sf_cp), or the guest will replay it",
                         offer_rip, node_rip);
            exit(1);
        }
    }
    fprintf(stderr, "sf-exec: detour #%u done, back at node=%u (parked)\n",
            g_execs_done, g_back_to);
    /* No resume exit here, unlike the dump detour: the caller parks at the restored
     * node. Several exec calls in a row is the normal case (chunked reads), and
     * resuming would make the host pay a wasted workload stretch + an `r` per chunk.
     * The caller emits this park's boundary frame — restore-then-park has to send it
     * by hand (a restore is not a boundary event, so nothing sends one on its own;
     * cold start does the same at sf_gate_cold_park). */
    return true;
}

/* A detour still in flight at exit = the request went out and the guest never
 * answered (a tree whose guest predates the framework service). Loud: the host is
 * otherwise left blaming its own protocol. */
static void sf_exec_exit_check(Notifier *n, void *unused)
{
    if (g_exec_in_flight) {
        error_report("sf-exec: detour still in flight at exit (node=%u) — the guest "
                     "never answered; is this tree's sf-guest too old to serve exec?",
                     g_back_to);
    }
}

static Notifier sf_exec_exit_notifier = { .notify = sf_exec_exit_check };

void sf_exec_init(void)
{
    qemu_add_exit_notifier(&sf_exec_exit_notifier);
}
