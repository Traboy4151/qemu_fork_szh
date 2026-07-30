/*
 * sf/dump — the dump detour. See dump.h for the shape and the design pointers.
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"        /* bql_lock/bql_unlock */
#include "qemu/notify.h"
#include "system/system.h"         /* qemu_add_exit_notifier */
#include "system/kvm.h"            /* kvm_enabled */
#include "hw/core/cpu.h"           /* current_cpu */
#include "sf/dump.h"
#include "sf/shm.h"
#include "sf/checkpoint.h"         /* sf_checkpoint_restore */
#include "sf/kvm_tsc.h"            /* sf_kvm_get_rip: the same-site invariant */
#include "sf/control/channel.h"    /* sf_control_active */
#include "sf/control/gate.h"       /* sf_gate_resume_boundary / sf_restore_fail */
#include "sf/perf/stacks.h"        /* sf_stacks_dump_window: the sampler's side */

/* SF_MAPS_DUMP: where the payload lands, and the arming flag (NULL = disarmed). */
static const char *g_dump_path;

/* The dump-window: set when the task goes out, cleared on DUMP_ACK. It belongs to
 * this control flow; the sampler is only its first reader (it stops walking inside
 * the window — arch/stack-sampler.md「maps 身份」末尾). */
static bool g_window_open;
static uint32_t g_back_to;      /* the node the ACK restores to */
static unsigned g_dumps_done;   /* console evidence: how many detours completed */

bool sf_dump_armed(void)
{
    return g_dump_path != NULL;
}

void sf_dump_request(uint32_t node_id)
{
    uint8_t *ctl = sf_shm_ctl();
    uint32_t req = SF_SHM_CTL_REQ_MAPS, zero = 0;

    if (!ctl) {
        /* Armed but there is no region: the payload has nowhere to go and the guest
         * would never be able to answer. A config contradiction, not a degraded run. */
        error_report("sf-dump: SF_MAPS_DUMP is set but there is no sf-shm region");
        exit(1);
    }
    if (g_window_open) {
        error_report("sf-dump: a dump is already in flight (node=%u) — refusing to "
                     "overwrite the task", g_back_to);
        exit(1);
    }
    /* Clear the length FIRST: if a later guest fails to write its payload, the host
     * must not read the previous dump's bytes and believe they are this one's. */
    memcpy(ctl + SF_SHM_CTL_PAYLEN_OFF, &zero, sizeof(zero));
    memcpy(ctl + SF_SHM_CTL_REQ_OFF, &req, sizeof(req));
    g_back_to = node_id;
    g_window_open = true;
    sf_stacks_dump_window(true);
    /* The maps being re-read describe the same processes the sampler's cr3 ->
     * identity cache does, so the two go stale together (plan 07-29-02 T5). */
    sf_stacks_ident_flush();
    fprintf(stderr, "sf-dump: task out (maps), will restore back to node=%u\n",
            node_id);
}

void sf_dump_offer_hint(uint32_t node_id)
{
    if (!sf_dump_armed()) {
        return;   /* the hint is a hint: no perf, no dump, and the guest cannot tell */
    }
    sf_dump_request(node_id);
}

void sf_dump_ack(void)
{
    uint8_t *ctl = sf_shm_ctl();
    GError *gerr = NULL;
    uint32_t len;
    bool take_bql;
    uint64_t ack_rip = 0;

    /* current_cpu is non-NULL only on a vcpu thread inside its exit handler — the
     * boundary property the restore below depends on (same as sf_cp_write). */
    if (!current_cpu) {
        error_report("sf-dump: DUMP_ACK on NON-VCPU-THREAD");
        exit(1);
    }
    if (!g_window_open) {
        /* Nobody asked. The guest only ACKs after consuming a control word we wrote,
         * and the closing restore rolls its vcpu back past the ACK site, so a second
         * one is impossible — this is a protocol bug, not a benign extra event. */
        error_report("sf-dump: DUMP_ACK with no dump-window open");
        exit(1);
    }
    memcpy(&len, ctl + SF_SHM_CTL_PAYLEN_OFF, sizeof(len));
    /* Trust boundary: the guest wrote this field. A bogus length must not turn into
     * a read past the region. */
    if (len == 0 || len > SF_SHM_CTL_DATA_MAX) {
        error_report("sf-dump: DUMP_ACK with payload length %u (max %u)", len,
                     (unsigned)SF_SHM_CTL_DATA_MAX);
        exit(1);
    }
    if (!g_file_set_contents(g_dump_path, (const char *)(ctl + SF_SHM_CTL_DATA_OFF),
                             len, &gerr)) {
        /* The artifact IS the point of the detour; losing it silently would leave a
         * run that looks fine and symbolizes to [unmapped] forever. */
        error_report("sf-dump: write %s: %s", g_dump_path, gerr->message);
        g_error_free(gerr);
        exit(1);
    }
    g_window_open = false;
    sf_stacks_dump_window(false);
    g_dumps_done++;
    fprintf(stderr, "sf-dump: maps dump %u bytes -> %s (dump #%u), restoring to "
            "node=%u\n", len, g_dump_path, g_dumps_done, g_back_to);

    /* Back to the node. Same vcpu-thread restore the gate's `r` does (BQL only
     * around the engine call). Nothing skips the RIP by hand here: the ACK came off
     * the single-site checkpoint outl and the restore lands the vcpu on that same
     * outl, so KVM's complete_fast_pio_out finds the RIP unmoved and completes the
     * pending PIO itself — exactly like a RESTORE issued from that site. (Cold start
     * is the case that does need the manual skip: no PIO is in flight there.) */
    if (kvm_enabled()) {
        ack_rip = sf_kvm_get_rip(current_cpu);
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
        sf_restore_fail(g_back_to, "dump detour: restore back to the dump node");
        return;
    }
    /* THE invariant the missing skip rests on: the ACK site and the restored site
     * are the same instruction. If a future caller ever ACKs from another outl (a
     * second sf_cp copy in another process, a kernel-side one), KVM would silently
     * decline to complete the PIO and the guest would re-execute the checkpoint
     * outl — a second SNAPSHOT, or an "unknown cmd" if the node id is not one.
     * Loud here beats debugging a tree that grew a node. */
    if (kvm_enabled()) {
        uint64_t node_rip = sf_kvm_get_rip(current_cpu);
        if (ack_rip != node_rip) {
            error_report("sf-dump: DUMP_ACK came from RIP 0x%" PRIx64 " but the dump "
                         "node resumes at 0x%" PRIx64 " — the ACK must be issued from "
                         "the checkpoint outl (sf_cp), or the guest will replay it",
                         ack_rip, node_rip);
            exit(1);
        }
    }
    if (sf_control_active()) {
        sf_gate_resume_boundary();   /* the boundary's resume exit: state + fresh deadline */
    }
}

/* A window still open at exit means the task went out and the guest never answered
 * (a guest that does not consume the control word). Loud, because the symptom
 * otherwise is a .sfstk full of empty markers and no artifact — i.e. a profile that
 * silently measured nothing. */
static void sf_dump_exit_check(Notifier *n, void *unused)
{
    if (g_window_open) {
        error_report("sf-dump: dump-window still open at exit (node=%u) — the guest "
                     "never sent DUMP_ACK; every sample since is an empty marker",
                     g_back_to);
    }
}

static Notifier sf_dump_exit_notifier = { .notify = sf_dump_exit_check };

void sf_dump_init(void)
{
    const char *p = getenv("SF_MAPS_DUMP");

    if (!p || !*p) {
        return;   /* disarmed */
    }
    g_dump_path = p;
    qemu_add_exit_notifier(&sf_dump_exit_notifier);
    fprintf(stderr, "sf-dump: armed -> %s\n", g_dump_path);
}
