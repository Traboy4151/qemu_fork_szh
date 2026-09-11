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
#include "sf/offer.h"              /* sf_offer_read_desc / sf_offer_read_guest */
#include "sf/kvm_tsc.h"            /* sf_kvm_get_rip: the same-site invariant */
#include "sf/control/channel.h"    /* sf_control_active */
#include "sf/control/gate.h"       /* sf_gate_resume_boundary / sf_restore_fail */
#include "sf/perf/stacks.h"        /* sf_stacks_dump_window / sf_stacks_ident_flush */
#include "sf/control/config.h"     /* sf_config: the tree dirs the artifact keys into */
#include "sf/checkpoint.h"         /* sf_cp_guest_site: the boundary's semantic id */

/* Enabled by one command (`sf_dump maps [site=<id>]`, see dump.h): every artifact is
 * keyed to the snapshot it was taken at — <tree>/derived/<node>/maps, computed per dump
 * from the node the detour restores back to. g_tree is this process's own write domain
 * (snap.dir, see sf_dump_enable_tree below). `site=` additionally arms ONE auto-dump at
 * a landing site: the first snapshot minted at the boundary carrying that semantic id
 * dumps where it stands, and the arming is spent. Without it the host drives every dump
 * with `D`. */
static char *g_tree;            /* this process's write domain: derived artifacts hang off it */
static uint32_t g_auto_site;    /* auto-dump at this landing site (valid while g_auto_armed) */
static bool g_auto_armed;       /* the site arming is still standing (spent on first hit) */
static bool g_enabled;          /* the detour is armed */

/* The dump-window: set when the task goes out, cleared when the guest's answering
 * OFFER is consumed. It belongs to
 * this control flow; the sampler is only its first reader (it stops walking inside
 * the window — research/archive/sf-arch/stack-sampler.md「maps 身份」末尾). */
static bool g_window_open;
static uint32_t g_back_to;      /* the node the detour restores back to */
static unsigned g_dumps_done;   /* console evidence: how many detours completed */

bool sf_dump_enabled(void)
{
    return g_enabled;
}

bool sf_dump_window_open(void)
{
    return g_window_open;
}

void sf_dump_request(uint32_t node_id)
{
    uint8_t *temp = sf_shm_temp();
    uint32_t req = SF_SHM_REQ_MAPS, zero32 = 0;
    uint64_t zero64 = 0;

    if (!temp) {
        /* Enabled but there is no window: the task word has nowhere to go and the
         * guest could never stage its answer's (VA,len) descriptor either. A config
         * contradiction, not a degraded run. */
        error_report("sf-dump: the maps detour is enabled but there is no sf-shm window");
        exit(1);
    }
    if (g_window_open) {
        error_report("sf-dump: a dump is already in flight (node=%u) — refusing to "
                     "overwrite the task", g_back_to);
        exit(1);
    }
    /* Clear the OFFER descriptor FIRST: if the guest never stages its answer, the
     * consume must not read a previous offer's (VA,len) and believe it is this
     * one's — a zeroed len fails loud in sf_offer_read_desc instead. */
    memcpy(temp + SF_SHM_OFFER_VA_OFF, &zero64, sizeof(zero64));
    memcpy(temp + SF_SHM_OFFER_LEN_OFF, &zero32, sizeof(zero32));
    memcpy(temp + SF_SHM_REQ_OFF, &req, sizeof(req));
    g_back_to = node_id;
    g_window_open = true;
    sf_stacks_dump_window(true);
    /* The maps being re-read describe the same processes the sampler's cr3 ->
     * identity cache does, so the two go stale together (plan 07-29-02 T5). */
    sf_stacks_ident_flush();
    fprintf(stderr, "sf-dump: task out (maps), will restore back to node=%u\n",
            node_id);
}

void sf_dump_site_hint(uint32_t node_id)
{
    uint32_t site;

    if (!g_auto_armed) {
        return;   /* no `site=` asked for, or its one dump already went out */
    }
    /* The landing site of the boundary this snapshot was taken at: the vcpu sits on
     * that outl and %ecx still carries the id (sf/checkpoint.h). Equality against the
     * number the caller gave, and nothing else — a semantic id is an experiment-layer
     * name the engine only carries. */
    site = sf_cp_guest_site();
    if (site != g_auto_site) {
        return;
    }
    g_auto_armed = false;   /* one dump per arming: the FIRST snapshot at that site */
    fprintf(stderr, "sf-dump: node=%u was minted at site %u — auto-dump (arming spent)\n",
            node_id, site);
    sf_dump_request(node_id);
}

/* Where THIS dump's artifact lands: on the snapshot the detour restores back to, so
 * the path is only knowable now (<tree>/derived/<node>/maps). The directory is created
 * here — a derived subtree is the snapshot's own, it never touches nodes.log or a diff
 * store. */
static char *sf_dump_artifact_path(void)
{
    g_autofree char *node = g_strdup_printf("%u", g_back_to);
    g_autofree char *dir = NULL;

    dir = g_build_filename(g_tree, "derived", node, NULL);
    if (g_mkdir_with_parents(dir, 0755) < 0) {
        error_report("sf-dump: mkdir %s: %s", dir, g_strerror(errno));
        exit(1);
    }
    return g_build_filename(dir, "maps", NULL);
}

/* Parse the guest's per-process wire format ("# sf-maps 1\nP <pid> <comm>\n<kept maps
 * lines>...", guest-src maps.rs) and merge it into a deduplicated, pid-free routing
 * table ("# sf-maps 2\nP <comm>\n<lines>...", plan 07-29-02 T5「定案的形状」— "合成大
 * 表是说多次 dump,合成,去掉重复的,顺便还可以合并重复的比如两个进程的 map 一样").
 *
 * pid is dropped (it flaps every boot — the routing table's key is comm, see
 * tools/sf/doc/design/sampling.md「身份在线解」) and two blocks with the same (comm, exact map
 * lines) collapse to one (norandmaps + a single frozen base makes same-comm layouts
 * identical today, e.g. the two tidb-server instances). Dedup keys on content, not
 * just comm: a same-comm divergence — which the routing table's design assumes does
 * not happen — shows up as two blocks under the same name instead of silently
 * picking one.
 *
 * Host side, not guest side (shortest path): the guest wire format already works
 * end to end (plan 07-29-01 T3), landing the final artifact is already this file's
 * job, and the guest's dump_if_requested() runs inside a window that may never
 * return control (the answering OFFER) — not the place to grow more logic than it already has.
 *
 * Returns a newly g_malloc'd NUL-terminated string (caller g_free's it via
 * g_autofree), or NULL if @raw does not parse as the expected format.
 */
static char *sf_maps_merge(const char *raw, size_t len)
{
    g_autofree char *buf = g_strndup(raw, len);
    g_auto(GStrv) lines = g_strsplit(buf, "\n", 0);
    GString *out = NULL;
    g_autoptr(GPtrArray) seen = g_ptr_array_new_with_free_func(g_free);
    size_t i;

    if (!lines[0] || strcmp(lines[0], "# sf-maps 1")) {
        return NULL;
    }
    out = g_string_new("# sf-maps 2\n");
    i = 1;
    while (lines[i] && lines[i][0]) {
        char *sp1;
        const char *comm;
        GString *block;
        size_t body_start, j;
        bool dup = false;

        if (strncmp(lines[i], "P ", 2)) {
            /* a block body line with no "P <pid> <comm>" header before it */
            g_string_free(out, TRUE);
            return NULL;
        }
        sp1 = strchr(lines[i] + 2, ' ');
        comm = sp1 ? sp1 + 1 : "";
        block = g_string_new(comm);
        body_start = i + 1;
        j = body_start;
        while (lines[j] && lines[j][0] && strncmp(lines[j], "P ", 2)) {
            g_string_append_c(block, '\n');
            g_string_append(block, lines[j]);
            j++;
        }
        for (guint k = 0; k < seen->len; k++) {
            if (!strcmp((const char *)seen->pdata[k], block->str)) {
                dup = true;
                break;
            }
        }
        if (!dup) {
            g_string_append_printf(out, "P %s\n", comm);
            for (size_t k = body_start; k < j; k++) {
                g_string_append(out, lines[k]);
                g_string_append_c(out, '\n');
            }
            g_ptr_array_add(seen, g_strdup(block->str));
        }
        g_string_free(block, TRUE);
        i = j;
    }
    return g_string_free(out, FALSE);
}

void sf_dump_consume_offer(void)
{
    GError *gerr = NULL;
    g_autofree char *merged = NULL;
    g_autofree char *path = NULL;
    g_autofree uint8_t *raw = NULL;
    uint64_t va;
    uint32_t len;
    bool take_bql;
    uint64_t offer_rip = 0;

    /* current_cpu is non-NULL only on a vcpu thread inside its exit handler — the
     * boundary property the restore below depends on (same as sf_cp_write).
     * (The caller already guaranteed g_window_open — that is what routed the OFFER
     * here instead of to the gate, checkpoint.c.) */
    if (!current_cpu) {
        error_report("sf-dump: dump-detour OFFER on NON-VCPU-THREAD");
        exit(1);
    }
    /* (VA,len) staged by the guest; validation (missing region / len out of
     * (0, cap]) is fail-loud inside — a guest that never staged reads back the
     * zeroed descriptor from sf_dump_request and dies there, not here. */
    sf_offer_read_desc(&va, &len, false);
    raw = g_malloc(len);
    if (sf_offer_read_guest(raw, va, len) < 0) {
        exit(1);   /* the helper already reported which page failed */
    }
    merged = sf_maps_merge((const char *)raw, len);
    if (!merged) {
        /* Not a trust-boundary length problem (checked above) but a shape problem:
         * the guest wrote something that isn't "# sf-maps 1" + P-blocks. Loud, same
         * reasoning as the length check — a bad artifact that looks fine is worse
         * than none. */
        error_report("sf-dump: guest maps payload (%u bytes) does not parse as "
                     "\"# sf-maps 1\" + P <pid> <comm> blocks (guest-src maps.rs)", len);
        exit(1);
    }
    path = sf_dump_artifact_path();
    if (!g_file_set_contents(path, merged, -1, &gerr)) {
        /* The artifact IS the point of the detour; losing it silently would leave a
         * run that looks fine and symbolizes to [unmapped] forever. */
        error_report("sf-dump: write %s: %s", path, gerr->message);
        g_error_free(gerr);
        exit(1);
    }
    g_window_open = false;
    sf_stacks_dump_window(false);
    g_dumps_done++;
    fprintf(stderr, "sf-dump: maps dump %zu bytes -> %s (dump #%u), restoring to "
            "node=%u\n", strlen(merged), path, g_dumps_done, g_back_to);

    /* Back to the node. Same vcpu-thread restore the gate's `r` does (BQL only
     * around the engine call). Nothing skips the RIP by hand here: the OFFER came
     * off the single-site checkpoint outl and the restore lands the vcpu on that same
     * outl, so KVM's complete_fast_pio_out finds the RIP unmoved and completes the
     * pending PIO itself — exactly like a RESTORE issued from that site. (Cold start
     * is the case that does need the manual skip: no PIO is in flight there.) */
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
        sf_restore_fail(g_back_to, "dump detour: restore back to the dump node");
        return;
    }
    /* THE invariant the missing skip rests on: the offer site and the restored site
     * are the same instruction. If a future caller ever offers from another outl (a
     * second sf_cp copy in another process, a kernel-side one), KVM would silently
     * decline to complete the PIO and the guest would re-execute the checkpoint
     * outl — a second SNAPSHOT, or an "unknown cmd" if the node id is not one.
     * Loud here beats debugging a tree that grew a node. */
    if (kvm_enabled()) {
        uint64_t node_rip = sf_kvm_get_rip(current_cpu);
        if (offer_rip != node_rip) {
            error_report("sf-dump: the detour's OFFER came from RIP 0x%" PRIx64 " but "
                         "the dump node resumes at 0x%" PRIx64 " — it must be issued "
                         "from the checkpoint outl (sf_cp), or the guest will replay it",
                         offer_rip, node_rip);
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
                     "never answered with its OFFER; every sample since is an empty marker",
                     g_back_to);
    }
}

static Notifier sf_dump_exit_notifier = { .notify = sf_dump_exit_check };

/* Tree-keyed enable (`sf_dump maps [site=<id>]`): the artifact keys onto the node the
 * dump is taken at, so the only thing to settle now is WHICH tree — this process's OWN
 * write domain, snap.dir. A run carrying only snap.ro_dirs stands on those
 * layers read-only and writes nothing into them, so its dump is refused instead of
 * landing in somebody else's tree; single-dir (snap_dir naming the same directory
 * as the one read-only layer — the process that built the tree) writes there as usual.
 * @site < 0 = no auto-dump, the host asks with `D`. */
static bool sf_dump_enable_tree(int64_t site)
{
    const SfConfig *c = sf_config();
    const char *tree = c->snap_dir;

    if (g_enabled) {
        error_report("sf-dump: the maps detour is already enabled");
        return false;
    }
    if (!tree[0]) {
        error_report(c->ro_dirs[0]
                     ? "sf-dump: this run only has snap.ro_dirs — it stands on those layers "
                       "read-only and writes nothing into them, so a maps dump has nowhere "
                       "of its own to land <tree>/derived/<node>/maps. Give this process "
                       "its own snap.dir"
                     : "sf-dump: a tree-keyed maps dump needs a snapshot tree — the "
                       "artifact lands at <tree>/derived/<node>/maps, and "
                       "snap.dir is not set");
        return false;
    }
    g_tree = g_strdup(tree);
    g_auto_armed = site >= 0;
    g_auto_site = g_auto_armed ? (uint32_t)site : 0;
    g_enabled = true;
    if (g_auto_armed) {
        fprintf(stderr, "sf-dump: enabled -> %s/derived/<node>/maps (auto-dump at the "
                "first snapshot minted at site %u)\n", g_tree, g_auto_site);
    } else {
        fprintf(stderr, "sf-dump: enabled -> %s/derived/<node>/maps (the host drives "
                "every dump with `D`)\n", g_tree);
    }
    qemu_add_exit_notifier(&sf_dump_exit_notifier);
    return true;
}

/* `sf_dump maps [site=<id>]` — THE way to enable the detour (an init script line,
 * i.e. before the guest's first instruction, or a human at the monitor). See dump.h. */
bool sf_dump_cmd(const char *args)
{
    g_autofree char *line = g_strdup(args ?: "");
    g_auto(GStrv) tok = g_strsplit_set(line, " \t", 0);
    g_autoptr(GPtrArray) w = g_ptr_array_new();
    const char *arg;

    for (char **p = tok; *p; p++) {
        if (**p) {
            g_ptr_array_add(w, *p);
        }
    }
    if (w->len < 1 || w->len > 2 || strcmp(g_ptr_array_index(w, 0), "maps")) {
        error_report("sf_dump: maps [site=<id>]");
        return false;
    }
    if (w->len == 1) {
        return sf_dump_enable_tree(-1);
    }
    /* The only second word is `site=<id>`. A tag names ONE node and is registered
     * after the mint, so it can never arm anything at mint time; anything else — an
     * opaque cache fingerprint, say — would key the artifact onto the wrong thing,
     * which looks fine and routes user frames to the wrong binary. Both are refused
     * loudly rather than guessed at. */
    arg = g_ptr_array_index(w, 1);
    if (g_str_has_prefix(arg, "tag=")) {
        error_report("sf_dump: auto-dump keys onto the LANDING SITE, not a tag — a tag "
                     "is registered after the node is minted, so it names nothing yet "
                     "at that moment. Use `sf_dump maps site=<id>`");
        return false;
    }
    if (!g_str_has_prefix(arg, "site=")) {
        error_report("sf_dump: \"%s\" is not `site=<id>` — a maps dump keys onto the "
                     "snapshot it is taken at (<tree>/derived/<node>/maps), and the only "
                     "argument is the landing site that arms an auto-dump", arg);
        return false;
    }
    {
        const char *idstr = arg + 5;
        char *end;
        uint64_t site = g_ascii_strtoull(idstr, &end, 0);

        if (!*idstr || *end || site >= SF_CP_SITE_MAX) {
            error_report("sf_dump: site=%s is not a semantic id in 0..%u — that is the "
                         "id space the guest's boundaries carry (sf/sf-cp.h)",
                         idstr, SF_CP_SITE_MAX - 1);
            return false;
        }
        return sf_dump_enable_tree((int64_t)site);
    }
}
