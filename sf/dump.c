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
#include "sf/perf/stacks.h"        /* sf_stacks_dump_window / sf_stacks_out */
#include "sf/control/config.h"     /* sf_config: the tree dirs the artifact keys into */
#include "sf/snap/persist.h"       /* sf_snap_tag_of: the auto-dump tag match */

/* Enabled by one command, in one of two shapes (see dump.h).
 *
 * TREE-KEYED (`sf_dump maps [tag=<value>]`): every artifact is keyed to the snapshot
 * it was taken at — <tree>/derived/<node>/maps, computed per dump from the node the
 * detour restores back to. g_tree is that tree's base dir; g_auto_tag, when set, is
 * the byte string a freshly minted node must carry for the dump to fire on its own.
 *
 * FINGERPRINT (`sf_dump maps <fp>`, plan 07-29-02 T5「定案的形状」): one artifact per
 * run, beside the perf sampler's output, reused across boots while the stored
 * fingerprint matches. */
static char *g_tree;            /* tree-keyed: the tree the derived artifacts hang off */
static char *g_auto_tag;        /* tree-keyed: auto-dump on this tag (NULL = none) */
static char *g_maps_path;       /* fingerprint: "<session prefix>.maps" */
static char *g_fp_path;         /* fingerprint: "<session prefix>.maps.fp" */
static char *g_fp_value;        /* the cache fingerprint, opaque to this file */
static bool g_cache_hit;        /* an existing artifact's fingerprint already matches */
static bool g_enabled;          /* one of the two shapes armed */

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
    uint8_t *ctl = sf_shm_ctl();
    uint32_t req = SF_SHM_CTL_REQ_MAPS, zero32 = 0;
    uint64_t zero64 = 0;

    if (!ctl) {
        /* Enabled but there is no region: the task word has nowhere to go and the
         * guest could never stage its answer's (VA,len) descriptor either. A config
         * contradiction, not a degraded run. */
        error_report("sf-dump: the maps detour is enabled but there is no sf-shm region");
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
    memcpy(ctl + SF_SHM_CTL_OFFER_VA_OFF, &zero64, sizeof(zero64));
    memcpy(ctl + SF_SHM_CTL_OFFER_LEN_OFF, &zero32, sizeof(zero32));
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
    if (!sf_dump_enabled() || g_tree) {
        /* Not dumping at all: the hint is a hint — the guest cannot tell either way.
         * Tree-keyed: WHICH snapshot gets a maps is the caller's call, spelled as a
         * tag (`tag=`), so a guest-side hint has no say there. */
        return;
    }
    if (g_cache_hit) {
        return;   /* maps already valid for this fingerprint — nothing to refresh;
                   * `D` remains available for an explicit re-dump. */
    }
    sf_dump_request(node_id);
}

void sf_dump_tag_hint(uint32_t node_id)
{
    const char *tag;

    if (!g_auto_tag) {
        return;   /* no auto-dump asked for (fingerprint shape, or no `tag=`) */
    }
    /* Byte equality against the value the caller gave, and nothing else: the engine
     * reads no meaning out of a tag and reserves no range (plan 2026-08-24-02 §1). */
    tag = sf_snap_tag_of(node_id);
    if (!tag || strcmp(tag, g_auto_tag)) {
        return;
    }
    fprintf(stderr, "sf-dump: node=%u carries tag '%s' — auto-dump\n", node_id, tag);
    sf_dump_request(node_id);
}

/* Where THIS dump's artifact lands. Tree-keyed: on the snapshot the detour restores
 * back to, so the path is only knowable now (<tree>/derived/<node>/maps). The
 * directory is created here — a derived subtree is the snapshot's own, it never
 * touches nodes.log or a diff store. */
static char *sf_dump_artifact_path(void)
{
    g_autofree char *node = NULL;
    g_autofree char *dir = NULL;

    if (!g_tree) {
        return g_strdup(g_maps_path);
    }
    node = g_strdup_printf("%u", g_back_to);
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
    if (g_fp_path && !g_file_set_contents(g_fp_path, g_fp_value, -1, &gerr)) {
        error_report("sf-dump: write %s: %s", g_fp_path, gerr->message);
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

/* Tree-keyed enable (`sf_dump maps [tag=<value>]`): the artifact keys onto the node
 * the dump is taken at, so the only thing to settle now is WHICH tree — this run's
 * base dir, i.e. the one holding manifest.json / root.ram (snap.common_dir, falling
 * back to snap.private_dir for a tree with no separate common base). @tag NULL = no
 * auto-dump, the host asks with `D`. */
static bool sf_dump_enable_tree(const char *tag)
{
    const SfConfig *c = sf_config();
    const char *tree = c->common_dir[0] ? c->common_dir : c->private_dir;

    if (g_enabled) {
        error_report("sf-dump: the maps detour is already enabled");
        return false;
    }
    if (!tree[0]) {
        error_report("sf-dump: a tree-keyed maps dump needs a snapshot tree — the "
                     "artifact lands at <tree>/derived/<node>/maps, and neither "
                     "snap.common_dir nor snap.private_dir is set");
        return false;
    }
    if (tag && !tag[0]) {
        error_report("sf-dump: `tag=` with no value — a tag is an opaque byte string "
                     "compared for equality, and the empty one matches no snapshot");
        return false;
    }
    g_tree = g_strdup(tree);
    g_auto_tag = g_strdup(tag);
    g_enabled = true;
    fprintf(stderr, "sf-dump: enabled -> %s/derived/<node>/maps (auto-dump on tag %s)\n",
            g_tree, g_auto_tag ? g_auto_tag : "(none, host drives with `D`)");
    qemu_add_exit_notifier(&sf_dump_exit_notifier);
    return true;
}

/* Fingerprint enable: @fp is the cache fingerprint, opaque here (the caller
 * computes it from rootfs cpio hash + topology + binary set). */
static bool sf_dump_enable_fp(const char *fp)
{
    const char *out = sf_stacks_out();
    g_autofree char *have_fp = NULL;
    GError *gerr = NULL;
    bool maps_exists, fp_exists;

    if (g_enabled) {
        error_report("sf-dump: the maps detour is already enabled");
        return false;
    }
    /* The artifact no longer takes its own path (plan 07-29-02 T5): it lands beside
     * the perf sampler's output, so there has to be a session to land it beside. */
    if (!out[0]) {
        error_report("sf-dump: the maps detour needs an armed perf session — the "
                     "artifact lands at \"<out>.maps\" (sf/perf/stacks.h), which has "
                     "nowhere to go without one (`sf_perf arm out=<prefix>`)");
        return false;
    }
    /* Maps are byte-for-byte stable across boots ⇒ cached and reused; a fingerprint
     * is what makes reuse safe instead of a guess. */
    if (!fp[0]) {
        error_report("sf-dump: the maps detour needs a fingerprint — a dump "
                     "cache can neither be trusted nor safely refreshed without one "
                     "(plan 07-29-02 T5「定案的形状」)");
        return false;
    }
    g_maps_path = g_strdup_printf("%s.maps", out);
    g_fp_path = g_strdup_printf("%s.maps.fp", out);
    g_fp_value = g_strdup(fp);

    maps_exists = g_file_test(g_maps_path, G_FILE_TEST_EXISTS);
    fp_exists = g_file_test(g_fp_path, G_FILE_TEST_EXISTS);
    if (maps_exists != fp_exists) {
        /* Only a torn write (killed mid-detour) or manual tampering gets here — the
         * pair is always written together. Guessing which half to trust is exactly
         * the silent-reuse-or-resample choice T5 rules out. */
        error_report("sf-dump: inconsistent maps cache — %s exists but %s does not "
                     "(a previous run died mid-write?); remove both and let this run "
                     "take a fresh dump, don't guess",
                     maps_exists ? g_maps_path : g_fp_path,
                     maps_exists ? g_fp_path : g_maps_path);
        return false;
    }
    if (maps_exists) {
        if (!g_file_get_contents(g_fp_path, &have_fp, NULL, &gerr)) {
            error_report("sf-dump: read %s: %s", g_fp_path, gerr->message);
            g_error_free(gerr);
            return false;
        }
        g_strstrip(have_fp);
        if (strcmp(have_fp, fp)) {
            error_report("sf-dump: maps cache at %s does not match the fingerprint asked "
                         "for (stored \"%s\" vs current \"%s\") — the rootfs/topology/binaries "
                         "changed since it was taken; remove it and let this run "
                         "re-dump, don't silently reuse or resample",
                         g_maps_path, have_fp, fp);
            return false;
        }
        g_cache_hit = true;
        fprintf(stderr, "sf-dump: maps cache hit -> %s (fingerprint matches, dump "
                "detour will not run)\n", g_maps_path);
    } else {
        fprintf(stderr, "sf-dump: enabled -> %s (no cache, will dump once)\n",
                g_maps_path);
    }
    g_enabled = true;
    qemu_add_exit_notifier(&sf_dump_exit_notifier);
    return true;
}

/* `sf_dump maps [tag=<value>]` / `sf_dump maps <fp>` — THE way to enable the detour
 * (an init script line, i.e. before the guest's first instruction, or a human at the
 * monitor). See dump.h for which shape does what. */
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
        error_report("sf_dump: maps [tag=<value>] | maps <fingerprint>");
        return false;
    }
    if (w->len == 1) {
        return sf_dump_enable_tree(NULL);
    }
    arg = g_ptr_array_index(w, 1);
    if (g_str_has_prefix(arg, "tag=")) {
        return sf_dump_enable_tree(arg + 4);
    }
    return sf_dump_enable_fp(arg);
}
