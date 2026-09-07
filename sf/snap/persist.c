/*
 * sf/snap/persist — snapshot-tree persistence. See persist.h.
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/crc32c.h"
#include "qobject/qdict.h"
#include "qobject/qlist.h"
#include "qobject/qnum.h"
#include "qobject/qstring.h"
#include "qemu/error-report.h"
#include "sf/snap/node.h"
#include "sf/snap/backing.h"   /* SF_SLOT_NONE: a loaded store takes a slot range */
#include "sf/snap/tripwire.h"
#include "sf/snap/persist.h"
#include "sf/snap/cold.h"        /* sf_cold_loaded_tree: which tree `sf_manifest update` writes */
#include "sf/control/config.h"   /* vm.tsc_khz / vm.tsc_scale / vm.tsc_freq_allow_mismatch */
#include "hw/core/boards.h"      /* current_machine: the machine shape is QEMU's own */
#include "migration/vmstate.h"   /* sf_savevm_for_each_vmsd: the live section list */
#include "qobject/qjson.h"

#define SF_MANIFEST_VERSION 1

/* ---- write side ---- */

static int sf_write_file(const char *path, const void *buf, size_t len,
                         Error **errp)
{
    GError *gerr = NULL;
    if (!g_file_set_contents(path, buf, len, &gerr)) {
        error_setg(errp, "sf_persist: write %s: %s", path, gerr->message);
        g_error_free(gerr);
        return -1;
    }
    return 0;
}

static int sf_write_all(int fd, const void *buf, size_t len);  /* defined below */
static int sf_persist_ensure_dirs(const char *dir, Error **errp);  /* defined below */

/* Bytes copied by promote's anon-diff → file materialization (memcpy②). A snapshot
 * built straight into its file store (op `S`) seals in place and adds nothing here;
 * a plain `s` then `P`/`p` copies the whole diff. The S7.4 gate reads this to prove
 * `S` skips the second copy. */
uint64_t sf_promote_copy_bytes;

/* Write a device stream (方案 B) to <dir>/<name> and fsync it. The fsync is the
 * commit-point ordering guarantee for promote: the .dev must be durable BEFORE
 * its nodes.log line is appended (snapshot-tree.md «promote:私有子树的渐进落盘»), otherwise a crash after
 * the (fsync'd) log append but before the .dev pages hit disk would leave the log
 * referencing a lost/short .dev → hard load failure. No-op when the node has no
 * stream (a diff whose capture was dropped, or capture failed): no file is written, the record's dev_len stays
 * 0, and load treats it as absent. Integrity is the record's dev_crc
 * (sf_dev_crc), recomputed by sf_node_record_line — no out param here. */
static int sf_persist_dev(const char *dir, const char *name,
                          const SfDevCapture *dev, Error **errp)
{
    char *path;
    int fd, ret = -1;

    if (!dev->stream) {
        return 0;
    }
    path = g_build_filename(dir, name, NULL);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_persist: open %s", path);
        goto out;
    }
    if (sf_write_all(fd, dev->stream, dev->stream_len) < 0) {
        error_setg_errno(errp, errno, "sf_persist: write %s", path);
        goto out;
    }
    if (fsync(fd) < 0) {
        error_setg_errno(errp, errno, "sf_persist: fsync %s", path);
        goto out;
    }
    ret = 0;
out:
    if (fd >= 0) {
        close(fd);
    }
    g_free(path);
    return ret;
}

static uint32_t sf_dev_crc(const SfDevCapture *dev)
{
    return dev->stream ? crc32c(0, dev->stream, dev->stream_len) : 0;
}

/* ---- manifest field builders (single source of truth for the on-disk schema;
 * both sf_snap_persist (full tree) and sf_snap_promote (connected prefix) use
 * these so the node/block layout only ever lives in one place). ---- */

static void sf_manifest_put_blocks(QDict *man)
{
    QList *blocks = qlist_new();

    for (size_t i = 0; i < sf_n_blocks; i++) {
        QDict *b = qdict_new();
        qdict_put_str(b, "idstr", sf_blocks[i].idstr);
        qdict_put_int(b, "len", (int64_t)sf_blocks[i].len);
        qlist_append_obj(blocks, QOBJECT(b));
    }
    qdict_put(man, "blocks", blocks);
}

/* ---- tree self-description: what a cold-start of this tree needs to be given,
 * recorded by the only party that knows it. Three groups, all under the manifest
 * header (design: plan 2026-08-24-02 §2/§4).
 *
 * "machine" — the machine shape a cold-start must match. The set is exactly what
 * loading this tree depends on:
 *   type / cpu / sections  the device tree the .dev streams replay against. A
 *                          section the stream carries but the live machine lacks
 *                          is caught by sf_preparse_stream ("no VMSD for section");
 *                          the OPPOSITE direction — a live device the stream never
 *                          mentions — loads nothing into it and leaves the worker
 *                          running on stale device state, which is why the list is
 *                          recorded and compared here instead.
 *   tsc_khz / tsc_scale    the rate the launcher multiplies into -cpu
 *                          tsc-frequency. The x86 CPU vmstate carries tsc_khz and
 *                          refuses a load that disagrees with the cmdline rate,
 *                          which is what vm.tsc_freq_allow_mismatch declares away —
 *                          so that same key governs this pair's check too (the
 *                          vm.tsc_scale matrix cold-starts one tree at several
 *                          scales on purpose).
 * RAM block layout and host page size are the other half of the shape and are
 * checked by their own fields (blocks / page_size / root_ram_len).
 *
 * "image" — which kernel and rootfs this tree was built from, as path + size +
 * mtime. Identity only: a content hash is a Tracer-side derivative computed from
 * the path when it wants one, not something the engine carries.
 *
 * "tags" — an opaque (tag → node id) table. The engine records what was claimed
 * and hands it back; it interprets no value.
 */

/* Live save-state sections, in registration order, as "<idstr>/<instance>". This is
 * the order the .dev stream is written and read in, so the list is compared in order. */
static void sf_manifest_collect_section(const char *idstr, uint32_t instance_id,
                                        const VMStateDescription *vmsd, void *opaque,
                                        void *user)
{
    QList *out = user;

    qlist_append_str(out, g_strdup_printf("%s/%u", idstr, instance_id));
}

static QList *sf_machine_sections(void)
{
    QList *l = qlist_new();

    sf_savevm_for_each_vmsd(sf_manifest_collect_section, l);
    return l;
}

static QDict *sf_manifest_machine(void)
{
    QDict *m = qdict_new();

    qdict_put_str(m, "type", MACHINE_GET_CLASS(current_machine)->name);
    qdict_put_str(m, "cpu", current_machine->cpu_type);
    qdict_put_int(m, "tsc_khz", (int64_t)sf_config()->tsc_khz);
    qdict_put_str(m, "tsc_scale", sf_config()->scale_str);
    qdict_put(m, "sections", sf_machine_sections());
    return m;
}

/* path + size + mtime of one image file, or NULL when the machine has no such file
 * (a run given neither -kernel nor -initrd records nothing rather than a lie). */
static QDict *sf_manifest_file(const char *path)
{
    struct stat st;
    QDict *f;

    if (!path || !*path || stat(path, &st) != 0) {
        return NULL;
    }
    f = qdict_new();
    qdict_put_str(f, "path", path);
    qdict_put_int(f, "size", (int64_t)st.st_size);
    qdict_put_int(f, "mtime", (int64_t)st.st_mtime);
    return f;
}

static QDict *sf_manifest_image(void)
{
    QDict *img = qdict_new();
    QDict *f;

    if ((f = sf_manifest_file(current_machine->kernel_filename))) {
        qdict_put(img, "kernel", f);
    }
    if ((f = sf_manifest_file(current_machine->initrd_filename))) {
        qdict_put(img, "initrd", f);
    }
    return img;
}

/* ---- the opaque tag table ---- */

/* node id -> tag, for every node this process minted while a tag stood claimed. */
static GHashTable *sf_tags;      /* uint id -> char* (owned) */
static char *sf_tag_pending;

void sf_snap_tag_claim(const char *tag)
{
    g_free(sf_tag_pending);
    sf_tag_pending = (tag && *tag) ? g_strdup(tag) : NULL;
}

const char *sf_snap_tag_claimed(void)
{
    return sf_tag_pending;
}

/* Record @tag (ownership taken) against @id. The one write point of the table. */
static void sf_snap_tag_put(uint32_t id, char *tag)
{
    if (!sf_tags) {
        sf_tags = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
    }
    g_hash_table_insert(sf_tags, GUINT_TO_POINTER(id), tag);
}

void sf_snap_tag_bind(uint32_t id)
{
    if (!sf_tag_pending) {
        return;
    }
    sf_snap_tag_put(id, sf_tag_pending);
    sf_tag_pending = NULL;   /* the claim was for the NEXT snapshot; it is spent */
}

const char *sf_snap_tag_of(uint32_t id)
{
    return sf_tags ? g_hash_table_lookup(sf_tags, GUINT_TO_POINTER(id)) : NULL;
}

/* `sf_tag [<value> [node=<id>]]` — the registration seat, shared by HMP and
 * init.script. Three forms:
 *   (none)                report the standing claim
 *   <value>               claim it for the next node this process mints
 *   <value> node=<id>     register it onto a node that ALREADY exists
 * The last one is what an old tree needs: its nodes were minted by a run that is long
 * gone, so there is no "next" one to claim for — the entry goes into the table now and
 * reaches disk with the next manifest write (`sf_manifest update`). The id is checked
 * against the loaded tree rather than trusted: the table IS the answer to "which
 * snapshot", so an id naming no node would key the answer onto nothing.
 *
 * A tag is an opaque byte string and may contain spaces, so only the LAST word is
 * looked at for `node=` and everything before it is the tag — splitting on every
 * space would silently truncate the tags the other two forms accept today.
 *
 * Git-tag semantics (人类拍板): a tag is a unique name for exactly one node; a node
 * may carry several names, a name never points at two nodes. Repointing a standing
 * name would silently rekey every consumer that resolves it, so registering a name
 * that already names a DIFFERENT node — in this process's table or in the loaded
 * tree's manifest — is refused; re-registering the same binding is idempotent. */
static bool sf_snap_tag_bound(const char *tag, uint32_t *out);

bool sf_snap_tag_cmd(const char *args)
{
    g_autofree char *dup = g_strdup(args ? args : "");
    char *v = g_strstrip(dup);
    char *last = v + strlen(v);
    const char *idstr;
    char *end;
    uint64_t id;

    if (!*v) {
        fprintf(stderr, "sf-tag: standing claim = %s\n",
                sf_tag_pending ? sf_tag_pending : "(none)");
        return true;
    }
    while (last > v && !g_ascii_isspace(last[-1])) {
        last--;
    }
    if (!g_str_has_prefix(last, "node=")) {
        sf_snap_tag_claim(v);
        fprintf(stderr, "sf-tag: '%s' claimed for the next snapshot\n", v);
        return true;
    }
    idstr = last + 5;
    id = g_ascii_strtoull(idstr, &end, 0);
    if (last > v) {
        last[-1] = '\0';
        g_strchomp(v);
    } else {
        *v = '\0';
    }
    if (!*v) {
        error_report("sf_tag: node=<id> with no tag — `sf_tag <value> node=<id>`");
        return false;
    }
    if (!*idstr || *end || id > UINT32_MAX || !sf_node_find((uint32_t)id)) {
        error_report("sf_tag: node=%s names no node in the loaded tree — a tag "
                     "registers onto a snapshot that exists", idstr);
        return false;
    }
    {
        uint32_t bound;
        if (sf_snap_tag_bound(v, &bound) && bound != (uint32_t)id) {
            error_report("sf_tag: '%s' already names node %u — a tag is a unique "
                         "name, repointing it would silently rekey every consumer; "
                         "pick another tag", v, bound);
            return false;
        }
    }
    sf_snap_tag_put((uint32_t)id, g_strdup(v));
    fprintf(stderr, "sf-tag: '%s' registered onto node %u\n", v, (uint32_t)id);
    return true;
}

/* Read <dir>/manifest.json, or NULL if there is none / it is not an object.
 * Never errors: every peek below treats an unreadable manifest as "records nothing".
 * *hold receives the owning QObject; the caller unrefs it. */
static QDict *sf_manifest_peek(const char *dir, QObject **hold)
{
    char *mpath = g_build_filename(dir, "manifest.json", NULL);
    gchar *jstr = NULL;
    gsize jlen = 0;
    QObject *o = NULL;

    if (g_file_get_contents(mpath, &jstr, &jlen, NULL)) {
        o = qobject_from_json(jstr, NULL);
        g_free(jstr);
    }
    g_free(mpath);
    *hold = o;
    return o ? qobject_to(QDict, o) : NULL;
}

/* The node @tag currently names: this process's table first, then the manifest of
 * the cold-loaded tree (a builder process has no cold-loaded tree — its dir is only
 * known at promote — so the disk half of the guard applies to workers, which is
 * where `node=` registration happens). True and *out set when a binding exists. */
static bool sf_snap_tag_bound(const char *tag, uint32_t *out)
{
    if (sf_tags) {
        GHashTableIter it;
        gpointer k, val;

        g_hash_table_iter_init(&it, sf_tags);
        while (g_hash_table_iter_next(&it, &k, &val)) {
            if (!g_strcmp0(val, tag)) {
                *out = GPOINTER_TO_UINT(k);
                return true;
            }
        }
    }
    if (sf_cold_loaded_tree()) {
        QObject *hold = NULL;
        QDict *man = sf_manifest_peek(sf_cold_loaded_tree(), &hold);
        QDict *tags = man ? qobject_to(QDict, qdict_get(man, "tags")) : NULL;
        QNum *n = tags ? qobject_to(QNum, qdict_get(tags, tag)) : NULL;
        int64_t id;
        bool found = n && qnum_get_try_int(n, &id);

        if (found) {
            *out = (uint32_t)id;
        }
        qobject_unref(hold);
        return found;
    }
    return false;
}

/* The tag table to write into @dir: what is already recorded there, with this
 * process's bindings on top. The merge is what keeps a worker that promotes into a
 * dir it did not build from erasing that dir's tags when it rewrites the header. */
static QDict *sf_manifest_tags(const char *dir)
{
    QDict *tags = qdict_new();
    QObject *hold = NULL;
    QDict *man = sf_manifest_peek(dir, &hold);
    QDict *prev = man ? qobject_to(QDict, qdict_get(man, "tags")) : NULL;
    GHashTableIter it;
    gpointer k, v;

    if (prev) {
        const QDictEntry *e;
        for (e = qdict_first(prev); e; e = qdict_next(prev, e)) {
            QNum *n = qobject_to(QNum, qdict_entry_value(e));
            int64_t id;
            if (n && qnum_get_try_int(n, &id)) {
                qdict_put_int(tags, qdict_entry_key(e), id);
            }
        }
    }
    qobject_unref(hold);
    if (sf_tags) {
        g_hash_table_iter_init(&it, sf_tags);
        while (g_hash_table_iter_next(&it, &k, &v)) {
            qdict_put_int(tags, (const char *)v, (int64_t)GPOINTER_TO_UINT(k));
        }
    }
    return tags;
}

/*
 * Node records live in an append-only log (<dir>/nodes.log), one node per line,
 * NOT in manifest.json. manifest.json keeps only the tree-level header
 * (version/page_size/blocks/root_ram_len). The record is the single
 * on-disk contract shared by sf_snap_persist (full-tree sequential write) and
 * sf_snap_promote (one-line append = commit point) — snapshot-tree.md «root file-backed + seal».
 *
 * Line = "<id> <parent> <depth> <kvm_tsc> <dev_len> <dev_crc> <crc08x>\n"
 * where <crc> = crc32c over the payload bytes (the 6 fields up to the last
 * space). parent is the full composite id, or -1 for the root — and it is also
 * what distinguishes root from diff, so there is no kind column. A crash can
 * truncate the final line; load verifies each line's crc and drops a残缺 tail.
 */
#define SF_NODE_LOG_NAME "nodes.log"

/* Format the 6-field payload (no crc, no newline) into @buf; return its length. */
static int sf_node_record_payload(const SfSnapNode *n, char *buf, size_t bufsz)
{
    return snprintf(buf, bufsz,
                    "%u %lld %u %" PRIu64 " %" PRIu64 " %u",
                    n->id,
                    (long long)(n->parent ? (int64_t)n->parent->id : -1LL),
                    n->depth,
                    (uint64_t)n->kvm.tsc,
                    /* dev_len is the presence signal (load keys on it, not crc):
                     * both fields track stream != NULL together so a real stream
                     * whose crc happens to be 0 is not misread as absent. */
                    (uint64_t)(n->dev.stream ? n->dev.stream_len : 0),
                    sf_dev_crc(&n->dev));
}

/* Full record line (payload + crc + newline) into @buf; return its length. */
static int sf_node_record_line(const SfSnapNode *n, char *buf, size_t bufsz)
{
    char payload[160];
    int plen = sf_node_record_payload(n, payload, sizeof(payload));
    uint32_t crc = crc32c(0, (const uint8_t *)payload, plen);

    return snprintf(buf, bufsz, "%s %08x\n", payload, crc);
}

static char *sf_node_log_path(const char *dir)
{
    return g_build_filename(dir, SF_NODE_LOG_NAME, NULL);
}

static int sf_write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    while (len) {
        ssize_t w = write(fd, p, len);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        p += w;
        len -= (size_t)w;
    }
    return 0;
}

/* Append one node record to nodes.log (O_APPEND → commit point for promote).
 * fsyncs the log so the record survives a crash right after. */
static int sf_node_log_append(const char *dir, const SfSnapNode *n, Error **errp)
{
    char line[192];
    int llen = sf_node_record_line(n, line, sizeof(line));
    char *path = sf_node_log_path(dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    int ret = -1;

    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_persist: open %s", path);
        goto out;
    }
    if (sf_write_all(fd, line, llen) < 0) {
        error_setg_errno(errp, errno, "sf_persist: append %s", path);
        goto out;
    }
    if (fsync(fd) < 0) {
        error_setg_errno(errp, errno, "sf_persist: fsync %s", path);
        goto out;
    }
    ret = 0;
out:
    if (fd >= 0) {
        close(fd);
    }
    g_free(path);
    return ret;
}

/* manifest.json header (NO nodes — those are in nodes.log). Written atomically
 * (tmp+rename via g_file_set_contents). Used by sf_snap_persist and by promote
 * on the root (the first promote of a workdir, which establishes the header).
 * @ro_chain != NULL marks a manifest that describes a LAYER (plan 04 §2.2, generalized
 * to a stack): it records the read-only layers under it, bottom first, instead of a
 * self-contained root.ram — so a cold-start given only this dir still finds everything
 * below it. The tree's self-description (machine/image) stays where root.ram is. */
static int sf_manifest_write_header(const char *dir, uint64_t root_ram_len,
                                    const char *ro_chain, Error **errp)
{
    QDict *man = qdict_new();
    GString *json;
    char *mpath;
    int ret;

    qdict_put_int(man, "version", SF_MANIFEST_VERSION);
    qdict_put_int(man, "page_size", qemu_real_host_page_size());
    /* The tree's self-description (see the builders above). No version bump: an
     * older reader ignores the keys, and a tree without them describes nothing —
     * which is exactly what the load side is told by their absence. */
    qdict_put(man, "machine", sf_manifest_machine());
    qdict_put(man, "image", sf_manifest_image());
    qdict_put(man, "tags", sf_manifest_tags(dir));
    if (ro_chain) {
        g_auto(GStrv) layers = g_strsplit(ro_chain, ":", -1);
        QList *l = qlist_new();

        for (char **d = layers; *d; d++) {
            if (**d) {
                qlist_append_str(l, *d);
            }
        }
        qdict_put(man, "ro_dirs", l);
    } else {
        qdict_put_int(man, "root_ram_len", (int64_t)root_ram_len);
    }
    sf_manifest_put_blocks(man);

    json = qobject_to_json_pretty(QOBJECT(man), true);
    mpath = g_build_filename(dir, "manifest.json", NULL);
    ret = sf_write_file(mpath, json->str, json->len, errp);
    g_free(mpath);
    g_string_free(json, TRUE);
    qobject_unref(man);
    return ret;
}

/* `sf_manifest update` — rewrite the self-description of the tree this process
 * cold-started into, describing the machine now running it. It is the only way a tree
 * built before the header carried one gets one: the header is written by promote, and
 * a finished tree is never promoted into again.
 *
 * Legal only at a stop inside a loaded tree, and that is the whole argument for what
 * it writes: a cold-start that succeeded IS the evidence that this machine shape can
 * load this tree, so recording that shape is a statement backed by a load, not a guess.
 * Off a cold-start there is nothing to write down and the command refuses. That is why
 * the monitor is its only seat: an init.script line runs at machine_done, before the
 * boot cold-start BH, so it could never meet a loaded tree.
 *
 * Target = the dir the tree's self-description lives in (sf_cold_loaded_tree: the
 * bottom of the layer stack this process loaded) — never a layer stacked on top,
 * whose manifest only records the layers under it. Snapshot data is untouched: this
 * rewrites manifest.json and nothing else, atomically, merging the tag table already
 * on disk (sf_manifest_tags). The "image" group names the kernel/initrd of THIS run.
 */
bool sf_manifest_cmd(const char *args)
{
    g_autofree char *dup = g_strdup(args ? args : "");
    const char *verb = g_strstrip(dup);
    const char *tree = sf_cold_loaded_tree();
    Error *err = NULL;

    if (strcmp(verb, "update")) {
        error_report("sf_manifest: update");
        return false;
    }
    if (!tree) {
        error_report("sf_manifest update: no tree is loaded — the self-description "
                     "records the machine that just cold-started this tree, so it can "
                     "only be written from a stop inside one");
        return false;
    }
    if (sf_manifest_write_header(tree, sf_blocks_root_len(), NULL, &err) < 0) {
        error_report_err(err);
        return false;
    }
    fprintf(stderr, "sf-manifest: %s/manifest.json updated — machine + image of this "
            "run, tags merged from disk\n", tree);
    return true;
}

/* Promote (file-back + record) every not-yet-PERSISTED node in @n's subtree, parent
 * before child so sf_snap_promote's persisted-ancestor invariant holds. Nodes loaded
 * from a read-only layer are already PERSISTED → skipped (that is what makes those
 * layers read-only), but we still recurse so this run's own nodes hanging off them
 * are flushed. */
static int sf_persist_promote_subtree(SfSnapNode *n, const char *dir,
                                      const char *ro_chain, Error **errp)
{
    SfSnapNode *child;

    if (n->state != SF_SNAP_PERSISTED &&
        sf_snap_promote(n, dir, ro_chain, errp) < 0) {
        return -1;
    }
    QLIST_FOREACH(child, &n->children, sibling) {
        if (sf_persist_promote_subtree(child, dir, ro_chain, errp) < 0) {
            return -1;
        }
    }
    return 0;
}

/* Prepare @dir to receive promoted nodes: create dir + nodes/, and when it is a layer
 * on top of others write its manifest header (records @ro_chain) once, so a cold-start
 * given only @dir resolves the layers under it — no promote writes it there, since
 * every node below is already PERSISTED. Single-dir: sf_snap_promote(root) writes the
 * header itself, so this only needs the dirs. Shared by persist (P) and durable
 * snapshot (S). */
int sf_snap_persist_prepare(const char *dir, const char *ro_chain, Error **errp)
{
    if (sf_persist_ensure_dirs(dir, errp) < 0) {
        return -1;
    }
    if (ro_chain &&
        sf_manifest_write_header(dir, sf_blocks_root_len(), ro_chain, errp) < 0) {
        return -1;
    }
    return 0;
}

/* persist = flush this run's whole subtree by promoting every node not yet on disk
 * (idempotent — already-PERSISTED nodes, including everything loaded from a read-only
 * layer, are skipped).
 * Replaces the old whole-tree truncate-and-rewrite: snapshot nodes are immutable, so
 * re-serializing already-persisted nodes was pure waste, and the two paths' divergent
 * bookkeeping forced the "don't mix persist/promote in one workdir" rule
 * (snapshot-tree.md «磁盘格式为什么这么定»). One mechanism now — promote — so that rule is gone. */
int sf_snap_persist(SfSnapNode *root, const char *dir,
                    const char *ro_chain, Error **errp)
{
    if (!root || root->parent) {
        error_setg(errp, "sf_snap_persist: need the root node");
        return -EINVAL;
    }
    if (sf_snap_persist_prepare(dir, ro_chain, errp) < 0) {
        return -1;
    }
    return sf_persist_promote_subtree(root, dir, ro_chain, errp);
}

/* ---- promote side (connected prefix, in-place backing switch) ---- */

static int sf_persist_ensure_dirs(const char *dir, Error **errp)
{
    char *ndir;
    int ret;

    if (g_mkdir_with_parents(dir, 0700) < 0) {
        error_setg_errno(errp, errno, "sf_snap_promote: mkdir %s", dir);
        return -1;
    }
    ndir = g_build_filename(dir, "nodes", NULL);
    ret = g_mkdir_with_parents(ndir, 0700);
    g_free(ndir);
    if (ret < 0) {
        error_setg_errno(errp, errno, "sf_snap_promote: mkdir nodes/");
        return -1;
    }
    return 0;
}

static int sf_promote_root_ram(SfSnapNode *root, const char *dir, Error **errp)
{
    char *path = g_build_filename(dir, "root.ram", NULL);
    SfRamStore fs;
    int ret;

    if (!root->ram.data || root->ram.map_len != sf_blocks_root_len()) {
        error_setg(errp, "sf_snap_promote: root backing missing/short");
        g_free(path);
        return -1;
    }
    if (root->ram.backing == SF_BACKING_FILE && root->ram.path &&
        !strcmp(root->ram.path, path)) {
        ret = sf_rootstore_seal(&root->ram, errp);
        if (ret == 0) {
            root->state = SF_SNAP_PERSISTED;
        }
        g_free(path);
        return ret;
    }

    ret = sf_rootstore_create_file(&fs, path, errp);
    if (ret == 0) {
        ret = sf_rootstore_pwrite(&fs, 0, root->ram.data, root->ram.map_len,
                                  errp);   /* 方案Y: no write mapping */
    }
    if (ret == 0) {
        ret = sf_rootstore_seal(&fs, errp);
    }
    if (ret == 0) {
        /* Swap the root backing in place; sf_resolve reads root->ram.data live,
         * so no re-registration is needed (the tracker keys off live RAM, not a
         * separate shadow pointer). */
        sf_ramstore_destroy(&root->ram);
        root->ram = fs;
        root->state = SF_SNAP_PERSISTED;
    } else {
        sf_ramstore_destroy(&fs);
    }
    g_free(path);
    return ret;
}

static int sf_promote_node_ram(SfSnapNode *n, const char *dir, Error **errp)
{
    size_t psize = qemu_real_host_page_size();
    char name[32];
    char *path;
    bool sealed_in_place;
    int ret;

    snprintf(name, sizeof(name), "nodes/%u.ram", n->id);
    path = g_build_filename(dir, name, NULL);
    /* A store that already IS this file only gets sealed (op `S` built it
     * there); anything else pays memcpy② — that difference is what S7.4
     * measures, so decide it here, before the store changes under us. */
    sealed_in_place = n->ram.backing == SF_BACKING_FILE && n->ram.path &&
                      !strcmp(n->ram.path, path);
    /* Materialize in place: the store keeps its slot range, because every
     * versions[] entry and every anchor_prev naming one of these copies names
     * it by slot number (plan 2026-08-29-03 §7). */
    ret = sf_ramstore_to_file(&n->ram, path, errp);
    if (ret == 0) {
        if (!sealed_in_place) {
            sf_promote_copy_bytes += (uint64_t)n->ram.n_pages * psize;
        }
        n->state = SF_SNAP_PERSISTED;
    }
    g_free(path);
    return ret;
}

/* Every ancestor of the node being promoted must have its bytes on disk, or the
 * child's diff chain dead-ends on load. WHERE they are is the node's own business: a
 * store already backed by a file names it (this dir for what this run promoted, a
 * read-only layer for what was loaded from one), and only a node with no file backing
 * yet is looked for under @dir — where it is precisely what is missing.
 * The tooth this keeps: a disconnected parent (prefix .ram absent) is rejected, in
 * single-dir and layered promote alike. */
static int sf_promote_check_parent_prefix(SfSnapNode *parent, const char *dir,
                                          Error **errp)
{
    for (SfSnapNode *n = parent; n; n = n->parent) {
        char name[32];
        char *path;
        bool exists;

        if (n->ram.backing == SF_BACKING_FILE && n->ram.path) {
            path = g_strdup(n->ram.path);
        } else if (!n->parent) {
            path = g_build_filename(dir, "root.ram", NULL);
        } else {
            snprintf(name, sizeof(name), "nodes/%u.ram", n->id);
            path = g_build_filename(dir, name, NULL);
        }
        exists = g_file_test(path, G_FILE_TEST_IS_REGULAR);
        if (!exists) {
            error_setg(errp, "sf_snap_promote: parent prefix missing %s", path);
            g_free(path);
            return -EINVAL;
        }
        g_free(path);
    }
    return 0;
}

int sf_snap_promote(SfSnapNode *node, const char *dir, const char *ro_chain,
                    Error **errp)
{
    char dname[32];

    if (!node) {
        error_setg(errp, "sf_snap_promote: node required");
        return -EINVAL;
    }
    if (node->parent && node->parent->state != SF_SNAP_PERSISTED) {
        error_setg(errp, "sf_snap_promote: parent %u is not persisted",
                   node->parent->id);
        return -EINVAL;
    }
    if (sf_persist_ensure_dirs(dir, errp) < 0) {
        return -1;
    }
    if (!node->parent) {
        if (sf_promote_root_ram(node, dir, errp) < 0) {
            return -1;
        }
        /* Root promote establishes the workdir: write the header (manifest.json)
         * once. Non-root promotes inherit it — the header is tree-level and
         * stable, so they only append their node record. */
        if (sf_manifest_write_header(dir, sf_blocks_root_len(), NULL,
                                     errp) < 0) {
            return -1;
        }
        snprintf(dname, sizeof(dname), "root.dev");
    } else {
        if (sf_promote_check_parent_prefix(node->parent, dir, errp) < 0) {
            return -EINVAL;
        }
        if (sf_promote_node_ram(node, dir, errp) < 0) {
            return -1;
        }
        snprintf(dname, sizeof(dname), "nodes/%u.dev", node->id);
    }
    /* Write + fsync the device stream BEFORE the commit point (sf_persist_dev
     * fsyncs). Ordering: durable .ram (seal fdatasync) + durable .dev, THEN the log
     * append. A crash before the append leaves an orphan .dev/.ram the log never
     * references (harmless); a crash after it finds both data files already on
     * disk. */
    if (sf_persist_dev(dir, dname, &node->dev, errp) < 0) {
        return -1;
    }
    /* Commit point: append THIS node's record only. We never rewrite the log, so
     * sibling branches promoted before/after are preserved (snapshot-tree.md
     * §5.1 — the bug where a later promote rewrote manifest.json to a single
     * lineage and erased the sibling). fsync makes the append durable. */
    if (sf_node_log_append(dir, node, errp) < 0) {
        return -1;
    }
    /* A tagged node has to reach the tag table, and the table lives in the header —
     * which the root promote wrote before this node existed. Rewrite it (atomic
     * tmp+rename, merging whatever the dir already records). Only tagged nodes pay:
     * the header is otherwise stable and identical to what is already there. */
    if (node->parent && sf_snap_tag_of(node->id) &&
        sf_manifest_write_header(dir, sf_blocks_root_len(), ro_chain, errp) < 0) {
        return -1;
    }
    return 0;
}

/* ---- load side ---- */

/* Parsed node record (one nodes.log line). Mirrors sf_node_record_payload. */
typedef struct SfNodeRec {
    uint32_t id;
    int64_t  parent;     /* -1 for root; also the root-vs-diff discriminator */
    uint32_t depth;
    uint64_t tsc;
    uint64_t dev_len;
    uint32_t dev_crc;
} SfNodeRec;

/* Parse one record line (WITHOUT the trailing '\n', @len bytes). Splits off the
 * trailing crc token, verifies it against crc32c of the payload, and parses the
 * 7 payload fields into @rec. *crc_ok = false on crc mismatch. Returns 0 on a
 * structurally-valid line (caller still checks *crc_ok), -1 on a malformed line
 * (wrong token count / non-numeric). */
static int sf_node_record_parse(const char *line, size_t len, SfNodeRec *rec,
                                bool *crc_ok)
{
    char *copy = g_strndup(line, len);
    char **tok = NULL;
    char *p;
    uint32_t want, got;
    int ret = -1;

    *crc_ok = false;
    /* The crc is the last whitespace-separated token; the payload is everything
     * before its separating space. Find the last space in the line. */
    p = NULL;
    for (ssize_t i = (ssize_t)len - 1; i >= 0; i--) {
        if (copy[i] == ' ') {
            p = &copy[i];
            break;
        }
    }
    if (!p) {
        goto out;
    }
    want = (uint32_t)g_ascii_strtoull(p + 1, NULL, 16);
    got = crc32c(0, (const uint8_t *)copy, (size_t)(p - copy));
    *crc_ok = (want == got);

    /* Truncate at the separating space so g_strsplit yields exactly the 6
     * payload fields. */
    *p = '\0';
    tok = g_strsplit_set(copy, " ", 6);
    if (!tok || g_strv_length(tok) != 6) {
        goto out;
    }
    rec->id      = (uint32_t)g_ascii_strtoull(tok[0], NULL, 10);
    rec->parent  = (int64_t)g_ascii_strtoll(tok[1], NULL, 10);
    rec->depth   = (uint32_t)g_ascii_strtoull(tok[2], NULL, 10);
    rec->tsc     = (uint64_t)g_ascii_strtoull(tok[3], NULL, 10);
    rec->dev_len = (uint64_t)g_ascii_strtoull(tok[4], NULL, 10);
    rec->dev_crc = (uint32_t)g_ascii_strtoull(tok[5], NULL, 10);
    ret = 0;
out:
    g_strfreev(tok);
    g_free(copy);
    return ret;
}

static SfSnapNode *sf_load_node_rec(const SfNodeRec *rec, GHashTable *byid,
                                    Error **errp)
{
    SfSnapNode *n = g_new0(SfSnapNode, 1);

    n->id = rec->id;
    sf_node_observe_id(n->id);
    n->depth = rec->depth;
    n->kvm.tsc = rec->tsc;
    n->state = SF_SNAP_PERSISTED;
    n->ram.fd = -1;
    n->ram.s0 = SF_SLOT_NONE;
    QLIST_INIT(&n->children);

    if (rec->parent >= 0) {
        SfSnapNode *parent = g_hash_table_lookup(byid,
                                                 GUINT_TO_POINTER((uint32_t)rec->parent));
        if (!parent) {
            error_setg(errp, "sf_snap_load: node %u parent %" PRId64 " not seen "
                       "yet (log not parent-before-child?)", n->id, rec->parent);
            g_free(n);
            return NULL;
        }
        n->parent = parent;
        QLIST_INSERT_HEAD(&parent->children, n, sibling);
    }
    g_hash_table_insert(byid, GUINT_TO_POINTER(n->id), n);
    return n;
}

/* Open a non-root node's diff store (nodes/<id>.ram); root's ram stays empty
 * (the cold-start core maps root.ram as the backing). */
static int sf_load_node_ram(const char *dir, SfSnapNode *n, Error **errp)
{
    char name[32];
    char *rpath;
    int r;

    snprintf(name, sizeof(name), "nodes/%u.ram", n->id);
    rpath = g_build_filename(dir, name, NULL);
    r = sf_ramstore_open_file(&n->ram, n, rpath, errp);
    g_free(rpath);
    return r;
}

/* Read <dir>/<name>, verify length + crc, and re-preparse the device stream into
 * @dev->tables (方案 B cold-start重建). Presence is keyed on @want_len (the
 * record's dev_len): want_len == 0 means the node had no persisted stream (RUN /
 * capture failed) → dev.have stays false, no file read. @want_crc gates integrity
 * only (a real stream whose crc is 0 is still read, because want_len > 0). The
 * stream bytes are freed after parsing: the replay tables are self-contained, and
 * a loaded node doesn't need to re-persist. */
static int sf_load_dev(const char *dir, const char *name, uint64_t want_len,
                       uint32_t want_crc, SfDevCapture *dev, Error **errp)
{
    char *path;
    gchar *buf = NULL;
    gsize len = 0;
    GError *gerr = NULL;
    int ret = -1;

    if (want_len == 0) {
        dev->have = false;
        return 0;
    }
    path = g_build_filename(dir, name, NULL);
    if (!g_file_get_contents(path, &buf, &len, &gerr)) {
        error_setg(errp, "sf_snap_load: read %s: %s", name, gerr->message);
        g_error_free(gerr);
        goto out;
    }
    if (len != want_len) {
        error_setg(errp, "sf_snap_load: %s len %" G_GSIZE_FORMAT " != record %"
                   PRIu64, name, len, want_len);
        goto out;
    }
    if (crc32c(0, (const uint8_t *)buf, len) != want_crc) {
        error_setg(errp, "sf_snap_load: %s crc mismatch", name);
        goto out;
    }
    if (sf_preparse_stream((const uint8_t *)buf, len, &dev->tables, errp) < 0) {
        goto out;
    }
    dev->have = true;
    ret = 0;
out:
    g_free(buf);
    g_free(path);
    return ret;
}

static int sf_load_node_dev_rec(const char *dir, SfSnapNode *n,
                                const SfNodeRec *rec, Error **errp)
{
    char dname[32];

    if (n->parent) {
        snprintf(dname, sizeof(dname), "nodes/%u.dev", n->id);
    } else {
        snprintf(dname, sizeof(dname), "root.dev");
    }
    return sf_load_dev(dir, dname, rec->dev_len, rec->dev_crc, &n->dev, errp);
}

/* One string field of the machine shape, compared against @live. */
static int sf_machine_check_str(QDict *m, const char *key, const char *live,
                                Error **errp)
{
    const char *rec = qdict_get_try_str(m, key);

    if (!rec || !live || strcmp(rec, live) != 0) {
        error_setg(errp, "sf_snap_load: machine.%s '%s' != this process's '%s'",
                   key, rec ? rec : "(missing)", live ? live : "(none)");
        return -1;
    }
    return 0;
}

/* The recorded save-state section list against the live one, in order. A stream
 * section the live machine lacks is caught later by sf_preparse_stream; this catches
 * the silent direction (a live device the stream never mentions, left holding boot
 * state after the restore). */
static void sf_machine_collect_live(const char *idstr, uint32_t instance_id,
                                    const VMStateDescription *vmsd, void *opaque,
                                    void *user)
{
    g_ptr_array_add(user, g_strdup_printf("%s/%u", idstr, instance_id));
}

static int sf_machine_check_sections(QDict *m, Error **errp)
{
    QList *rec = qobject_to(QList, qdict_get(m, "sections"));
    g_autoptr(GPtrArray) live = g_ptr_array_new_with_free_func(g_free);
    const QListEntry *e;
    guint i = 0;
    int ret = -1;

    sf_savevm_for_each_vmsd(sf_machine_collect_live, live);
    if (!rec) {
        error_setg(errp, "sf_snap_load: machine.sections missing");
        return -1;
    }
    QLIST_FOREACH_ENTRY(rec, e) {
        QString *qs = qobject_to(QString, qlist_entry_obj(e));
        const char *want = qs ? qstring_get_str(qs) : NULL;

        if (i >= live->len || !want ||
            strcmp(want, g_ptr_array_index(live, i)) != 0) {
            error_setg(errp, "sf_snap_load: machine.sections[%u] '%s' != live '%s'",
                       i, want ? want : "(bad)",
                       i < live->len ? (char *)g_ptr_array_index(live, i) : "(none)");
            goto out;
        }
        i++;
    }
    if (i != live->len) {
        error_setg(errp, "sf_snap_load: machine.sections has %u entries, live has %u"
                   " (first extra live: '%s')", i, live->len,
                   (char *)g_ptr_array_index(live, i));
        goto out;
    }
    ret = 0;
out:
    return ret;
}

/* Validate the recorded machine shape against this process. A tree without the
 * object records no shape, so there is nothing to compare and the load goes on —
 * the caller that needs the shape (a Tracer launching its own QEMU) is told to pass
 * the parameters explicitly instead of guessing them.
 * The tsc pair is the one part vm.tsc_freq_allow_mismatch governs: that key is the
 * caller declaring a deliberate rate mismatch (the vm.tsc_scale matrix runs one tree
 * at several scales), the same declaration the stock CPU vmstate load asks for. */
static int sf_load_validate_machine(QDict *man, Error **errp)
{
    QDict *m = qobject_to(QDict, qdict_get(man, "machine"));
    const SfConfig *c = sf_config();

    if (!m) {
        warn_report("sf_snap_load: this tree records no machine shape; "
                    "nothing to check the live machine against");
        return 0;
    }
    if (sf_machine_check_str(m, "type", MACHINE_GET_CLASS(current_machine)->name,
                             errp) < 0 ||
        sf_machine_check_str(m, "cpu", current_machine->cpu_type, errp) < 0 ||
        sf_machine_check_sections(m, errp) < 0) {
        return -1;
    }
    if (c->tsc_freq_allow_mismatch) {
        return 0;
    }
    if ((uint64_t)qdict_get_try_int(m, "tsc_khz", -1) != c->tsc_khz) {
        error_setg(errp, "sf_snap_load: machine.tsc_khz %" PRId64 " != vm.tsc_khz %"
                   PRIu64 " (vm.tsc_freq_allow_mismatch=1 declares it deliberate)",
                   qdict_get_try_int(m, "tsc_khz", -1), c->tsc_khz);
        return -1;
    }
    if (sf_machine_check_str(m, "tsc_scale", c->scale_str, errp) < 0) {
        return -1;
    }
    return 0;
}

static int sf_load_validate_blocks(QDict *man, Error **errp)
{
    QList *blocks = qobject_to(QList, qdict_get(man, "blocks"));
    const QListEntry *e;
    size_t i = 0;

    if (!blocks) {
        error_setg(errp, "sf_snap_load: manifest 'blocks' missing");
        return -1;
    }
    QLIST_FOREACH_ENTRY(blocks, e) {
        QDict *b = qobject_to(QDict, qlist_entry_obj(e));
        const char *idstr;
        if (i >= sf_n_blocks || !b) {
            error_setg(errp, "sf_snap_load: block count/type mismatch vs live");
            return -1;
        }
        idstr = qdict_get_try_str(b, "idstr");
        if (!idstr || strcmp(idstr, sf_blocks[i].idstr) != 0 ||
            (uint64_t)qdict_get_try_int(b, "len", -1) != sf_blocks[i].len) {
            error_setg(errp, "sf_snap_load: block %zu '%s' differs from live",
                       i, idstr ? idstr : "(null)");
            return -1;
        }
        i++;
    }
    if (i != sf_n_blocks) {
        error_setg(errp, "sf_snap_load: manifest has %zu blocks, live has %zu",
                   i, sf_n_blocks);
        return -1;
    }
    return 0;
}

static int sf_load_check_root_ram(const char *dir, QDict *man, Error **errp)
{
    char *path = g_build_filename(dir, "root.ram", NULL);
    uint64_t want_len = (uint64_t)qdict_get_try_int(man, "root_ram_len", -1);
    struct stat st;
    int ret = -1;

    /* root.ram is full guest RAM; only its length is validated here (§4.2-5: no
     * crc). Stat it — reading the whole file just to check size is O(RAM) waste,
     * and the cold-start core fstat+mmaps it again right after. */
    if (stat(path, &st) < 0) {
        error_setg_errno(errp, errno, "sf_snap_load: stat root.ram");
        goto out;
    }
    if ((uint64_t)st.st_size != want_len) {
        error_setg(errp, "sf_snap_load: root.ram len %" PRIu64 " != manifest %"
                   PRIu64, (uint64_t)st.st_size, want_len);
        goto out;
    }
    ret = 0;
out:
    g_free(path);
    return ret;
}

/*
 * Read <dir>/nodes.log and rebuild the tree into @byid / @root_out. Each
 * complete line (terminated by '\n') must pass crc — a crc failure there is hard
 * corruption. The bytes after the final '\n' are a possibly-truncated tail: if
 * empty, fine; if it parses and crcs, accept it; if not, drop it (a crash wrote
 * a half line — snapshot-tree.md «root file-backed + seal» / «promote»). Parent records precede their
 * children in the log (enforced by promote's PERSISTED-ancestor invariant and
 * persist's pre-order walk), so file order is loadable.
 *
 * For each node: link to parent, open non-root .ram, re-preparse .dev.
 */
static int sf_node_log_load(const char *dir, GHashTable *byid,
                            SfSnapNode **root_out, bool require_root,
                            Error **errp)
{
    char *lpath = sf_node_log_path(dir);
    gchar *buf = NULL;
    gsize blen = 0;
    GError *gerr = NULL;
    SfSnapNode *root = NULL;
    const char *p, *nl;
    int ret = -1;

    if (!g_file_get_contents(lpath, &buf, &blen, &gerr)) {
        error_setg(errp, "sf_snap_load: read nodes.log: %s", gerr->message);
        g_error_free(gerr);
        g_free(lpath);
        return -1;
    }
    g_free(lpath);

    p = buf;
    nl = buf;
    while (nl < buf + blen) {
        const char *next = memchr(nl, '\n', (size_t)(buf + blen - nl));
        if (!next) {
            break;   /* trailing partial line — handled after the loop */
        }
        size_t line_len = (size_t)(next - nl);
        SfNodeRec rec;
        bool crc_ok;
        SfSnapNode *n;

        if (sf_node_record_parse(nl, line_len, &rec, &crc_ok) < 0) {
            error_setg(errp, "sf_snap_load: nodes.log malformed line");
            goto out;
        }
        if (!crc_ok) {
            error_setg(errp, "sf_snap_load: nodes.log crc mismatch (corrupt "
                       "record, not a crash tail)");
            goto out;
        }
        n = sf_load_node_rec(&rec, byid, errp);
        if (!n) {
            goto out;
        }
        if (!n->parent) {
            root = n;
        } else if (sf_load_node_ram(dir, n, errp) < 0) {
            goto out;
        }
        if (sf_load_node_dev_rec(dir, n, &rec, errp) < 0) {
            goto out;
        }
        nl = next + 1;
        p = nl;
    }

    /* Trailing tail after the last '\n': a crash may have written a partial
     * line here. Accept it only if it parses AND crcs; otherwise drop it. */
    if (p < buf + blen) {
        SfNodeRec rec;
        bool crc_ok;
        if (sf_node_record_parse(p, (size_t)(buf + blen - p), &rec, &crc_ok) == 0
            && crc_ok) {
            SfSnapNode *n = sf_load_node_rec(&rec, byid, errp);
            if (!n) {
                goto out;
            }
            if (!n->parent) {
                root = n;
            } else if (sf_load_node_ram(dir, n, errp) < 0) {
                goto out;
            }
            if (sf_load_node_dev_rec(dir, n, &rec, errp) < 0) {
                goto out;
            }
        }
        /* else: incomplete tail — drop silently. */
    }

    if (require_root && !root) {
        error_setg(errp, "sf_snap_load: no root node in nodes.log");
        goto out;
    }
    if (root_out) {
        *root_out = root;
    }
    root = NULL;
    ret = 0;
out:
    if (root) {
        sf_snap_free_loaded(root);
    }
    g_free(buf);
    return ret;
}

int sf_snap_load(const char *dir, SfSnapNode **root_out, Error **errp)
{
    char *mpath = g_build_filename(dir, "manifest.json", NULL);
    gchar *jstr = NULL;
    gsize jlen = 0;
    GError *gerr = NULL;
    QObject *o = NULL;
    QDict *man;
    GHashTable *byid = NULL;
    SfSnapNode *root = NULL;
    int ret = -1;

    if (!g_file_get_contents(mpath, &jstr, &jlen, &gerr)) {
        error_setg(errp, "sf_snap_load: read manifest: %s", gerr->message);
        g_error_free(gerr);
        g_free(mpath);
        return -1;
    }
    g_free(mpath);

    o = qobject_from_json(jstr, errp);
    g_free(jstr);
    if (!o) {
        return -1;
    }
    man = qobject_to(QDict, o);
    if (!man) {
        error_setg(errp, "sf_snap_load: manifest is not a JSON object");
        goto out;
    }
    if (qdict_get_try_int(man, "version", -1) != SF_MANIFEST_VERSION) {
        error_setg(errp, "sf_snap_load: manifest version unsupported");
        goto out;
    }
    if (qdict_get_try_int(man, "page_size", -1) !=
        (int64_t)qemu_real_host_page_size()) {
        error_setg(errp, "sf_snap_load: page_size mismatch");
        goto out;
    }
    if (sf_load_validate_blocks(man, errp) < 0 ||
        sf_load_validate_machine(man, errp) < 0 ||
        sf_load_check_root_ram(dir, man, errp) < 0) {
        goto out;
    }

    /* Nodes live in nodes.log now (append-only), not in manifest.json. */
    byid = g_hash_table_new(g_direct_hash, g_direct_equal);
    if (sf_node_log_load(dir, byid, &root, true, errp) < 0) {
        goto out;
    }
    *root_out = root;
    root = NULL;   /* transferred to caller */
    ret = 0;
out:
    if (root) {
        sf_snap_free_loaded(root);
    }
    if (byid) {
        g_hash_table_destroy(byid);
    }
    qobject_unref(o);
    return ret;
}

/* Index an already-loaded tree by id (for overlay parent resolution). */
static void sf_index_tree(SfSnapNode *n, GHashTable *byid)
{
    SfSnapNode *child;
    g_hash_table_insert(byid, GUINT_TO_POINTER(n->id), n);
    QLIST_FOREACH(child, &n->children, sibling) {
        sf_index_tree(child, byid);
    }
}

/* Cold-start overlay: load this process' write domain from @dir and graft it onto
 * the already-loaded layer below, @base_root. The write domain's nodes resolve their
 * parent ids against that layer (or against an earlier node of their own), so the
 * layer below MUST be loaded first. Only nodes.log + nodes/<id>.{ram,dev} are read
 * here — the write domain's manifest is not needed (its blocks match live and its
 * 'ro_dirs' chain was already consumed to pick @base_root). */
int sf_snap_load_overlay(const char *dir, SfSnapNode *base_root, Error **errp)
{
    char *lpath = sf_node_log_path(dir);
    bool has_log = g_file_test(lpath, G_FILE_TEST_IS_REGULAR);
    GHashTable *byid;
    int ret;

    g_free(lpath);
    /* An empty private_dir (no nodes.log) is the valid first-boot state: it is
     * the worker's write target, not yet an overlay. No overlay to graft. */
    if (!has_log) {
        return 0;
    }
    byid = g_hash_table_new(g_direct_hash, g_direct_equal);
    sf_index_tree(base_root, byid);
    ret = sf_node_log_load(dir, byid, NULL, false, errp);
    g_hash_table_destroy(byid);
    return ret;
}

/* The write dir may not also be one of the read-only layers: a run either stands on
 * layers below it, or is a single-dir tree (snap.private_dir only). Listing the write
 * dir among the layers claims both at once. -EINVAL naming both keys when they
 * collide; 0 otherwise (either side empty = nothing to collide). */
int sf_snap_check_layers(const char *ro_dirs, const char *private_dir, Error **errp)
{
    g_auto(GStrv) split = NULL;

    if (!ro_dirs || !*ro_dirs || !private_dir || !*private_dir) {
        return 0;
    }
    split = g_strsplit(ro_dirs, ":", -1);
    for (char **p = split; *p; p++) {
        if (**p && !strcmp(*p, private_dir)) {
            error_setg(errp, "snap.private_dir %s is also listed in snap.ro_dirs %s — "
                       "the write dir is not a read-only layer. Single-dir mode = give "
                       "snap.private_dir only, with no snap.ro_dirs",
                       private_dir, ro_dirs);
            return -EINVAL;
        }
    }
    return 0;
}

/* Peek the read-only layer chain a manifest records ('ro_dirs', bottom first).
 * Returns a NULL-terminated vector, or NULL if the dir has no manifest / no such field (a
 * self-contained single-dir tree). Never errors — a missing manifest just means
 * "no layers under this one". */
char **sf_snap_read_ro_chain(const char *dir)
{
    g_autofree char *mpath = g_build_filename(dir, "manifest.json", NULL);
    g_autofree gchar *jstr = NULL;
    gsize jlen = 0;
    QObject *o;
    QDict *man;
    QList *l;
    GPtrArray *out;
    const QListEntry *e;

    if (!g_file_get_contents(mpath, &jstr, &jlen, NULL)) {
        return NULL;
    }
    o = qobject_from_json(jstr, NULL);
    man = o ? qobject_to(QDict, o) : NULL;
    l = man ? qobject_to(QList, qdict_get(man, "ro_dirs")) : NULL;
    if (!l) {
        qobject_unref(o);
        return NULL;
    }
    out = g_ptr_array_new();
    QLIST_FOREACH_ENTRY(l, e) {
        QString *qs = qobject_to(QString, qlist_entry_obj(e));
        const char *d = qs ? qstring_get_str(qs) : NULL;

        if (d && *d) {
            g_ptr_array_add(out, g_strdup(d));
        }
    }
    g_ptr_array_add(out, NULL);
    qobject_unref(o);
    return (char **)g_ptr_array_free(out, FALSE);
}

/* Post-order free of a loaded subtree; no tripwire touch (loaded trees are not
 * the active armed tree). */
void sf_snap_free_loaded(SfSnapNode *root)
{
    SfSnapNode *child, *tmp;

    if (!root) {
        return;
    }
    QLIST_FOREACH_SAFE(child, &root->children, sibling, tmp) {
        sf_snap_free_loaded(child);
    }
    sf_ramstore_destroy(&root->ram);
    g_free(root->bloom);
    g_free(root->dev.stream);    /* NULL for loaded trees (stream freed after parse) */
    if (root->dev.have) {
        sf_replay_tables_destroy(&root->dev.tables);
    }
    g_free(root);
}

