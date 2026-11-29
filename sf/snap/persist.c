/*
 * sf/snap/persist — snapshot-tree persistence. See persist.h.
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include <sys/file.h>
#include "qapi/error.h"
#include "qemu/crc32c.h"
#include "qobject/qdict.h"
#include "qobject/qlist.h"
#include "qobject/qstring.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"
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
static int sf_manifest_claim(const char *dir, const char *ro_chain, bool may_write,
                             Error **errp);  /* defined below */

static int sf_persist_sync_path(const char *path, int flags, Error **errp)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | flags);
    int ret = -1;

    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_persist: open %s", path);
        return -1;
    }
    if (RETRY_ON_EINTR(fsync(fd)) < 0) {
        error_setg_errno(errp, errno, "sf_persist: fsync %s", path);
    } else {
        ret = 0;
    }
    close(fd);
    return ret;
}

/* Bytes copied by promote's anon-diff → file materialization (memcpy②). A snapshot
 * built straight into its file store (op `S`) seals in place and adds nothing here;
 * a plain `s` then `P`/`p` copies the whole diff. The S7.4 gate reads this to prove
 * `S` skips the second copy. */
uint64_t sf_promote_copy_bytes;

/* Write a device stream (方案 B) to <dir>/<name> and fsync it. The fsync is the
 * commit-point ordering guarantee for promote: the .dev must be durable BEFORE
 * its nodes.log line is appended (snapshot-tree.md「落盘布局」), otherwise a crash after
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
 * The (tag → node) table is NOT here: it lives in its own append-only tags.log, so
 * several QEMUs writing one snap.dir never contend over this file.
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

/* ---- what has been read out of each layer ------------------------------- */

/*
 * Every directory this process reads or writes a tree in, bottom layer first, with
 * how far each of its append-only logs has been consumed. Loading a stack registers
 * it bottom-up (sf_snap_load / sf_snap_load_overlay); a process that minted its own
 * tree instead of loading one registers its snap.dir on its first committed record
 * (sf_layer_note_writer), so creator and cold-starter reach equally far into a
 * co-written tree. The logs are shared with whatever other QEMU writes the same
 * snap.dir, so what is new is exactly the bytes past these offsets — which is what
 * sf_snap_find_refresh continues from, and what makes a refresh cost O(new records)
 * instead of O(tree).
 *
 * A record counts as consumed only once its terminating newline is there: a writer
 * appends the whole line in one write, so an unterminated tail is either a crash
 * artifact or an append still in flight, and in both cases the bytes are read again
 * next time rather than folded into the offset.
 */
typedef struct SfLayer {
    char  *dir;
    gsize  nodes_off;
    gsize  tags_off;
    gsize  anchors_off;
} SfLayer;

/* Boxed, not inline in the array: a caller holds the record it got while it reads a
 * whole log, and adding the next layer must not move it. */
static GPtrArray *sf_layers;

/* Which dir each loaded node's record came from, for the duplicate-id report. One
 * cold start loads the whole stack — sf_snap_load takes the bottom layer and resets
 * this, then each sf_snap_load_overlay adds its own layer on top; a process that
 * minted its tree gets the table from sf_layer_note_writer instead. */
static GHashTable *sf_node_origin;   /* uint id -> char* dir (owned) */

/* The record for @dir, created (offsets 0) the first time this process reads or
 * writes it. */
static SfLayer *sf_layer_get(const char *dir)
{
    SfLayer *l;

    if (!sf_layers) {
        sf_layers = g_ptr_array_new_with_free_func(g_free);
    }
    for (guint i = 0; i < sf_layers->len; i++) {
        l = g_ptr_array_index(sf_layers, i);
        if (!strcmp(l->dir, dir)) {
            return l;
        }
    }
    l = g_new0(SfLayer, 1);
    l->dir = g_strdup(dir);
    g_ptr_array_add(sf_layers, l);
    return l;
}

/*
 * This process has just committed a record into @dir, so from now on it is one of the
 * writers of that shared log — register the layer (offsets 0) so a later refresh reads
 * what the OTHER writers append to it.
 *
 * Without this, a process that MINTED the tree instead of loading it (root promote into
 * a fresh snap.dir; it never runs sf_snap_load / sf_snap_load_overlay) has no layer at
 * all, and sf_snap_find_refresh answers "no such node" for every node another QEMU
 * mints — the creator and the cold-starters would not have the same reach into one
 * co-written tree.
 *
 * Offsets start at 0 on purpose: the refresh then re-reads this process' OWN lines too,
 * and each of those takes the known-id-without-origin path in sf_load_node_rec (a tag or
 * anchor line of its own is likewise absorbed as the idempotent case). No second rule.
 */
static void sf_layer_note_writer(const char *dir)
{
    if (!sf_node_origin) {
        sf_node_origin = g_hash_table_new_full(g_direct_hash, g_direct_equal,
                                               NULL, g_free);
    }
    sf_layer_get(dir);
}

/* A cold start loads a whole stack from the bottom up, so sf_snap_load resets the
 * table and each sf_snap_load_overlay adds its own layer on top. */
static void sf_layers_reset(void)
{
    if (!sf_layers) {
        return;
    }
    for (guint i = 0; i < sf_layers->len; i++) {
        g_free(((SfLayer *)g_ptr_array_index(sf_layers, i))->dir);
    }
    g_ptr_array_set_size(sf_layers, 0);
}

/* Read <dir>/<name> from @off to EOF into a fresh buffer (*len bytes, caller frees).
 * A file that is not there is *len = 0: a write domain on its first boot has no log
 * yet, and one may appear later. */
static bool sf_log_tail(const char *dir, const char *name, gsize off,
                        gchar **buf, gsize *len, Error **errp)
{
    g_autofree char *path = g_build_filename(dir, name, NULL);
    struct stat st;
    ssize_t got;
    int fd;

    *buf = NULL;
    *len = 0;
    fd = open(path, O_RDONLY);
    if (fd < 0) {
        if (errno == ENOENT) {
            return true;
        }
        error_setg_errno(errp, errno, "sf_snap_load: open %s", path);
        return false;
    }
    if (fstat(fd, &st) < 0) {
        error_setg_errno(errp, errno, "sf_snap_load: stat %s", path);
        close(fd);
        return false;
    }
    if ((gsize)st.st_size > off) {
        *len = (gsize)st.st_size - off;
        *buf = g_malloc(*len);
        got = pread(fd, *buf, *len, (off_t)off);
        if (got < 0) {
            error_setg_errno(errp, errno, "sf_snap_load: read %s", path);
            g_free(*buf);
            *buf = NULL;
            *len = 0;
            close(fd);
            return false;
        }
        *len = (gsize)got;
    }
    close(fd);
    return true;
}

/* ---- the opaque (tag -> node) table ---- */

/* tag -> node id: this process's bindings plus everything tags.log brought in at load.
 * Keyed by the tag because that is the unique side (git-tag semantics: a tag names
 * exactly one node, a node may carry several names) — the uniqueness guard and the
 * load-time duplicate check are then one lookup each.
 * @sf_tags_unwritten holds the bindings whose tags.log line is not on disk yet: their
 * node has not been promoted, and a tag line may never precede its node record. Both
 * tables own their key strings. */
static GHashTable *sf_tags;
static GHashTable *sf_tags_unwritten;

/* The last node this process minted, and whether it has minted one at all — what
 * `sf_tag <value>` (no `node=`) binds onto. Zero is a real id (the shared root), so
 * the flag carries "none yet" rather than a sentinel id. */
static uint32_t sf_last_minted;
static bool sf_have_minted;

void sf_snap_tag_minted(uint32_t id)
{
    sf_last_minted = id;
    sf_have_minted = true;
}

bool sf_snap_tag_node(const char *tag, uint32_t *out)
{
    gpointer v;

    if (!sf_tags || !g_hash_table_lookup_extended(sf_tags, tag, NULL, &v)) {
        return false;
    }
    *out = GPOINTER_TO_UINT(v);
    return true;
}

/* Record @tag against @id. @on_disk = its tags.log line is already there (the load
 * side, or a caller that just appended it); otherwise the line waits for @id's
 * promote. The one write point of the table. */
static void sf_snap_tag_put(const char *tag, uint32_t id, bool on_disk)
{
    if (!sf_tags) {
        sf_tags = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
        sf_tags_unwritten = g_hash_table_new_full(g_str_hash, g_str_equal,
                                                  g_free, NULL);
    }
    g_hash_table_insert(sf_tags, g_strdup(tag), GUINT_TO_POINTER(id));
    if (!on_disk) {
        g_hash_table_insert(sf_tags_unwritten, g_strdup(tag),
                            GUINT_TO_POINTER(id));
    }
}

/*
 * Tag bindings live in their own append-only log (<dir>/tags.log), one per line, so
 * that a second QEMU promoting into the same snap.dir never rewrites a file another
 * one is also writing — manifest.json holds no tag table.
 *
 * Line = "<id> <tag> <crc08x>\n" where <crc> = crc32c over the payload (the two
 * fields up to the last space). A tag is an opaque byte string and may hold spaces or
 * even a newline, so it is escaped into ONE whitespace-free token first: '\' -> "\\"
 * and every byte outside printable ASCII -> "\xHH". The record then has the same shape
 * as a node record — fixed token count, trailing crc — and both readers (here and
 * Rust-side snaptree) just split it on spaces. Same durability discipline as
 * nodes.log: one write + fsync, never rewritten, a truncated tail line dropped.
 */
#define SF_TAG_LOG_NAME "tags.log"

static char *sf_tag_escape(const char *tag)
{
    GString *s = g_string_new(NULL);
    const unsigned char *p;

    for (p = (const unsigned char *)tag; *p; p++) {
        if (*p == '\\') {
            g_string_append(s, "\\\\");
        } else if (*p > 0x20 && *p < 0x7f) {
            g_string_append_c(s, (char)*p);
        } else {
            g_string_append_printf(s, "\\x%02x", *p);
        }
    }
    return g_string_free(s, FALSE);
}

/* Inverse of sf_tag_escape; NULL on a malformed escape. */
static char *sf_tag_unescape(const char *tok)
{
    GString *s = g_string_new(NULL);
    const char *p = tok;

    while (*p) {
        if (*p != '\\') {
            g_string_append_c(s, *p++);
        } else if (p[1] == '\\') {
            g_string_append_c(s, '\\');
            p += 2;
        } else if (p[1] == 'x' && g_ascii_isxdigit(p[2]) && g_ascii_isxdigit(p[3])) {
            g_string_append_c(s, (char)(g_ascii_xdigit_value(p[2]) * 16 +
                                        g_ascii_xdigit_value(p[3])));
            p += 4;
        } else {
            g_string_free(s, TRUE);
            return NULL;
        }
    }
    return g_string_free(s, FALSE);
}

/* Append one binding to <dir>/tags.log (O_APPEND + fsync = the commit point). */
static int sf_tag_log_append(const char *dir, uint32_t id, const char *tag,
                             Error **errp)
{
    g_autofree char *esc = sf_tag_escape(tag);
    g_autofree char *payload = g_strdup_printf("%u %s", id, esc);
    g_autofree char *line =
        g_strdup_printf("%s %08x\n", payload,
                        crc32c(0, (const uint8_t *)payload, strlen(payload)));
    g_autofree char *path = g_build_filename(dir, SF_TAG_LOG_NAME, NULL);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    int ret = -1;

    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_persist: open %s", path);
        return -1;
    }
    if (sf_write_all(fd, line, strlen(line)) < 0) {
        error_setg_errno(errp, errno, "sf_persist: append %s", path);
    } else if (fsync(fd) < 0) {
        error_setg_errno(errp, errno, "sf_persist: fsync %s", path);
    } else {
        ret = 0;
    }
    close(fd);
    return ret;
}

/* Append the lines of every binding that was waiting on @id's promote. Called AFTER
 * @id's node record is on disk, so a reader that sees a binding always finds its
 * node. */
static int sf_tag_log_flush(const char *dir, uint32_t id, Error **errp)
{
    GHashTableIter it;
    gpointer k, v;

    if (!sf_tags_unwritten) {
        return 0;
    }
    g_hash_table_iter_init(&it, sf_tags_unwritten);
    while (g_hash_table_iter_next(&it, &k, &v)) {
        if (GPOINTER_TO_UINT(v) != id) {
            continue;
        }
        if (sf_tag_log_append(dir, id, k, errp) < 0) {
            return -1;
        }
        g_hash_table_iter_remove(&it);
    }
    return 0;
}

/* Parse one tags.log line (@len bytes, no '\n'): "<id> <esc_tag> <crc08x>". Returns
 * the unescaped tag (caller frees) with *id set, or NULL when the line is malformed
 * or fails its crc. The escaped tag holds no space, so the split is exact. */
static char *sf_tag_record_parse(const char *line, size_t len, uint32_t *id)
{
    g_autofree char *copy = g_strndup(line, len);
    g_auto(GStrv) tok = g_strsplit(copy, " ", 3);
    size_t plen;
    char *end;
    uint64_t v;

    if (g_strv_length(tok) != 3) {
        return NULL;
    }
    plen = strlen(tok[0]) + 1 + strlen(tok[1]);
    if (crc32c(0, (const uint8_t *)copy, plen) !=
        (uint32_t)g_ascii_strtoull(tok[2], &end, 16) || *end) {
        return NULL;
    }
    v = g_ascii_strtoull(tok[0], &end, 10);
    if (*end || v > UINT32_MAX) {
        return NULL;
    }
    *id = (uint32_t)v;
    return sf_tag_unescape(tok[1]);
}

/* Read what is new in <@lay->dir>/tags.log into the process table, continuing from
 * @lay->tags_off. No file = this dir binds no tags (a tree that never used one, or a
 * write domain on its first boot).
 *
 * The one invariant the table has is that a tag names exactly one node, so a tag
 * found on two DIFFERENT ids stops the load naming the tag and both ids — a consumer
 * that resolves it would otherwise silently get whichever line came last. The same
 * binding twice is the idempotent case (a re-registration, or this process reading
 * back a line it appended itself) and is absorbed. */
static int sf_tag_log_load(SfLayer *lay, Error **errp)
{
    g_autofree gchar *buf = NULL;
    gsize blen = 0;
    const char *p;

    if (!sf_log_tail(lay->dir, SF_TAG_LOG_NAME, lay->tags_off, &buf, &blen, errp)) {
        return -1;
    }
    if (!blen) {
        return 0;
    }
    for (p = buf; p < buf + blen; ) {
        const char *nl = memchr(p, '\n', (size_t)(buf + blen - p));
        uint32_t id = 0, bound;
        g_autofree char *tag = NULL;

        if (!nl) {
            break;   /* no newline yet: a crash tail, or an append still in flight */
        }
        tag = sf_tag_record_parse(p, (size_t)(nl - p), &id);
        if (!tag) {
            error_setg(errp, "sf_snap_load: %s/" SF_TAG_LOG_NAME ": malformed record",
                       lay->dir);
            return -1;
        }
        if (sf_snap_tag_node(tag, &bound) && bound != id) {
            error_setg(errp, "sf_snap_load: %s/" SF_TAG_LOG_NAME ": tag '%s' names node "
                       "%u and node %u — a tag is a unique name for exactly one node",
                       lay->dir, tag, bound, id);
            return -1;
        }
        sf_snap_tag_put(tag, id, true);
        p = nl + 1;
    }
    lay->tags_off += (gsize)(p - buf);
    return 0;
}


/*
 * The anchor layer on disk. Same two-file shape as everything else here: an
 * append-only <dir>/anchors.log naming the anchors, and one immutable
 * <dir>/anchors/<id>.delta per anchor holding the delta itself.
 *
 * Log line = "<id> <parent anchor id> <items> <delta crc08x> <crc08x>\n", the
 * trailing crc32c over the payload (the four fields up to the last space) — a
 * node record's shape, so both readers just split on spaces. The delta crc is
 * checked when the delta itself is read. The delta file goes down FIRST (tmp +
 * rename, so it is either whole or absent) and the log line after it, which
 * makes the line the commit point: a reader that sees an anchor finds its
 * delta. Two workers anchoring the same node compute the same delta, so the
 * second rename is harmless and the second log line is absorbed at load; two
 * DIFFERENT parents for one id is not that and stops the load.
 *
 * A delta names each copy by (node id, index in that node's store), never by
 * slot: slots are handed out per process as stores are opened on demand.
 */
#define SF_ANCHOR_LOG_NAME "anchors.log"

static int sf_anchor_delta_write(const char *dir, uint32_t id,
                                 const uint32_t *w, size_t n_items,
                                 uint32_t *crc_out, Error **errp)
{
    g_autofree char *adir = g_build_filename(dir, "anchors", NULL);
    g_autofree char *name = g_strdup_printf("anchors/%u.delta", id);
    g_autofree char *path = g_build_filename(dir, name, NULL);
    g_autofree char *tmp = g_strdup_printf("%s.tmp%d", path, (int)getpid());
    size_t bytes = n_items * SF_ANCHOR_DISK_U32 * sizeof(uint32_t);
    int fd, ret = -1;

    if (g_mkdir_with_parents(adir, 0700) < 0) {
        error_setg_errno(errp, errno, "sf_snap_anchor: mkdir %s", adir);
        return -1;
    }
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_snap_anchor: open %s", tmp);
        return -1;
    }
    if (sf_write_all(fd, w, bytes) < 0) {
        error_setg_errno(errp, errno, "sf_snap_anchor: write %s", tmp);
    } else if (fsync(fd) < 0) {
        error_setg_errno(errp, errno, "sf_snap_anchor: fsync %s", tmp);
    } else if (rename(tmp, path) < 0) {
        error_setg_errno(errp, errno, "sf_snap_anchor: rename %s", path);
    } else {
        ret = 0;
    }
    close(fd);
    if (ret < 0) {
        unlink(tmp);
        return -1;
    }
    *crc_out = crc32c(0, (const uint8_t *)w, bytes);
    return 0;
}

static int sf_anchor_log_append(const char *dir, uint32_t id, uint32_t parent,
                                size_t n_items, uint32_t crc, Error **errp)
{
    g_autofree char *payload = g_strdup_printf("%u %u %zu %08x", id, parent,
                                               n_items, crc);
    g_autofree char *line =
        g_strdup_printf("%s %08x\n", payload,
                        crc32c(0, (const uint8_t *)payload, strlen(payload)));
    g_autofree char *path = g_build_filename(dir, SF_ANCHOR_LOG_NAME, NULL);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    int ret = -1;

    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_snap_anchor: open %s", path);
        return -1;
    }
    if (sf_write_all(fd, line, strlen(line)) < 0) {
        error_setg_errno(errp, errno, "sf_snap_anchor: append %s", path);
    } else if (fsync(fd) < 0) {
        error_setg_errno(errp, errno, "sf_snap_anchor: fsync %s", path);
    } else {
        ret = 0;
    }
    close(fd);
    return ret;
}

/* Put every anchor this process declared whose node is already on disk into
 * @dir. An anchor's delta names its own ancestors' copies, and those are
 * persisted before it is, so a node on disk means its delta can be written. */
int sf_snap_anchor_flush(const char *dir, Error **errp)
{
    size_t n_pending;
    const uint32_t *pending = sf_anchor_unwritten(&n_pending);
    g_autofree uint32_t *ids = g_memdup2(pending, n_pending * sizeof(uint32_t));

    for (size_t i = 0; i < n_pending; i++) {
        SfSnapNode *a = sf_node_find(ids[i]);
        uint32_t *w = NULL, crc = 0;
        size_t n_items = 0;

        if (!a || a->state != SF_SNAP_PERSISTED) {
            continue;               /* waits for the node's own promote */
        }
        if (!sf_anchor_delta_ondisk(a, &w, &n_items)) {
            error_setg(errp, "sf_snap_anchor: anchor %u names a copy whose store "
                       "is gone", ids[i]);
            return -1;
        }
        if (sf_anchor_delta_write(dir, ids[i], w, n_items, &crc, errp) < 0 ||
            sf_anchor_log_append(dir, ids[i], sf_anchor_nearest(a->parent)->id,
                                 n_items, crc, errp) < 0) {
            g_free(w);
            return -1;
        }
        g_free(w);
        sf_anchor_mark_written(ids[i]);
    }
    return 0;
}

/* Read what is new in <@lay->dir>/anchors.log. Runs after the node log of the
 * same layer: an anchor id that names no node is one whose subtree was deleted
 * (the log is never rewritten), and is dropped. */
static int sf_anchor_log_load(SfLayer *lay, Error **errp)
{
    g_autofree gchar *buf = NULL;
    gsize blen = 0;
    const char *p;

    if (!sf_log_tail(lay->dir, SF_ANCHOR_LOG_NAME, lay->anchors_off, &buf,
                     &blen, errp)) {
        return -1;
    }
    if (!blen) {
        return 0;
    }
    for (p = buf; p < buf + blen; ) {
        const char *nl = memchr(p, '\n', (size_t)(buf + blen - p));
        g_autofree char *copy = NULL;
        g_auto(GStrv) tok = NULL;
        uint64_t id, parent, items, dcrc;
        size_t plen;
        char *end;

        if (!nl) {
            break;   /* no newline yet: a crash tail, or an append in flight */
        }
        copy = g_strndup(p, (size_t)(nl - p));
        tok = g_strsplit(copy, " ", 5);
        plen = g_strv_length(tok) == 5 ?
               strlen(tok[0]) + strlen(tok[1]) + strlen(tok[2]) +
               strlen(tok[3]) + 3 : 0;
        if (!plen ||
            crc32c(0, (const uint8_t *)copy, plen) !=
            (uint32_t)g_ascii_strtoull(tok[4], &end, 16) || *end) {
            error_setg(errp, "sf_snap_load: %s/" SF_ANCHOR_LOG_NAME
                       ": malformed record", lay->dir);
            return -1;
        }
        id = g_ascii_strtoull(tok[0], NULL, 10);
        parent = g_ascii_strtoull(tok[1], NULL, 10);
        items = g_ascii_strtoull(tok[2], NULL, 10);
        dcrc = g_ascii_strtoull(tok[3], NULL, 16);
        if (sf_anchor_load_rec((uint32_t)id, (uint32_t)parent, lay->dir,
                               (size_t)items, (uint32_t)dcrc, errp) < 0) {
            return -1;
        }
        p = nl + 1;
    }
    lay->anchors_off += (gsize)(p - buf);
    return 0;
}

/* Register @tag onto node @id (which the caller has checked exists). A node already on
 * disk gets its tags.log line appended right here (into snap.dir, the one directory
 * this run writes); one still only in memory waits for its promote.
 *
 * Git-tag semantics (人类拍板): a tag is a unique name for exactly one node; a node
 * may carry several names, a name never points at two nodes. Repointing a standing
 * name would silently rekey every consumer that resolves it, so registering a name
 * that already names a DIFFERENT node is refused; re-registering the same binding is
 * idempotent and writes nothing. */
static bool sf_snap_tag_register(const char *tag, uint32_t id)
{
    const SfSnapNode *n = sf_node_find(id);
    bool on_disk;
    const char *dir;
    uint32_t bound;
    Error *err = NULL;

    if (!n) {
        /* The last-minted node can be gone again (a temp node discarded), and then
         * there is nothing to name. */
        error_report("sf_tag: node %u is not in the loaded tree", id);
        return false;
    }
    if (sf_snap_tag_node(tag, &bound)) {
        if (bound != id) {
            error_report("sf_tag: '%s' already names node %u — a tag is a unique "
                         "name, repointing it would silently rekey every consumer; "
                         "pick another tag", tag, bound);
            return false;
        }
        fprintf(stderr, "sf-tag: '%s' already names node %u\n", tag, bound);
        return true;
    }
    on_disk = n->state == SF_SNAP_PERSISTED;
    dir = sf_config()->snap_dir;
    if (on_disk && !dir[0]) {
        error_report("sf_tag: node %u is already on disk, so the binding's home is "
                     "<snap.dir>/" SF_TAG_LOG_NAME " — and snap.dir is not set", id);
        return false;
    }
    if (on_disk && sf_tag_log_append(dir, id, tag, &err) < 0) {
        error_report_err(err);
        return false;
    }
    sf_snap_tag_put(tag, id, on_disk);
    fprintf(stderr, "sf-tag: '%s' registered onto node %u\n", tag, id);
    return true;
}

/* `sf_tag <value> [node=<id>]` — the registration seat, shared by HMP and init.script.
 * Two forms:
 *   <value>               register it onto the node this process minted LAST
 *   <value> node=<id>     register it onto the node @id names
 * The first is the everyday one: take the snapshot, then name it — `S` comes back and
 * the tag goes straight on, no id to thread through the caller. The second is what an
 * old tree needs: its nodes were minted by a run that is long gone. Either way the id
 * is checked against the loaded tree rather than trusted: the table IS the answer to
 * "which snapshot", so an id naming no node would key the answer onto nothing.
 *
 * A tag is an opaque byte string and may contain spaces, so only the LAST word is
 * looked at for `node=` and everything before it is the tag — splitting on every
 * space would silently truncate the tags the first form accepts. */
bool sf_snap_tag_cmd(const char *args)
{
    g_autofree char *dup = g_strdup(args ? args : "");
    char *v = g_strstrip(dup);
    char *last = v + strlen(v);
    const char *idstr;
    char *end;
    uint64_t id;

    if (!*v) {
        error_report("sf_tag: `sf_tag <value> [node=<id>]` — no value to register");
        return false;
    }
    while (last > v && !g_ascii_isspace(last[-1])) {
        last--;
    }
    if (!g_str_has_prefix(last, "node=")) {
        if (!sf_have_minted) {
            error_report("sf_tag: '%s' — this process has not minted a snapshot yet, "
                         "so there is no node to name. Take the snapshot first, or "
                         "say which one: `sf_tag %s node=<id>`", v, v);
            return false;
        }
        return sf_snap_tag_register(v, sf_last_minted);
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
    return sf_snap_tag_register(v, (uint32_t)id);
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
static int sf_node_record_payload(const SfSnapNode *n, const SfDevCapture *dev,
                                  char *buf, size_t bufsz)
{
    return snprintf(buf, bufsz,
                    "%u %lld %u %" PRIu64 " %" PRIu64 " %u%s%s",
                    n->id,
                    (long long)(n->parent ? (int64_t)n->parent->id : -1LL),
                    n->depth,
                    (uint64_t)n->kvm.tsc,
                    /* dev_len is the presence signal (load keys on it, not crc):
                     * both fields track stream != NULL together so a real stream
                     * whose crc happens to be 0 is not misread as absent. */
                    (uint64_t)(dev->stream ? dev->stream_len : 0),
                    sf_dev_crc(dev), n->disk ? " " : "",
                    n->disk ? sf_disk_snapshot_name(n->disk) : "");
}

/* Full record line (payload + crc + newline) into @buf; return its length. */
static int sf_node_record_line(const SfSnapNode *n, const SfDevCapture *dev,
                               char *buf, size_t bufsz)
{
    char payload[160];
    int plen = sf_node_record_payload(n, dev, payload, sizeof(payload));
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
        if (w == 0) {
            errno = EIO;
            return -1;
        }
        p += w;
        len -= (size_t)w;
    }
    return 0;
}

/* Find the committed end under the append lock. A reader's offset always ends
 * at a newline, so truncating an incomplete tail leaves its offset valid. */
static int sf_node_log_recover(int fd)
{
    char buf[256];
    off_t size = lseek(fd, 0, SEEK_END);
    off_t end = size;

    if (size < 0) {
        return -1;
    }

    while (end > 0) {
        size_t len = MIN((off_t)sizeof(buf), end);
        off_t start = end - len;
        ssize_t got = RETRY_ON_EINTR(pread(fd, buf, len, start));

        if (got != (ssize_t)len) {
            if (got >= 0) {
                errno = EIO;
            }
            return -1;
        }
        for (size_t i = len; i > 0; i--) {
            if (buf[i - 1] == '\n') {
                off_t committed = start + i;
                return committed == size ? 0 : ftruncate(fd, committed);
            }
        }
        end = start;
    }
    return size == 0 ? 0 : ftruncate(fd, 0);
}

/* Serialize tail recovery and append on the log inode, including short writes.
 * A complete record becomes visible at its newline and durable at fsync. */
static int sf_node_log_append(const char *dir, const SfSnapNode *n,
                              const SfDevCapture *dev, Error **errp)
{
    char line[192];
    int llen = sf_node_record_line(n, dev, line, sizeof(line));
    char *path = sf_node_log_path(dir);
    int fd = open(path, O_RDWR | O_CREAT | O_APPEND, 0600);
    int ret = -1;

    if (fd < 0) {
        error_setg_errno(errp, errno, "sf_persist: open %s", path);
        goto out;
    }
    if (RETRY_ON_EINTR(flock(fd, LOCK_EX)) < 0) {
        error_setg_errno(errp, errno, "sf_persist: lock %s", path);
        goto out;
    }
    if (sf_persist_sync_path(dir, O_DIRECTORY, errp) < 0) {
        goto out;
    }
    if (sf_node_log_recover(fd) < 0) {
        error_setg_errno(errp, errno, "sf_persist: recover tail of %s", path);
        goto out;
    }
    if (n->disk && sf_config()->fault_inject_disk_stage == SF_DISK_FAULT_BEFORE_PUBLISH) {
        fprintf(stderr, "sf-disk-test: publication paused before-publish node=%u log=%s\n",
                n->id, path);
        raise(SIGSTOP);
    }
    if (sf_write_all(fd, line, llen) < 0) {
        error_setg_errno(errp, errno, "sf_persist: append %s", path);
        goto out;
    }
    if (RETRY_ON_EINTR(fsync(fd)) < 0) {
        error_report("sf_persist: commit status unknown for node %u in %s: %s",
                     n->id, path, strerror(errno));
        exit(EXIT_FAILURE);
    }
    if (n->disk && sf_config()->fault_inject_disk_stage == SF_DISK_FAULT_AFTER_SYNC) {
        fprintf(stderr, "sf-disk-test: publication paused after-sync node=%u log=%s\n",
                n->id, path);
        raise(SIGSTOP);
    }
    sf_layer_note_writer(dir);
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

    qdict_put_int(man, "version", sf_disk_enabled() ?
                  SF_DISK_MANIFEST_VERSION : SF_MANIFEST_VERSION);
    if (sf_disk_enabled()) {
        qdict_put(man, "disk", sf_disk_manifest());
    }
    qdict_put_int(man, "page_size", qemu_real_host_page_size());
    /* The tree's self-description (see the builders above). No version bump: an
     * older reader ignores the keys, and a tree without them describes nothing —
     * which is exactly what the load side is told by their absence. */
    qdict_put(man, "machine", sf_manifest_machine());
    qdict_put(man, "image", sf_manifest_image());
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
    if (ret == 0) {
        ret = sf_persist_sync_path(mpath, 0, errp);
    }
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
 * rewrites manifest.json and nothing else, atomically. Tags are untouched — they live
 * in tags.log and are registered with `sf_tag`. The "image" group names the
 * kernel/initrd of THIS run.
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
            "run\n", tree);
    return true;
}

/* Publish pending nodes parent-first and retry tag writes for committed nodes. */
static int sf_persist_promote_subtree(SfSnapNode *n, const char *dir,
                                      const char *ro_chain, Error **errp)
{
    SfSnapNode *child;

    if (n->state != SF_SNAP_PERSISTED) {
        if (sf_snap_promote(n, dir, ro_chain, errp) < 0) {
            return -1;
        }
    } else if (sf_tag_log_flush(dir, n->id, errp) < 0) {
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
 * on top of others claim its manifest header (records @ro_chain), so a cold-start given
 * only @dir resolves the layers under it — no promote writes it there, since every node
 * below is already PERSISTED. Single-dir: sf_snap_promote(root) claims the header
 * itself, so this only needs the dirs. Shared by persist (P) and durable snapshot (S). */
int sf_snap_persist_prepare(const char *dir, const char *ro_chain, Error **errp)
{
    if (sf_persist_ensure_dirs(dir, errp) < 0) {
        return -1;
    }
    return sf_manifest_claim(dir, ro_chain, ro_chain != NULL, errp);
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
    if (sf_persist_promote_subtree(root, dir, ro_chain, errp) < 0) {
        return -1;
    }
    return sf_snap_anchor_flush(dir, errp);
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
    int ret;

    if (!root->ram.data || root->ram.map_len != sf_blocks_root_len()) {
        error_setg(errp, "sf_snap_promote: root backing missing/short");
        g_free(path);
        return -1;
    }
    if (root->ram.backing == SF_BACKING_FILE && root->ram.path &&
        !strcmp(root->ram.path, path)) {
        ret = sf_rootstore_seal(&root->ram, errp);
        g_free(path);
        return ret;
    }

    /* 方案Y: no write mapping. The root's slots keep their address, so nothing
     * that names them needs to hear about the swap. */
    ret = sf_rootstore_to_file(&root->ram, path, errp);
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
     * versions[] entry and every anchor delta naming one of these copies names
     * it by slot number. */
    ret = sf_ramstore_to_file(&n->ram, path, errp);
    if (ret == 0 && !sealed_in_place) {
        sf_promote_copy_bytes += (uint64_t)n->ram.n_pages * psize;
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
        } else if (n->lazy.dir) {
            /* Loaded but not opened yet: its files are where its record came from,
             * which for an ancestor out of a read-only layer is not @dir. */
            if (n->parent) {
                snprintf(name, sizeof(name), "nodes/%u.ram", n->id);
                path = g_build_filename(n->lazy.dir, name, NULL);
            } else {
                path = g_build_filename(n->lazy.dir, "root.ram", NULL);
            }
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
    g_autoptr(GBytes) packed = NULL;
    SfDevCapture disk_dev = { 0 };
    const SfDevCapture *dev;

    if (!node) {
        error_setg(errp, "sf_snap_promote: node required");
        return -EINVAL;
    }
    if (node->state == SF_SNAP_PERSISTED) {
        if (sf_tag_log_flush(dir, node->id, errp) < 0) {
            return -1;
        }
        return sf_snap_anchor_flush(dir, errp);
    }
    if (node->parent && node->parent->state != SF_SNAP_PERSISTED) {
        error_setg(errp, "sf_snap_promote: parent %u is not persisted",
                   node->parent->id);
        return -EINVAL;
    }
    dev = &node->dev;
    if (sf_disk_enabled()) {
        BQL_LOCK_GUARD();

        if (!node->disk) {
            error_setg(errp, "sf-disk: node %u has no sealed image", node->id);
            return -EINVAL;
        }
        if (!sf_disk_sync_snapshot(node, dir, errp)) {
            return -EIO;
        }
        packed = sf_disk_pack_dev(node);
        disk_dev.stream = (uint8_t *)g_bytes_get_data(packed, &disk_dev.stream_len);
        dev = &disk_dev;
    }
    if (sf_persist_ensure_dirs(dir, errp) < 0) {
        return -1;
    }
    /* Root promote establishes the workdir, so it is the one that may write the
     * header. Everyone else inherits it — the header is tree-level and stable, so a
     * later writer only checks itself against it (once) and appends its record. */
    if (sf_manifest_claim(dir, node->parent ? ro_chain : NULL,
                          !node->parent || (sf_disk_enabled() && ro_chain), errp) < 0) {
        return -1;
    }
    if (!node->parent) {
        if (sf_promote_root_ram(node, dir, errp) < 0) {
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
    if (sf_persist_dev(dir, dname, dev, errp) < 0) {
        return -1;
    }
    if (node->parent) {
        g_autofree char *nodes_dir = g_build_filename(dir, "nodes", NULL);

        if (sf_persist_sync_path(nodes_dir, O_DIRECTORY, errp) < 0) {
            return -1;
        }
    }
    /* Commit point: append THIS node's record only. We never rewrite the log, so
     * sibling branches promoted before/after are preserved (snapshot-tree.md
     * §5.1 — the bug where a later promote rewrote manifest.json to a single
     * lineage and erased the sibling). fsync makes the append durable. */
    if (sf_node_log_append(dir, node, dev, errp) < 0) {
        return -1;
    }
    node->state = SF_SNAP_PERSISTED;
    /* Its tag bindings go on disk after that record, never before: tags.log is
     * append-only too, so a reader that reaches a binding always finds the node it
     * names. Untagged nodes append nothing. */
    if (sf_tag_log_flush(dir, node->id, errp) < 0) {
        return -1;
    }
    /* Same ordering rule for the anchor layer: a node's anchor record reaches
     * disk after the node's own, so a reader that sees the anchor finds it. */
    if (sf_snap_anchor_flush(dir, errp) < 0) {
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
    char disk_name[43];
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

    /* v2 adds the immutable layer name to the checksummed payload. */
    *p = '\0';
    tok = g_strsplit_set(copy, " ", 0);
    if (!tok || g_strv_length(tok) != (sf_disk_enabled() ? 7 : 6)) {
        goto out;
    }
    rec->id      = (uint32_t)g_ascii_strtoull(tok[0], NULL, 10);
    rec->parent  = (int64_t)g_ascii_strtoll(tok[1], NULL, 10);
    rec->depth   = (uint32_t)g_ascii_strtoull(tok[2], NULL, 10);
    rec->tsc     = (uint64_t)g_ascii_strtoull(tok[3], NULL, 10);
    rec->dev_len = (uint64_t)g_ascii_strtoull(tok[4], NULL, 10);
    rec->dev_crc = (uint32_t)g_ascii_strtoull(tok[5], NULL, 10);
    if (sf_disk_enabled()) {
        if (!sf_disk_layer_name_valid(tok[6]) || !rec->dev_len) {
            goto out;
        }
        memcpy(rec->disk_name, tok[6], sizeof(rec->disk_name));
    }
    ret = 0;
out:
    g_strfreev(tok);
    g_free(copy);
    return ret;
}

static const char *sf_node_origin_of(uint32_t id)
{
    const char *d = sf_node_origin ?
        g_hash_table_lookup(sf_node_origin, GUINT_TO_POINTER(id)) : NULL;

    return d ? d : "(a tree already in memory)";
}

static SfSnapNode *sf_load_node_rec(const SfNodeRec *rec, GHashTable *byid,
                                    const char *dir, Error **errp)
{
    SfSnapNode *n;

    if (g_hash_table_contains(byid, GUINT_TO_POINTER(rec->id))) {
        /* A record this process appended itself, read back by a refresh: promote
         * writes into the same shared log, and a refresh reads whatever landed past
         * its offset. sf_node_origin holds only nodes that came OFF disk, so a known
         * id with no origin is one this process minted — record where its line
         * lives now and hand the node back unchanged. */
        if (!g_hash_table_contains(sf_node_origin, GUINT_TO_POINTER(rec->id))) {
            g_hash_table_insert(sf_node_origin, GUINT_TO_POINTER(rec->id),
                                g_strdup_printf("%s/" SF_NODE_LOG_NAME, dir));
            return g_hash_table_lookup(byid, GUINT_TO_POINTER(rec->id));
        }
        /* Two records for one id would silently make the second shadow the first in
         * the tree index, and every restore of that id would then land on whichever
         * won. Under one shared snap.dir this is what a worker_id collision looks
         * like: the id's high byte is vm.worker_id, so two QEMUs configured alike
         * mint the same composite ids (node.h «Composite node id»). */
        error_setg(errp, "sf_snap_load: node id %u appears twice — already loaded from "
                   "%s, again in %s/" SF_NODE_LOG_NAME "; QEMUs sharing one snap.dir "
                   "need different vm.worker_id (the id's high byte)",
                   rec->id, sf_node_origin_of(rec->id), dir);
        return NULL;
    }
    n = g_new0(SfSnapNode, 1);

    n->id = rec->id;
    sf_node_observe_id(n->id);
    n->depth = rec->depth;
    n->kvm.tsc = rec->tsc;
    n->state = SF_SNAP_PERSISTED;
    n->ram.fd = -1;
    n->ram.s0 = SF_SLOT_NONE;
    /* The record is all that is read here; the .ram and .dev files behind it are
     * opened on demand (sf_snap_open_path). */
    n->lazy.dir = g_strdup(dir);
    n->lazy.dev_len = rec->dev_len;
    n->lazy.dev_crc = rec->dev_crc;
    QLIST_INIT(&n->children);

    if (rec->parent >= 0) {
        SfSnapNode *parent = g_hash_table_lookup(byid,
                                                 GUINT_TO_POINTER((uint32_t)rec->parent));
        if (!parent) {
            error_setg(errp, "sf_snap_load: node %u parent %" PRId64 " not seen "
                       "yet (log not parent-before-child?)", n->id, rec->parent);
            g_free(n->lazy.dir);
            g_free(n);
            return NULL;
        }
        n->parent = parent;
        QLIST_INSERT_HEAD(&parent->children, n, sibling);
    }
    if (sf_disk_enabled()) {
        n->disk = sf_disk_snapshot_from_record(dir, rec->disk_name);
    }
    g_hash_table_insert(byid, GUINT_TO_POINTER(n->id), n);
    g_hash_table_insert(sf_node_origin, GUINT_TO_POINTER(n->id),
                        g_strdup_printf("%s/" SF_NODE_LOG_NAME, dir));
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
                       uint32_t want_crc, SfSnapNode *node, Error **errp)
{
    SfDevCapture *dev = &node->dev;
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
    if (node->disk) {
        ret = sf_disk_unpack_dev(node, buf, len, errp) ? 0 : -1;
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

/* ---- open on demand ------------------------------------------------------ */

/* Stores this process has opened and the bytes of node file they map. The read-out
 * that says a cold start opened the target's own path and not the whole layer: a
 * worker sharing a snap.dir pays nothing for the nodes its neighbours minted. */
static uint64_t sf_stores_opened;
static uint64_t sf_store_bytes_opened;

int sf_snap_node_open_ram(SfSnapNode *n, Error **errp)
{
    if (!n->lazy.dir || n->lazy.ram_open || !n->parent) {
        return 0;          /* minted here, already open, or root (root.ram is mapped) */
    }
    if (sf_load_node_ram(n->lazy.dir, n, errp) < 0) {
        return -1;
    }
    n->lazy.ram_open = true;
    sf_stores_opened++;
    sf_store_bytes_opened += (uint64_t)n->ram.n_pages * qemu_real_host_page_size();
    return 0;
}

static int sf_snap_node_open_dev(SfSnapNode *n, Error **errp)
{
    char dname[32];

    if (n->parent) {
        snprintf(dname, sizeof(dname), "nodes/%u.dev", n->id);
    } else {
        snprintf(dname, sizeof(dname), "root.dev");
    }
    /* A failure leaves the node device-pending with its (valid) diff store open, so
     * a second try reads the same .dev and fails the same way. */
    if (sf_load_dev(n->lazy.dir, dname, n->lazy.dev_len, n->lazy.dev_crc,
                    n, errp) < 0) {
        return -1;
    }
    g_free(n->lazy.dir);
    n->lazy.dir = NULL;
    return 0;
}

static void sf_store_path_report(SfSnapNode *dst)
{
    fprintf(stderr, "sf-store: path id=%u depth=%u opened=%" PRIu64
            " bytes=%" PRIu64 "\n", dst->id, dst->depth, sf_stores_opened,
            sf_store_bytes_opened);
}

int sf_snap_open_path(SfSnapNode *dst, Error **errp)
{
    if (!dst->lazy.dir) {
        return 0;
    }
    if (sf_snap_open_path_ram(dst, errp) < 0) {
        return -1;
    }
    return sf_snap_node_open_dev(dst, errp);
}

int sf_snap_open_path_ram(SfSnapNode *dst, Error **errp)
{
    g_autoptr(GPtrArray) path = g_ptr_array_new();
    bool opened = false;

    /* ponytail: a full chain walk per call (a node can have its store opened alone,
     * so "pending ones are the deepest stretch" does not hold here). Callers are a
     * cross restore that picked an anchor and an anchor declaration, both of which
     * walk the chain anyway. */
    for (SfSnapNode *n = dst; n; n = n->parent) {
        if (n->parent && n->lazy.dir && !n->lazy.ram_open) {
            g_ptr_array_add(path, n);
        }
    }
    for (guint k = path->len; k-- > 0; ) {
        if (sf_snap_node_open_ram(g_ptr_array_index(path, k), errp) < 0) {
            return -1;
        }
        opened = true;
    }
    if (opened) {
        sf_store_path_report(dst);
    }
    return 0;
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

/* ---- one directory, one manifest (02-H5 / 02-H6) ------------------------- */

/* The kernel and rootfs the tree in @dir was built from, against this run's. Path +
 * size only: the same bytes rebuilt once carry a new mtime, and a check that fired on
 * that would refuse a run that is in fact identical (02-H7). */
static int sf_manifest_check_image(const char *dir, QDict *man, Error **errp)
{
    QDict *rec = qobject_to(QDict, qdict_get(man, "image"));
    QDict *live = sf_manifest_image();
    static const char *const keys[] = { "kernel", "initrd" };
    int ret = 0;

    for (size_t i = 0; i < ARRAY_SIZE(keys) && ret == 0; i++) {
        QDict *a = rec ? qobject_to(QDict, qdict_get(rec, keys[i])) : NULL;
        QDict *b = qobject_to(QDict, qdict_get(live, keys[i]));
        const char *pa = a ? qdict_get_try_str(a, "path") : NULL;
        const char *pb = b ? qdict_get_try_str(b, "path") : NULL;
        int64_t sa = a ? qdict_get_try_int(a, "size", -1) : -1;
        int64_t sb = b ? qdict_get_try_int(b, "size", -1) : -1;

        if (g_strcmp0(pa, pb) || sa != sb) {
            error_setg(errp, "image.%s of the tree in %s is %s (%" PRId64 " bytes), "
                       "this run's is %s (%" PRId64 " bytes)", keys[i], dir,
                       pa ? pa : "(none)", sa, pb ? pb : "(none)", sb);
            ret = -1;
        }
    }
    qobject_unref(live);
    return ret;
}

/* The read-only layers the tree in @dir records against the ones this run stands on,
 * in order. Disagreeing here means the two writers do not even mean the same tree. */
static int sf_manifest_check_ro(const char *dir, QDict *man, const char *ro_chain,
                                Error **errp)
{
    g_auto(GStrv) mine = ro_chain ? g_strsplit(ro_chain, ":", -1) : NULL;
    QList *rec = qobject_to(QList, qdict_get(man, "ro_dirs"));
    const QListEntry *e;
    guint i = 0, n_mine = 0;

    for (char **d = mine; d && *d; d++) {
        n_mine += **d ? 1 : 0;
    }
    if (rec) {
        QLIST_FOREACH_ENTRY(rec, e) {
            QString *qs = qobject_to(QString, qlist_entry_obj(e));
            const char *want = qs ? qstring_get_str(qs) : NULL;
            const char *got = NULL;
            guint seen = 0;

            for (char **d = mine; d && *d; d++) {
                if (**d && seen++ == i) {
                    got = *d;
                }
            }
            if (g_strcmp0(want, got)) {
                error_setg(errp, "ro_dirs[%u] of the tree in %s is %s, this run's is %s",
                           i, dir, want ? want : "(none)", got ? got : "(none)");
                return -1;
            }
            i++;
        }
    }
    if (i != n_mine) {
        error_setg(errp, "the tree in %s records %u read-only layer(s), this run stands "
                   "on %u", dir, i, n_mine);
        return -1;
    }
    return 0;
}

/* Directories whose manifest this process has already checked itself against: the
 * header is a tree-level constant, so one comparison per directory is the whole check
 * and every later persist / `S` skips it (02-H6). */
static GHashTable *sf_manifest_checked;

/*
 * One directory, one manifest. Whoever creates the directory writes the header;
 * everyone who writes into it afterwards compares their own start-up against it —
 * machine shape, image identity, RAM blocks and read-only chain — and refuses to run
 * on a mismatch, naming the group that differs. @may_write says whether THIS caller is
 * the one that establishes the header when there is none (the root promote for a
 * self-contained tree, the first prepare for a layer).
 */
static int sf_manifest_claim(const char *dir, const char *ro_chain, bool may_write,
                             Error **errp)
{
    g_autofree char *mpath = g_build_filename(dir, "manifest.json", NULL);
    g_autofree gchar *jstr = NULL;
    gsize jlen = 0;
    QObject *o;
    QDict *man;
    int ret;

    if (!g_file_test(mpath, G_FILE_TEST_IS_REGULAR)) {
        return may_write ?
            sf_manifest_write_header(dir, sf_blocks_root_len(), ro_chain, errp) : 0;
    }
    if (sf_manifest_checked && g_hash_table_contains(sf_manifest_checked, dir)) {
        return 0;
    }
    if (!g_file_get_contents(mpath, &jstr, &jlen, NULL)) {
        error_setg(errp, "sf_snap: read %s", mpath);
        return -1;
    }
    o = qobject_from_json(jstr, errp);
    man = o ? qobject_to(QDict, o) : NULL;
    if (!man) {
        error_setg(errp, "sf_snap: %s is not a JSON object", mpath);
        qobject_unref(o);
        return -1;
    }
    ret = sf_disk_check_manifest(man, errp) ? sf_load_validate_machine(man, errp) : -1;
    if (ret == 0) {
        ret = sf_manifest_check_image(dir, man, errp);
    }
    if (ret == 0) {
        ret = sf_load_validate_blocks(man, errp);
    }
    if (ret == 0 && (!sf_disk_enabled() || ro_chain || !sf_cold_loaded_tree())) {
        ret = sf_manifest_check_ro(dir, man, ro_chain, errp);
    }
    qobject_unref(o);
    if (ret < 0) {
        error_prepend(errp, "sf_snap: refusing to write into %s — this run was started "
                      "differently from the tree already there: ", dir);
        return -1;
    }
    if (sf_persist_sync_path(mpath, 0, errp) < 0) {
        return -1;
    }
    if (!sf_manifest_checked) {
        sf_manifest_checked = g_hash_table_new_full(g_str_hash, g_str_equal,
                                                    g_free, NULL);
    }
    g_hash_table_insert(sf_manifest_checked, g_strdup(dir), NULL);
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
 * Read what is new in <@lay->dir>/nodes.log and graft it into @byid / @root_out,
 * continuing from @lay->nodes_off. Each line must pass its crc — a crc failure is
 * hard corruption. A tail without its newline is left for next time: a writer
 * appends the whole line in one write, so those bytes are either a crash artifact
 * or an append still in flight, and either way they are not a committed record
 * (snapshot-tree.md «promote»). Parent records precede their children in the log
 * (enforced by promote's PERSISTED-ancestor invariant and persist's pre-order
 * walk), so file order is loadable.
 *
 * Only the tree shape comes in: no store is opened and no device stream is parsed
 * (persist.h「按需开 store」).
 */
static int sf_node_log_load(SfLayer *lay, GHashTable *byid,
                            SfSnapNode **root_out, bool require_root,
                            Error **errp)
{
    gchar *buf = NULL;
    gsize blen = 0;
    SfSnapNode *root = NULL;
    const char *p;
    int ret = -1;

    if (!sf_log_tail(lay->dir, SF_NODE_LOG_NAME, lay->nodes_off, &buf, &blen, errp)) {
        return -1;
    }
    for (p = buf; p < buf + blen; ) {
        const char *nl = memchr(p, '\n', (size_t)(buf + blen - p));
        SfNodeRec rec;
        bool crc_ok;
        SfSnapNode *n;

        if (!nl) {
            break;   /* no newline yet: a crash tail, or an append still in flight */
        }
        if (sf_node_record_parse(p, (size_t)(nl - p), &rec, &crc_ok) < 0) {
            error_setg(errp, "sf_snap_load: %s/" SF_NODE_LOG_NAME ": malformed line",
                       lay->dir);
            goto out;
        }
        if (!crc_ok) {
            error_setg(errp, "sf_snap_load: %s/" SF_NODE_LOG_NAME ": crc mismatch "
                       "(corrupt record, not a crash tail)", lay->dir);
            goto out;
        }
        n = sf_load_node_rec(&rec, byid, lay->dir, errp);
        if (!n) {
            goto out;
        }
        if (!n->parent) {
            root = n;
        }
        p = nl + 1;
    }
    if (blen) {
        lay->nodes_off += (gsize)(p - buf);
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
    SfLayer *lay;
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
    if (!sf_disk_check_manifest(man, errp)) {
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

    /* Nodes live in nodes.log and tag bindings in tags.log (both append-only), not in
     * manifest.json. This is the bottom of the stack, so the origin index and the
     * per-layer read offsets both start here. */
    if (sf_node_origin) {
        g_hash_table_destroy(sf_node_origin);
    }
    sf_node_origin = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
    sf_layers_reset();
    lay = sf_layer_get(dir);
    byid = g_hash_table_new(g_direct_hash, g_direct_equal);
    if (sf_node_log_load(lay, byid, &root, true, errp) < 0 ||
        sf_tag_log_load(lay, errp) < 0 ||
        sf_anchor_log_load(lay, errp) < 0) {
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
 * layer below MUST be loaded first. Only the three append-only logs are read here — the
 * stores behind those records are opened on demand (sf_snap_open_path), and the write
 * domain's manifest is not needed (its blocks match live and its 'ro_dirs' chain was
 * already consumed to pick @base_root). */
int sf_snap_load_overlay(const char *dir, SfSnapNode *base_root, Error **errp)
{
    /* Registered even when there is no nodes.log yet: an empty snap.dir is the valid
     * first-boot state, and a refresh has to pick up what another QEMU writes into it
     * later. No overlay to graft then, but a tags.log can still be there (a binding
     * registered onto a node in a layer below). */
    SfLayer *lay = sf_layer_get(dir);
    GHashTable *byid;
    int ret;

    byid = g_hash_table_new(g_direct_hash, g_direct_equal);
    sf_index_tree(base_root, byid);
    ret = sf_node_log_load(lay, byid, NULL, false, errp);
    if (ret == 0) {
        ret = sf_tag_log_load(lay, errp);
    }
    if (ret == 0) {
        ret = sf_anchor_log_load(lay, errp);
    }
    g_hash_table_destroy(byid);
    return ret;
}

SfSnapNode *sf_snap_find_refresh(uint32_t id)
{
    SfSnapNode *n = sf_node_find(id);
    SfSnapNode *root;
    GHashTable *byid;
    Error *err = NULL;

    if (n || !sf_layers || !sf_active) {
        return n;
    }
    /* Another QEMU writing this snap.dir commits a node by appending its record
     * (plan 2026-09-10-01「协议成立」), so everything minted since this process last
     * looked is the bytes past each layer's offset. Only the tree shape comes in —
     * no store is opened, so a node another worker minted costs this one a few index
     * entries and nothing more. */
    for (root = sf_active; root->parent; root = root->parent) {
    }
    byid = g_hash_table_new(g_direct_hash, g_direct_equal);
    sf_index_tree(root, byid);
    for (guint i = 0; i < sf_layers->len; i++) {
        SfLayer *lay = g_ptr_array_index(sf_layers, i);

        if (sf_node_log_load(lay, byid, NULL, false, &err) < 0 ||
            sf_tag_log_load(lay, &err) < 0 ||
            sf_anchor_log_load(lay, &err) < 0) {
            /* A refresh is a lookup, not an operation of its own: say what went wrong
             * with the log and let the caller's own "no such node" reach the host. */
            error_report_err(err);
            break;
        }
    }
    g_hash_table_destroy(byid);
    return sf_node_find(id);
}

/* The write dir may not also be one of the read-only layers: a run either stands on
 * layers below it, or is a single-dir tree (snap.dir only). Listing the write
 * dir among the layers claims both at once. -EINVAL naming both keys when they
 * collide; 0 otherwise (either side empty = nothing to collide). */
int sf_snap_check_layers(const char *ro_dirs, const char *snap_dir, Error **errp)
{
    g_auto(GStrv) split = NULL;

    if (!ro_dirs || !*ro_dirs || !snap_dir || !*snap_dir) {
        return 0;
    }
    split = g_strsplit(ro_dirs, ":", -1);
    for (char **p = split; *p; p++) {
        if (**p && !strcmp(*p, snap_dir)) {
            error_setg(errp, "snap.dir %s is also listed in snap.ro_dirs %s — "
                       "the write dir is not a read-only layer. Single-dir mode = give "
                       "snap.dir only, with no snap.ro_dirs",
                       snap_dir, ro_dirs);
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
    sf_disk_snapshot_free(root->disk);
    g_free(root->lazy.dir);
    g_free(root->bloom);
    g_free(root->dev.stream);    /* NULL for loaded trees (stream freed after parse) */
    if (root->dev.have) {
        sf_replay_tables_destroy(&root->dev.tables);
    }
    g_free(root);
}

