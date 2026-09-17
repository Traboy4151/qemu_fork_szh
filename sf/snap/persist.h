/*
 * sf/snap/persist — snapshot-tree persistence (T6, plan 07 §1/§2, 方案 B).
 * Serialize a tree to a directory and load it back:
 *   <dir>/manifest.json     version/page_size/blocks/root_ram_len + the tree's
 *                           self-description (machine shape / kernel+rootfs identity;
 *                           see persist.c). Header only — NO nodes, NO tags here.
 *                           Written ONCE, by whoever creates the directory; every
 *                           later writer checks its own start-up against it instead
 *                           (once per process) and refuses to run on a mismatch. The
 *                           NO_RESTORE region is NOT recorded: its GPA is a
 *                           compile-time constant and its size falls from the store's
 *                           shm.buf (sf_cold_rebuild_shm).
 *   <dir>/nodes.log         append-only node log, one record per line:
 *                           id(parent composite)/parent/kind/depth/kvm_tsc/
 *                           dev_len/dev_crc + trailing crc32c; a record counts as
 *                           committed once its terminating newline is there, so a
 *                           tail without one is left for the next read
 *                           (snapshot-tree.md «root file-backed + seal»).
 *   <dir>/tags.log          append-only (tag -> node) log, one binding per line:
 *                           "<id> <tag> <crc08x>", the tag escaped into one
 *                           whitespace-free token ('\' -> "\\", every byte outside
 *                           printable ASCII -> "\xHH"). Same discipline as nodes.log
 *                           (one write + fsync, never rewritten, a tail without its
 *                           newline left for the next read). A tag line is appended
 *                           only after its node's record, so a reader that sees the
 *                           binding finds the node.
 *   <dir>/anchors.log       append-only anchor-layer log, one anchor per line:
 *                           "<id> <parent anchor id> <items> <delta crc08x> <crc08x>".
 *                           Same discipline as the other two logs. A line is appended
 *                           only after that anchor's delta file is renamed into place,
 *                           and after its node's own record, so a reader that sees an
 *                           anchor finds both. An id naming no node is a deleted
 *                           subtree's record and is dropped at load — the log, like
 *                           the others, is never rewritten.
 *   <dir>/anchors/<id>.delta  that anchor's delta against its parent anchor: 5 u32 per
 *                           item — page, then each side as (node id, index in that
 *                           node's store). Written once, tmp+rename. Slot numbers are
 *                           process local, so they are never what goes on disk.
 *   <dir>/root.ram          root full-RAM shadow, raw block-order平铺(no hdr)
 *   <dir>/root.dev          root device stream (stock vmstate; 方案 B), if kept
 *   <dir>/nodes/<id>.ram    each non-root diff store (SfRamStore FILE format)
 *   <dir>/nodes/<id>.dev    each retained non-root device stream
 * The .dev of a node is re-parsed via sf_preparse_stream when that node's store is
 * opened (方案 B cold-start重建). Device-state真实端到端对拍待 microvm (selftest 8).
 *
 * Include qemu/osdep.h before this header.
 */
#ifndef SF_SNAP_PERSIST_H
#define SF_SNAP_PERSIST_H

#include "qapi/error.h"
#include "sf/snap/node.h"

/* Persist the tree rooted at @root (must be a real root, parent==NULL) into
 * @dir (created if absent). Manifest written atomically (tmp+rename).
 * @ro_chain != NULL (the ':'-separated read-only layers this run stands on, bottom
 * first — snap.ro_dirs) makes @dir a layer ON TOP of them: everything already on disk
 * in a layer below is skipped (root.ram included), only what this run minted is
 * written, and the chain itself is recorded in the manifest so a later cold-start
 * given only @dir finds the layers under it. NULL = a self-contained single-dir tree
 * (the whole tree, root.ram included). */
int  sf_snap_persist(SfSnapNode *root, const char *dir,
                     const char *ro_chain, Error **errp);

/* Create @dir + nodes/ and, when it is a layer on top of others (@ro_chain), write its
 * manifest header. Shared by persist and durable snapshot (op `S`) so both leave a dir
 * that cold-starts on its own. */
int  sf_snap_persist_prepare(const char *dir, const char *ro_chain, Error **errp);

/* Bytes copied by promote's anon-diff → file materialization (memcpy②). Op `S`
 * (snapshot straight into its file store) seals in place and adds nothing; plain
 * `s`+`P`/`p` copies the whole diff. S7.4 measurement reads this. */
extern uint64_t sf_promote_copy_bytes;

/* Promote one node into @dir's append-only log. Root may be promoted first; a
 * non-root node is accepted only after its parent is already PERSISTED. The
 * node's RAM store is switched to file backing, its device stream is written,
 * then exactly one record is appended to nodes.log (the commit point). The log
 * is never rewritten, so sibling branches promoted before/after are preserved
 * (snapshot-tree.md «root file-backed + seal»). Root promote also writes the manifest.json header.
 * @ro_chain (the read-only layers, see sf_snap_persist) is recorded in the header;
 * WHERE each ancestor's prefix has to be found is not read off it — every node knows
 * the file backing it, so the prefix walk checks each ancestor where it actually
 * lives, in @dir or in whatever layer loaded it. */
int  sf_snap_promote(SfSnapNode *node, const char *dir, const char *ro_chain,
                     Error **errp);

/* Load a persisted tree from @dir into a fresh detached tree (*root_out).
 * Validates the manifest header against the live block registry (idstr/len) and
 * root.ram length, then replays nodes.log (crc per line, unterminated tail left for
 * next time). Records only: the .ram / .dev behind each of them is opened on demand
 * (sf_snap_open_path), so loading a tree costs its record count and nothing per node
 * file. Does NOT touch sf_active or remap guest RAM (cold start does that, T7); the
 * loaded root's RAM stays empty until the cold-start core maps root.ram as the root
 * backing. */
int  sf_snap_load(const char *dir, SfSnapNode **root_out, Error **errp);

/* ---- 按需开 store ----
 * Loading a tree registers its nodes and nothing else. A node's diff store (slot
 * range + mmap + snap.store_verify crc) and its device stream are opened the first
 * time the node is actually used, which is when it is on the root path of a restore
 * target. So a worker sharing one snap.dir with others never pays for the nodes its
 * neighbours minted: their stores are never opened and their records are a few index
 * entries. Once opened a store belongs to this process's memory and is not opened
 * again.
 *
 * Open @n's own on-disk state; nothing when it is already open. The root's RAM is
 * root.ram, mapped by the cold-start core, so only its device stream comes from
 * here. */
int  sf_snap_node_open(SfSnapNode *n, Error **errp);

/* @dst is about to be used: open every store on its root path that is not open yet,
 * parents first. O(1) when the path is already open, which every restore inside a
 * branch already walked is. */
int  sf_snap_open_path(SfSnapNode *dst, Error **errp);

/* The diff stores only, for a node whose PAGES a restore or an anchor needs but
 * which is not the restore target: @n alone, or @dst's whole root path. Opening a
 * .dev reparses it INTO the live devices (sf_preparse_stream's side effect), so
 * doing that for a start point after the target's device replay would land the
 * vCPU on the start point's registers; the device half waits until the node is on
 * a restore target's path (sf_snap_open_path). */
int  sf_snap_node_open_ram(SfSnapNode *n, Error **errp);
int  sf_snap_open_path_ram(SfSnapNode *dst, Error **errp);

/* Put every anchor this process declared whose node is already on disk into @dir
 * (delta file first, then the anchors.log line). Driven by promote and persist; an
 * anchor whose node is still memory-only waits for that node's promote. */
int  sf_snap_anchor_flush(const char *dir, Error **errp);

/* The node @id names. Not in memory ⇒ read what is new in the append-only logs of
 * every layer this process loaded, continuing from where each was last read, and look
 * again: another QEMU sharing this snap.dir commits a node by appending its record, so
 * one that was minted after this process loaded shows up exactly there. NULL = not
 * there even then. Only the tree shape is read — no store is opened. */
SfSnapNode *sf_snap_find_refresh(uint32_t id);

/* Cold-start overlay: load this process' write domain (snap.dir) from
 * @dir and graft it onto the already-loaded layer below, @base_root (its parent
 * ids resolve into that layer). Reads only nodes.log + tags.log +
 * nodes/<id>.{ram,dev}; the layer below must be loaded first. */
int  sf_snap_load_overlay(const char *dir, SfSnapNode *base_root, Error **errp);

/* ---- the opaque (tag -> node) table (plan 2026-08-24-02 §2「不透明 (tag → 节点) 表」) ----
 * A tag is a byte string the engine records and hands back; it interprets no value and
 * reserves no range.
 *
 * Tell the table which node this process just minted (sf_node_new) — it is what
 * `sf_tag <value>` with no `node=` names. */
void sf_snap_tag_minted(uint32_t id);

/* The node @tag names — this process's bindings and everything tags.log brought in at
 * load. True and *out set when the tag is bound. The lookup goes this way round
 * because a tag names exactly one node while a node may carry several names. */
bool sf_snap_tag_node(const char *tag, uint32_t *out);

/* `sf_tag <value> [node=<id>]`: the registration seat behind the HMP command and the
 * init.script line of the same name. Without `node=` the value names the node this
 * process minted last; with it, the node @id names (what an old tree needs — its nodes
 * were minted by a run long gone). False when there is no such node, when the value
 * already names a different one, or when the binding cannot reach tags.log. */
bool sf_snap_tag_cmd(const char *args);

/* `sf_manifest update`: the seat behind the HMP command and the init.script line of
 * the same name. Rewrites the loaded tree's self-description (machine shape + image
 * identity) to describe the machine now running it; false when no tree is loaded
 * (having reported why). See the definition for the argument. */
bool sf_manifest_cmd(const char *args);

/* The write dir may not also be one of the read-only layers: a run either stands on
 * layers below it and mints into snap.dir, or snap.dir is a single-dir tree (only
 * snap.dir given, no snap.ro_dirs). Listing the write dir among the read-only
 * layers claims both at once — "all of them are read zero times over" and "everything
 * this run mints goes here" cannot both hold of one directory. -EINVAL naming both
 * when they collide; 0 otherwise (either side empty = nothing to collide).
 *
 * @ro_dirs is the ':'-separated list as configured (snap.ro_dirs). Everything that
 * loads or writes a tree asks this, so the answer is one per run. */
int sf_snap_check_layers(const char *ro_dirs, const char *snap_dir, Error **errp);

/* Peek the read-only layer chain @dir's manifest records ('ro_dirs', bottom first),
 * or NULL if it records none (a self-contained single-dir tree). Newly-allocated
 * NULL-terminated vector; caller g_strfreev()s. */
char **sf_snap_read_ro_chain(const char *dir);

/* Free a tree returned by sf_snap_load (no tripwire side effects). */
void sf_snap_free_loaded(SfSnapNode *root);

#endif /* SF_SNAP_PERSIST_H */
