/*
 * sf/snap/persist — snapshot-tree persistence (T6, plan 07 §1/§2, 方案 B).
 * Serialize a tree to a directory and load it back:
 *   <dir>/manifest.json     version/page_size/blocks/root_ram_len + the tree's
 *                           self-description (machine shape / kernel+rootfs identity /
 *                           the opaque tag table; see persist.c). Header only —
 *                           NO nodes here. The NO_RESTORE region is NOT recorded:
 *                           its GPA is a compile-time constant and its size falls
 *                           out of shm.buf's length (sf_cold_rebuild_shm).
 *   <dir>/nodes.log         append-only node log, one record per line:
 *                           id(parent composite)/parent/kind/depth/kvm_tsc/
 *                           dev_len/dev_crc + trailing crc32c; load drops a
 *                           truncated tail line (snapshot-tree.md «root file-backed + seal»).
 *   <dir>/root.ram          root full-RAM shadow, raw block-order平铺(no hdr)
 *   <dir>/root.dev          root device stream (stock vmstate; 方案 B), if kept
 *   <dir>/nodes/<id>.ram    each non-root diff store (SfRamStore FILE format)
 *   <dir>/nodes/<id>.dev    each retained non-root device stream
 * Load re-parses each present .dev via sf_preparse_stream to rebuild the replay
 * tables (方案 B cold-start重建). Device-state真实端到端对拍待 microvm (selftest 8).
 *
 * Include qemu/osdep.h before this header.
 */
#ifndef SF_SNAP_PERSIST_H
#define SF_SNAP_PERSIST_H

#include "qapi/error.h"
#include "sf/snap/node.h"

/* Persist the tree rooted at @root (must be a real root, parent==NULL) into
 * @dir (created if absent). Manifest written atomically (tmp+rename).
 * @common_ref != NULL selects a two-dir private persist (plan 04 §2.2/§2.4):
 * the common prefix (worker-0 nodes) and root.ram are skipped — they stay
 * read-only in @common_ref — and only the worker's private nodes are written,
 * with a 'common' back-reference recorded in the manifest. NULL = a
 * self-contained single-dir tree (the whole tree, root.ram included). */
int  sf_snap_persist(SfSnapNode *root, const char *dir,
                     const char *common_ref, Error **errp);

/* Create @dir + nodes/ and (two-dir) write its private manifest header. Shared by
 * persist and durable snapshot (op `S`) so both leave a single-dir-cold-startable dir. */
int  sf_snap_persist_prepare(const char *dir, const char *common_ref, Error **errp);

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
 * @common_ref != NULL = two-dir promote into a worker's private_dir: a common
 * ancestor's prefix is assumed present read-only in common_dir and not
 * re-validated here (plan 04 §2.2). NULL = single-dir (verify the full prefix). */
int  sf_snap_promote(SfSnapNode *node, const char *dir, const char *common_ref,
                     Error **errp);

/* Load a persisted tree from @dir into a fresh detached tree (*root_out).
 * Validates the manifest header against the live block registry (idstr/len) and
 * root.ram length, then replays nodes.log (crc per line, truncated tail
 * dropped) and each diff store's crc. Does NOT touch sf_active or remap guest
 * RAM (cold start does that, T7); the loaded root's RAM stays empty until the
 * cold-start core maps root.ram as the root backing. */
int  sf_snap_load(const char *dir, SfSnapNode **root_out, Error **errp);

/* Two-dir cold-start: load a worker's private overlay from @dir and graft it
 * onto the already-loaded common tree @base_root (its parent ids resolve into
 * that tree). Reads only nodes.log + nodes/<id>.{ram,dev}; the common tree must
 * be loaded first. plan 04 §2.2. */
int  sf_snap_load_overlay(const char *dir, SfSnapNode *base_root, Error **errp);

/* ---- the opaque (tag -> node) table (plan 2026-08-24-02 §2「不透明 (tag → 节点) 表」) ----
 * A tag is a byte string the engine records and hands back; it interprets no value and
 * reserves no range.
 *
 * Claim a tag for the NEXT node this process mints (HMP `sf_tag`, or an init.script
 * line). NULL/"" clears a standing claim. The claim is spent by the node that takes it. */
void sf_snap_tag_claim(const char *tag);

/* The claim currently standing, or NULL. */
const char *sf_snap_tag_claimed(void);

/* Bind the standing claim to a freshly minted node (sf_node_new); no-op when none
 * stands. The binding reaches disk when that node is promoted. */
void sf_snap_tag_bind(uint32_t id);

/* The tag bound to @id by THIS process, or NULL. */
const char *sf_snap_tag_of(uint32_t id);

/* `sf_tag [<value> [node=<id>]]`: the registration seat behind the HMP command and the
 * init.script line of the same name. No value reports the standing claim; a value
 * claims it for the next node minted; `node=<id>` registers it onto a node that
 * already exists (what an old tree needs — its nodes were minted by a run long gone).
 * False only when `node=<id>` names no node in the loaded tree. */
bool sf_snap_tag_cmd(const char *args);

/* `sf_manifest update`: the seat behind the HMP command and the init.script line of
 * the same name. Rewrites the loaded tree's self-description (machine shape + image
 * identity, tag table merged from disk) to describe the machine now running it; false
 * when no tree is loaded (having reported why). See the definition for the argument. */
bool sf_manifest_cmd(const char *args);

/* Peek a private manifest's 'common' base-dir back-reference, or NULL if none
 * (self-contained single-dir tree). Newly-allocated; caller g_free()s. */
char *sf_snap_read_common_ref(const char *dir);

/* Peek the tree's recorded exec capability (SF_SHM_CTL_EXEC_CAP_V1, or 0 for a tree
 * whose guest cannot serve the exec detour / predates the field). Cold start puts it
 * back into the rebuilt control segment; never errors. */
uint32_t sf_snap_read_exec_cap(const char *dir);

/* Free a tree returned by sf_snap_load (no tripwire side effects). */
void sf_snap_free_loaded(SfSnapNode *root);

#endif /* SF_SNAP_PERSIST_H */
