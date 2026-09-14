/*
 * sf/snap/backing — global slot space, per-page versions, the anchor layer.
 * Design: tools/sf/doc/design/snapshot-tree.md.
 *
 * A **slot** is one page copy. Slots are global and named by a u32; every
 * reference in the snapshot tree is a slot number, so nothing has to be
 * rewritten when a store moves (promote swaps a node's whole store for a
 * file-backed one) or when a node is squashed away.
 *
 *   data[s]         the 4 KB copy, at reservation base + s pages: one PROT_NONE
 *                   VA reservation that each store maps its own range into.
 *                   Slots [0,N) are the root's full-RAM shadow (slot s IS dense
 *                   page s).
 *   page_of[s]      which dense page this copy is of. On disk with the node.
 *
 * A **version** of page p is one such copy; versions[p] is the one the ACTIVE
 * baseline sees, i.e. what a restore to active copies from. It is a lazily
 * filled cache: SF_SLOT_NONE means "not asked yet", and the first ask walks up
 * from active (one blocked-Bloom test per node, then a bsearch in the node that
 * says maybe) and writes the answer back.
 *
 * The **anchor layer** is a second tree over the same node ids and the same
 * slots: any node may be declared an anchor (control channel `A`), and an
 * anchor stores, against its parent anchor, the merged delta "page -> copy" of
 * everything the stretch between them wrote. The tree root is the anchor layer's
 * own root and carries no record. Coming back to an anchor costs that delta
 * instead of an enumeration of the nodes in between, and the layer is on disk
 * (anchors.log + anchors/<id>.delta), so it survives a cold start.
 *
 * The active node carries an **under-construction record** — the same shape
 * against the deepest anchor at or above it, with the own side left empty —
 * grown one page at a time by the saves that follow. Declaring the active node
 * an anchor fills that side in and the record becomes the anchor's.
 *
 * Include qemu/osdep.h and sf/snap/node.h before this header.
 */
#ifndef SF_SNAP_BACKING_H
#define SF_SNAP_BACKING_H

#include "sf/snap/node.h"
#include "sf/shm.h"      /* sf_shm_contains: NO_RESTORE pages have no source */

#define SF_SLOT_NONE 0xFFFFFFFFu

/* versions[p]. 8 B: slot + the depth of the node holding it, off one cache line
 * and never straddling two. */
typedef struct SfVersion {
    uint32_t slot;
    uint32_t depth;
} SfVersion;

/* ---- slot space: lives with the block registry, i.e. with the tree ---- */
void   sf_slots_init(void);      /* sf_blocks_enumerate */
void   sf_slots_destroy(void);   /* sf_blocks_destroy (tree already torn down) */
size_t sf_backing_n_pages(void); /* N: dense page count = number of root slots */

/* Dense page index <-> the rest of the world. The dense space is the block
 * registry laid end to end (prefix sum over sf_blocks, each block rounded up to
 * a page), so it is the same numbering root.ram is written in. */
bool     sf_key_to_pidx(SfPageKey key, size_t *out);   /* false = not guest RAM */
uint8_t *sf_pidx_to_host(uint32_t p);   /* live guest page; NULL if out of range */

/* Allocate/free a contiguous slot range for @owner's store (@owner may be NULL
 * for a store with no node behind it), in the file segment when the store is a
 * file view from creation on (@file), else in the anon segment. Returns
 * SF_SLOT_NONE if that segment is exhausted. Freeing an anon range puts it in
 * the free list — mapping and pages kept (THP ones MADV_FREE'd), so the next store
 * carved out of it pays no fault and no clear; a file view goes back to
 * PROT_NONE instead, and so does the root's [0,N). */
uint32_t sf_slots_alloc(SfSnapNode *owner, uint32_t n, bool file);
void     sf_slots_free(uint32_t s0, uint32_t n);
/* Slots the last sf_slots_alloc took from below the allocation high water — i.e.
 * backfilled into a range a delete gave back. 0 = it grew the high water. */
uint32_t sf_slots_last_reused(void);
/* Slots the last sf_slots_alloc took out of a free interval, i.e. that arrived
 * already faulted in. 0 = it had to ask the kernel for a fresh range. */
uint32_t sf_slots_last_pool_hit(void);
/* Map a store's page payload into its slot range. anon = writable; file = the
 * PROT_READ MAP_PRIVATE view of @fd at @off (方案Y: writes go by pwrite). */
uint8_t *sf_slots_map_anon(uint32_t s0, uint32_t n, Error **errp);
uint8_t *sf_slots_map_file(uint32_t s0, uint32_t n, int fd, uint64_t off,
                           Error **errp);
/* The root's slots [0,N): @fd's first N pages read-only (root.ram), or writable
 * anon memory when @fd < 0. MAP_FIXED, so mapping it again swaps the backing in
 * one step at the same address. */
uint8_t *sf_slots_map_root(int fd, Error **errp);

/* The store range starting at @s0 maps a file's page cache (not anon pages). */
bool     sf_slot_file_view(uint32_t s0);
uint8_t *sf_slot_page(uint32_t s);      /* data[s]; NULL if unmapped/no root */
uint32_t sf_slot_page_of(uint32_t s);
void     sf_slot_set_page_of(uint32_t s, uint32_t p);
uint32_t sf_slot_depth(uint32_t s);     /* depth of the node holding s (root: 0) */
/* The node whose store holds @s and @s's index inside it — how a slot is named
 * on disk, where the process-local slot number means nothing. NULL = no owner
 * (the root's own copies answer by identity: *idx = s). */
SfSnapNode *sf_slot_owner(uint32_t s, uint32_t *idx);

/* Blocked Bloom over a node's own pages (one cache line per test), rebuilt from
 * the node's page_of range. Called once per node, after its store is filled. */
void sf_bloom_build(SfSnapNode *n);
bool sf_bloom_test(const SfSnapNode *n, uint32_t p);

/* Index of page @p inside @n's own store, or -1. bsearch over its page_of range
 * — byte-for-byte the search the old per-node u32 index array was. */
int sf_store_lookup(const SfSnapNode *n, uint32_t p);

/* ---- versions + anchors: live with the tracker session ---- */
void sf_backing_build(SfSnapNode *active);   /* arm: versions=unknown */
void sf_backing_free(void);

/* versions[p], filling it in from the active chain on first ask. */
SfVersion sf_version_of(uint32_t p);
void      sf_version_set(uint32_t p, uint32_t slot);
/* The version of @p that @from (or an ancestor) sees — the Bloom up-walk. Used
 * for the lazy fill (from = active) and by a cross restore (from = LCA). */
SfVersion sf_version_walk(SfSnapNode *from, uint32_t p, size_t *steps);
/* ---- the per-dirty-page hot resolve --------------------------------------
 * Everything sf_backing_page_host reads, in one object, so that resolve can be
 * a header inline: the plan builder lives in sf/track and -fPIC gives it no way
 * to inline a call into backing.c. backing.c owns every write; readers treat it
 * as read-only. */
typedef struct SfBackingHot {
    SfVersion *versions;    /* versions[p]; NULL = no tracker session armed */
    size_t    *pgbase;      /* [b] = first dense idx of block b; [n] = N */
    uint8_t   *slot_va;     /* reservation base (slot 0 would live here) */
    size_t     n_pages;     /* N */
    unsigned   page_shift;  /* log2(host page): slot/page arithmetic is a shift */
} SfBackingHot;
extern SfBackingHot sf_backing_hot;

/*
 * A per-call copy of every global the hot resolve reads. The plan builder loads
 * it ONCE before its loop (sf_snap_hot_load) and passes the local in: through
 * the globals themselves every store to plan[k] would force a reload of all of
 * them next iteration (GCC keeps every pointer type in one alias set), which
 * was ~12 of the loop's instructions. A local whose address only reaches
 * inlines is scalarised into registers.
 */
typedef struct SfSnapHot {
    SfBackingHot      b;
    const SfBlockDesc *blocks;
    size_t            n_blocks;
    uint64_t          shm_host, shm_len;   /* sf_shm_contains */
    void             *target;
} SfSnapHot;

static inline void sf_snap_hot_load(SfSnapHot *h, void *target)
{
    h->b = sf_backing_hot;
    h->blocks = sf_blocks;
    h->n_blocks = sf_n_blocks;
    h->shm_host = sf_shm_host;
    h->shm_len = sf_shm_len;
    h->target = target;
    /* Not the active node, or no table armed: the straight line cannot answer,
     * so make its block scan empty once here instead of testing per page. */
    if (!h->b.versions || target != sf_active) {
        h->n_blocks = 0;
    }
}

/* data[s] for a slot known not to be SF_SLOT_NONE, with a reservation standing
 * (any armed table implies one). */
static inline uint8_t *sf_backing_slot_page(const SfBackingHot *hb, uint32_t s)
{
    return hb->slot_va + ((size_t)s << hb->page_shift);
}

/* The lazy fill: @p has no versions[] entry yet (backing.c). */
uint8_t *sf_backing_page_slow(size_t p);

/*
 * The owner_active page for the guest page at host VA @host, in one straight
 * line (plan 2026-09-01-01 D59 (2)): block scan, shift to the dense index,
 * versions[] read, slot arithmetic — no call, no division, no getpagesize() on
 * the way. NULL when unarmed or when @host lies outside every block.
 */
static inline uint8_t *sf_backing_page_host(const SfSnapHot *h, const void *host)
{
    uint64_t va = (uint64_t)(uintptr_t)host;
    size_t b = 0;

    if (!h->n_blocks) {
        return NULL;
    }
    do {    /* block 0 first, no loop set-up: it is nearly always the hit */
        uint64_t off = va - (uint64_t)(uintptr_t)h->blocks[b].host;

        if (off < h->blocks[b].len) {
            size_t p = h->b.pgbase[b] + (off >> h->b.page_shift);
            uint32_t slot = h->b.versions[p].slot;

            if (slot == SF_SLOT_NONE) {
                return sf_backing_page_slow(p);
            }
            return sf_backing_slot_page(&h->b, slot);
        }
    } while (++b < h->n_blocks);
    return NULL;
}

/* The general resolve — any target, any page (sf/snap/restore.c). */
uint8_t *sf_snap_resolve_walk(void *target, void *host);

/*
 * The pristine restore source of live guest page @host for restore target
 * h->target, or NULL if it has none. THE per-dirty-page resolve: the plan builder
 * in sf/track calls it once per candidate, so it is an inline whose hot case —
 * every in-place restore, and the plan of every cross restore, both resolved to
 * the active node — is the straight line above. versions[] IS the active
 * baseline; any other target, and any page the table answers NULL for, walks
 * the tree out of line (which keeps sf_resolve general: sf_root_selfcheck leans
 * on it).
 */
static inline uint8_t *sf_snap_page_src(const SfSnapHot *h, void *host)
{
    if ((uint64_t)(uintptr_t)host - h->shm_host < h->shm_len) {
        return NULL;   /* NO_RESTORE: not saved, not rolled back */
    }
    {
        uint8_t *p = sf_backing_page_host(h, host);

        if (p) {
            return p;
        }
    }
    return sf_snap_resolve_walk(h->target, host);
}
/* The node versions[] is baselined to. Moves with the active node. */
void sf_backing_set_active(SfSnapNode *n);

/* R1: @n has just claimed the pages in its store. Records page_of, grows the
 * under-construction record with every page this node is the first to write
 * since the anchor above, and (when @activate) makes @n's copies the versions.
 * No-op when the table is not armed. */
void sf_backing_note_diff(SfSnapNode *n, bool activate);

/* A node is going away: drop the versions naming its slots (they refill from
 * the tree) and hand its slot range back. Called from the node destructor. */
void sf_backing_forget(SfSnapNode *n);

/* ---- the anchor layer --------------------------------------------------- */
/*
 * One entry of a delta. @own is the copy the record's own anchor sees — the
 * last copy of @page on the stretch (parent anchor, this anchor], used going
 * DOWN the layer; @par is the copy the parent anchor sees, used going UP. @par
 * is derivable by walking the layer and is kept as a deliberate cache: it makes
 * the up direction a read instead of a search. The under-construction record
 * (the active node's, which is not an anchor yet) has @own == SF_SLOT_NONE.
 */
typedef struct SfAnchorItem {
    uint32_t page, own, par;
} SfAnchorItem;

/* u32 per item in anchors/<id>.delta: page, then each side as (node id, index
 * inside that node's store) — a slot number is process local, so it is never
 * what goes on disk. */
#define SF_ANCHOR_DISK_U32 5

/* Make the node @node_id an anchor (control `A`). Any node already in the tree
 * may be one; its parent anchor is the deepest anchor above it. Already an
 * anchor, or the tree root (which is the layer's root): 0 and nothing done.
 * -EPERM when it would SPLIT the layer, i.e. when an existing anchor below it
 * would have to be re-parented — the layer only ever grows downward today. */
int    sf_anchor_declare(uint32_t node_id, Error **errp);
/* The deepest anchor at or above @n — the tree root when there is none. */
SfSnapNode *sf_anchor_nearest(SfSnapNode *n);
/* @a's delta, read off disk on first ask. NULL when @a is not an anchor (the
 * root included). */
const SfAnchorItem *sf_anchor_delta(SfSnapNode *a, size_t *n_out);
/* Item count without touching the delta itself (what a cost estimate needs). */
size_t sf_anchor_delta_len(SfSnapNode *a);

/* The start point a restore to @dst (from @src, their LCA @L) should use: the
 * cheapest of walking straight from @L and of landing on some anchor first.
 * Cost is counted in slot entries — reaching the anchor (the under-construction
 * record plus one delta per hop of the layer) plus the two legs still left
 * between it and @dst. @cost gets the winner's, @lca_cost the plain walk's.
 * NULL = walk from @L. */
SfSnapNode *sf_anchor_pick(SfSnapNode *dst, SfSnapNode *src, SfSnapNode *L,
                           size_t *cost, size_t *lca_cost);

/* ---- the view: "what anchor X sees", built for one cross restore ---------
 * Start at the active node and walk the layer to @to: the under-construction
 * record takes active up to its own anchor, then one delta per hop. What comes
 * out is @to's copy of every page active and @to disagree on; a page the view
 * never names is one they agree on. */
size_t sf_anchor_view_to(SfSnapNode *to);
/* Carry a standing view from @from onto @to (no-op when they are the same). */
size_t sf_anchor_view_extend(SfSnapNode *from, SfSnapNode *to);
const uint32_t *sf_anchor_view_pages(size_t *n_out);
uint32_t sf_anchor_view_slot(uint32_t p);
/* The T leg's own answer for a page the view never named: active and the view's
 * anchor agree on it, so @slot (what active saw) is the anchor's copy too.
 * Ignored when the view already names @p. */
void sf_anchor_view_note(uint32_t p, uint32_t slot);

/* Restore done, @dst is the new active node: rebuild the under-construction
 * record against @dst's own deepest anchor. @from_view reads the parent-side
 * copies out of the standing view (which must have been extended onto that
 * anchor); without one they come from a walk up from the anchor. */
void sf_anchor_rebuild(SfSnapNode *dst, bool from_view);

/* ---- the anchor layer on disk (sf/snap/persist.c drives these) ---------- */
/* Register the anchor @id (parent anchor @parent_id) read out of a layer's
 * anchors.log; @dir is where its anchors/<id>.delta lives, and @crc what that
 * file must hash to. @n_items is what it holds, so a cost estimate needs no
 * read. Same id twice is idempotent; two different parents for it stops the
 * load. */
int  sf_anchor_load_rec(uint32_t id, uint32_t parent_id, const char *dir,
                        size_t n_items, uint32_t crc, Error **errp);
/* @a's delta as it goes on disk: one (page, own, par) triple per item with each
 * slot named by (node id, index in that node's store). False when a slot has no
 * such name (its owner is gone). */
bool sf_anchor_delta_ondisk(SfSnapNode *a, uint32_t **out, size_t *n_out);
/* The anchors this process declared whose delta is not on disk yet. */
const uint32_t *sf_anchor_unwritten(size_t *n_out);
void sf_anchor_mark_written(uint32_t id);

/* selftest only: forget every cached version, so the next ask re-walks the tree
 * (what a cold start starts from). Production never calls it. */
void sf_backing_forget_versions(void);

#endif /* SF_SNAP_BACKING_H */
