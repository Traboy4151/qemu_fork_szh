/*
 * sf/snap/backing — global slot space, per-page versions, anchors
 * (plan 2026-08-29-03 §7). Design: tools/sf/doc/design/snapshot-tree.md.
 *
 * A **slot** is one page copy. Slots are global and named by a u32; every
 * reference in the snapshot tree is a slot number, so nothing has to be
 * rewritten when a store moves (promote swaps a node's whole store for a
 * file-backed one) or when a node is squashed away.
 *
 *   data[s]         the 4 KB copy. Slots [0,N) are the root's full-RAM shadow
 *                   (slot s IS dense page s); the rest live in one PROT_NONE VA
 *                   reservation that each node's store maps its own range into.
 *   page_of[s]      which dense page this copy is of. On disk with the node.
 *   anchor_prev[s]  the copy of the same page that was current when this one was
 *                   made, skipped forward past everything the deepest anchor of
 *                   the moment cannot see. Derived, never on disk.
 *
 * A **version** of page p is one such copy; versions[p] is the one the ACTIVE
 * baseline sees, i.e. what a restore to active copies from. It is a lazily
 * filled cache: SF_SLOT_NONE means "not asked yet", and the first ask walks up
 * from active (one blocked-Bloom test per node, then a bsearch in the node that
 * says maybe) and writes the answer back.
 *
 * An **anchor** is an ancestor of active declared (control channel `A`) as "we
 * will want to come back here fast". The live anchors form a stack along the
 * active root-path. Each carries its **divergence set**: the pages first written
 * since it became an anchor. Coming back to it copies exactly those pages plus
 * this round's dirty set — no enumeration of the chain in between.
 *
 * Include qemu/osdep.h and sf/snap/node.h before this header.
 */
#ifndef SF_SNAP_BACKING_H
#define SF_SNAP_BACKING_H

#include "sf/snap/node.h"
#include "sf/shm.h"      /* sf_shm_contains: NO_RESTORE pages have no source */

#define SF_SLOT_NONE 0xFFFFFFFFu

/* versions[p]. 16 B: R1 needs slot+depth+anchor_prev off ONE cache line, and a
 * 16 B record never straddles two. */
typedef struct SfVersion {
    uint32_t slot;
    uint32_t anchor_prev;
    uint32_t depth;
    uint32_t pad;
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
 * for a store with no node behind it). Returns SF_SLOT_NONE if the reservation
 * is exhausted. Freeing an anon range puts it in the free list — mapping and
 * (MADV_FREE'd) pages kept, so the next store carved out of it pays no fault
 * and no clear; a file view goes back to PROT_NONE instead. */
uint32_t sf_slots_alloc(SfSnapNode *owner, uint32_t n);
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

uint8_t *sf_slot_page(uint32_t s);      /* data[s]; NULL if unmapped/no root */
uint32_t sf_slot_page_of(uint32_t s);
void     sf_slot_set_page_of(uint32_t s, uint32_t p);
uint32_t sf_slot_ap(uint32_t s);        /* anchor_prev[s] */
uint32_t sf_slot_depth(uint32_t s);     /* depth of the node holding s (root: 0) */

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

/* anchor_prev of the copies a node brought in from disk, derived one node at a
 * time as persist.c opens a root path's stores (sf_snap_open_path drives the
 * pair). enter() claims @n's copies for the path — writing their anchor_prev when
 * @derive, which is what a store that has just been opened still needs — and
 * leave() puts back what it claimed, so the scratch is identity between paths.
 * A copy's anchor_prev is the copy it displaced and only its own ancestors decide
 * that, so a path derived in isolation carries the same numbers as one derived
 * with the whole tree present. */
void sf_backing_path_enter(SfSnapNode *n, bool derive);
void sf_backing_path_leave(SfSnapNode *n);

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
    uint8_t   *root_data;   /* the root store's copies: slots [0,N) */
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

/* data[s] for a slot known not to be SF_SLOT_NONE. NULL if its half of the
 * space is unmapped (no root store / no reservation). */
static inline uint8_t *sf_backing_slot_page(const SfBackingHot *hb, uint32_t s)
{
    uint8_t *base = s < hb->n_pages ? hb->root_data : hb->slot_va;

    return base ? base + ((size_t)s << hb->page_shift) : NULL;
}

/* The lazy fill: @p has no versions[] entry yet (backing.c). */
uint8_t *sf_backing_page_slow(size_t p);

/*
 * The owner_active page for the guest page at host VA @host, in one straight
 * line (plan 2026-09-01-01 D59 (2)): block scan, shift to the dense index,
 * versions[] read, slot arithmetic — no call, no division, no getpagesize() on
 * the way. NULL when unarmed, when @host lies outside every block, or when the
 * slot is unmapped.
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

/* R1: @n has just claimed the pages in its store. Records page_of/anchor_prev,
 * grows every anchor's divergence set, and (when @activate) makes @n's copies
 * the versions. No-op when the table is not armed. */
void sf_backing_note_diff(SfSnapNode *n, bool activate);

/* A node is going away: drop the versions naming its slots (they refill from
 * the tree) and hand its slot range back. Called from the node destructor. */
void sf_backing_forget(SfSnapNode *n);

/* ---- anchors ---- */
/* Declare the active node an anchor (control `A`). Only the active node can be
 * one: an anchor's divergence set is built by the writes that come after it. */
int  sf_anchor_declare(Error **errp);
/* The start point a restore to @dst (from @src, their LCA @L) should use: the
 * cheapest of walking straight from @L and hopping onto any live anchor's
 * divergence set — skip-list semantics, so take the cheapest route, whichever
 * side of @dst the anchor is on. Cost is counted in slot entries: the
 * divergence set copied whole, plus the leg still left to enumerate (anchor ->
 * @dst for an anchor below, @dst -> anchor for one above). @cost gets the
 * winner's, @lca_cost the plain walk's. NULL = walk from @L. */
SfSnapNode *sf_anchor_pick(SfSnapNode *dst, SfSnapNode *src, SfSnapNode *L,
                           size_t *cost, size_t *lca_cost);
/* Refuse a restore that would strand an anchor (plan §7 fail-stop): moving onto
 * a branch that is not @dst's own path while an anchor at or above the LCA is
 * still live would leave that anchor's divergence set naming a branch nobody is
 * on. -EPERM + errp; 0 = go ahead. */
int  sf_anchor_check_target(SfSnapNode *dst, Error **errp);
/* @a's divergence set: the pages to copy back when returning to it. */
const uint32_t *sf_anchor_diverged(const SfSnapNode *a, size_t *n_out);
/* The version of @p visible at depth @depth, following anchor_prev (one hop per
 * anchor level in between). Writes the answer back into versions[p]. */
SfVersion sf_version_at_or_above(uint32_t p, uint32_t depth, size_t *steps);
/* Done restoring to @dst: drop anchors below it and re-filter the surviving
 * divergence sets. */
void sf_anchor_after_restore(SfSnapNode *dst);
size_t sf_anchor_count(void);

/* selftest only: forget every cached version, so the next ask re-walks the tree
 * (what a cold start starts from). Production never calls it. */
void sf_backing_forget_versions(void);

#endif /* SF_SNAP_BACKING_H */
