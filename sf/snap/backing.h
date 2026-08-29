/*
 * sf/snap/backing — the resident backing table (plan 2026-08-29-03 T1/T3).
 *
 * table[p] = owner_active(p): the SfPageRef naming the golden copy of dense
 * page p under the CURRENT sf_active baseline. It is never "unknown" — arm fills
 * every entry with the root — so a restore to the active node resolves a page in
 * one array read instead of a bsearch per chain level.
 *
 * The dense page-index space is the block registry laid end to end (prefix sum
 * over sf_blocks + pfn), i.e. structurally the same numbering flat_store uses.
 *
 * Who moves it:
 *   arm      sf_backing_build — fill with root, derive every prev[] by one DFS,
 *            then replay the root->active chain so the table is owner_active.
 *   save     sf_backing_note_diff — record prev[] and, when the new node becomes
 *            active, claim its pages.
 *   restore  the cross-node path in sf/snap/restore.c writes back the owner it
 *            resolved for each page it moved.
 * Nothing else needs to: node deletion cannot touch it, because the table only
 * ever names the root or an ancestor of the active node, and sf_snap_delete
 * refuses exactly those.
 *
 * Include qemu/osdep.h and sf/snap/node.h before this header.
 */
#ifndef SF_SNAP_BACKING_H
#define SF_SNAP_BACKING_H

#include "sf/snap/node.h"

/* Lifecycle — driven by sf_snap_tracker_arm / _disarm. */
void   sf_backing_build(SfSnapNode *active);
void   sf_backing_free(void);
bool   sf_backing_armed(void);
size_t sf_backing_n_pages(void);     /* dense page-index space size; 0 if unarmed */

/* key -> dense page index. false = key outside the block registry. */
bool sf_key_to_pidx(SfPageKey key, size_t *out);

/* Table access. @p must come from sf_key_to_pidx. */
SfPageRef sf_backing_get(size_t p);
void      sf_backing_set(size_t p, SfPageRef r);
/* owner_active page for @key, or NULL when unarmed / key unknown / no backing. */
uint8_t  *sf_backing_page(SfPageKey key);

/* Record this new node in the version chain: prev[i] = whatever owned page i
 * before it. @activate makes the node the table owner of those pages too (it is
 * the new baseline). No-op when the table is not armed. */
void sf_backing_note_diff(SfSnapNode *n, bool activate);

/* A node is going away: hand back any table entry it still owns (to whatever it
 * displaced). Called from the node destructor. */
void sf_backing_forget(SfSnapNode *n);

/*
 * Alternating owner walk, used by the cross-node restore for the pages whose new
 * owner must sit at or above @L. Two walks run one step each, whoever arrives
 * first wins:
 *   (a) upward from L, bsearch each store index — a page still owned near L
 *       (the hot case) is found in one or two steps;
 *   (b) down the version chain from @cur (= the table entry, i.e. owner_src),
 *       hopping prev[] — stops as soon as the ref names a node at depth <= L,
 *       which on the root->src chain means L itself or one of its ancestors.
 * So a hot page costs ~1-2 steps and a cold one costs "number of versions since
 * L", and neither is a function of how deep the tree got. @up_steps/@chain_steps
 * accumulate the two step counts for the sf-time cross read-out.
 *
 * Both walks honour sf_resolve_inject_skip_node: the up-walk passes over the
 * skipped node, the chain walk treats its refs as not owning and keeps hopping.
 * Without that the table would silently repair the injected fault and the
 * selftest resolve-skip teeth would stop biting.
 */
SfPageRef sf_backing_resolve_at_or_above(SfSnapNode *L, SfPageKey key,
                                         SfPageRef cur,
                                         size_t *up_steps, size_t *chain_steps);

#endif /* SF_SNAP_BACKING_H */
