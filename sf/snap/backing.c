/*
 * sf/snap/backing — resident backing table + version chain. Contract and the
 * reasoning behind each entry point: sf/snap/backing.h.
 *
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "sf/snap/node.h"
#include "sf/snap/backing.h"

static SfPageRef *g_table;      /* [dense page idx] = owner_active */
static size_t    *g_pgbase;     /* [b] = first idx of block b; [n_blocks] = total */
static size_t     g_n_pages;

bool sf_backing_armed(void)
{
    return g_table != NULL;
}

size_t sf_backing_n_pages(void)
{
    return g_n_pages;
}

bool sf_key_to_pidx(SfPageKey key, size_t *out)
{
    uint32_t b = SF_KEY_BLOCK(key);
    size_t p;

    if (!g_pgbase || b >= sf_n_blocks) {
        return false;
    }
    p = g_pgbase[b] + SF_KEY_PFN(key);
    if (p >= g_pgbase[b + 1]) {
        return false;
    }
    *out = p;
    return true;
}

SfPageRef sf_backing_get(size_t p)
{
    return g_table[p];
}

void sf_backing_set(size_t p, SfPageRef r)
{
    g_table[p] = r;
}

uint8_t *sf_backing_page(SfPageKey key)
{
    size_t p;

    if (!g_table || !sf_key_to_pidx(key, &p)) {
        return NULL;
    }
    return sf_ref_page(g_table[p], key);
}

void sf_backing_note_diff(SfSnapNode *n, bool activate)
{
    uint32_t np = n->ram.n_pages;

    if (!g_table || !np) {
        return;
    }
    n->prev = g_renew(SfPageRef, n->prev, np);
    for (uint32_t i = 0; i < np; i++) {
        size_t p;

        if (!sf_key_to_pidx(n->ram.index[i], &p)) {
            n->prev[i] = SF_REF_NONE;
            continue;
        }
        n->prev[i] = g_table[p];
        if (activate) {
            g_table[p] = SF_REF(n->seq, i);
        }
    }
}

/*
 * Only reachable when a node that just became the baseline dies before any
 * caller adopted it: a save whose device capture fails destroys the node whose
 * pages it has already claimed. sf_snap_delete refuses the active node and its
 * ancestors, so no ordinary delete lands here. Exact and cheap — the ref
 * identity test leaves alone any entry a different node owns.
 */
void sf_backing_forget(SfSnapNode *n)
{
    if (!g_table || !n->parent || !n->prev) {
        return;
    }
    for (uint32_t i = 0; i < n->ram.n_pages; i++) {
        size_t p;

        if (sf_key_to_pidx(n->ram.index[i], &p) &&
            g_table[p] == SF_REF(n->seq, i)) {
            g_table[p] = n->prev[i];
        }
    }
}

/*
 * One DFS over the whole tree deriving every prev[]. Entering a node claims its
 * pages in the table (recording what it displaced); leaving puts the displaced
 * refs back, so each subtree sees exactly the owners its own ancestors define.
 * Used only at arm — a tree built node by node fills prev[] at save time.
 */
static void sf_backing_derive(SfSnapNode *n)
{
    SfSnapNode *c;
    uint32_t np = n->parent ? n->ram.n_pages : 0;   /* root owns by key, not index */

    if (np) {
        n->prev = g_renew(SfPageRef, n->prev, np);
        for (uint32_t i = 0; i < np; i++) {
            size_t p;

            if (!sf_key_to_pidx(n->ram.index[i], &p)) {
                n->prev[i] = SF_REF_NONE;
                continue;
            }
            n->prev[i] = g_table[p];
            g_table[p] = SF_REF(n->seq, i);
        }
    }
    QLIST_FOREACH(c, &n->children, sibling) {
        sf_backing_derive(c);
    }
    for (uint32_t i = 0; i < np; i++) {
        size_t p;

        if (sf_key_to_pidx(n->ram.index[i], &p)) {
            g_table[p] = n->prev[i];
        }
    }
}

/* Replay the root->active chain top-down, so the node nearest active wins. */
static void sf_backing_replay_chain(SfSnapNode *n)
{
    if (!n || !n->parent) {
        return;
    }
    sf_backing_replay_chain(n->parent);
    for (uint32_t i = 0; i < n->ram.n_pages; i++) {
        size_t p;

        if (sf_key_to_pidx(n->ram.index[i], &p)) {
            g_table[p] = SF_REF(n->seq, i);
        }
    }
}

void sf_backing_build(SfSnapNode *active)
{
    size_t psize = qemu_real_host_page_size();
    SfSnapNode *root = active;
    SfPageRef rootref;
    size_t total = 0;

    sf_backing_free();
    if (!active) {
        return;
    }
    while (root->parent) {
        root = root->parent;
    }

    g_pgbase = g_new(size_t, sf_n_blocks + 1);
    for (size_t b = 0; b < sf_n_blocks; b++) {
        g_pgbase[b] = total;
        total += DIV_ROUND_UP(sf_blocks[b].len, psize);
    }
    g_pgbase[sf_n_blocks] = total;
    g_n_pages = total;

    /* Never "unknown": the root owns every page until some node claims it. */
    g_table = g_new(SfPageRef, total ? total : 1);
    rootref = SF_REF(root->seq, 0);
    for (size_t p = 0; p < total; p++) {
        g_table[p] = rootref;
    }
    sf_backing_derive(root);       /* fills prev[] everywhere, leaves table = root */
    sf_backing_replay_chain(active);
}

void sf_backing_free(void)
{
    g_free(g_table);
    g_table = NULL;
    g_free(g_pgbase);
    g_pgbase = NULL;
    g_n_pages = 0;
}

SfPageRef sf_backing_resolve_at_or_above(SfSnapNode *L, SfPageKey key,
                                         SfPageRef cur,
                                         size_t *up_steps, size_t *chain_steps)
{
    SfSnapNode *u = L;
    SfPageRef c = cur;

    for (;;) {
        if (!u && c == SF_REF_NONE) {
            return SF_REF_NONE;   /* both walks exhausted (only reachable under
                                   * an injection that skips the root) */
        }
        /* (a) one step up from L. */
        if (u) {
            (*up_steps)++;
            if (!sf_node_inject_skipped(u)) {
                if (!u->parent) {
                    return SF_REF(u->seq, 0);   /* root 兜底 */
                }
                int idx = sf_ramstore_lookup(&u->ram, key);
                if (idx >= 0 && u->ram.data) {
                    return SF_REF(u->seq, (uint32_t)idx);
                }
            }
            u = u->parent;
        }
        /* (b) one hop down the version chain from the current owner. */
        if (c != SF_REF_NONE) {
            SfSnapNode *cn = sf_ref_node(c);

            (*chain_steps)++;
            if (!cn || !cn->parent) {
                /* root ref: depth 0, so it is at or above L by construction. */
                if (cn) {
                    return c;
                }
                c = SF_REF_NONE;
            } else if (!sf_node_inject_skipped(cn) && cn->depth <= L->depth) {
                return c;
            } else {
                c = cn->prev ? cn->prev[SF_REF_IDX(c)] : SF_REF_NONE;
            }
        }
    }
}
