/*
 * sf/snap/backing — slot space, versions, anchors. Contract and the reasoning
 * behind each entry point: sf/snap/backing.h.
 *
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/madvise.h"
#include "sf/control/config.h"
#include "qemu/queue.h"
#include "sf/snap/node.h"
#include "sf/snap/backing.h"

/* ---- dense page space + slot reservation --------------------------------
 * One PROT_NONE reservation holds every slot, so data[s] is base + s*page and
 * costs no lookup. Slots [0,N) are the root's — its own file/anon mapping, not
 * part of the reservation, so a promote or a cold-start remap of root.ram stays
 * exactly what it is today. The reservation is VA only (MAP_NORESERVE): what a
 * range costs is decided when a store maps its pages into it.
 * ponytail: one VMA per live store plus one per hole — a few thousand for the
 * trees we build, against a max_map_count of 65530. Coalesce ranges per node if
 * a workload ever keeps tens of thousands of nodes alive at once. */
#define SF_SLOT_VA_TRY0 (1ULL << 40)   /* 1 TiB; shrink if the process cannot */

/* An anonymous slot mapping that is not carved out of a free interval is made
 * this big at least, and the tail put on the free list: the mmap + MADV_HUGEPAGE
 * + MADV_POPULATE_WRITE bill is per call, so a workload past its slot pool pays
 * it once per block instead of once per store. */
#define SF_SLOT_BLOCK_MB 256ULL

/* Everything the per-dirty-page resolve reads, in one object: sf_backing_hot
 * (backing.h) is what makes that resolve a header inline. This file owns every
 * write to it; the fields carry the comments the statics used to. */
SfBackingHot sf_backing_hot;
static uint64_t  g_slot_va_len;
static uint32_t  g_slot_cap;    /* slots the reservation can hold */

/* MADV_FREE (Linux 4.5): hand the kernel the right to take these pages under
 * pressure, but leave them mapped and intact until it does. A build header
 * older than the running kernel would otherwise lose the whole slot pool. */
#ifndef MADV_FREE
#define MADV_FREE 8
#endif

/* What the VA of a slot range currently carries. A range that came back from a
 * store keeps its ANON mapping (see g_segs below); a FILE view (方案Y promote)
 * must go back to the reservation instead, because its pages are the page
 * cache's, not ours to hand to the next store. */
enum { SF_SLOT_MAP_NONE, SF_SLOT_MAP_ANON, SF_SLOT_MAP_FILE };

/* Slot ranges, sorted by s0: the allocator AND the slot -> owning node map
 * depth() needs. One entry per store, i.e. per node — plus the free intervals.
 *
 * A **free interval** (freed=1, map=ANON) is a range a store gave back that
 * kept its writable mapping and its physical pages (MADV_FREE'd, so the kernel
 * may still take them when memory gets tight). The next store carved out of one
 * pays neither the fault nor the clear that a fresh mmap+POPULATE costs — which
 * is 305 ns of the ~710 ns a saved page costs (plan 2026-09-01-01 D29/D30).
 * snap.slot_pool_mb seeds the list with one populated interval at arm time, so
 * a workload that only ever adds layers gets that much for free too. */
typedef struct {
    uint32_t     s0, n;
    SfSnapNode  *owner;         /* NULL for a store with no node (selftest) */
    uint8_t      map;           /* SF_SLOT_MAP_* */
    bool         freed;         /* free interval, not a live store */
} SfSlotSeg;
static SfSlotSeg *g_segs;
static uint32_t   g_n_segs, g_segs_cap;
/* Allocation high water and how much of the LAST allocation came from below it
 * (i.e. backfilled a gap a delete left). Read out per snapshot as slots_reused. */
static uint32_t   g_slot_hwm, g_last_reused;
/* Slots the LAST allocation took out of a free interval, i.e. that cost no
 * fault and no clear. Read out per snapshot as slots_pool_hit. */
static uint32_t   g_last_pool_hit;

/* page_of / anchor_prev, indexed by slot - N (root slots answer by identity and
 * are never stored). Grown to the allocator's high water. */
static uint32_t *g_page_of;
static uint32_t *g_anchor_prev;
static uint32_t  g_slot_arr_cap;   /* entries allocated in both arrays */

/* ---- versions + anchors (tracker session) ---- */
static SfSnapNode *g_ver_active;   /* the node versions[] is baselined to */

typedef struct {
    SfSnapNode *node;
    uint32_t   *pages;      /* divergence set: dense page indices, append-only */
    size_t      n, cap;
} SfAnchor;
static SfAnchor *g_anchors;        /* stack, shallowest first */
static size_t    g_n_anchors, g_anchors_cap;

size_t sf_backing_n_pages(void)
{
    return sf_backing_hot.n_pages;
}

bool sf_key_to_pidx(SfPageKey key, size_t *out)
{
    uint32_t b = SF_KEY_BLOCK(key);
    size_t p;

    if (!sf_backing_hot.pgbase || b >= sf_n_blocks) {
        return false;
    }
    p = sf_backing_hot.pgbase[b] + SF_KEY_PFN(key);
    if (p >= sf_backing_hot.pgbase[b + 1]) {
        return false;
    }
    *out = p;
    return true;
}

/* Dense index -> block: a handful of blocks, so a scan beats a bsearch. */
static size_t sf_pidx_block(uint32_t p)
{
    for (size_t b = 0; b < sf_n_blocks; b++) {
        if (p < sf_backing_hot.pgbase[b + 1]) {
            return b;
        }
    }
    return sf_n_blocks;
}

uint8_t *sf_pidx_to_host(uint32_t p)
{
    size_t b = sf_pidx_block(p);

    if (b >= sf_n_blocks) {
        return NULL;
    }
    return (uint8_t *)sf_blocks[b].host +
           (size_t)(p - sf_backing_hot.pgbase[b]) * qemu_real_host_page_size();
}

static void sf_slots_pool_init(void);

void sf_slots_init(void)
{
    size_t psize = qemu_real_host_page_size();
    size_t total = 0;

    sf_slots_destroy();
    sf_backing_hot.page_shift = __builtin_ctzl(psize);
    sf_backing_hot.pgbase = g_new(size_t, sf_n_blocks + 1);
    for (size_t b = 0; b < sf_n_blocks; b++) {
        sf_backing_hot.pgbase[b] = total;
        total += DIV_ROUND_UP(sf_blocks[b].len, psize);
    }
    sf_backing_hot.pgbase[sf_n_blocks] = total;
    sf_backing_hot.n_pages = total;

    /* Reserve VA for the whole slot space up front so a slot number is a plain
     * offset. Nothing is committed here; a store's mmap over its own range is
     * what asks for memory. Shrink rather than fail if the process cannot hold
     * a terabyte of address space (ulimit -v). */
    for (uint64_t want = SF_SLOT_VA_TRY0; want >= (16ULL << 30); want >>= 2) {
        void *p = mmap(NULL, want, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (p != MAP_FAILED) {
            sf_backing_hot.slot_va = p;
            g_slot_va_len = want;
            g_slot_cap = (uint32_t)MIN(want / psize, (uint64_t)SF_SLOT_NONE);
            break;
        }
    }
    if (!sf_backing_hot.slot_va) {
        error_report("sf: slot space reservation failed (%s) — the snapshot "
                     "tree has nowhere to put page copies", strerror(errno));
        abort();
    }
    if (sf_backing_hot.n_pages >= g_slot_cap) {
        error_report("sf: guest RAM (%zu pages) does not fit the slot space "
                     "(%u slots)", sf_backing_hot.n_pages, g_slot_cap);
        abort();
    }
    sf_slots_pool_init();
}

void sf_slots_destroy(void)
{
    if (sf_backing_hot.slot_va) {
        munmap(sf_backing_hot.slot_va, g_slot_va_len);
        sf_backing_hot.slot_va = NULL;
        g_slot_va_len = 0;
        g_slot_cap = 0;
    }
    g_free(sf_backing_hot.pgbase);
    sf_backing_hot.pgbase = NULL;
    sf_backing_hot.n_pages = 0;
    g_free(g_segs);
    g_segs = NULL;
    g_n_segs = g_segs_cap = 0;
    g_slot_hwm = g_last_reused = g_last_pool_hit = 0;
    g_free(g_page_of);
    g_page_of = NULL;
    g_free(g_anchor_prev);
    g_anchor_prev = NULL;
    g_slot_arr_cap = 0;
}

/* ---- slot allocator ------------------------------------------------------ */

static void sf_slot_arrays_grow(uint32_t top)
{
    uint32_t want = top > sf_backing_hot.n_pages ? top - (uint32_t)sf_backing_hot.n_pages : 0;
    uint32_t cap = g_slot_arr_cap;

    if (want <= cap) {
        return;
    }
    while (cap < want) {
        cap = cap ? cap * 2 : 4096;
    }
    g_page_of = g_renew(uint32_t, g_page_of, cap);
    g_anchor_prev = g_renew(uint32_t, g_anchor_prev, cap);
    g_slot_arr_cap = cap;
}

/* Index of the first segment with s0 >= @s. */
static uint32_t sf_seg_lower(uint32_t s)
{
    uint32_t lo = 0, hi = g_n_segs;

    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        if (g_segs[mid].s0 < s) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

/* Slots per huge page: every store starts on one, so its first fault can take a
 * whole 2 MiB instead of walking the leading partial block 4 KiB at a time. N is
 * whatever guest RAM happens to be, so without this the diff slots start off by
 * ~half a huge page and every store pays ~512 small faults. The gap this leaves
 * is address space plus 8 B per skipped slot in page_of/anchor_prev. */
static uint32_t sf_slot_align(void)
{
    size_t psize = qemu_real_host_page_size();

    return psize < (2u << 20) ? (uint32_t)((2u << 20) / psize) : 1u;
}

static void sf_seg_insert(uint32_t at, uint32_t s0, uint32_t n,
                          SfSnapNode *owner, uint8_t map, bool freed)
{
    if (g_n_segs == g_segs_cap) {
        g_segs_cap = g_segs_cap ? g_segs_cap * 2 : 64;
        g_segs = g_renew(SfSlotSeg, g_segs, g_segs_cap);
    }
    memmove(&g_segs[at + 1], &g_segs[at], (g_n_segs - at) * sizeof(*g_segs));
    g_segs[at] = (SfSlotSeg){ .s0 = s0, .n = n, .owner = owner, .map = map,
                              .freed = freed };
    g_n_segs++;
}

static void sf_seg_erase(uint32_t at)
{
    memmove(&g_segs[at], &g_segs[at + 1], (g_n_segs - at - 1) * sizeof(*g_segs));
    g_n_segs--;
}

/* Merge the free interval at @at with whichever neighbours are also free and
 * adjacent. Without this, a chain deleted layer by layer leaves N intervals of
 * one layer each and a workload whose layers grow can never carve them. */
static void sf_seg_coalesce(uint32_t at)
{
    if (at + 1 < g_n_segs && g_segs[at + 1].freed &&
        g_segs[at].s0 + g_segs[at].n == g_segs[at + 1].s0) {
        g_segs[at].n += g_segs[at + 1].n;
        sf_seg_erase(at + 1);
    }
    if (at > 0 && g_segs[at - 1].freed &&
        g_segs[at - 1].s0 + g_segs[at - 1].n == g_segs[at].s0) {
        g_segs[at - 1].n += g_segs[at].n;
        sf_seg_erase(at);
    }
}

/* First fit over the free intervals. Returns the range's s0, already owned by
 * @owner and already carrying its mapping and its pages, or SF_SLOT_NONE when
 * no interval holds @n aligned slots. */
static uint32_t sf_slots_carve(SfSnapNode *owner, uint32_t n, uint32_t align)
{
    for (uint32_t i = 0; i < g_n_segs; i++) {
        uint32_t base = g_segs[i].s0, end = base + g_segs[i].n, s0, lead, trail;

        if (!g_segs[i].freed) {
            continue;
        }
        s0 = ROUND_UP(base, align);
        if (s0 >= end || end - s0 < n) {
            continue;
        }
        lead = s0 - base;
        trail = end - s0 - n;
        g_segs[i].s0 = s0;
        g_segs[i].n = n;
        g_segs[i].owner = owner;
        g_segs[i].freed = false;
        if (trail) {
            sf_seg_insert(i + 1, s0 + n, trail, NULL, SF_SLOT_MAP_ANON, true);
        }
        if (lead) {
            sf_seg_insert(i, base, lead, NULL, SF_SLOT_MAP_ANON, true);
        }
        return s0;
    }
    return SF_SLOT_NONE;
}

uint32_t sf_slots_alloc(SfSnapNode *owner, uint32_t n)
{
    uint32_t align = sf_slot_align();
    uint32_t cur = ROUND_UP((uint32_t)sf_backing_hot.n_pages, align);   /* root owns [0,N) */
    uint32_t at = 0;

    if (!sf_backing_hot.slot_va || !n) {
        return SF_SLOT_NONE;   /* an empty store owns no slot range */
    }
    /* A free interval first: its pages are already ours, so the map that
     * follows is a no-op instead of a fault-and-clear of the whole range. */
    g_last_pool_hit = 0;
    cur = sf_slots_carve(owner, n, align);
    if (cur != SF_SLOT_NONE) {
        g_last_pool_hit = n;
        goto out;
    }
    /* First fit over the gaps between the ranges we hold — live and free alike,
     * a free one being ours to hand out again. Ranges are few (one per node), so
     * the scan is cheaper than a second index to keep in sync. */
    cur = ROUND_UP((uint32_t)sf_backing_hot.n_pages, align);
    for (at = 0; at < g_n_segs; at++) {
        if (g_segs[at].s0 >= cur && g_segs[at].s0 - cur >= n) {
            break;
        }
        cur = MAX(cur, ROUND_UP(g_segs[at].s0 + g_segs[at].n, align));
    }
    if (cur > g_slot_cap || g_slot_cap - cur < n) {
        return SF_SLOT_NONE;
    }
    sf_seg_insert(at, cur, n, owner, SF_SLOT_MAP_NONE, false);
out:
    g_last_reused = cur < g_slot_hwm ? MIN(n, g_slot_hwm - cur) : 0;
    g_slot_hwm = MAX(g_slot_hwm, cur + n);
    sf_slot_arrays_grow(cur + n);
    return cur;
}

uint32_t sf_slots_last_reused(void)
{
    return g_last_reused;
}

uint32_t sf_slots_last_pool_hit(void)
{
    return g_last_pool_hit;
}

void sf_slots_free(uint32_t s0, uint32_t n)
{
    size_t psize = qemu_real_host_page_size();
    uint32_t at;

    if (!n || s0 == SF_SLOT_NONE) {
        return;
    }
    at = sf_seg_lower(s0);
    if (at < g_n_segs && g_segs[at].s0 == s0 && g_segs[at].map == SF_SLOT_MAP_ANON
        && sf_backing_hot.slot_va && s0 >= sf_backing_hot.n_pages) {
        /* Into the free list: the mapping and the physical pages stay ours, so
         * the next store here writes into pages that are already there.
         * MADV_FREE is what keeps that from being a leak — the kernel may take
         * them back whenever memory gets tight, and then the next touch just
         * faults as it does today (D29). */
        if (madvise(sf_backing_hot.slot_va + (size_t)s0 * psize, (size_t)n * psize,
                    MADV_FREE) < 0) {
            warn_report("sf: slot range [%u,%u) not MADV_FREE'd: %s — its pages "
                        "are now pinned to this process", s0, s0 + n,
                        strerror(errno));
        }
        g_segs[at].owner = NULL;
        g_segs[at].freed = true;
        sf_seg_coalesce(at);
        return;
    }
    if (sf_backing_hot.slot_va && s0 >= sf_backing_hot.n_pages) {
        /* A file view, or an allocation whose mapping never landed. Back to
         * reservation: drops the pages AND keeps the VA ours. Failing here loses
         * no data (the next allocation of this range maps over it), but it does
         * keep the pages resident — say so rather than leak quietly. */
        if (mmap(sf_backing_hot.slot_va + (size_t)s0 * psize, (size_t)n * psize, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED,
                 -1, 0) == MAP_FAILED) {
            warn_report("sf: slot range [%u,%u) stayed resident: %s", s0, s0 + n,
                        strerror(errno));
        }
    }
    if (at < g_n_segs && g_segs[at].s0 == s0) {
        sf_seg_erase(at);
    }
}

/* One populated interval, seeded at arm time and never given back to the
 * kernel: layers carve out of it and, when they are deleted, back into it. It
 * is what a workload that only ever adds layers (no prune, no inter-example
 * delete) gets out of D30 — its first snap.slot_pool_mb of copies cost no fault
 * and no clear. Sized by config because the right number is the peak a workload
 * holds between deletes; failing to get it is not fatal, saves just fall back to
 * one fresh mapping each. */
static void sf_slots_pool_init(void)
{
    size_t psize = qemu_real_host_page_size();
    uint32_t s0 = ROUND_UP((uint32_t)sf_backing_hot.n_pages, sf_slot_align());
    uint64_t want = (uint64_t)sf_config()->slot_pool_mb << 20;
    uint32_t n;
    void *p;

    if (!want || s0 >= g_slot_cap) {
        return;
    }
    n = (uint32_t)MIN(want / psize, (uint64_t)(g_slot_cap - s0));
    p = mmap(sf_backing_hot.slot_va + (size_t)s0 * psize, (size_t)n * psize,
             PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
             -1, 0);
    if (p == MAP_FAILED) {
        warn_report("sf: slot pool (%u MB) not mapped: %s", sf_config()->slot_pool_mb,
                    strerror(errno));
        return;
    }
    if (sf_config()->slot_thp) {
        qemu_madvise(p, (size_t)n * psize, QEMU_MADV_HUGEPAGE);
    }
    qemu_madvise(p, (size_t)n * psize, QEMU_MADV_POPULATE_WRITE);
    sf_seg_insert(0, s0, n, NULL, SF_SLOT_MAP_ANON, true);
}

static uint8_t *sf_slots_map(uint32_t s0, uint32_t n, int prot, int flags,
                             int fd, uint64_t off, Error **errp)
{
    size_t psize = qemu_real_host_page_size();
    void *want = sf_backing_hot.slot_va + (size_t)s0 * psize;
    void *got;

    if (!n) {
        return NULL;
    }
    got = mmap(want, (size_t)n * psize, prot, flags | MAP_FIXED, fd,
               (off_t)off);
    if (got == MAP_FAILED) {
        error_setg_errno(errp, errno, "sf: mapping slot range [%u,%u)", s0,
                         s0 + n);
        return NULL;
    }
    return got;
}

/* Index of the seg starting exactly at @s0, or g_n_segs. */
static uint32_t sf_seg_at(uint32_t s0)
{
    uint32_t at = sf_seg_lower(s0);

    return at < g_n_segs && g_segs[at].s0 == s0 ? at : g_n_segs;
}

uint8_t *sf_slots_map_anon(uint32_t s0, uint32_t n, Error **errp)
{
    size_t psize = qemu_real_host_page_size();
    size_t bytes;
    uint32_t blk = (uint32_t)((SF_SLOT_BLOCK_MB << 20) / psize);
    uint32_t at = sf_seg_at(s0);
    uint32_t big = n;
    uint8_t *p;

    /* Carved out of a free interval: the writable mapping and its pages are
     * already here. Skipping the mmap IS the optimisation — remapping would
     * throw the pages away and put the fault and the clear right back. */
    if (at < g_n_segs && g_segs[at].map == SF_SLOT_MAP_ANON) {
        return sf_slot_page(s0);
    }
    /*
     * Not carved out ⇒ a fresh mapping, and mmap + THP + POPULATE is paid per
     * call, not per page: map a **block** of at least SF_SLOT_BLOCK_MB and put
     * the tail on the free list, so the stores that follow carve out of pages
     * that are already faulted in instead of each paying the kernel again. Held
     * to the gap we are in (the next range up is someone else's) and to the
     * reservation's cap.
     */
    if (at < g_n_segs && n < blk) {
        uint32_t limit = at + 1 < g_n_segs ? g_segs[at + 1].s0 : g_slot_cap;

        big = MIN(blk, limit - s0);
    }
    p = sf_slots_map(s0, big, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, errp);
    if (!p) {
        return NULL;
    }
    bytes = (size_t)big * qemu_real_host_page_size();
    /* THP over the page copies: a store is written end to end the moment it is
     * created, so one 2 MiB fault replaces 512 4 KiB ones — the fault machinery,
     * not the copy, is what a save spends its time on. Guest RAM is a different
     * mapping and is not touched by this: dirty tracking keeps its 4 KiB
     * granularity. Advisory — a kernel with THP off just ignores it. */
    if (sf_config()->slot_thp) {
        qemu_madvise(p, bytes, QEMU_MADV_HUGEPAGE);
    }
    if (sf_config()->slot_populate) {
        qemu_madvise(p, bytes, QEMU_MADV_POPULATE_WRITE);
    }
    if (at < g_n_segs) {
        g_segs[at].map = SF_SLOT_MAP_ANON;
        if (big > n) {
            sf_seg_insert(at + 1, s0 + n, big - n, NULL, SF_SLOT_MAP_ANON, true);
        }
    }
    return p;
}

uint8_t *sf_slots_map_file(uint32_t s0, uint32_t n, int fd, uint64_t off,
                           Error **errp)
{
    uint8_t *p = sf_slots_map(s0, n, PROT_READ, MAP_PRIVATE, fd, off, errp);
    uint32_t at = sf_seg_at(s0);

    /* The range now shows the page cache, not our anon pages: it must go back
     * to the reservation when the store dies, not into the free list. */
    if (p && at < g_n_segs) {
        g_segs[at].map = SF_SLOT_MAP_FILE;
    }
    return p;
}

uint8_t *sf_slot_page(uint32_t s)
{
    if (s == SF_SLOT_NONE) {
        return NULL;
    }
    return sf_backing_slot_page(&sf_backing_hot, s);
}

uint32_t sf_slot_page_of(uint32_t s)
{
    return s < sf_backing_hot.n_pages ? s : g_page_of[s - sf_backing_hot.n_pages];
}

void sf_slot_set_page_of(uint32_t s, uint32_t p)
{
    g_page_of[s - sf_backing_hot.n_pages] = p;
}

uint32_t sf_slot_ap(uint32_t s)
{
    return s < sf_backing_hot.n_pages ? s : g_anchor_prev[s - sf_backing_hot.n_pages];
}

static void sf_slot_set_ap(uint32_t s, uint32_t ap)
{
    g_anchor_prev[s - sf_backing_hot.n_pages] = ap;
}

uint32_t sf_slot_depth(uint32_t s)
{
    uint32_t at;

    if (s < sf_backing_hot.n_pages) {
        return 0;                       /* the root's own copies */
    }
    at = sf_seg_lower(s + 1);           /* first segment starting after s */
    if (at == 0 || !g_segs[at - 1].owner || s >= g_segs[at - 1].s0 + g_segs[at - 1].n) {
        return 0;
    }
    return g_segs[at - 1].owner->depth;
}

/* ---- blocked Bloom ------------------------------------------------------- */
/* ~10 bits/page, 6 of them inside ONE 512-bit block, so a test is one cache
 * line: this is what makes "does this node own p?" cheap enough to ask at every
 * level of a walk instead of bsearching each level's index. */
#define SF_BLOOM_BLOCK_WORDS 8          /* 64 B */
#define SF_BLOOM_K           6

static uint64_t sf_bloom_hash(uint32_t p)
{
    uint64_t z = (uint64_t)p * 0x9E3779B97F4A7C15ULL + 0x632BE59BD9B4E019ULL;

    z ^= z >> 30; z *= 0xBF58476D1CE4E5B9ULL;
    z ^= z >> 27; z *= 0x94D049BB133111EBULL;
    z ^= z >> 31;
    return z;
}

static uint64_t *sf_bloom_block(const SfSnapNode *n, uint64_t h)
{
    uint32_t b = (uint32_t)(((h >> 32) * n->bloom_blocks) >> 32);

    return n->bloom + (size_t)b * SF_BLOOM_BLOCK_WORDS;
}

void sf_bloom_build(SfSnapNode *n)
{
    uint32_t np = n->ram.n_pages;

    g_free(n->bloom);
    n->bloom = NULL;
    n->bloom_blocks = 0;
    if (!np) {
        return;
    }
    n->bloom_blocks = MAX(1u, (np * 10u) / (SF_BLOOM_BLOCK_WORDS * 64));
    n->bloom = g_new0(uint64_t, (size_t)n->bloom_blocks * SF_BLOOM_BLOCK_WORDS);
    for (uint32_t i = 0; i < np; i++) {
        uint64_t h = sf_bloom_hash(sf_slot_page_of(n->ram.s0 + i));
        uint64_t *blk = sf_bloom_block(n, h);

        for (int k = 0; k < SF_BLOOM_K; k++) {
            uint32_t bit = (uint32_t)((h >> (k * 9)) & 511u);
            blk[bit >> 6] |= 1ULL << (bit & 63);
        }
    }
}

bool sf_bloom_test(const SfSnapNode *n, uint32_t p)
{
    uint64_t h, *blk;

    if (!n->bloom) {
        return n->ram.n_pages != 0;   /* no filter: answer "maybe", never "no" */
    }
    h = sf_bloom_hash(p);
    blk = sf_bloom_block(n, h);
    for (int k = 0; k < SF_BLOOM_K; k++) {
        uint32_t bit = (uint32_t)((h >> (k * 9)) & 511u);
        if (!(blk[bit >> 6] & (1ULL << (bit & 63)))) {
            return false;
        }
    }
    return true;
}

int sf_store_lookup(const SfSnapNode *n, uint32_t p)
{
    uint32_t lo = 0, hi = n->ram.n_pages;

    if (!hi || n->ram.s0 == SF_SLOT_NONE) {
        return -1;
    }
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2;
        uint32_t q = sf_slot_page_of(n->ram.s0 + mid);

        if (q < p) {
            lo = mid + 1;
        } else if (q > p) {
            hi = mid;
        } else {
            return (int)mid;
        }
    }
    return -1;
}

/* ---- versions ------------------------------------------------------------ */

SfVersion sf_version_walk(SfSnapNode *from, uint32_t p, size_t *steps)
{
    for (SfSnapNode *n = from; n && n->parent; n = n->parent) {
        int i;

        if (steps) {
            (*steps)++;
        }
        if (sf_node_inject_skipped(n) || !sf_bloom_test(n, p)) {
            continue;
        }
        i = sf_store_lookup(n, p);
        if (i >= 0) {
            uint32_t s = n->ram.s0 + (uint32_t)i;
            return (SfVersion){ s, sf_slot_ap(s), n->depth, 0 };
        }
    }
    return (SfVersion){ p, p, 0, 0 };   /* nobody claimed it: the root's copy */
}

SfVersion sf_version_of(uint32_t p)
{
    SfVersion v = sf_backing_hot.versions[p];

    if (v.slot == SF_SLOT_NONE) {
        v = sf_version_walk(g_ver_active, p, NULL);
        sf_backing_hot.versions[p] = v;
    }
    return v;
}

void sf_version_set(uint32_t p, uint32_t slot)
{
    sf_backing_hot.versions[p] = (SfVersion){ slot, sf_slot_ap(slot), sf_slot_depth(slot), 0 };
}

SfVersion sf_version_at_or_above(uint32_t p, uint32_t depth, size_t *steps)
{
    SfVersion v = sf_version_of(p);
    uint32_t s;

    if (v.depth <= depth) {
        return v;               /* already visible from there */
    }
    /* One hop per anchor level in between: anchor_prev already skipped every
     * version the anchor of the moment could not see. */
    for (s = v.anchor_prev; sf_slot_depth(s) > depth; s = sf_slot_ap(s)) {
        if (steps) {
            (*steps)++;
        }
    }
    v = (SfVersion){ s, sf_slot_ap(s), sf_slot_depth(s), 0 };
    sf_backing_hot.versions[p] = v;
    return v;
}

/* The cold half of sf_backing_page_host (backing.h): this page has no
 * versions[] entry yet, so pay the one walk up the active chain that fills it.
 * Out of line so the hot path is the header inline and nothing else. */
uint8_t *sf_backing_page_slow(size_t p)
{
    return sf_slot_page(sf_version_of((uint32_t)p).slot);
}

void sf_backing_set_active(SfSnapNode *n)
{
    if (sf_backing_hot.versions) {
        g_ver_active = n;
    }
}

/* ---- anchors ------------------------------------------------------------- */

size_t sf_anchor_count(void)
{
    return g_n_anchors;
}

const uint32_t *sf_anchor_diverged(const SfSnapNode *a, size_t *n_out)
{
    for (size_t i = 0; i < g_n_anchors; i++) {
        if (g_anchors[i].node == a) {
            *n_out = g_anchors[i].n;
            return g_anchors[i].pages;
        }
    }
    *n_out = 0;
    return NULL;
}

static void sf_anchor_append(SfAnchor *a, uint32_t p)
{
    if (a->n == a->cap) {
        a->cap = a->cap ? a->cap * 2 : 1024;
        a->pages = g_renew(uint32_t, a->pages, a->cap);
    }
    a->pages[a->n++] = p;
}

/* p's version is moving from depth @old to a strictly deeper one: every anchor
 * that could still see the old version now has p diverged from it, for the
 * first time. Anchors are a depth-sorted stack, so those are a suffix. */
static void sf_anchor_note_write(uint32_t p, uint32_t old_depth)
{
    for (size_t i = g_n_anchors; i-- > 0; ) {
        if (g_anchors[i].node->depth < old_depth) {
            break;
        }
        sf_anchor_append(&g_anchors[i], p);
    }
}

int sf_anchor_declare(Error **errp)
{
    if (!sf_backing_hot.versions || !sf_active) {
        error_setg(errp, "sf_anchor_declare: no armed snapshot tree");
        return -EINVAL;
    }
    if (!sf_active->parent) {
        error_setg(errp, "sf_anchor_declare: the root is where every slow walk "
                   "ends anyway — anchoring it buys nothing");
        return -EPERM;
    }
    if (g_n_anchors && g_anchors[g_n_anchors - 1].node == sf_active) {
        return 0;                       /* already anchored here */
    }
    if (g_n_anchors == g_anchors_cap) {
        g_anchors_cap = g_anchors_cap ? g_anchors_cap * 2 : 8;
        g_anchors = g_renew(SfAnchor, g_anchors, g_anchors_cap);
    }
    g_anchors[g_n_anchors++] = (SfAnchor){ .node = sf_active };
    return 0;
}

static bool sf_is_ancestor_or_self(const SfSnapNode *a, SfSnapNode *n)
{
    while (n && n->depth > a->depth) {
        n = n->parent;
    }
    return n == a;
}

/* Slot entries the leg @from -> @to (exclusive) enumerates. @from is at or
 * below @to on one path. */
static size_t sf_leg_slots(SfSnapNode *from, const SfSnapNode *to)
{
    size_t n = 0;

    for (SfSnapNode *x = from; x && x != to; x = x->parent) {
        n += x->ram.n_pages;
    }
    return n;
}

SfSnapNode *sf_anchor_pick(SfSnapNode *dst, SfSnapNode *src, SfSnapNode *L,
                           size_t *cost, size_t *lca_cost)
{
    size_t lca = sf_leg_slots(src, L), best = lca;
    SfSnapNode *pick = NULL;

    /* ponytail: one walk per anchor, so a handful of anchors x chain depth
     * additions (thousands, ~µs) against a restore measured in ms. Cache a
     * per-node prefix sum over ram.n_pages if a chain ever makes this show up. */
    for (size_t i = 0; i < g_n_anchors; i++) {
        SfSnapNode *a = g_anchors[i].node;
        /* Anchors sit on the active root path and, once sf_anchor_check_target
         * has passed, so does dst: every anchor is dst, an ancestor of it, or a
         * descendant. Either way its divergence set covers src -> a in one
         * pass; what is left is the leg between a and dst — below dst that leg
         * needs a source per page from above L, above dst it carries its own. */
        size_t c = g_anchors[i].n +
                   (a->depth > dst->depth ? sf_leg_slots(a, dst)
                                          : sf_leg_slots(dst, a));

        /* A tie goes to the anchor (and among anchors to the shallowest, i.e.
         * the first): the two sides count the same entries but not the same
         * work per entry — a page off a divergence set costs one anchor_prev
         * hop, a page off the A leg costs a walk up from L to its owner. It is
         * also what makes coming back to an anchor pick the anchor when its
         * divergence set happens to be exactly one layer's worth. */
        if (c < best || (!pick && c == best)) {
            best = c;
            pick = a;
        }
    }
    *cost = best;
    *lca_cost = lca;
    return pick;
}

int sf_anchor_check_target(SfSnapNode *dst, Error **errp)
{
    SfSnapNode *L;

    if (!g_n_anchors || !sf_active) {
        return 0;
    }
    L = sf_node_lca(sf_active, dst);
    if (dst == L) {
        return 0;      /* dst is on the active path: anchors below it degrade */
    }
    /* dst is on another branch. Anchors at or above the LCA would survive the
     * move with divergence sets describing a branch nobody is on any more, and
     * an anchor below the LCA is the same node seen from the far side. Nothing
     * in the experiment lines does this today, so refuse loudly rather than
     * carry a re-validation path nobody exercises (plan 2026-08-29-03 §7). */
    error_setg(errp, "sf: restore refused: node %u is off the active path and %zu "
               "anchor(s) are live (deepest id=%u) — restoring there would "
               "strand their divergence sets; drop back to an anchor first",
               dst->id, g_n_anchors, g_anchors[g_n_anchors - 1].node->id);
    return -EPERM;
}

void sf_anchor_after_restore(SfSnapNode *dst)
{
    while (g_n_anchors) {
        SfAnchor *a = &g_anchors[g_n_anchors - 1];
        size_t keep = 0;

        if (!sf_is_ancestor_or_self(a->node, dst)) {
            g_free(a->pages);    /* below the new active node, or off its path */
            g_n_anchors--;
            continue;
        }
        /* Surviving anchor: a page that came back to a version it can see is no
         * longer diverged from it. The rest (this restore ended below it, or it
         * never moved) stay. */
        for (size_t i = 0; i < a->n; i++) {
            if (sf_version_of(a->pages[i]).depth > a->node->depth) {
                a->pages[keep++] = a->pages[i];
            }
        }
        a->n = keep;
        break;
    }
    /* Shallower anchors keep their sets: a restore never moves a version to a
     * depth they cannot see without going through sf_anchor_note_write. */
}

static void sf_anchors_free(void)
{
    for (size_t i = 0; i < g_n_anchors; i++) {
        g_free(g_anchors[i].pages);
    }
    g_free(g_anchors);
    g_anchors = NULL;
    g_n_anchors = g_anchors_cap = 0;
}

/* ---- R1: a new node claims its pages ------------------------------------- */

void sf_backing_note_diff(SfSnapNode *n, bool activate)
{
    uint32_t np = n->ram.n_pages;
    uint32_t a0_depth;

    if (!sf_backing_hot.versions || !np) {
        return;
    }
    a0_depth = g_n_anchors ? g_anchors[g_n_anchors - 1].node->depth : 0;
    for (uint32_t i = 0; i < np; i++) {
        uint32_t s = n->ram.s0 + i;
        uint32_t p = sf_slot_page_of(s);
        SfVersion v = sf_version_of(p);
        /* The copy the deepest anchor sees. With no anchor this degenerates to
         * "the version before this one", which is exactly what a cold start's
         * DFS rebuilds. */
        uint32_t ap = (!g_n_anchors || v.depth <= a0_depth) ? v.slot
                                                            : v.anchor_prev;

        sf_slot_set_ap(s, ap);
        if (activate) {
            sf_anchor_note_write(p, v.depth);
            sf_backing_hot.versions[p] = (SfVersion){ s, ap, n->depth, 0 };
        }
    }
    if (activate) {
        g_ver_active = n;   /* this node IS the baseline now */
    }
}

void sf_backing_forget(SfSnapNode *n)
{
    if (sf_backing_hot.versions) {
        for (uint32_t i = 0; i < n->ram.n_pages; i++) {
            uint32_t s = n->ram.s0 + i;
            uint32_t p = sf_slot_page_of(s);

            /* The node is already unlinked, so re-asking walks what is left.
             * Only reachable when a node dies while its copies are the
             * baseline (a save whose device capture failed): sf_snap_delete
             * refuses the active node and its ancestors. */
            if (sf_backing_hot.versions[p].slot == s) {
                sf_backing_hot.versions[p].slot = SF_SLOT_NONE;
            }
        }
        if (g_ver_active == n) {
            g_ver_active = n->parent;
        }
    }
}

void sf_backing_forget_versions(void)
{
    if (sf_backing_hot.versions) {
        memset(sf_backing_hot.versions, 0xFF, sf_backing_hot.n_pages * sizeof(*sf_backing_hot.versions));
    }
}

/* ---- arm / disarm -------------------------------------------------------- */

/*
 * cur[p] = the copy of page p that is current at the node being entered. The
 * derivation is the classic claim-on-the-way-down / put-back-on-the-way-up, run
 * along ONE root path while persist.c opens that path's stores: a copy's
 * anchor_prev is the copy it displaced, and only the node's own ancestors decide
 * which copy that is, so deriving one path in isolation yields the same numbers a
 * whole-tree walk would. Every path puts back what it claimed, so the array is
 * identity again between opens — which is what lets the next path start at the
 * root without knowing where the previous one went.
 */
static uint32_t *g_derive_cur;

void sf_backing_path_enter(SfSnapNode *n, bool derive)
{
    uint32_t np = n->parent ? n->ram.n_pages : 0;   /* root claims by identity */

    if (!np || !sf_backing_hot.n_pages) {
        return;
    }
    if (!g_derive_cur) {
        g_derive_cur = g_new(uint32_t, sf_backing_hot.n_pages);
        for (size_t p = 0; p < sf_backing_hot.n_pages; p++) {
            g_derive_cur[p] = (uint32_t)p;
        }
    }
    for (uint32_t i = 0; i < np; i++) {
        uint32_t s = n->ram.s0 + i, p = sf_slot_page_of(s);

        if (derive) {
            sf_slot_set_ap(s, g_derive_cur[p]);
        }
        g_derive_cur[p] = s;
    }
}

void sf_backing_path_leave(SfSnapNode *n)
{
    uint32_t np = n->parent ? n->ram.n_pages : 0;

    if (!np || !g_derive_cur) {
        return;
    }
    for (uint32_t i = 0; i < np; i++) {
        uint32_t s = n->ram.s0 + i;

        g_derive_cur[sf_slot_page_of(s)] = sf_slot_ap(s);
    }
}

void sf_backing_build(SfSnapNode *active)
{
    SfSnapNode *root = active;

    sf_backing_free();
    if (!active || !sf_backing_hot.pgbase) {
        return;
    }
    while (root->parent) {
        root = root->parent;
    }
    sf_backing_hot.root_data = root->ram.data;   /* stable while armed */
    g_ver_active = active;
    sf_backing_hot.versions = g_new(SfVersion, sf_backing_hot.n_pages ? sf_backing_hot.n_pages : 1);
    memset(sf_backing_hot.versions, 0xFF, sf_backing_hot.n_pages * sizeof(*sf_backing_hot.versions));
}

void sf_backing_free(void)
{
    g_free(sf_backing_hot.versions);
    sf_backing_hot.versions = NULL;
    g_free(g_derive_cur);
    g_derive_cur = NULL;
    g_ver_active = NULL;
    sf_backing_hot.root_data = NULL;
    sf_anchors_free();
}
