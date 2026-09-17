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
#include "qemu/crc32c.h"
#include "sf/control/config.h"
#include "qemu/queue.h"
#include "sf/snap/node.h"
#include "sf/snap/backing.h"
#include "sf/snap/persist.h"   /* sf_snap_node_open_ram: a delta's slots on first use */
#include "qemu/bitmap.h"

/* ---- dense page space + slot reservation --------------------------------
 * One PROT_NONE reservation holds every slot, so data[s] is base + s*page and
 * costs no lookup. It is cut into three by address:
 *   [0, N)    the root: root.ram (or the anon root) mapped MAP_FIXED here;
 *   [N, S)    the **file segment**: stores that are a file from creation on
 *             (op `S`, cold start / refresh) — a read-only view of the page
 *             cache, never on the free list;
 *   [S, cap)  the **anon segment**: stores a save writes into, the slot pool
 *             and the free list.
 * S is the middle of the reservation. The reservation is VA only
 * (MAP_NORESERVE): what a range costs is decided when a store maps its pages
 * into it. Giving a range back is always a MAP_FIXED PROT_NONE over it, never a
 * munmap: a hole in the middle of the reservation is where the next unrelated
 * mmap of the process would land.
 * ponytail: one VMA per live store plus one per hole — a few thousand for the
 * trees we build, against a max_map_count of 65530. Coalesce ranges per node if
 * a workload ever keeps tens of thousands of nodes alive at once. */
#define SF_SLOT_VA_TRY0 (1ULL << 40)   /* 1 TiB; shrink if the process cannot */

/* The size of one hugetlb page: the slot pool's page size, and the alignment
 * the reservation, the anon segment and the pool all start on. */
#define SF_SLOT_HUGE (2ULL << 20)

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
static uint32_t  g_file_base;   /* first slot of the file segment: N, aligned */
static uint32_t  g_anon_base;   /* S: first slot of the anon segment */

/* MADV_FREE (Linux 4.5): hand the kernel the right to take these pages under
 * pressure, but leave them mapped and intact until it does. A build header
 * older than the running kernel would otherwise lose the whole slot pool. */
#ifndef MADV_FREE
#define MADV_FREE 8
#endif

/* What the VA of a slot range currently carries. A range that came back from a
 * store keeps its ANON mapping (see g_segs below); a FILE view must go back to
 * the reservation instead, because its pages are the page cache's, not ours to
 * hand to the next store. */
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
    bool         hugetlb;       /* ANON pages from the hugetlb pool (else THP /
                                 * 4 KiB): never MADV_FREE'd, never merged with
                                 * a range of the other kind */
} SfSlotSeg;
static SfSlotSeg *g_segs;
static uint32_t   g_n_segs, g_segs_cap;
/* How much of the LAST allocation came from below its segment's high water
 * (i.e. backfilled a gap a delete left). Read out per snapshot as slots_reused. */
static uint32_t   g_last_reused;
/* Slots the LAST allocation took out of a free interval, i.e. that cost no
 * fault and no clear. Read out per snapshot as slots_pool_hit. */
static uint32_t   g_last_pool_hit;

/* One segment's page_of, indexed by slot - base (root slots answer by identity
 * and are never stored), grown to the segment's high water. One array per
 * segment keeps each one's size its own peak, whatever S is. */
typedef struct {
    uint32_t *page_of;
    uint32_t  cap;      /* entries allocated */
    uint32_t  hwm;      /* allocation high water, absolute slot */
} SfSlotPart;
static SfSlotPart g_file, g_anon;

/* ---- versions (tracker session) ---- */
static SfSnapNode *g_ver_active;   /* the node versions[] is baselined to */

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

/* Slots per huge page: every store starts on one, so its first fault can take a
 * whole 2 MiB instead of walking the leading partial block 4 KiB at a time. N is
 * whatever guest RAM happens to be, so without this the diff slots start off by
 * ~half a huge page and every store pays ~512 small faults. The gap this leaves
 * is address space plus 4 B per skipped slot in page_of. */
static uint32_t sf_slot_align(void)
{
    size_t psize = qemu_real_host_page_size();

    return psize < (2u << 20) ? (uint32_t)((2u << 20) / psize) : 1u;
}

static void sf_slots_pool_init(void);
static void sf_anchors_destroy(void);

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
     * a terabyte of address space (ulimit -v). One huge page more than asked,
     * then trimmed at both ends: the base has to sit on a 2 MiB boundary, since
     * a MAP_HUGETLB | MAP_FIXED over the pool is EINVAL anywhere else. */
    for (uint64_t want = SF_SLOT_VA_TRY0; want >= (16ULL << 30); want >>= 2) {
        uint8_t *p = mmap(NULL, want + SF_SLOT_HUGE, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (p != MAP_FAILED) {
            uint8_t *base = (uint8_t *)ROUND_UP((uintptr_t)p, SF_SLOT_HUGE);

            if (base > p) {
                munmap(p, base - p);
            }
            munmap(base + want, p + want + SF_SLOT_HUGE - (base + want));
            sf_backing_hot.slot_va = base;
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
    g_file_base = ROUND_UP((uint32_t)sf_backing_hot.n_pages, sf_slot_align());
    g_anon_base = ROUND_DOWN(g_slot_cap / 2, sf_slot_align());
    if (g_file_base >= g_anon_base) {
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
        g_slot_cap = g_file_base = g_anon_base = 0;
    }
    g_free(sf_backing_hot.pgbase);
    sf_backing_hot.pgbase = NULL;
    sf_backing_hot.n_pages = 0;
    g_free(g_segs);
    g_segs = NULL;
    g_n_segs = g_segs_cap = 0;
    g_last_reused = g_last_pool_hit = 0;
    g_free(g_file.page_of);
    g_free(g_anon.page_of);
    g_file = g_anon = (SfSlotPart){ 0 };
    sf_anchors_destroy();
}

/* ---- slot allocator ------------------------------------------------------ */

static void sf_slot_part_grow(SfSlotPart *part, uint32_t base, uint32_t top)
{
    uint32_t want = top - base;
    uint32_t cap = part->cap;

    if (want <= cap) {
        return;
    }
    while (cap < want) {
        cap = cap ? cap * 2 : 4096;
    }
    part->page_of = g_renew(uint32_t, part->page_of, cap);
    part->cap = cap;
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

static void sf_seg_insert(uint32_t at, uint32_t s0, uint32_t n,
                          SfSnapNode *owner, uint8_t map, bool freed,
                          bool hugetlb)
{
    if (g_n_segs == g_segs_cap) {
        g_segs_cap = g_segs_cap ? g_segs_cap * 2 : 64;
        g_segs = g_renew(SfSlotSeg, g_segs, g_segs_cap);
    }
    memmove(&g_segs[at + 1], &g_segs[at], (g_n_segs - at) * sizeof(*g_segs));
    g_segs[at] = (SfSlotSeg){ .s0 = s0, .n = n, .owner = owner, .map = map,
                              .freed = freed, .hugetlb = hugetlb };
    g_n_segs++;
}

static void sf_seg_erase(uint32_t at)
{
    memmove(&g_segs[at], &g_segs[at + 1], (g_n_segs - at - 1) * sizeof(*g_segs));
    g_n_segs--;
}

/* Merge the free interval at @at with whichever neighbours are also free,
 * adjacent and of the same backing. Without this, a chain deleted layer by
 * layer leaves N intervals of one layer each and a workload whose layers grow
 * can never carve them. */
static void sf_seg_coalesce(uint32_t at)
{
    if (at + 1 < g_n_segs && g_segs[at + 1].freed &&
        g_segs[at + 1].hugetlb == g_segs[at].hugetlb &&
        g_segs[at].s0 + g_segs[at].n == g_segs[at + 1].s0) {
        g_segs[at].n += g_segs[at + 1].n;
        sf_seg_erase(at + 1);
    }
    if (at > 0 && g_segs[at - 1].freed &&
        g_segs[at - 1].hugetlb == g_segs[at].hugetlb &&
        g_segs[at - 1].s0 + g_segs[at - 1].n == g_segs[at].s0) {
        g_segs[at - 1].n += g_segs[at].n;
        sf_seg_erase(at);
    }
}

/* First fit over the free intervals (all of them in the anon segment). Returns
 * the range's s0, already owned by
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
            sf_seg_insert(i + 1, s0 + n, trail, NULL, SF_SLOT_MAP_ANON, true,
                          g_segs[i].hugetlb);
        }
        if (lead) {
            sf_seg_insert(i, base, lead, NULL, SF_SLOT_MAP_ANON, true,
                          g_segs[i].hugetlb);
        }
        return s0;
    }
    return SF_SLOT_NONE;
}

uint32_t sf_slots_alloc(SfSnapNode *owner, uint32_t n, bool file)
{
    uint32_t align = sf_slot_align();
    uint32_t lo = file ? g_file_base : g_anon_base;
    uint32_t hi = file ? g_anon_base : g_slot_cap;
    SfSlotPart *part = file ? &g_file : &g_anon;
    uint32_t cur, at;

    if (!sf_backing_hot.slot_va || !n) {
        return SF_SLOT_NONE;   /* an empty store owns no slot range */
    }
    /* A free interval first: its pages are already ours, so the map that
     * follows is a no-op instead of a fault-and-clear of the whole range. A
     * file view has no use for them — it maps the page cache over the range. */
    g_last_pool_hit = 0;
    cur = file ? SF_SLOT_NONE : sf_slots_carve(owner, n, align);
    if (cur != SF_SLOT_NONE) {
        g_last_pool_hit = n;
        goto out;
    }
    /* First fit over the gaps between the ranges we hold in this segment — live
     * and free alike, a free one being ours to hand out again. Ranges are few
     * (one per node), so the scan is cheaper than a second index to keep in
     * sync. */
    cur = lo;
    for (at = sf_seg_lower(lo); at < g_n_segs && g_segs[at].s0 < hi; at++) {
        if (g_segs[at].s0 >= cur && g_segs[at].s0 - cur >= n) {
            break;
        }
        cur = MAX(cur, ROUND_UP(g_segs[at].s0 + g_segs[at].n, align));
    }
    if (cur > hi || hi - cur < n) {
        return SF_SLOT_NONE;
    }
    sf_seg_insert(at, cur, n, owner, SF_SLOT_MAP_NONE, false, false);
out:
    g_last_reused = cur < part->hwm ? MIN(n, part->hwm - cur) : 0;
    part->hwm = MAX(part->hwm, cur + n);
    sf_slot_part_grow(part, lo, cur + n);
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
         * MADV_FREE is what keeps a THP range from being a leak — the kernel may
         * take them back whenever memory gets tight, and then the next touch
         * just faults as it does today (D29). A hugetlb range gets nothing: its
         * pages are the host's reserved pool, held until the process exits or
         * the slot space is torn down. */
        if (!g_segs[at].hugetlb &&
            madvise(sf_backing_hot.slot_va + (size_t)s0 * psize, (size_t)n * psize,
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
    if (sf_backing_hot.slot_va) {
        /* A file view, the root, or an allocation whose mapping never landed.
         * Back to reservation: drops the pages AND keeps the VA ours. Failing here loses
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
 * one fresh mapping each.
 *
 * Its 2 MiB pages come from the host's hugetlb pool (vm.nr_hugepages, reserved
 * once by setup-env), so W processes arming at once compact nothing. A private
 * hugetlb mapping charges its whole length against that pool at mmap time, so
 * too small a pool fails right here, and the pool falls back to THP — which is
 * where arm-time compaction comes back. */
static void sf_slots_pool_init(void)
{
    size_t psize = qemu_real_host_page_size();
    uint32_t s0 = g_anon_base;
    uint64_t want = (uint64_t)sf_config()->slot_pool_mb << 20;
    uint8_t *at = sf_backing_hot.slot_va + (size_t)s0 * psize;
    size_t len;
    bool hugetlb = true;
    void *p;

    if (!want || s0 >= g_slot_cap) {
        return;
    }
    len = MIN(ROUND_UP(want, SF_SLOT_HUGE), (uint64_t)(g_slot_cap - s0) * psize);
    /*
     * Mapped somewhere else first, then moved into place. A MAP_HUGETLB |
     * MAP_FIXED straight over [S, S+len) would unmap the reservation there
     * BEFORE charging the hugetlb pool (mm/mmap.c mmap_region: do_vmi_munmap,
     * then call_mmap → hugetlb_reserve_pages), so a short pool would leave a
     * real hole another thread's mmap can land in. mremap(MREMAP_FIXED) swaps
     * the range under one mmap write lock. Populated before the move: the
     * pages travel with their page tables, and nothing is left to fault from a
     * reservation the move does not carry over (clear_vma_resv_huge_pages).
     */
    if (sf_config()->slot_pool_wait_expired) {
        p = MAP_FAILED;
        errno = ENOMEM;
    } else {
        p = mmap(NULL, len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB | (21 << MAP_HUGE_SHIFT),
             -1, 0);
    }
    if (p != MAP_FAILED) {
        if (qemu_madvise(p, len, QEMU_MADV_POPULATE_WRITE) < 0) {
            warn_report("sf: slot pool not populated: %s — its pages fault in "
                        "on first save", strerror(errno));
        }
        if (mremap(p, len, len, MREMAP_MAYMOVE | MREMAP_FIXED, at) == MAP_FAILED) {
            /* Rare (ENOMEM inside the move); the range may now be a hole, and
             * the THP mapping below lands on it either way. */
            int move_errno = errno;
            munmap(p, len);
            errno = move_errno;
            p = MAP_FAILED;
        } else {
            p = at;
        }
    }
    if (p == MAP_FAILED) {
        /* stderr, not warn_report: under an HMP command (the selftest arms from
         * one) that would go to the monitor and miss the log. */
        fprintf(stderr, "sf-slots: warning: slot pool: %zu hugetlb pages not "
                "mapped (%s) — falling back to THP, which compacts at arm time; "
                "admission=%s (owners and wait time: hugepage-claim.txt)\n",
                (size_t)(len / SF_SLOT_HUGE), strerror(errno),
                sf_config()->slot_pool_wait_expired ? "wait_timeout" : "mapping_failed");
    }
    if (p == MAP_FAILED) {
        hugetlb = false;
        p = mmap(at, len, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (p == MAP_FAILED) {
            warn_report("sf: slot pool (%u MB) not mapped: %s",
                        sf_config()->slot_pool_mb, strerror(errno));
            if (mmap(at, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS |
                     MAP_NORESERVE | MAP_FIXED, -1, 0) == MAP_FAILED) {
                warn_report("sf: slot pool range left unreserved: %s",
                            strerror(errno));
            }
            return;
        }
        qemu_madvise(p, len, QEMU_MADV_HUGEPAGE);
        if (qemu_madvise(p, len, QEMU_MADV_POPULATE_WRITE) < 0) {
            warn_report("sf: slot pool not populated: %s — its pages fault in "
                        "on first save", strerror(errno));
        }
    }
    sf_seg_insert(0, s0, (uint32_t)(len / psize), NULL, SF_SLOT_MAP_ANON, true,
                  hugetlb);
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
        int e = errno;

        /* A MAP_FIXED that fails past its unmap step leaves a hole in the
         * reservation: cover it again before anyone else's mmap lands there.
         * ponytail: the hole is still open between the failed mmap and this
         * one — another thread's mmap landing in it gets covered and faults on
         * its next touch (a crash on a path that is already failing, not a
         * silent corruption). Map elsewhere + mremap(MREMAP_FIXED), as
         * sf_slots_pool_init does, closes it if this path ever turns common. */
        mmap(want, (size_t)n * psize, PROT_NONE,
             MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED, -1, 0);
        errno = e;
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
     * not the copy, is what a save spends its time on — and POPULATE_WRITE takes
     * them in one kernel loop instead of one trap each. Guest RAM is a different
     * mapping and is not touched by this: dirty tracking keeps its 4 KiB
     * granularity. Advisory — a kernel with THP off just ignores it. */
    qemu_madvise(p, bytes, QEMU_MADV_HUGEPAGE);
    qemu_madvise(p, bytes, QEMU_MADV_POPULATE_WRITE);
    if (at < g_n_segs) {
        g_segs[at].map = SF_SLOT_MAP_ANON;
        if (big > n) {
            sf_seg_insert(at + 1, s0 + n, big - n, NULL, SF_SLOT_MAP_ANON, true,
                          false);
        }
    }
    return p;
}

uint8_t *sf_slots_map_root(int fd, Error **errp)
{
    uint32_t n = (uint32_t)sf_backing_hot.n_pages;

    return fd < 0 ? sf_slots_map(0, n, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, errp)
                  : sf_slots_map(0, n, PROT_READ, MAP_PRIVATE, fd, 0, errp);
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

bool sf_slot_file_view(uint32_t s0)
{
    uint32_t at = sf_seg_at(s0);

    return at < g_n_segs && g_segs[at].map == SF_SLOT_MAP_FILE;
}

uint8_t *sf_slot_page(uint32_t s)
{
    if (s == SF_SLOT_NONE || !sf_backing_hot.slot_va) {
        return NULL;
    }
    return sf_backing_slot_page(&sf_backing_hot, s);
}

uint32_t sf_slot_page_of(uint32_t s)
{
    if (s < sf_backing_hot.n_pages) {
        return s;
    }
    return s < g_anon_base ? g_file.page_of[s - g_file_base]
                           : g_anon.page_of[s - g_anon_base];
}

void sf_slot_set_page_of(uint32_t s, uint32_t p)
{
    if (s < g_anon_base) {
        g_file.page_of[s - g_file_base] = p;
    } else {
        g_anon.page_of[s - g_anon_base] = p;
    }
}

/* The live store range holding @s, or NULL (the root's own copies, a freed
 * range, a store with no node behind it). */
static const SfSlotSeg *sf_slot_seg(uint32_t s)
{
    uint32_t at;

    if (s < sf_backing_hot.n_pages) {
        return NULL;                    /* the root's own copies */
    }
    at = sf_seg_lower(s + 1);           /* first segment starting after s */
    if (at == 0 || !g_segs[at - 1].owner || s >= g_segs[at - 1].s0 + g_segs[at - 1].n) {
        return NULL;
    }
    return &g_segs[at - 1];
}

uint32_t sf_slot_depth(uint32_t s)
{
    const SfSlotSeg *seg = sf_slot_seg(s);

    return seg ? seg->owner->depth : 0;
}

SfSnapNode *sf_slot_owner(uint32_t s, uint32_t *idx)
{
    const SfSlotSeg *seg = sf_slot_seg(s);

    if (!seg) {
        *idx = s;                       /* root: slot s IS dense page s */
        return NULL;
    }
    *idx = s - seg->s0;
    return seg->owner;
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
            return (SfVersion){ n->ram.s0 + (uint32_t)i, n->depth };
        }
    }
    return (SfVersion){ p, 0 };         /* nobody claimed it: the root's copy */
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
    sf_backing_hot.versions[p] = (SfVersion){ slot, sf_slot_depth(slot) };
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

/* ---- the anchor layer ----------------------------------------------------
 * A second tree over the same node ids. Every record holds the merged delta
 * between its node and its parent anchor: per page, the copy this anchor sees
 * (@own, the way DOWN) and the copy the parent sees (@par, the way UP). The
 * tree root is the layer's root and carries no record, so the parent chain of
 * any anchor always ends there.
 *
 * The active node carries the same shape under construction (@own empty): the
 * pages the stretch since its own anchor has written, appended one at a time by
 * the saves. Coming back to that anchor consumes it; declaring active an anchor
 * fills @own in from versions[] and the record turns into the anchor's.
 */
typedef struct SfAnchorRec {
    uint32_t      id, parent_id;
    SfAnchorItem *d;
    size_t        n, cap;
    /* Loaded from a layer's anchors.log but the delta itself not read yet: the
     * directory holding anchors/<id>.delta, and the crc the log recorded of it.
     * NULL ⇒ @d is the delta. */
    char         *lazy_dir;
    uint32_t      crc;
} SfAnchorRec;

static GHashTable *g_anchors;        /* id -> SfAnchorRec* */
static SfAnchorRec g_build;          /* the active node's, @parent_id = its anchor */
static SfSnapNode *g_build_parent;   /* that anchor, resolved (root when none) */
static GArray     *g_anchor_unwritten;   /* ids whose delta is not on disk yet */

static void sf_anchor_item_append(SfAnchorRec *r, uint32_t page, uint32_t own,
                                  uint32_t par)
{
    if (r->n == r->cap) {
        r->cap = r->cap ? r->cap * 2 : 1024;
        r->d = g_renew(SfAnchorItem, r->d, r->cap);
    }
    r->d[r->n++] = (SfAnchorItem){ page, own, par };
}

static void sf_anchor_rec_free(void *p)
{
    SfAnchorRec *r = p;

    g_free(r->d);
    g_free(r->lazy_dir);
    g_free(r);
}

static SfAnchorRec *sf_anchor_rec(uint32_t id)
{
    return g_anchors ? g_hash_table_lookup(g_anchors, GUINT_TO_POINTER(id))
                     : NULL;
}

SfSnapNode *sf_anchor_nearest(SfSnapNode *n)
{
    for (; n && n->parent; n = n->parent) {
        if (sf_anchor_rec(n->id)) {
            return n;
        }
    }
    return n;                            /* the root: the layer's own root */
}

static uint32_t sf_tree_root_id(void)
{
    SfSnapNode *r = sf_active;

    while (r && r->parent) {
        r = r->parent;
    }
    return r ? r->id : 0;
}

/* Resolve one on-disk side to a slot. Opens the store holding the copy, which
 * is the "only the nodes an anchor actually names get opened" property. */
static uint32_t sf_anchor_slot_of(uint32_t node_id, uint32_t idx)
{
    SfSnapNode *n = sf_node_find(node_id);
    Error *err = NULL;

    if (!n) {
        error_report("sf: anchor delta names node %u, which is not in this tree",
                     node_id);
        abort();
    }
    if (!n->parent) {
        return idx;                      /* the root's copies: slot IS the page */
    }
    if (sf_snap_node_open_ram(n, &err) < 0) {
        error_report("sf: anchor delta: %s", error_get_pretty(err));
        abort();
    }
    if (idx >= n->ram.n_pages) {
        error_report("sf: anchor delta names copy %u of node %u, which holds %u",
                     idx, node_id, n->ram.n_pages);
        abort();
    }
    return n->ram.s0 + idx;
}

/* Read <lazy_dir>/anchors/<id>.delta and turn it into slots. */
static void sf_anchor_delta_read(SfAnchorRec *r)
{
    g_autofree char *name = g_strdup_printf("anchors/%u.delta", r->id);
    g_autofree char *path = g_build_filename(r->lazy_dir, name, NULL);
    gchar *buf = NULL;
    gsize len = 0;
    GError *gerr = NULL;
    const uint32_t *w;

    if (!g_file_get_contents(path, &buf, &len, &gerr)) {
        error_report("sf: anchor %u: read %s: %s", r->id, path, gerr->message);
        abort();
    }
    if (len != r->n * SF_ANCHOR_DISK_U32 * sizeof(uint32_t)) {
        error_report("sf: anchor %u: %s is %" G_GSIZE_FORMAT " B, the log said %zu items",
                     r->id, path, len, r->n);
        abort();
    }
    if (crc32c(0, (const uint8_t *)buf, len) != r->crc) {
        error_report("sf: anchor %u: %s does not match the crc its log line "
                     "recorded", r->id, path);
        abort();
    }
    w = (const uint32_t *)buf;
    r->cap = r->n;
    r->d = g_new(SfAnchorItem, r->n ? r->n : 1);
    for (size_t i = 0; i < r->n; i++) {
        const uint32_t *it = w + i * SF_ANCHOR_DISK_U32;

        r->d[i] = (SfAnchorItem){ it[0], sf_anchor_slot_of(it[1], it[2]),
                                  sf_anchor_slot_of(it[3], it[4]) };
    }
    g_free(buf);
    g_free(r->lazy_dir);
    r->lazy_dir = NULL;
}

const SfAnchorItem *sf_anchor_delta(SfSnapNode *a, size_t *n_out)
{
    SfAnchorRec *r = a && a->parent ? sf_anchor_rec(a->id) : NULL;

    if (!r) {
        *n_out = 0;
        return NULL;
    }
    if (r->lazy_dir) {
        sf_anchor_delta_read(r);
    }
    *n_out = r->n;
    return r->d;
}

size_t sf_anchor_delta_len(SfSnapNode *a)
{
    SfAnchorRec *r = a && a->parent ? sf_anchor_rec(a->id) : NULL;

    return r ? r->n : 0;
}

/* ---- the view ------------------------------------------------------------
 * "What anchor X sees", assembled for one restore: g_view[p] for the pages
 * g_view_pages lists. Both are page-space sized and live as long as the tree,
 * so a restore pays no allocation; g_view_seen keeps the page list unique. */
static uint32_t      *g_view;
static uint32_t      *g_view_pages;
static size_t         g_view_n;
static unsigned long *g_view_seen;

static void sf_view_reset(void)
{
    size_t n = MAX(sf_backing_hot.n_pages, 1);

    if (!g_view) {
        g_view = g_new(uint32_t, n);
        g_view_pages = g_new(uint32_t, n);
        g_view_seen = bitmap_new(n);
    }
    /* Only the listed pages carry a meaning, so clearing the list clears the
     * view — g_view itself is never read for a page not in g_view_seen. */
    for (size_t i = 0; i < g_view_n; i++) {
        clear_bit(g_view_pages[i], g_view_seen);
    }
    g_view_n = 0;
}

static void sf_view_set(uint32_t p, uint32_t slot)
{
    if (!test_bit(p, g_view_seen)) {
        set_bit(p, g_view_seen);
        g_view_pages[g_view_n++] = p;
    }
    g_view[p] = slot;
}

void sf_anchor_view_note(uint32_t p, uint32_t slot)
{
    if (g_view_seen && !test_bit(p, g_view_seen)) {
        sf_view_set(p, slot);
    }
}

const uint32_t *sf_anchor_view_pages(size_t *n_out)
{
    *n_out = g_view_n;
    return g_view_pages;
}

uint32_t sf_anchor_view_slot(uint32_t p)
{
    return g_view[p];
}

/* The anchors from @a up to the layer root, @a first. */
static GPtrArray *sf_anchor_chain(SfSnapNode *a)
{
    GPtrArray *c = g_ptr_array_new();

    for (SfSnapNode *x = a; x; ) {
        SfAnchorRec *r = x->parent ? sf_anchor_rec(x->id) : NULL;

        g_ptr_array_add(c, x);
        if (!r) {
            break;                       /* the root ends every chain */
        }
        x = sf_node_find(r->parent_id);
        if (!x) {
            error_report("sf: anchor %u names parent anchor %u, which is gone",
                         r->id, r->parent_id);
            abort();
        }
    }
    return c;
}

/* Where @from's and @to's chains meet, plus how far up each has to walk. */
static SfSnapNode *sf_anchor_meet(GPtrArray *cf, GPtrArray *ct,
                                  guint *up, guint *down)
{
    for (guint i = 0; i < cf->len; i++) {
        for (guint j = 0; j < ct->len; j++) {
            if (g_ptr_array_index(cf, i) == g_ptr_array_index(ct, j)) {
                *up = i;
                *down = j;
                return g_ptr_array_index(cf, i);
            }
        }
    }
    error_report("sf: the anchor layer is not one tree");
    abort();
}

size_t sf_anchor_view_extend(SfSnapNode *from, SfSnapNode *to)
{
    g_autoptr(GPtrArray) cf = sf_anchor_chain(from);
    g_autoptr(GPtrArray) ct = sf_anchor_chain(to);
    guint up = 0, down = 0;

    sf_anchor_meet(cf, ct, &up, &down);
    /* Up first, then down: each hop's delta rewrites exactly the pages the two
     * anchors disagree on, so applying them in order carries the view from one
     * end to the other. A page no hop names is one every anchor on the way
     * agrees about, and keeps whatever the view already said. */
    for (guint i = 0; i < up; i++) {
        SfSnapNode *c = g_ptr_array_index(cf, i);
        size_t n;
        const SfAnchorItem *d = sf_anchor_delta(c, &n);

        for (size_t k = 0; k < n; k++) {
            sf_view_set(d[k].page, d[k].par);
        }
    }
    for (guint j = down; j-- > 0; ) {
        SfSnapNode *c = g_ptr_array_index(ct, j);
        size_t n;
        const SfAnchorItem *d = sf_anchor_delta(c, &n);

        for (size_t k = 0; k < n; k++) {
            sf_view_set(d[k].page, d[k].own);
        }
    }
    return g_view_n;
}

size_t sf_anchor_view_to(SfSnapNode *to)
{
    sf_view_reset();
    /* Step one is always the same: the under-construction record takes the
     * active node up to its own anchor. */
    for (size_t i = 0; i < g_build.n; i++) {
        sf_view_set(g_build.d[i].page, g_build.d[i].par);
    }
    return sf_anchor_view_extend(g_build_parent, to);
}

/* Slot entries reaching @a from the active node costs: the record under
 * construction, plus one delta per hop of the layer. */
static size_t sf_anchor_reach_cost(SfSnapNode *a)
{
    g_autoptr(GPtrArray) cf = sf_anchor_chain(g_build_parent);
    g_autoptr(GPtrArray) ct = sf_anchor_chain(a);
    guint up = 0, down = 0;
    size_t c = g_build.n;

    sf_anchor_meet(cf, ct, &up, &down);
    for (guint i = 0; i < up; i++) {
        c += sf_anchor_delta_len(g_ptr_array_index(cf, i));
    }
    for (guint j = 0; j < down; j++) {
        c += sf_anchor_delta_len(g_ptr_array_index(ct, j));
    }
    return c;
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

/* GPtrArray sort: shallowest node first. */
static gint sf_node_depth_cmp(const void *pa, const void *pb)
{
    const SfSnapNode *a = *(SfSnapNode * const *)pa;
    const SfSnapNode *b = *(SfSnapNode * const *)pb;

    return a->depth == b->depth ? (gint)(a->id - b->id)
                                : (gint)a->depth - (gint)b->depth;
}

/* Depth-ordered (shallowest first) list of every anchor, so a tie is broken the
 * same way every time. */
static GPtrArray *sf_anchor_list(void)
{
    GPtrArray *a = g_ptr_array_new();
    GHashTableIter it;
    gpointer k, v;

    if (g_anchors) {
        g_hash_table_iter_init(&it, g_anchors);
        while (g_hash_table_iter_next(&it, &k, &v)) {
            SfSnapNode *n = sf_node_find(((SfAnchorRec *)v)->id);

            if (n) {
                g_ptr_array_add(a, n);
            }
        }
    }
    g_ptr_array_sort(a, (GCompareFunc)sf_node_depth_cmp);
    return a;
}

SfSnapNode *sf_anchor_pick(SfSnapNode *dst, SfSnapNode *src, SfSnapNode *L,
                           size_t *cost, size_t *lca_cost)
{
    g_autoptr(GPtrArray) all = sf_anchor_list();
    size_t lca = sf_leg_slots(src, L) + sf_leg_slots(dst, L), best = lca;
    SfSnapNode *pick = NULL;

    /* ponytail: one chain walk per anchor, so a handful of anchors x layer
     * depth (thousands, ~µs) against a restore measured in ms. Cache a
     * per-anchor prefix sum if a layer ever makes this show up. */
    for (guint i = 0; i < all->len; i++) {
        SfSnapNode *a = g_ptr_array_index(all, i);
        SfSnapNode *l2 = sf_node_lca(a, dst);
        size_t c = sf_anchor_reach_cost(a) + sf_leg_slots(a, l2) +
                   sf_leg_slots(dst, l2);

        /* A tie goes to the anchor (and among anchors to the shallowest, i.e.
         * the first): the two sides count the same entries but not the same
         * work per entry — a page off the view is a read, a page off a leg is a
         * walk up from the LCA. It is also what makes coming back to an anchor
         * pick the anchor when the record happens to be one layer's worth. */
        if (c < best || (!pick && c == best)) {
            best = c;
            pick = a;
        }
    }
    *cost = best;
    *lca_cost = lca;
    return pick;
}

/* ---- declaring an anchor ------------------------------------------------- */

static bool sf_is_ancestor_or_self(const SfSnapNode *a, SfSnapNode *n)
{
    while (n && n->depth > a->depth) {
        n = n->parent;
    }
    return n == a;
}

/* Restart the under-construction record against @a. */
static void sf_build_reset(SfSnapNode *a)
{
    g_build.n = 0;
    g_build.parent_id = a->id;
    g_build_parent = a;
}

/* @x is being inserted between an existing anchor and ITS parent anchor: the
 * layer would have to be split, which it does not do today (decisions「锚层由
 * 应用层动态建」— 只延伸,不分裂). */
static bool sf_anchor_would_split(SfSnapNode *x, uint32_t *below)
{
    g_autoptr(GPtrArray) all = sf_anchor_list();

    for (guint i = 0; i < all->len; i++) {
        SfSnapNode *a = g_ptr_array_index(all, i);
        SfAnchorRec *r = sf_anchor_rec(a->id);
        SfSnapNode *pa = sf_node_find(r->parent_id);

        if (a != x && sf_is_ancestor_or_self(x, a) &&
            (!pa || !sf_is_ancestor_or_self(x, pa))) {
            *below = a->id;
            return true;
        }
    }
    return false;
}

/* The delta of a brand-new anchor @x against @a, merged in one pass over the
 * plain nodes in between: the first owner from @x upward is what @x sees, and
 * what @a sees is the Bloom walk up from @a. */
static void sf_anchor_merge(SfAnchorRec *r, SfSnapNode *x, SfSnapNode *a)
{
    sf_view_reset();                     /* the scratch "already claimed" set */
    for (SfSnapNode *n = x; n != a; n = n->parent) {
        for (uint32_t i = 0; i < n->ram.n_pages; i++) {
            uint32_t s = n->ram.s0 + i, p = sf_slot_page_of(s);

            if (test_bit(p, g_view_seen)) {
                continue;
            }
            sf_view_set(p, s);
            sf_anchor_item_append(r, p, s, sf_version_walk(a, p, NULL).slot);
        }
    }
}

int sf_anchor_declare(uint32_t node_id, Error **errp)
{
    SfSnapNode *x = sf_node_find(node_id), *a;
    SfAnchorRec *r;
    uint32_t below = 0;

    if (!sf_backing_hot.versions || !sf_active) {
        error_setg(errp, "sf_anchor_declare: no armed snapshot tree");
        return -EINVAL;
    }
    if (!x) {
        error_setg(errp, "sf_anchor_declare: node id %u not found", node_id);
        return -ENOENT;
    }
    if (!x->parent || sf_anchor_rec(x->id)) {
        return 0;    /* the root IS the layer's root; an anchor stays one */
    }
    if (sf_anchor_would_split(x, &below)) {
        error_setg(errp, "sf_anchor_declare: node %u sits between anchor %u and "
                   "its parent anchor — the layer only grows downward, so split "
                   "it by anchoring below %u instead", node_id, below, below);
        return -EPERM;
    }
    if (sf_snap_open_path_ram(x, errp) < 0) {
        return -1;
    }
    a = sf_anchor_nearest(x->parent);
    r = g_new0(SfAnchorRec, 1);
    r->id = x->id;
    r->parent_id = a->id;

    if (x == sf_active) {
        /* Sealing the record under construction: what active sees IS what the
         * new anchor sees, so one pass over it fills the own side in. */
        *r = (SfAnchorRec){ .id = x->id, .parent_id = a->id, .d = g_build.d,
                            .n = g_build.n, .cap = g_build.cap };
        for (size_t i = 0; i < r->n; i++) {
            r->d[i].own = sf_version_of(r->d[i].page).slot;
        }
        g_build = (SfAnchorRec){ 0 };    /* the record moved into @r */
        sf_build_reset(x);
    } else {
        sf_anchor_merge(r, x, a);
    }
    if (!g_anchors) {
        g_anchors = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL,
                                          sf_anchor_rec_free);
    }
    g_hash_table_insert(g_anchors, GUINT_TO_POINTER(r->id), r);
    if (!g_anchor_unwritten) {
        g_anchor_unwritten = g_array_new(FALSE, FALSE, sizeof(uint32_t));
    }
    g_array_append_val(g_anchor_unwritten, r->id);

    /* An anchor put on an ancestor of active that is deeper than the record's
     * own anchor takes the record over: what active still differs from is now
     * measured against @x. Its parent-side copies come out of @x's own delta
     * where it names the page (that IS what @x sees) and are unchanged
     * otherwise (@x and @a agree there). */
    if (x != sf_active && sf_is_ancestor_or_self(x, sf_active) &&
        x->depth > g_build_parent->depth) {
        size_t keep = 0;

        sf_view_reset();
        for (size_t i = 0; i < r->n; i++) {
            sf_view_set(r->d[i].page, r->d[i].own);
        }
        for (size_t i = 0; i < g_build.n; i++) {
            uint32_t p = g_build.d[i].page;

            if (sf_version_of(p).depth <= x->depth) {
                continue;                /* active and @x agree on it now */
            }
            g_build.d[keep].page = p;
            g_build.d[keep].own = SF_SLOT_NONE;
            g_build.d[keep].par = test_bit(p, g_view_seen) ? g_view[p]
                                                           : g_build.d[i].par;
            keep++;
        }
        g_build.n = keep;
        g_build.parent_id = x->id;
        g_build_parent = x;
    }
    return 0;
}

void sf_anchor_rebuild(SfSnapNode *dst, bool from_view)
{
    SfSnapNode *a = sf_anchor_nearest(dst);

    sf_build_reset(a);
    if (from_view) {
        /* The view stands on @a and names every page the old active node and
         * @a disagreed on, plus what the dst-side leg answered for its own;
         * everything @dst still differs from @a on is in there. */
        for (size_t i = 0; i < g_view_n; i++) {
            uint32_t p = g_view_pages[i];

            if (sf_version_of(p).depth > a->depth) {
                sf_anchor_item_append(&g_build, p, SF_SLOT_NONE, g_view[p]);
            }
        }
        return;
    }
    /* No view (arming a session): merge the stretch (@a, @dst] the long way. */
    sf_view_reset();
    for (SfSnapNode *n = dst; n != a; n = n->parent) {
        for (uint32_t i = 0; i < n->ram.n_pages; i++) {
            uint32_t p = sf_slot_page_of(n->ram.s0 + i);

            if (test_bit(p, g_view_seen)) {
                continue;
            }
            sf_view_set(p, 0);
            sf_anchor_item_append(&g_build, p, SF_SLOT_NONE,
                                  sf_version_walk(a, p, NULL).slot);
        }
    }
}

/* ---- the anchor layer on disk -------------------------------------------- */

int sf_anchor_load_rec(uint32_t id, uint32_t parent_id, const char *dir,
                       size_t n_items, uint32_t crc, Error **errp)
{
    SfAnchorRec *r = sf_anchor_rec(id);

    /* No "does this id exist" test here: a cold start reads the logs while the
     * tree it is building is still detached. A record whose node is gone (a
     * deleted subtree — the log is never rewritten) is simply never reached, as
     * every way into the layer starts from a live node. */
    if (r) {
        /* Two writers may anchor the same node; the delta they compute is the
         * same one. Two DIFFERENT parents is not that — it says the two trees
         * this id came from are not the same tree. */
        if (r->parent_id != parent_id) {
            error_setg(errp, "sf_snap_load: anchor %u has parent anchor %u here "
                       "and %u in %s", id, r->parent_id, parent_id, dir);
            return -1;
        }
        return 0;
    }
    r = g_new0(SfAnchorRec, 1);
    r->id = id;
    r->parent_id = parent_id;
    r->n = n_items;
    r->crc = crc;
    r->lazy_dir = g_strdup(dir);
    if (!g_anchors) {
        g_anchors = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL,
                                          sf_anchor_rec_free);
    }
    g_hash_table_insert(g_anchors, GUINT_TO_POINTER(id), r);
    return 0;
}

bool sf_anchor_delta_ondisk(SfSnapNode *a, uint32_t **out, size_t *n_out)
{
    size_t n;
    const SfAnchorItem *d = sf_anchor_delta(a, &n);
    uint32_t *w = g_new(uint32_t, (n ? n : 1) * SF_ANCHOR_DISK_U32);

    for (size_t i = 0; i < n; i++) {
        uint32_t *it = w + i * SF_ANCHOR_DISK_U32;
        SfSnapNode *on, *pn;
        uint32_t oi, pi;

        on = sf_slot_owner(d[i].own, &oi);
        pn = sf_slot_owner(d[i].par, &pi);
        if ((!on && d[i].own >= sf_backing_hot.n_pages) ||
            (!pn && d[i].par >= sf_backing_hot.n_pages)) {
            g_free(w);
            return false;   /* a copy whose store is gone has no on-disk name */
        }
        it[0] = d[i].page;
        it[1] = on ? on->id : sf_tree_root_id();
        it[2] = oi;
        it[3] = pn ? pn->id : sf_tree_root_id();
        it[4] = pi;
    }
    *out = w;
    *n_out = n;
    return true;
}

const uint32_t *sf_anchor_unwritten(size_t *n_out)
{
    *n_out = g_anchor_unwritten ? g_anchor_unwritten->len : 0;
    return g_anchor_unwritten ? (const uint32_t *)g_anchor_unwritten->data : NULL;
}

void sf_anchor_mark_written(uint32_t id)
{
    for (guint i = 0; g_anchor_unwritten && i < g_anchor_unwritten->len; i++) {
        if (g_array_index(g_anchor_unwritten, uint32_t, i) == id) {
            g_array_remove_index_fast(g_anchor_unwritten, i);
            return;
        }
    }
}

static void sf_anchors_destroy(void)
{
    if (g_anchors) {
        g_hash_table_destroy(g_anchors);
        g_anchors = NULL;
    }
    if (g_anchor_unwritten) {
        g_array_free(g_anchor_unwritten, TRUE);
        g_anchor_unwritten = NULL;
    }
    g_free(g_view);
    g_view = NULL;
    g_free(g_view_pages);
    g_view_pages = NULL;
    g_free(g_view_seen);
    g_view_seen = NULL;
    g_view_n = 0;
}

/* ---- R1: a new node claims its pages ------------------------------------- */

void sf_backing_note_diff(SfSnapNode *n, bool activate)
{
    uint32_t np = n->ram.n_pages, a_depth;

    /* Only the node that becomes the baseline moves anything: a diff saved
     * beside the active node changes neither versions[] nor what the active
     * node still differs from its anchor on. */
    if (!sf_backing_hot.versions || !np || !activate) {
        return;
    }
    a_depth = g_build_parent ? g_build_parent->depth : 0;
    for (uint32_t i = 0; i < np; i++) {
        uint32_t s = n->ram.s0 + i;
        uint32_t p = sf_slot_page_of(s);
        SfVersion v = sf_version_of(p);

        /* The version this copy displaces is one the anchor above can still
         * see ⇒ this is the FIRST write to p since that anchor, and the copy it
         * displaces is the one to come back to. A page already in the record
         * fails this test on every later write, so it goes in once. */
        if (v.depth <= a_depth) {
            sf_anchor_item_append(&g_build, p, SF_SLOT_NONE, v.slot);
        }
        sf_backing_hot.versions[p] = (SfVersion){ s, n->depth };
    }
    g_ver_active = n;   /* this node IS the baseline now */
}

void sf_backing_forget(SfSnapNode *n)
{
    /* The node is going away, and so is its record: a delete is a subtree
     * delete, so every anchor under it comes through here too. What is already
     * in a layer's anchors.log stays there (the log is never rewritten) and is
     * dropped on the next load, where the id names no node. */
    if (g_anchors) {
        g_hash_table_remove(g_anchors, GUINT_TO_POINTER(n->id));
        sf_anchor_mark_written(n->id);
    }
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

void sf_backing_build(SfSnapNode *active)
{
    sf_backing_free();
    if (!active || !sf_backing_hot.pgbase) {
        return;
    }
    g_ver_active = active;
    sf_backing_hot.versions = g_new(SfVersion, sf_backing_hot.n_pages ? sf_backing_hot.n_pages : 1);
    memset(sf_backing_hot.versions, 0xFF, sf_backing_hot.n_pages * sizeof(*sf_backing_hot.versions));
    /* The record under construction is what the active node still differs from
     * its anchor on. Arming is the one place with no view to filter, so it is
     * merged the long way — and the two shapes that reach here (a fresh root, a
     * cold start whose active node IS the loaded root) make it empty. */
    sf_anchor_rebuild(active, false);
}

void sf_backing_free(void)
{
    g_free(sf_backing_hot.versions);
    sf_backing_hot.versions = NULL;
    g_ver_active = NULL;
    g_free(g_build.d);
    g_build = (SfAnchorRec){ 0 };
    g_build_parent = NULL;
}
