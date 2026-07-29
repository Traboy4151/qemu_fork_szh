/*
 * sf/snap/exclude — NO_RESTORE exclusion region table. See exclude.h.
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/memfd.h"
#include "sf/snap/exclude.h"

typedef struct SfExclRange {
    uint64_t host_start;
    uint64_t host_end;   /* exclusive */
    uint32_t buf_id;
    int      fd;         /* live memfd backing, -1 = none (plain excluded page) */
} SfExclRange;

static SfExclRange *g_excl;
static size_t       g_excl_n;
static size_t       g_excl_cap;

void sf_exclude_clear(void)
{
    /* Close the memfds with the table that owns them: cold start clears and
     * rebuilds this table, and a leaked fd of the same memfd name would make the
     * consumers' /proc/<pid>/fd scan ambiguous. */
    for (size_t i = 0; i < g_excl_n; i++) {
        if (g_excl[i].fd >= 0) {
            close(g_excl[i].fd);
        }
    }
    g_free(g_excl);
    g_excl = NULL;
    g_excl_n = 0;
    g_excl_cap = 0;
}

size_t sf_exclude_count(void)
{
    return g_excl_n;
}

bool sf_exclude_get(size_t i, uint64_t *host_start, uint64_t *size,
                    uint32_t *buf_id)
{
    if (i >= g_excl_n) {
        return false;
    }
    *host_start = g_excl[i].host_start;
    *size = g_excl[i].host_end - g_excl[i].host_start;
    *buf_id = g_excl[i].buf_id;
    return true;
}

void sf_exclude_add(uint64_t host_start, uint64_t size, uint32_t buf_id)
{
    size_t psize = qemu_real_host_page_size();

    /* Page-aligned registration (plan -06 §1: 页粒度断言). */
    if (host_start & (psize - 1)) {
        error_report("sf_exclude_add: host_start %lx not page-aligned", host_start);
        return;
    }
    if (size & (psize - 1)) {
        error_report("sf_exclude_add: size %lx not page-aligned", size);
        return;
    }
    if (size == 0) {
        return;
    }

    if (g_excl_n == g_excl_cap) {
        g_excl_cap = g_excl_cap ? g_excl_cap * 2 : 8;
        g_excl = g_renew(SfExclRange, g_excl, g_excl_cap);
    }
    g_excl[g_excl_n].host_start = host_start;
    g_excl[g_excl_n].host_end = host_start + size;
    g_excl[g_excl_n].buf_id = buf_id;
    g_excl[g_excl_n].fd = -1;
    g_excl_n++;

    /* Keep sorted by host_start so sf_excluded is a binary search. */
    for (size_t i = g_excl_n - 1; i > 0; i--) {
        if (g_excl[i - 1].host_start > g_excl[i].host_start) {
            SfExclRange tmp = g_excl[i - 1];
            g_excl[i - 1] = g_excl[i];
            g_excl[i] = tmp;
        } else {
            break;
        }
    }
}

static int sf_excl_find(uint64_t host)
{
    /* Lower-bound binary search; then check the candidate range. */
    size_t lo = 0, hi = g_excl_n;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (host < g_excl[mid].host_start) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    /* lo points just past the candidate; the candidate is lo-1. */
    if (lo == 0) {
        return -1;
    }
    size_t i = lo - 1;
    if (host >= g_excl[i].host_start && host < g_excl[i].host_end) {
        return (int)i;
    }
    return -1;
}

bool sf_excluded(const void *host)
{
    if (g_excl_n == 0) {
        return false;
    }
    return sf_excl_find((uint64_t)(uintptr_t)host) >= 0;
}

/* ---- registered-buffer memfd backing (plan 04 §2.4 / S5, 07-29-01 T1) ---- */

char *sf_buf_path(const char *dir, uint32_t buf_id)
{
    char name[32];
    snprintf(name, sizeof(name), "bufs/%u.buf", buf_id);
    return g_build_filename(dir, name, NULL);
}

int sf_buf_fd(uint32_t buf_id)
{
    for (size_t i = 0; i < g_excl_n; i++) {
        if (g_excl[i].buf_id == buf_id) {
            return g_excl[i].fd;
        }
    }
    return -1;
}

static int sf_buf_write_all(int fd, const void *buf, size_t len)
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

int sf_buf_remap(uint64_t host, uint64_t size, uint32_t buf_id,
                 const void *seed, bool map_fixed, Error **errp)
{
    char name[32];
    int idx, fd;

    idx = sf_excl_find(host);
    if (idx < 0) {
        error_setg(errp, "sf_buf_remap: buf %u not registered at 0x%" PRIx64,
                   buf_id, host);
        return -1;
    }
    snprintf(name, sizeof(name), SF_BUF_MEMFD_PREFIX "%u", buf_id);
    fd = qemu_memfd_create(name, size, false, 0, 0, errp);
    if (fd < 0) {
        return -1;
    }
    if (sf_buf_write_all(fd, seed, size) < 0) {
        error_setg_errno(errp, errno, "sf_buf_remap: seed buf %u", buf_id);
        close(fd);
        return -1;
    }
    if (map_fixed) {
        /* MAP_FIXED returns the requested address or fails — no need to re-check. */
        if (mmap((void *)(uintptr_t)host, size, PROT_READ | PROT_WRITE,
                 MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED) {
            error_setg_errno(errp, errno, "sf_buf_remap: mmap buf %u", buf_id);
            close(fd);
            return -1;
        }
        if (mlock((void *)(uintptr_t)host, size) < 0) {
            /* Hygiene only (page migration / reclaim still zap through the
             * notifier; SFA5's zap record channel carries correctness). Deliberately
             * NOT the exit(3) that whole-machine SF_MLOCK=1 takes — see adr. */
            warn_report("sf_buf_remap: mlock buf %u failed: %s (zap hygiene only)",
                        buf_id, strerror(errno));
        }
    }
    if (g_excl[idx].fd >= 0) {
        close(g_excl[idx].fd);   /* replacing an earlier memfd of the same name */
    }
    g_excl[idx].fd = fd;
    return 0;
}