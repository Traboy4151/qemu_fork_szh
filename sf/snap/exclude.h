/*
 * sf/snap/exclude — NO_RESTORE exclusion region table (plan 2026-07-06-06 §1).
 *
 * Buf pages flagged NO_RESTORE are excluded from save/restore (not diffed, not
 * rolled back) and tripwire-exempt. Persisted with the manifest (plan 07);
 * cold start rebuilds the host mapping then re-fills this table.
 *
 * Include qemu/osdep.h before this header.
 */
#ifndef SF_SNAP_EXCLUDE_H
#define SF_SNAP_EXCLUDE_H

#include <stdint.h>
#include <stdbool.h>
#include "qapi/error.h"

/*
 * Add an excluded range [host_start, host_start + size) tagged with @buf_id.
 * @host_start and @size must be page-aligned (enforced). Keeps the table sorted
 * by host_start so sf_excluded() is a binary search.
 */
void sf_exclude_add(uint64_t host_start, uint64_t size, uint32_t buf_id);

/* True iff @host falls in any excluded range. Empty table → false (one load +
 * branch, hot-path zero-cost). */
bool sf_excluded(const void *host);

/* Drop every excluded range (tree teardown / fresh tree). */
void sf_exclude_clear(void);

/* Number of registered ranges (diagnostics / selftest). */
size_t sf_exclude_count(void);

/* Read range @i (0-based, i < sf_exclude_count) as host_start/size/buf_id.
 * Used to persist the table into the manifest as block-relative offsets. */
bool sf_exclude_get(size_t i, uint64_t *host_start, uint64_t *size,
                    uint32_t *buf_id);

/* Store path of a registered buffer's persisted content: <dir>/bufs/<buf_id>.buf.
 * Caller frees (g_free). The convention is the single source — no manifest path
 * field. This file is a snapshot artifact (written by promote, read by cold
 * start), NOT the live backing: the live buffer is a memfd, see sf_buf_remap. */
char *sf_buf_path(const char *dir, uint32_t buf_id);

/* Live memfd of buf @buf_id, or -1 if it has none. In-process users only; a
 * control process reaches the same memfd through /proc/<qemu-pid>/fd. */
int sf_buf_fd(uint32_t buf_id);

/*
 * Back the excluded buffer [host, host+size) with a fresh memfd named
 * SF_BUF_MEMFD_PREFIX<buf_id> and MAP_FIXED it over @host, so a control process
 * can mmap the same pages and write the guest's task buffer zero-copy (plan 04
 * §2.4 / S5). @host and @size are page-aligned (sf_exclude_add enforced it).
 * The buffer must already be registered via sf_exclude_add.
 *
 * A memfd has no path: live sharing goes through /proc/<qemu-pid>/fd (the fd is
 * kept open for the mapping's lifetime — do NOT close it), and crossing time
 * goes through the persist store (sf_buf_path). This replaced the old named
 * MAP_SHARED file, whose page-cache writeback was the 2026-07 mmu_notifier
 * lockup trigger (arch/dirty-tracking.md).
 *   @seed      — @size bytes of initial content. Setup passes the page's current
 *                bytes (preserve what the guest already wrote); cold start
 *                passes the persisted store copy.
 *   @map_fixed — false only for the S5 teeth (SF_BUF_NO_REMAP): the memfd exists
 *                and is reachable, but the guest page is NOT backed by it, so a
 *                control-process write stays invisible.
 * mlock is hygiene (fewer host PTE zaps), not correctness — failure only warns.
 */
#define SF_BUF_MEMFD_PREFIX "sf-buf-"
int sf_buf_remap(uint64_t host, uint64_t size, uint32_t buf_id,
                 const void *seed, bool map_fixed, Error **errp);

#endif /* SF_SNAP_EXCLUDE_H */