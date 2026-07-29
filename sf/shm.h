/*
 * sf/shm — the single NO_RESTORE shared-memory region (host ↔ guest, both ways).
 *
 * One fixed-GPA region, excluded from save/restore (not diffed, not rolled back)
 * and tripwire-exempt, established host-side by QEMU — NO guest register
 * hypercall. Backed by a memfd so a control process can mmap the same pages
 * zero-copy (live sharing via /proc/<qemu-pid>/fd; crossing time via the persist
 * store, see sf_shm_path). Split into a framework-owned HEADER (this file's
 * schema, written only by QEMU) and a scenario-owned TAIL (opaque here). The
 * guest reads the region via /dev/mem at the fixed GPA (memmap= reserved).
 *
 * Exactly one region: the exclusion "table" is this one range. KVM's arena
 * ignore window (sf_ignore_base/sf_ignore_n) is a single range too — a second,
 * non-adjacent no_restore region would need both layers extended together
 * (arch/control-channel.md「单区化与 sf_shm 命名」).
 *
 * HEADER is single-source (QEMU): stamped at machine_done on the setup/builder
 * run (persisted into the base snapshot), and backfilled after cold-start in the
 * worker (its own scale). Layout MUST mirror sfabi::shm (Rust guest side) — keep
 * in sync.  Clean-room: no QEMU-Nyx code.
 *
 * Include qemu/osdep.h before this header.
 */
#ifndef SF_SHM_H
#define SF_SHM_H

#include <stdint.h>
#include <stdbool.h>
#include "qapi/error.h"

/* Fixed guest-physical address + size (1 page). The guest reserves it via
 * `memmap=0x1000$0x1FFF0000`; QEMU sees it as ordinary RAM (memmap only edits
 * the guest E820), so sf_gpa_to_host resolves it. 0x1FFF0000 < 512M ⇒ valid for
 * every MEM profile (phase1.5 512M .. phase2 6G). */
#define SF_SHM_GPA      0x1FFF0000u
#define SF_SHM_SIZE     0x1000u

/* HEADER (mirror of sfabi::shm). magic proves QEMU stamped it (guards a consumer
 * reading an un-set-up / mis-GPA region — reads garbage instead of silent 0). */
#define SF_SHM_MAGIC          0x53465052u   /* "SFPR" LE */
#define SF_SHM_MAGIC_OFF      0u            /* u32 */
#define SF_SHM_TSC_KHZ_OFF    8u            /* u64 */
#define SF_SHM_SCALE_PPM_OFF  16u           /* u32, 1e6 = 1x (numeric, real_sleep) */
#define SF_SHM_SCALE_STR_OFF  20u           /* char[16] ASCII (shell dd) */
#define SF_SHM_SCALE_STR_LEN  16u

/* Full setup on the setup/builder run (machine_done, !cold_start_on_boot):
 * register + memfd remap + stamp HEADER. Persisted into the base snapshot. */
void sf_shm_setup(void);

/* HEADER-only backfill after cold-start (worker): the region is already
 * re-established by sf_shm_reload + sf_cold_remap_shm; stamp this worker's scale. */
void sf_shm_stamp_header(void);

/*
 * Register the region [host_start, host_start + size) (page-aligned, enforced).
 * Replaces any previously registered one — there is only ever one.
 */
void sf_shm_register(uint64_t host_start, uint64_t size);

/* The registered region, or false if none. Used to persist it into the manifest
 * as a block-relative offset. */
bool sf_shm_get(uint64_t *host_start, uint64_t *size);

/* Drop the region and close its memfd (tree teardown / fresh tree / cold start,
 * which rebuilds both). A leaked fd of the same memfd name would make the
 * consumers' /proc/<pid>/fd scan ambiguous. */
void sf_shm_clear(void);

/* Hot path: called per page by restore's diff / plan / resolve loops. Empty
 * region ⇒ sf_shm_len == 0 ⇒ always false. */
extern uint64_t sf_shm_host;
extern uint64_t sf_shm_len;
static inline bool sf_shm_contains(const void *host)
{
    return (uint64_t)(uintptr_t)host - sf_shm_host < sf_shm_len;
}

/* Store path of the region's persisted content: <dir>/shm.buf. Caller frees
 * (g_free). The convention is the single source — no manifest path field. This
 * file is a snapshot artifact (written by promote, read by cold start), NOT the
 * live backing: the live region is a memfd, see sf_shm_remap. */
char *sf_shm_path(const char *dir);

/* Live memfd, or -1 if the region has none. In-process users only; a control
 * process reaches the same memfd through /proc/<qemu-pid>/fd. */
int sf_shm_fd(void);

/*
 * Back the registered region with a fresh memfd named SF_SHM_MEMFD_NAME and
 * MAP_FIXED it over the region, so a control process can mmap the same pages and
 * write the guest's task buffer zero-copy (plan 04 §2.4 / S5).
 *
 * A memfd has no path: live sharing goes through /proc/<qemu-pid>/fd (the fd is
 * kept open for the mapping's lifetime — do NOT close it), and crossing time
 * goes through the persist store (sf_shm_path). This replaced the old named
 * MAP_SHARED file, whose page-cache writeback was the 2026-07 mmu_notifier
 * lockup trigger (arch/dirty-tracking.md).
 *   @seed      — sf_shm_len bytes of initial content. Setup passes the region's
 *                current bytes (preserve what the guest already wrote); cold
 *                start passes the persisted store copy.
 *   @map_fixed — false only for the S5 teeth (SF_SHM_NO_REMAP): the memfd exists
 *                and is reachable, but the guest page is NOT backed by it, so a
 *                control-process write stays invisible.
 * mlock is hygiene (fewer host PTE zaps), not correctness — failure only warns.
 */
#define SF_SHM_MEMFD_NAME "sf-shm"
int sf_shm_remap(const void *seed, bool map_fixed, Error **errp);

#endif /* SF_SHM_H */
