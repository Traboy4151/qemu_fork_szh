/*
 * sf/shm — the sf-shm window (host ↔ guest, both ways), cut by ROLLBACK SEMANTICS
 * into two segments established host-side by QEMU — NO guest register hypercall.
 * The guest reads the window via /dev/mem at the fixed GPA (memmap= reserved).
 *
 *   PERSISTENT segment (pers, the front half): NOT excluded from save/restore —
 *     it is diffed and rolled back like ordinary guest RAM, so it crosses time
 *     with the snapshot tree (restore puts back the value that snapshot had).
 *     Holds the layout descriptor (QEMU's alone) and the guest's self-description
 *     (exec capability), plus the persistent experiment zone.
 *   TEMPORARY segment (temp, the back half): excluded from save/restore and
 *     tripwire-exempt — it belongs to THIS run only: it does not roll back, it
 *     stays alive across restores within a run, and it is part of no snapshot.
 *     Holds this run's parameters (real tsc_khz / scale), the engine↔guest
 *     traffic zone (task word, OFFER descriptor, exec RC/CMDLEN/CMD), plus the
 *     temporary experiment zone.
 *
 * Each segment is backed by its OWN memfd, so a control process can mmap the same
 * pages zero-copy (live sharing via /proc/<qemu-pid>/fd) and "the memfd's range"
 * never has to split from "the exclusion range": the temp memfd IS the exclusion
 * range, and KVM's arena ignore window (sf_ignore_base/sf_ignore_n) stays the
 * single range it always was. The persistent segment is a different object and
 * does not take part in that judgement.
 *
 * Crossing time: the persistent segment rides the tree; the temporary experiment
 * zone rides the persist store's shm.buf (see sf_shm_path) — two channels, each
 * minding its own.
 *
 * The layout descriptor is single-source (QEMU): stamped at machine_done on the
 * setup/builder run, and re-stamped after cold-start in the worker (its own
 * scale). Layout MUST mirror sf_layout (the shared Rust definition) — it is
 * generated into sf/sf-shm.h from there, keep both sides on the generated
 * constants. Clean-room: no QEMU-Nyx code.
 *
 * Include qemu/osdep.h before this header.
 */
#ifndef SF_SHM_H
#define SF_SHM_H

#include <stdint.h>
#include <stdbool.h>
#include "qapi/error.h"

/* Fixed guest-physical address; the guest reserves a CONSTANT 256K window via
 * `memmap=0x400000$0x10000000`, and the window is now a compile-time constant on
 * both sides (there is no size knob). QEMU sees the window as ordinary RAM
 * (memmap only edits the guest E820), so sf_gpa_to_host resolves it. 256M + 256K
 * ⇒ inside RAM for every MEM profile (phase1.5 512M .. phase2 6G) and clear of
 * the kernel image at 16M.
 *
 * NOT at the top of RAM, where the old one-page region sat: -initrd is loaded up
 * against initrd_max = below_4g_mem_size - acpi_data_size - 1 (hw/i386/x86-common.c),
 * measured 0x1FFEFFFF on the 512M profile — so the top of RAM has exactly 64K to
 * spare, and it is a ROM blob written AFTER machine_done, i.e. after QEMU stamps
 * the layout descriptor. A 256K window up there is silently overwritten by the
 * initrd tail (2026-07-30: the guest read cpio bytes where the magic should be). */
/* 窗口/段常量、段内字段偏移与命令字 —— 全部由 tools/sf/layout 的 Rust 单源经 cbindgen 生成,
 * host/guest 两侧 Rust、guest C 探针与这里用的是同一份数字。重生成 + cmp 的闸在 smoke 的
 * trace-test 里(tools/sf/gen-headers.sh --check)。 */
#include "sf/sf-shm.h"

/* Full setup on the setup/builder run (machine_done, !cold_start_on_boot):
 * register + two memfds + stamp the layout descriptor and this run's parameters. */
void sf_shm_setup(void);

/* Host pointer to the start of each segment, or NULL if no window is established.
 * This is the GUEST's view of those bytes (the mapping the guest writes through
 * /dev/mem at the fixed GPA), deliberately not a memfd read: under the
 * shm.fault_inject_no_remap tooth the guest pages are NOT backed by the memfds,
 * and what the framework wants here is exactly what the guest wrote. In every
 * normal run the two are the same pages (MAP_FIXED), so this is the zero-copy
 * read either way. */
uint8_t *sf_shm_pers(void);
uint8_t *sf_shm_temp(void);

/* Re-stamp the layout descriptor and this run's parameters after cold-start
 * (worker): the segments are already re-established by sf_cold_rebuild_shm. */
void sf_shm_stamp(void);

/* Compose the two engine-owned openings into caller buffers, for a caller that
 * builds a segment's initial content before the memfd exists (cold start seeds
 * both memfds, so there is no window where a consumer could read magic == 0).
 *   @desc — SF_SHM_DESC_LEN bytes at the persistent segment's offset 0. Does NOT
 *           touch the exec capability word that follows it: that one is the
 *           guest's, and cold start preserves it along with the rest of the
 *           persistent segment.
 *   @params — the run parameters at the temporary segment's offset 0. */
void sf_shm_fill_desc(void *desc);
void sf_shm_fill_params(void *params);

/* Stamp the id the next snapshot will carry into the temporary segment's run
 * parameters (SF_SHM_NEXT_ID_OFF). Every resume path calls it, so a guest that reads
 * the field at any point of its run reads the id its next snapshot() will return. */
void sf_shm_publish_next_id(void);

/* Write the TEMPORARY experiment zone to <dir>/shm.buf, atomically (tmp+rename).
 * THE cross-time channel for temporary experiment content: its live backing is a
 * memfd that dies with the process, and cold start fills that zone from this
 * file's bytes. The persistent segment does NOT come through here — it rides the
 * snapshot tree.
 *
 * The engine zones are deliberately NOT stored: the layout descriptor and run
 * parameters are QEMU's alone (stamped per run, per worker scale) — storing them
 * would create a second source of truth; the traffic zone holds consume-and-clear
 * instructions, which must not come back to life in a later run.
 *
 * Reads through the memfd, not the guest page, so the shm.fault_inject_no_remap
 * tooth cannot smuggle in the unmapped page. Returns 0, or -1 after
 * error_report'ing (both callers — the exit hook and selftest 8 — want loud). */
int sf_shm_save(const char *dir);

/* Register the exit hook that runs sf_shm_save(sf_config()->private_dir) on the
 * way out (T3b hook ②). Opt-in via shm.save, default OFF, because
 * cold-start prefers a worker's own private copy over the base's: a worker that
 * saved on exit would hand the next run of the same private dir its own stale
 * experiment zone, silently. Exactly the builder-class instances turn it on. */
void sf_shm_save_on_exit(void);

/*
 * Register the EXCLUSION range [host_start, host_start + size) (page-aligned,
 * enforced) — in a normal run that is exactly the temporary segment. Replaces any
 * previously registered one; there is only ever one.
 */
void sf_shm_register(uint64_t host_start, uint64_t size);

/* The registered exclusion range, or false if none. Used to persist it into the
 * manifest as a block-relative offset. */
bool sf_shm_get(uint64_t *host_start, uint64_t *size);

/* Drop the window and close both memfds (tree teardown / fresh tree / cold start,
 * which rebuilds them). A leaked fd of the same memfd name would make the
 * consumers' /proc/<pid>/fd scan ambiguous. */
void sf_shm_clear(void);

/* Hot path: called per page by restore's diff / plan / resolve loops. Asks about
 * the EXCLUSION range only — the persistent segment is a different object and
 * deliberately answers false (it is diffed and rolled back like ordinary RAM).
 * No window ⇒ sf_shm_len == 0 ⇒ always false. */
extern uint64_t sf_shm_host;
extern uint64_t sf_shm_len;
static inline bool sf_shm_contains(const void *host)
{
    return (uint64_t)(uintptr_t)host - sf_shm_host < sf_shm_len;
}

/* Store path of the temporary experiment zone's persisted content: <dir>/shm.buf.
 * Caller frees (g_free). The convention is the single source — no manifest path
 * field. This file is a snapshot artifact (written by sf_shm_save, read by cold
 * start), NOT the live backing: that is a memfd, see sf_shm_map_segments. */
char *sf_shm_path(const char *dir);

/* Live memfds, or -1 if not established. In-process users only; a control process
 * reaches the same memfds through /proc/<qemu-pid>/fd, telling them apart by name
 * (SF_SHM_MEMFD_PERS_NAME / SF_SHM_MEMFD_TEMP_NAME). */
int sf_shm_pers_fd(void);
int sf_shm_temp_fd(void);

/*
 * Back each segment with a fresh memfd of its own name and MAP_FIXED it over that
 * segment, so a control process can mmap the same pages zero-copy.
 *
 * A memfd has no path: live sharing goes through /proc/<qemu-pid>/fd (the fds are
 * kept open for the mappings' lifetime — do NOT close them), and crossing time
 * goes through the tree (persistent) and the persist store (temporary). This
 * replaced the old named MAP_SHARED file, whose page-cache writeback was the
 * 2026-07 mmu_notifier lockup trigger (tools/sf/doc/design/control.md「两 memfd」).
 *   @pers_seed  — SF_SHM_PERS_LEN bytes of initial content for the persistent
 *                 segment. Setup and cold start both pass the bytes already at
 *                 that address (PRESERVE: on cold start root.ram's MAP_PRIVATE
 *                 remap just put the tree's correct bytes there, and the MAP_FIXED
 *                 below would otherwise wipe them).
 *   @temp_seed  — SF_SHM_TEMP_LEN bytes for the temporary segment. Setup passes
 *                 the bytes already there; cold start FILLS it from the store,
 *                 because the tree has no copy of it.
 *   @map_fixed  — false only for the shm.fault_inject_no_remap tooth: BOTH memfds
 *                 exist, are seeded and are reachable, but neither guest page is
 *                 backed by them, so a control-process write stays invisible.
 * mlock is hygiene (fewer host PTE zaps), not correctness — failure only warns.
 */
int sf_shm_map_segments(const void *pers_seed, const void *temp_seed,
                        bool map_fixed, Error **errp);

#endif /* SF_SHM_H */
