/*
 * sf/shm — the single NO_RESTORE shared-memory region (host ↔ guest, both ways).
 *
 * One fixed-GPA region, excluded from save/restore (not diffed, not rolled back)
 * and tripwire-exempt, established host-side by QEMU — NO guest register
 * hypercall. Backed by a memfd so a control process can mmap the same pages
 * zero-copy (live sharing via /proc/<qemu-pid>/fd; crossing time via the persist
 * store, see sf_shm_path). Three packed segments: a framework-owned HEADER
 * (this file's schema, written only by QEMU), a framework control segment
 * (control word + the framework's own data — see SF_SHM_CTL_* below and
 * sf/dump.h), and a scenario segment (opaque here).
 * The guest reads the region via /dev/mem at the fixed GPA (memmap= reserved).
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

/* Fixed guest-physical address; the guest reserves a CONSTANT 256K window via
 * `memmap=0x40000$0x10000000` regardless of how big the region actually is (so
 * guest-cmdline.base and the controller's copy stay literal constants, and a
 * cmdline change — which invalidates every base snapshot — is not a function of
 * the size knob). QEMU sees the window as ordinary RAM (memmap only edits the
 * guest E820), so sf_gpa_to_host resolves it. 256M + 256K ⇒ inside RAM for every
 * MEM profile (phase1.5 512M .. phase2 6G) and clear of the kernel image at 16M;
 * the reserved-but-unused tail stays in dirty tracking, which is harmless (the
 * guest never touches it).
 *
 * NOT at the top of RAM, where the old one-page region sat: -initrd is loaded up
 * against initrd_max = below_4g_mem_size - acpi_data_size - 1 (hw/i386/x86-common.c),
 * measured 0x1FFEFFFF on the 512M profile — so the top of RAM has exactly 64K to
 * spare, and it is a ROM blob written AFTER machine_done, i.e. after QEMU stamps
 * the HEADER. A 256K region up there is silently overwritten by the initrd tail
 * (2026-07-30: the guest read cpio bytes where the magic should be). */
#define SF_SHM_GPA        0x10000000u
#define SF_SHM_MAX_SIZE   0x40000u

/* HEADER (mirror of sfabi::shm). magic proves QEMU stamped it (guards a consumer
 * reading an un-set-up / mis-GPA region — reads garbage instead of silent 0).
 * `_OFF` = where the field sits inside HEADER. The layout fields make the region
 * self-describing: a consumer maps one page, reads them, then maps the whole
 * region — no compile-time size/segment constants mirrored on the guest side. */
#define SF_SHM_MAGIC          0x53465052u   /* "SFPR" LE */
#define SF_SHM_MAGIC_OFF      0u            /* u32 */
#define SF_SHM_TSC_KHZ_OFF    8u            /* u64 */
#define SF_SHM_SCALE_PPM_OFF  16u           /* u32, 1e6 = 1x (numeric, real_sleep) */
#define SF_SHM_SCALE_STR_OFF  20u           /* char[16] ASCII (shell dd) */
#define SF_SHM_SCALE_STR_LEN  16u
#define SF_SHM_TOTAL_OFF      36u           /* u32, whole region incl. HEADER */
#define SF_SHM_CTL_OFF_OFF    40u           /* u32 */
#define SF_SHM_CTL_LEN_OFF    44u           /* u32 */
#define SF_SHM_SCN_OFF_OFF    48u           /* u32 */
#define SF_SHM_SCN_LEN_OFF    52u           /* u32 */

/* Segments are packed, NOT page-aligned (only the region as a whole is —
 * sf_shm_register enforces that): [HEADER | framework control | scenario].
 * HEADER and the control segment are fixed-size, so the scenario segment starts
 * at a constant too; the sizes still travel through HEADER so a consumer that
 * reads them keeps working if these change.
 * Scenario code owns [SCN_OFF, SCN_OFF+scn_len) and nothing else. */
#define SF_SHM_HEADER_LEN     64u

/* The framework control segment holds a control word plus the framework's OWN
 * data — its first content is the maps dump (sf/dump.c). 16K comes from measuring
 * the filtered payload, not from a guess (2026-07-30, plan 07-29-01 T3): the
 * heaviest current topology is tidb3 at 5342 B over 8 processes (pd + 3 tikv +
 * 2 tidb + busybox + driver, ~840 B per process worst case); crdb3 is 3266 B / 5.
 * 16K ⇒ ~3.1x the heaviest measurement, i.e. room for ~19 more processes — and the
 * cost of the headroom is nil: these pages are no_restore (out of dirty tracking),
 * so it is RAM only, 28672 B of region total = 11% of the constant memmap= window.
 * Too small is NOT a silent truncation (the guest fail-stops, see sf/dump.h), but a
 * fail-stop still costs a whole run, which is what the headroom buys off. */
#define SF_SHM_CTL_LEN        16384u
#define SF_SHM_SCN_OFF        (SF_SHM_HEADER_LEN + SF_SHM_CTL_LEN)

/* Inside the control segment (mirror of sfabi::shm's CTL_*, relative to CTL_OFF).
 * The control word is framework -> guest and consume-and-clear; payload len is
 * guest -> framework. Layout is framework-internal: both ends are framework code,
 * the scenario API cannot reach this segment at all. */
#define SF_SHM_CTL_REQ_OFF     0u    /* u32 control word (0 = nothing to do) */
#define SF_SHM_CTL_PAYLEN_OFF  4u    /* u32 payload bytes the guest wrote (dump) */
#define SF_SHM_CTL_DATA_OFF    8u    /* payload start (dump's maps payload) */
/* Guest->host OFFER descriptor (SF_CP_OFFER, arch/control-channel.md「大块数据出
 * 境」). Direction is the REVERSE of CTL_REQ_OFF/CTL_PAYLEN_OFF above (those are
 * framework->guest, consume-and-clear): here the GUEST writes fresh before every
 * OFFER outl and the host only reads. There is no consume-and-clear step —
 * "consume and clear" exists to stop a leftover instruction from being redone
 * across a restore, and these bytes are never a leftover instruction, just data
 * staged for the read the host is about to do synchronously in the same outl
 * that follows. The guest is responsible for overwriting both fields before
 * every OFFER; the host never writes or clears them.
 *
 * Lives at the TAIL of the segment, not spliced between PAYLEN and DATA:
 * inserting it there would move SF_SHM_CTL_DATA_OFF, and every existing
 * dump-protocol address is relative to it. A base built with the old layout
 * paired with a QEMU on the new one (or vice versa) would then have
 * SF_SHM_CTL_PAYLEN_OFF read a byte count that's still correct (its own offset
 * didn't move) while the payload bytes it describes are read from 12 bytes off
 * from where the other side wrote them — no magic check catches that, it's a
 * silent shift, not a crash. Keeping DATA_OFF fixed at 8 and reserving the
 * segment's last 12 bytes for OFFER instead means every existing dump-protocol
 * offset stays byte-identical across this change; DATA_MAX below already
 * excludes the reserved tail so dump's payload writer can never grow into it. */
#define SF_SHM_CTL_OFFER_DESC_SIZE  12u   /* u64 VA + u32 len, reserved at the tail */
#define SF_SHM_CTL_OFFER_VA_OFF   (SF_SHM_CTL_LEN - SF_SHM_CTL_OFFER_DESC_SIZE)  /* u64 */
#define SF_SHM_CTL_OFFER_LEN_OFF  (SF_SHM_CTL_LEN - 4u)                          /* u32 */

/* carrierdump armed word (route Z, plan 2026-08-03-01, arch/probes.md「坏格状态载体 dump」/
 * arch/control-channel.md「carrierdump 武装位」): host->guest, mirror of sfabi::shm's
 * CTL_CARRIERDUMP_N_OFF. u32, 0 = off, >0 = on and the value is the dump repeat count N.
 * Sits immediately BEFORE the OFFER descriptor (same tail-placement rationale as OFFER
 * above: splicing it elsewhere would move SF_SHM_CTL_DATA_OFF). Direction matches
 * SF_SHM_CTL_REQ_OFF (host->guest) but it is deliberately NOT consume-and-clear: the guest's
 * carrier_dump_loop reads it across N rounds of restore->dump->restore in one arming, and
 * "read once, clear" would disarm it after round one. QEMU C code never touches this field —
 * it is written directly by the outer Rust controller (mmap of this memfd) and read by the
 * guest's own sfabi::shm::Shm::carrierdump_n(), a pure host<->guest channel this header only
 * mirrors the offset of. */
#define SF_SHM_CTL_CARRIERDUMP_N_SIZE  4u    /* u32, reserved just before the OFFER descriptor */
#define SF_SHM_CTL_CARRIERDUMP_N_OFF  (SF_SHM_CTL_OFFER_VA_OFF - SF_SHM_CTL_CARRIERDUMP_N_SIZE)
#define SF_SHM_CTL_DATA_MAX    (SF_SHM_CTL_LEN - SF_SHM_CTL_DATA_OFF - SF_SHM_CTL_OFFER_DESC_SIZE \
                                 - SF_SHM_CTL_CARRIERDUMP_N_SIZE)
#define SF_SHM_CTL_REQ_MAPS    1u    /* "dump the filtered /proc/<pid>/maps here" */

/* Scenario-segment size knob (pages), env SF_SHM_SCN_PAGES. Default 2 ⇒ a
 * 3-page region. Only the SETUP run reads it: a cold-started worker takes the
 * size from the manifest and fails loud if the env disagrees. */
#define SF_SHM_SCN_PAGES_DEFAULT  2u

/* Full setup on the setup/builder run (machine_done, !cold_start_on_boot):
 * register + memfd remap + stamp HEADER. Persisted into the base snapshot. */
void sf_shm_setup(void);

/* Host pointer to the framework control segment ([SF_SHM_CTL_*] above), or NULL if
 * no region is registered. This is the GUEST's view of those bytes (the mapping the
 * guest writes through /dev/mem at the fixed GPA), deliberately not a memfd read:
 * under the SF_SHM_NO_REMAP tooth the guest page is NOT backed by the memfd, and
 * what the framework wants here is exactly what the guest wrote. In every normal run
 * the two are the same pages (MAP_FIXED), so this is the zero-copy read either way. */
uint8_t *sf_shm_ctl(void);

/* HEADER-only backfill after cold-start (worker): the region is already
 * re-established by sf_cold_rebuild_shm; stamp this worker's scale. */
void sf_shm_stamp_header(void);

/* Compose the HEADER of a @total-byte region into @hdr (SF_SHM_HEADER_LEN bytes).
 * For a caller that builds the region's initial content in a buffer: cold start
 * seeds the new memfd with [HEADER | zeroed control | stored scenario], so there
 * is no window where a consumer could read magic == 0. */
void sf_shm_fill_header(void *hdr, uint32_t total);

/* Write the region's SCENARIO segment (SF_SHM_SCN_OFF .. end) to <dir>/shm.buf,
 * atomically (tmp+rename). THE cross-time channel for scenario content: the live
 * backing is a memfd that dies with the process, and cold start rebuilds the
 * region from this file's length and seeds the scenario segment from its bytes.
 *
 * HEADER and the framework control segment are deliberately NOT stored. HEADER is
 * QEMU's alone (stamped per run, per worker scale) — storing it would create a
 * second source of truth; the control segment holds consume-and-clear
 * instructions, which must not come back to life in a later run.
 *
 * Reads through the memfd, not the guest page, so the SF_SHM_NO_REMAP tooth
 * cannot smuggle in the unmapped page. Returns 0, or -1 after error_report'ing
 * (both callers — the exit hook and selftest 8 — want loud, not silent).
 */
int sf_shm_save(const char *dir);

/* Register the exit hook that runs sf_shm_save(sf_config()->private_dir) on the
 * way out (T3b hook ②). Opt-in via env SF_SHM_SAVE, default OFF, because
 * cold-start prefers a worker's own private copy over the base's: a worker that
 * saved on exit would hand the next run of the same private dir its own stale
 * scenario segment, silently. Exactly the builder-class instances turn it on. */
void sf_shm_save_on_exit(void);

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
 * file is a snapshot artifact (written by sf_shm_save, read by cold start), NOT
 * the live backing: the live region is a memfd, see sf_shm_remap. */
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
