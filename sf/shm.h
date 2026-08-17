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
 * sf/dump.h), and an experiment segment (opaque here).
 * The guest reads the region via /dev/mem at the fixed GPA (memmap= reserved).
 *
 * Exactly one region: the exclusion "table" is this one range. KVM's arena
 * ignore window (sf_ignore_base/sf_ignore_n) is a single range too — a second,
 * non-adjacent no_restore region would need both layers extended together
 * (arch/control-channel.md「单区化与 sf_shm 命名」).
 *
 * HEADER is single-source (QEMU): stamped at machine_done on the setup/builder
 * run (persisted into the base snapshot), and backfilled after cold-start in the
 * worker (its own scale). Layout MUST mirror sf_layout (the shared Rust definition) — keep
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

/* HEADER (mirror of sf_layout). magic proves QEMU stamped it (guards a consumer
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
#define SF_SHM_EXP_OFF_OFF    48u           /* u32 */
#define SF_SHM_EXP_LEN_OFF    52u           /* u32 */

/* Segments are packed, NOT page-aligned (only the region as a whole is —
 * sf_shm_register enforces that): [HEADER | framework control | experiment].
 * HEADER and the control segment are fixed-size, so the experiment segment starts
 * at a constant too; the sizes still travel through HEADER so a consumer that
 * reads them keeps working if these change.
 * Experiment code owns [EXP_OFF, EXP_OFF+exp_len) and nothing else. */
#define SF_SHM_HEADER_LEN     64u

/* The framework control segment: a task word at the head plus small fixed fields
 * at the tail. Bulk data does NOT live here since 2026-08-03 (plan 2026-08-03-02):
 * the maps dump — the segment's original payload tenant, and the reason it was
 * sized at 16K in the first place (plan 07-29-01 T3 measured tidb3 at 5342 B) —
 * now leaves the guest as an OFFER out of ordinary guest RAM, so the middle of
 * the segment is unused. The 16K size stays: every persisted base's HEADER and
 * the experiment segment's constant start are laid out against it, and the cost is
 * nil (no_restore pages, RAM only). */
#define SF_SHM_CTL_LEN        16384u
#define SF_SHM_EXP_OFF        (SF_SHM_HEADER_LEN + SF_SHM_CTL_LEN)

/* Inside the control segment (mirror of sf_layout's CTL_*, relative to CTL_OFF).
 * The task word is framework -> guest and consume-and-clear. Layout is framework-
 * internal: both ends are framework code, the experiment API cannot reach this
 * segment at all. (PAYLEN/DATA — the old dump payload area at offsets 4/8 — are
 * retired, see the segment comment above; the offsets are left unassigned so a
 * stale reader shows up as zeros, not as someone else's field.) */
#define SF_SHM_CTL_REQ_OFF     0u    /* u32 task word (0 = nothing to do) */
/* Guest->host OFFER descriptor (SF_CP_OFFER, arch/control-channel.md「大块数据出
 * 境」). Direction is the REVERSE of CTL_REQ_OFF above (that one is
 * framework->guest, consume-and-clear): here the GUEST writes fresh before every
 * OFFER outl and the host only reads. There is no consume-and-clear step —
 * "consume and clear" exists to stop a leftover instruction from being redone
 * across a restore, and these bytes are never a leftover instruction, just data
 * staged for the read the host is about to do synchronously in the same outl
 * that follows. The guest is responsible for overwriting both fields before
 * every OFFER (the dump detour's requester additionally zeroes them when it
 * posts the task, so a guest that never stages fails loud on len=0 instead of
 * replaying a stale descriptor — sf/dump.c).
 *
 * Lives at the TAIL of the segment: tail offsets are anchored to SF_SHM_CTL_LEN,
 * so they stay byte-identical no matter what comes and goes in the middle — a
 * base built years apart from the QEMU it runs under still agrees on where the
 * descriptor is. That anchoring is what made retiring the payload area a no-op
 * for every other field. */
#define SF_SHM_CTL_OFFER_DESC_SIZE  12u   /* u64 VA + u32 len, reserved at the tail */
#define SF_SHM_CTL_OFFER_VA_OFF   (SF_SHM_CTL_LEN - SF_SHM_CTL_OFFER_DESC_SIZE)  /* u64 */
#define SF_SHM_CTL_OFFER_LEN_OFF  (SF_SHM_CTL_LEN - 4u)                          /* u32 */

/* Application word area, reserved immediately BEFORE the OFFER descriptor (same tail-placement
 * rationale as OFFER above: tail offsets anchor to SF_SHM_CTL_LEN and never move). These bytes
 * belong to the EXPERIMENT layer: host->guest u32 words such as probe arming bits, written
 * directly by the outer Rust controller (mmap of this memfd) and read by the guest's own sf-guest.
 * QEMU C code never touches them — the engine's only involvement is zeroing the whole segment on
 * cold-start rebuild, which is why every word in here has to treat 0 as "unset".
 *
 * Deliberately ANONYMOUS: how many words live here, what they mean and how they are encoded is
 * defined in the experiment layer (tools/exp/race-loop/common), not in this ABI. It used to be one
 * named macro per probe, i.e. the ABI grew with every experiment batch; the header now only
 * reserves the bytes, so that no framework field is ever placed on top of them.
 * Mirrors sf_layout's CTL_EXP_LEN. */
#define SF_SHM_CTL_EXP_RESERVED  32u
#define SF_SHM_CTL_REQ_MAPS    1u    /* "dump the filtered /proc/<pid>/maps, OFFER it" */
#define SF_SHM_CTL_REQ_EXEC    2u    /* "run the staged command, OFFER its stdout" */

/* exec detour fields (arch/control-channel.md「exec 绕行」). They sit in the MIDDLE
 * of the segment — the 12K the maps payload vacated — and deliberately NOT at the
 * retired offsets 4/8 (a stale reader must keep seeing zeros there, not a live
 * field). Unlike the tail fields these are not anchored to SF_SHM_CTL_LEN: nothing
 * in the middle is, and roadmap I.11 is where that gets re-planned wholesale.
 *
 * Direction is mixed and that is fine — the OFFER descriptor already established
 * guest->host in this segment:
 *   CAP/RC   guest writes, host reads.
 *   CMDLEN/CMD host writes, guest reads.
 * CAP is a capability word, NOT a request: the guest stamps it BEFORE entering the
 * outl (sf-guest's core::stamp_exec_cap), so any guest that has reached one boundary has a
 * truthful CAP standing at every stop the host can read it from. It is re-stamped on
 * each boundary rather than written once because sf_cold_rebuild_shm zeroes the whole
 * segment — and for the cold-start case the value is put back from the tree's
 * manifest (sf_snap_read_exec_cap), because the cold-started guest does not run a
 * single instruction before the host wants to read it. */
#define SF_SHM_CTL_EXEC_CAP_OFF      64u    /* u32, guest: 0 = unknown, else version */
#define SF_SHM_CTL_EXEC_CAP_V1        1u
#define SF_SHM_CTL_EXEC_RC_OFF       68u    /* u32 (i32 LE): exit status, or 128+signo if killed */
#define SF_SHM_CTL_EXEC_CMDLEN_OFF   72u    /* u32, host */
#define SF_SHM_CTL_EXEC_CMD_OFF      76u    /* host: the command, no NUL terminator */
#define SF_SHM_CTL_EXEC_CMD_MAX    4096u

/* Experiment-segment size knob (pages), shm.exp_pages. HEADER + the 16K control
 * segment already fill 16448 bytes, so the default 2 ⇒ a 28K (7-page) region.
 * Only the SETUP run reads it: a cold-started worker takes the
 * size from the manifest and fails loud if the env disagrees. */
#define SF_SHM_EXP_PAGES_DEFAULT  2u

/* Full setup on the setup/builder run (machine_done, !cold_start_on_boot):
 * register + memfd remap + stamp HEADER. Persisted into the base snapshot. */
void sf_shm_setup(void);

/* Host pointer to the framework control segment ([SF_SHM_CTL_*] above), or NULL if
 * no region is registered. This is the GUEST's view of those bytes (the mapping the
 * guest writes through /dev/mem at the fixed GPA), deliberately not a memfd read:
 * under the shm.no_remap tooth the guest page is NOT backed by the memfd, and
 * what the framework wants here is exactly what the guest wrote. In every normal run
 * the two are the same pages (MAP_FIXED), so this is the zero-copy read either way. */
uint8_t *sf_shm_ctl(void);

/* SF_SHM_CTL_EXEC_CAP as it stands right now (0 with no region). Persist records it
 * in the tree's manifest so a cold-started worker can have it back. */
uint32_t sf_shm_read_exec_cap(void);

/* Put @cap back into a control segment being built from scratch — cold start, after
 * the zeroed seed (sf/snap/cold.c). The guest that would otherwise stamp it does not
 * execute a single instruction before the host reads it. */
void sf_shm_write_exec_cap(uint32_t cap);

/* HEADER-only backfill after cold-start (worker): the region is already
 * re-established by sf_cold_rebuild_shm; stamp this worker's scale. */
void sf_shm_stamp_header(void);

/* Compose the HEADER of a @total-byte region into @hdr (SF_SHM_HEADER_LEN bytes).
 * For a caller that builds the region's initial content in a buffer: cold start
 * seeds the new memfd with [HEADER | zeroed control | stored experiment], so there
 * is no window where a consumer could read magic == 0. */
void sf_shm_fill_header(void *hdr, uint32_t total);

/* Write the region's EXPERIMENT segment (SF_SHM_EXP_OFF .. end) to <dir>/shm.buf,
 * atomically (tmp+rename). THE cross-time channel for experiment content: the live
 * backing is a memfd that dies with the process, and cold start rebuilds the
 * region from this file's length and seeds the experiment segment from its bytes.
 *
 * HEADER and the framework control segment are deliberately NOT stored. HEADER is
 * QEMU's alone (stamped per run, per worker scale) — storing it would create a
 * second source of truth; the control segment holds consume-and-clear
 * instructions, which must not come back to life in a later run.
 *
 * Reads through the memfd, not the guest page, so the shm.no_remap tooth
 * cannot smuggle in the unmapped page. Returns 0, or -1 after error_report'ing
 * (both callers — the exit hook and selftest 8 — want loud, not silent).
 */
int sf_shm_save(const char *dir);

/* Register the exit hook that runs sf_shm_save(sf_config()->private_dir) on the
 * way out (T3b hook ②). Opt-in via shm.save, default OFF, because
 * cold-start prefers a worker's own private copy over the base's: a worker that
 * saved on exit would hand the next run of the same private dir its own stale
 * experiment segment, silently. Exactly the builder-class instances turn it on. */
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
 * lockup trigger (tools/sf/doc/design/control.md「memfd 后端」).
 *   @seed      — sf_shm_len bytes of initial content. Setup passes the region's
 *                current bytes (preserve what the guest already wrote); cold
 *                start passes the persisted store copy.
 *   @map_fixed — false only for the S5 teeth (shm.no_remap): the memfd exists
 *                and is reachable, but the guest page is NOT backed by it, so a
 *                control-process write stays invisible.
 * mlock is hygiene (fewer host PTE zaps), not correctness — failure only warns.
 */
#define SF_SHM_MEMFD_NAME "sf-shm"
int sf_shm_remap(const void *seed, bool map_fixed, Error **errp);

#endif /* SF_SHM_H */
