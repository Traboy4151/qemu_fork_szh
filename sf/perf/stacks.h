/*
 * sf/perf/stacks — guest stack sampler sink (plan 2026-07-25-01).
 *
 * The sampling itself lives in the patched KVM (hrtimer kick -> frame-pointer
 * walk at the vCPU exit boundary, KVM_SF_STACK_ARM / _HARVEST). This file is
 * only the host-side sink: arm from the environment, drain the kernel ring on a
 * timer, append fixed-stride records to a file that `sf-symbolize --stacks`
 * reads. Off unless SF_STACK_HZ is set.
 *
 * Env:
 *   SF_STACK_HZ        sample rate in Hz (unset / 0 = sampler off)
 *   SF_STACK_OUT       output path PREFIX; the file is "<prefix>.<pid>.sfstk"
 *                      so parallel workers sharing one env never collide
 *   SF_STACK_FRAMES    frames per sample (default = the kernel's 64 cap)
 *   SF_STACK_RING      kernel ring size in samples (default 16384)
 *   SF_STACK_FLUSH_MS  drain period (default 100)
 *   SF_FRAME_TABLE     path to the SFWTAB2 frame table built from THIS guest
 *                      kernel's vmlinux (tools/sf/analysis/gen_frame_table.py).
 *                      Lets the online walk put back the caller that a frame-
 *                      pointer chain skips in frameless code and in prologue
 *                      windows. Unset = walk without it; set-but-unreadable, or
 *                      rejected by KVM = hard error, never a silent downgrade.
 *   SF_STACK_BYTES     raw guest kernel-stack bytes captured per CPL=0 sample
 *                      (default 0 = off). Feeds offline ORC unwinding — the
 *                      frame-pointer walk cannot cross into ORC-built kernel
 *                      code. Costs ring memory (cap * stride, fixed stride so the
 *                      producer stays O(1)); on disk only the CPL=0 records pay.
 *
 * File format (SFSTACK5): a 32-byte header, then VARIABLE-LENGTH records — each is
 * a struct kvm_sf_stack_sample (hdr.rec_bytes) followed by exactly its own nstack
 * bytes of raw guest kernel stack (0 for user-mode samples) — then an optional
 * 40-byte trailer. hdr.stack_bytes is the armed SF_STACK_BYTES, i.e. the upper
 * bound on any record's nstack; it is provenance, not a stride. A reader walks
 * records forward and cannot seek to record i without reading i-1 (nobody does).
 * The header carries the KVM_SF_STACK_ARM baseline (arm_tsc_wall) and the
 * host TSC frequency (tsc_khz) — both needed to turn every record's
 * tsc_wall/cyc_guest into a time-weighted profile, and both otherwise only
 * readable live via KVM_SF_STACK_HARVEST, which an offline analyzer reading
 * an archived .sfstk has no QEMU process left to ask. The trailer carries
 * the final counters (end_tsc_wall/end_cyc_guest/taken/dropped) so a
 * self-consistency check can run without a live ioctl. A QEMU killed
 * mid-run leaves no trailer — that is expected, not corruption: a reader
 * missing the trailer just cannot audit the tail and says so.
 *
 * Include qemu/osdep.h before this header.
 */
#ifndef SF_PERF_STACKS_H
#define SF_PERF_STACKS_H

/* SFSTACK5 (plan 2026-07-29-02 T2): the record grew n_kframes out of pad[3], so the
 * fixed part is still 600 bytes and an SFSTACK4 file would parse "successfully" with
 * n_kframes read as 0 — i.e. every kernel-head chain silently demoted to a user chain
 * and routed into a guest binary's symbol table. That is exactly the kind of readable
 * wrong answer the magic exists to prevent, so readers reject anything but this. */
#define SF_STACK_FILE_MAGIC "SFSTACK5"
#define SF_STACK_FILE_TRAILER_MAGIC "SFSTKEND"

typedef struct {
    char     magic[8];      /* SF_STACK_FILE_MAGIC, no NUL */
    uint32_t rec_bytes;     /* sizeof(struct kvm_sf_stack_sample) */
    uint32_t max_frames;    /* frames the kernel was told to walk */
    uint64_t arm_tsc_wall;  /* raw rdtsc() at KVM_SF_STACK_ARM: every record's
                              * tsc_wall baseline (KVM_SF_STACK_HARVEST's
                              * arm_tsc_wall, read once right after arming) */
    uint32_t tsc_khz;       /* host TSC frequency (KVM_SF_STACK_HARVEST's
                              * tsc_khz) — converts tsc_wall/cyc_guest deltas
                              * to time without a hardcoded constant */
    uint32_t stack_bytes;   /* the armed SF_STACK_BYTES = upper bound on any
                              * record's nstack (0 = feature off). Records are
                              * variable-length: rec_bytes + that record's nstack */
} SfStackFileHdr;

/* Written once after the final drain — see sf_stacks_flush(). Absent only if
 * QEMU died without either exiting cleanly or being flushed over HMP. */
typedef struct {
    char     magic[8];       /* SF_STACK_FILE_TRAILER_MAGIC, no NUL */
    uint64_t end_tsc_wall;   /* KVM_SF_STACK_HARVEST's now_tsc_wall at exit */
    uint64_t end_cyc_guest;  /* now_cyc_guest at exit, summed over every vCPU */
    uint64_t taken;          /* cumulative samples taken (kernel-side) */
    uint64_t dropped;        /* cumulative ring-full drops (kernel-side) */
} SfStackFileTrailer;

/* Arm the sampler if SF_STACK_HZ says so; no-op otherwise. Call once at
 * machine_init_done, after kvm_state is up. */
void sf_stacks_init(void);

/* Disarm, drain the kernel ring one last time, report the counters, write the
 * trailer and close the file. Returns false if there was nothing open — the
 * sampler was never armed, or this already ran. Runs on the QEMU exit notifier
 * AND on the `sf_stacks_flush` HMP command, which is how a QEMU about to be
 * SIGKILLed (a parked vCPU ignores SIGTERM, so the controller kills) still
 * closes its file. Idempotent, so the two paths never need to coordinate. */
bool sf_stacks_flush(void);

#endif /* SF_PERF_STACKS_H */
