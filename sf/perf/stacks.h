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
 *
 * File format: a 16-byte header then raw struct kvm_sf_stack_sample records.
 *
 * Include qemu/osdep.h before this header.
 */
#ifndef SF_PERF_STACKS_H
#define SF_PERF_STACKS_H

#define SF_STACK_FILE_MAGIC "SFSTACK1"

typedef struct {
    char     magic[8];      /* SF_STACK_FILE_MAGIC, no NUL */
    uint32_t rec_bytes;     /* sizeof(struct kvm_sf_stack_sample) */
    uint32_t max_frames;    /* frames the kernel was told to walk */
} SfStackFileHdr;

/* Arm the sampler if SF_STACK_HZ says so; no-op otherwise. Call once at
 * machine_init_done, after kvm_state is up. */
void sf_stacks_init(void);

#endif /* SF_PERF_STACKS_H */
