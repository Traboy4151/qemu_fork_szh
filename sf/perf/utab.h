/*
 * sf/perf/utab — user-space frame table union upload (plan 2026-07-29-02 T8.2).
 *
 * The KVM online walker needs one table per binary to put back frames a
 * frame-pointer chain skips in libc/ld.so (same problem the kernel side already
 * solves with SFWTAB2, see sf/perf/stacks.c's SF_FRAME_TABLE upload). This file
 * builds and uploads the union of those tables: one SFUTAB1 blob (comm directory
 * + routes + per-binary interval tables) constructed from
 *   - the maps artifact the perf sampler already produces
 *     ($SF_STACK_OUT.maps, "# sf-maps 2" — sf/dump.c), which says which address
 *     ranges belong to which (comm, file); and
 *   - a directory of pre-built per-binary tables (SF_USER_FTABS, one
 *     <guest-path>.sfwtab + .meta pair per binary — "[未落地] per-binary 表
 *     资产化" in tools/sf/arch/stack-sampler.md, built by a separate T8.2 slice).
 *
 * Byte layout is frozen in tools/sf/arch/stack-sampler.md "[未落地] SFUTAB1
 * 契约" — that document is the only spec; do not improvise fields here.
 *
 * Env:
 *   SF_USER_FTABS     directory holding the <guest-path>.sfwtab + .meta pairs.
 *                      Unset = off (legal — same convention as SF_FRAME_TABLE:
 *                      the profile is still valid, user frames just stay
 *                      frame-pointer-only).
 *   SF_UTAB_SELFTEST   dev hook: build the blob, hexdump it to stdout, and
 *                      exit(0) WITHOUT calling the ioctl. Lets the blob-building
 *                      logic be exercised against hand-built fixtures before the
 *                      KVM-side routing (T8.2's other slice) exists to accept it.
 */
#ifndef SF_PERF_UTAB_H
#define SF_PERF_UTAB_H

/* Call after the kernel frame table upload and before KVM_SF_STACK_ARM in
 * sf_stacks_init() — KVM only accepts a frame-table upload while disarmed. */
void sf_utab_init(void);

#endif /* SF_PERF_UTAB_H */
