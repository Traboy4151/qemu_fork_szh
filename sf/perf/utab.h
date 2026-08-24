/*
 * sf/perf/utab — user-space frame table union upload (plan 2026-07-29-02 T8.2).
 *
 * The KVM online walker needs one table per binary to put back frames a
 * frame-pointer chain skips in libc/ld.so (same problem the kernel side already
 * solves with SFWTAB5, see sf/perf/stacks.c's `sf_perf wtab kernel` upload). This file
 * builds and uploads the union of those tables: one SFUTAB3 blob (comm directory
 * + routes + per-binary SFWTAB5 images) constructed from
 *   - the maps artifact the perf sampler already produces
 *     (<session prefix>.maps, "# sf-maps 2" — sf/dump.c), which says which address
 *     ranges belong to which (comm, file); and
 *   - a directory of pre-built per-binary tables (`sf_perf wtab user <dir>`, one
 *     <guest-path>.sfwtab + .meta pair per binary — research/archive/sf-arch/
 *     stack-sampler.md「[未落地] per-binary 表资产化」, built by sf-wtab --batch).
 *
 * Byte layout is frozen in research/archive/sf-arch/stack-sampler.md
 * 「用户态帧表与多表路由」— do not improvise fields here.
 *
 * Commands (sf/perf/stacks.h has the whole `sf_perf` verb table):
 *   sf_perf wtab user <dir>
 *                      <dir> holds the <guest-path>.sfwtab + .meta pairs. Never
 *                      uploading is legal — same as never uploading a kernel table:
 *                      the profile is still valid, user frames just stay
 *                      frame-pointer-only.
 *   sf_perf utab_selftest <dir>
 *                      dev hook: build the blob, hexdump it to stdout, and exit(0)
 *                      WITHOUT calling the ioctl. Lets the blob-building logic be
 *                      exercised against hand-built fixtures before the KVM-side
 *                      routing (T8.2's other slice) exists to accept it. Every
 *                      precondition it needs (an armed session, a table directory,
 *                      the maps artifact, at least one resolved table) is fatal when
 *                      missing: a selftest that quietly went on running would report
 *                      the blob as fine without ever building it.
 */
#ifndef SF_PERF_UTAB_H
#define SF_PERF_UTAB_H

/* Build the SFUTAB3 union from @dir + "<out>.maps" and upload it. @out is the
 * session's output prefix (`sf_perf arm out=`) — passed in rather than read back,
 * so the two verbs share one parameter instead of one reading the other's state.
 * @selftest = the dev hook above: hexdump the blob and exit(0) instead of
 * uploading. Empty @dir is a legal no-op (true); false = something the caller
 * asked for did not land. Run it before the first `sf_trig add`, so the first
 * sample can already route. */
bool sf_uwtab_load(const char *dir, const char *out, bool selftest);

/* Is a union blob actually installed in KVM? The fail-stop gate at `sf_trig add`
 * judges load state rather than "someone ran the upload verb" — several paths above
 * legally run it and still upload nothing. */
bool sf_uwtab_loaded(void);

#endif /* SF_PERF_UTAB_H */
