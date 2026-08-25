/*
 * sf/snap/cold — M3 cold-start core. Load a persisted tree, remap root.ram as
 * live RAM, rebuild replay tables from .dev streams, and restore to a target.
 */
#ifndef SF_SNAP_COLD_H
#define SF_SNAP_COLD_H

#include "qapi/error.h"

/* Cold-start into a persisted tree and restore to @dst_id. Two dirs (plan 04
 * §2.2): @common_dir is the read-only shared base (holds root.ram + the common
 * tree); @private_dir is a worker's writable overlay grafted on top. Either may
 * be NULL/"" — passing one dir is the single-dir case (self-contained tree, or
 * a private_dir whose manifest names its common base). */
int sf_cold_start(const char *common_dir, const char *private_dir,
                  uint32_t dst_id, bool skip_checkpoint_outl, Error **errp);

/* The tree this process is running out of: the dir holding root.ram/manifest.json
 * (single-dir tree = itself; two-dir = the common base), or NULL until a cold-start
 * has succeeded. A successful cold-start is the proof that the machine now built is
 * one that can load this tree, which is what `sf_manifest update` writes down. */
const char *sf_cold_loaded_tree(void);

#endif /* SF_SNAP_COLD_H */
