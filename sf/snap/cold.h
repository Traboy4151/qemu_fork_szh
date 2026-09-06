/*
 * sf/snap/cold — M3 cold-start core. Load a persisted tree, remap root.ram as
 * live RAM, rebuild replay tables from .dev streams, and restore to a target.
 */
#ifndef SF_SNAP_COLD_H
#define SF_SNAP_COLD_H

#include "qapi/error.h"

/* Cold-start into a persisted tree and restore to @dst_id.
 *
 * @ro_dirs — the read-only layers, ':'-separated and bottom first (snap.ro_dirs).
 *            The bottom one holds root.ram + the manifest; every further one is an
 *            overlay grafted onto the layers below it (an earlier run's private dir
 *            is a layer like any other). Not one byte is written to any of them.
 * @private_dir — this run's writable dir, grafted last when it is not itself one of
 *            the layers. Its own nodes (a re-used private dir) come back with it.
 *
 * Either may be NULL/"": only @ro_dirs = a read-only run over that stack; only
 * @private_dir = follow the read-only chain its manifest records, or a self-contained
 * single-dir tree when it records none. */
int sf_cold_start(const char *ro_dirs, const char *private_dir,
                  uint32_t dst_id, bool skip_checkpoint_outl, Error **errp);

/* The tree this process is running out of: the dir holding root.ram/manifest.json
 * (the bottom read-only layer; a single-dir tree = itself), or NULL until a cold-start
 * has succeeded. A successful cold-start is the proof that the machine now built is
 * one that can load this tree, which is what `sf_manifest update` writes down. */
const char *sf_cold_loaded_tree(void);

#endif /* SF_SNAP_COLD_H */
