#ifndef SF_SNAP_DISK_MEMORY_H
#define SF_SNAP_DISK_MEMORY_H

#include "qemu/typedefs.h"

typedef struct SfDiskVersion SfDiskVersion;

/* Global state functions. Selecting or capturing a version requires a drained
 * frontend. All version references are owned by the main AioContext. */
BlockDriverState *sf_disk_memory_open(BlockDriverState *base, int64_t size,
                                    const char *dir, uint64_t memory_limit,
                                    Error **errp);
SfDiskVersion *sf_disk_memory_capture(BlockDriverState *bs);
SfDiskVersion *sf_disk_memory_import(BlockDriverState *base, Error **errp);
void sf_disk_memory_select(BlockDriverState *bs, SfDiskVersion *version);
void sf_disk_version_free(SfDiskVersion *version);
int sf_disk_version_write(SfDiskVersion *version, SfDiskVersion *parent,
                          BlockBackend *output, int64_t size);

#endif
