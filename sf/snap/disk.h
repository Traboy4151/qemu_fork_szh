#ifndef SF_SNAP_DISK_H
#define SF_SNAP_DISK_H

#include "qemu/typedefs.h"

typedef struct SfDiskSnapshot SfDiskSnapshot;
typedef struct SfSnapNode SfSnapNode;
#define SF_DISK_MANIFEST_VERSION 2

/* Select the fixed profile before board init, then realize it before boot. */
bool sf_disk_configure(MachineState *machine, Error **errp);
bool sf_disk_attach(Error **errp);
/* BQL held and vCPU stalled. No new requests until sf_disk_resume. */
bool sf_disk_quiesce_and_flush(Error **errp);
void sf_disk_resume(void);
void sf_disk_cleanup(void);
bool sf_disk_enabled(void);
bool sf_disk_owns_node(BlockDriverState *bs);
int sf_disk_capture_common(uint8_t **bytes, size_t *len, Error **errp);
SfDiskSnapshot *sf_disk_snapshot_seal(Error **errp);
void sf_disk_snapshot_free(SfDiskSnapshot *state);
bool sf_disk_restore_begin(SfSnapNode *dst, Error **errp);
void sf_disk_restore_replay(SfSnapNode *dst);
void sf_disk_restore_finish(void);
QDict *sf_disk_manifest(void);
bool sf_disk_check_manifest(const QDict *manifest, Error **errp);
bool sf_disk_can_save(Error **errp);
const char *sf_disk_snapshot_name(const SfDiskSnapshot *state);
bool sf_disk_layer_name_valid(const char *name);
SfDiskSnapshot *sf_disk_snapshot_from_record(const char *dir, const char *name);
GBytes *sf_disk_pack_dev(const SfSnapNode *node);
bool sf_disk_unpack_dev(SfSnapNode *node, const void *data, size_t len, Error **errp);
bool sf_disk_sync_snapshot(SfSnapNode *node, const char *dir, Error **errp);
bool sf_disk_restore_preflight(SfSnapNode *dst, Error **errp);

#endif
