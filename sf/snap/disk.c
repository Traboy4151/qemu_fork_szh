#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qapi/error.h"
#include "qemu/error-report.h"
#include "qemu/main-loop.h"
#include "qemu/timer.h"
#include "block/block-global-state.h"
#include "block/block-io.h"
#include "block/block_int-io.h"
#include "block/graph-lock.h"
#include "block/qcow2.h"
#include "hw/core/boards.h"
#include "hw/core/qdev.h"
#include "hw/i386/microvm.h"
#include "hw/pci/msix.h"
#include "hw/virtio/virtio-blk.h"
#include "hw/virtio/virtio-pci.h"
#include "migration/qemu-file.h"
#include "migration/savevm.h"
#include "migration/vmstate.h"
#include "monitor/hmp.h"
#include "monitor/monitor.h"
#include "monitor/qdev.h"
#include "qobject/qdict.h"
#include "qobject/qjson.h"
#include "sf/control/config.h"
#include "sf/control/gate.h"
#include "sf/snap/disk.h"
#include "sf/snap/disk-memory.h"
#include "sf/snap/node.h"
#include "sf/track/tracker.h"
#include "sf/vmstate_replay/buffer.h"
#include "system/block-backend.h"
#include "system/kvm.h"

#define SF_DISK_DEVICE "sf-disk"
#define SF_DISK_BUS "pcie.0"
#define SF_DISK_ADDR "0x05"
#define SF_DISK_SERIAL "sf-data"

typedef struct SfDiskSection {
    const char *name;
    void *opaque;
    const VMStateDescription *vmsd;
} SfDiskSection;

enum { SF_DISK_N_SECTIONS = 3 };

static struct {
    BlockDriverState *base;
    char *base_path;
    char *base_digest;
    struct stat base_identity;
    int64_t size;
    BlockDriverState *leaf;
    BlockDriverState *restore_source;
    char *leaf_path;
    DeviceState *frontend;
    VirtIOBlock *device;
    Error *reason;
    SfDiskSection sections[SF_DISK_N_SECTIONS];
    bool flushed;
    bool dma_test_armed;
    bool replay_test_irq_masked;
    bool restart_ioeventfd;
    bool must_load;
} sf_disk;

static bool sf_disk_timing(void)
{
    return !sf_config()->disk_memory || sf_config()->restore_time;
}

struct SfDiskSnapshot {
    GPtrArray *vmstate;
    SfDiskVersion *version;
    BlockDriverState *sealed;
    char *path;
    char *name;
    struct stat identity;
};

static bool sf_disk_same_file(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_size == b->st_size && a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

bool sf_disk_enabled(void)
{
    return sf_config()->disk_base[0] != '\0';
}

bool sf_disk_owns_node(BlockDriverState *bs)
{
    return bs && bs->sf_disk_managed;
}

bool sf_disk_configure(MachineState *machine, Error **errp)
{
    const SfConfig *cfg = sf_config();

    if (!sf_disk_enabled()) {
        if (cfg->disk_memory) {
            error_setg(errp, "sf-disk: snap.disk_memory requires snap.disk_base");
            return false;
        }
        if (cfg->fault_inject_disk_hold_sector) {
            error_setg(errp, "sf-disk: the hold-sector probe requires snap.disk_base");
            return false;
        }
        return true;
    }
    if (!object_dynamic_cast(OBJECT(machine), TYPE_MICROVM_MACHINE) ||
        machine->smp.cpus != 1 || machine->smp.max_cpus != 1) {
        error_setg(errp, "sf-disk: the fixed profile requires one microvm vCPU");
        return false;
    }
    if (!cfg->snap_dir[0]) {
        error_setg(errp, "sf-disk: snap.disk_base requires a writable snap.dir");
        return false;
    }
    return object_property_parse(OBJECT(machine), "acpi", "on", errp) &&
           object_property_parse(OBJECT(machine), "pcie", "on", errp);
}

/* Check the standalone-image constraints before QEMU could follow file names
 * stored in a qcow2 header. The qcow2 driver validates the rest of the format. */
static char *sf_disk_sha256(const char *path, struct stat *identity, Error **errp)
{
    g_autoptr(GChecksum) hash = g_checksum_new(G_CHECKSUM_SHA256);
    uint8_t buf[64 * KiB];
    QCowHeader header;
    uint32_t version;
    ssize_t n;
    char *digest = NULL;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);

    if (fd < 0) {
        error_setg_errno(errp, errno, "sf-disk: open base %s", path);
        return NULL;
    }
    if (fstat(fd, identity) < 0) {
        error_setg_errno(errp, errno, "sf-disk: stat base %s", path);
        goto out;
    }
    if (!S_ISREG(identity->st_mode)) {
        error_setg(errp, "sf-disk: base %s must be a regular file", path);
        goto out;
    }
    n = RETRY_ON_EINTR(pread(fd, &header, sizeof(header), 0));
    if (n < 0) {
        error_setg_errno(errp, errno, "sf-disk: read qcow2 header %s", path);
        goto out;
    }
    if (n < offsetof(QCowHeader, incompatible_features) ||
        be32_to_cpu(header.magic) != QCOW_MAGIC) {
        error_setg(errp, "sf-disk: %s is not a qcow2 image", path);
        goto out;
    }
    version = be32_to_cpu(header.version);
    if (header.backing_file_offset || header.backing_file_size ||
        header.crypt_method || (version != 2 && version != 3) ||
        (version == 3 &&
         (n < offsetof(QCowHeader, compression_type) ||
          (be64_to_cpu(header.incompatible_features) & QCOW2_INCOMPAT_DATA_FILE)))) {
        error_setg(errp, "sf-disk: %s must be a standalone unencrypted qcow2 v2 or v3 image",
                   path);
        goto out;
    }
    while ((n = RETRY_ON_EINTR(read(fd, buf, sizeof(buf)))) > 0) {
        g_checksum_update(hash, buf, n);
    }
    if (n < 0) {
        error_setg_errno(errp, errno, "sf-disk: hash base %s", path);
        goto out;
    }
    digest = g_strdup(g_checksum_get_string(hash));
out:
    close(fd);
    return digest;
}

static BlockDriverState *sf_disk_open(const char *path, int flags,
                                      BlockDriverState *backing, Error **errp)
{
    QDict *options = qdict_new();

    qdict_put_str(options, "driver", "qcow2");
    qdict_put_str(options, "file.driver", "file");
    qdict_put_str(options, "file.filename", path);
    qdict_put_str(options, "file.locking", "on");
    if (backing) {
        qdict_put_str(options, "backing", bdrv_get_node_name(backing));
    }
    return bdrv_open(NULL, NULL, options, flags, errp);
}

static char *sf_disk_new_leaf(const char *dir, const char *backing,
                              int64_t size, Error **errp)
{
    Error *local_err = NULL;
    g_autofree char *id = g_uuid_string_random();
    g_autofree char *name = g_strconcat(id, ".qcow2", NULL);
    g_autofree char *path = g_build_filename(dir, name, NULL);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);

    if (fd < 0) {
        error_setg_errno(errp, errno, "sf-disk: reserve private overlay %s", path);
        return NULL;
    }
    close(fd);
    bdrv_img_create(path, "qcow2", backing, "qcow2", NULL, size,
                    BDRV_O_NO_BACKING, true, &local_err);
    if (local_err) {
        unlink(path);
        error_propagate_prepend(errp, local_err, "sf-disk: create overlay %s: ", path);
        return NULL;
    }
    return g_steal_pointer(&path);
}

static DeviceState *sf_disk_realize(BlockDriverState *leaf, Error **errp)
{
    g_autoptr(QDict) opts = qdict_new();

    qdict_put_str(opts, "driver", "virtio-blk-pci");
    qdict_put_str(opts, "id", SF_DISK_DEVICE);
    qdict_put_str(opts, "bus", SF_DISK_BUS);
    qdict_put_str(opts, "addr", SF_DISK_ADDR);
    qdict_put_str(opts, "drive", bdrv_get_node_name(leaf));
    qdict_put_str(opts, "serial", SF_DISK_SERIAL);
    qdict_put_str(opts, "disable-legacy", "on");
    qdict_put_bool(opts, "packed", false);
    qdict_put_int(opts, "num-queues", 1);
    qdict_put_int(opts, "logical_block_size", BDRV_SECTOR_SIZE);
    qdict_put_int(opts, "physical_block_size", BDRV_SECTOR_SIZE);
    return qdev_device_add_from_qdict(opts, true, errp);
}

static bool sf_disk_check_frontends(Error **errp)
{
    for (BlockBackend *blk = blk_next(NULL); blk; blk = blk_next(blk)) {
        if (blk_get_attached_dev(blk) && blk_is_writable(blk)) {
            error_setg(errp, "sf-disk: writable block frontend %s is outside SF management",
                       blk_name(blk));
            return false;
        }
    }
    return true;
}

static void sf_disk_protect(BlockDriverState *bs, Error *reason)
{
    GRAPH_RDLOCK_GUARD_MAINLOOP();
    BlockDriverState *file = bdrv_primary_bs(bs);

    bs->sf_disk_managed = true;
    bdrv_op_block_all(bs, reason);
    if (file) {
        file->sf_disk_managed = true;
        bdrv_op_block_all(file, reason);
    }
}

static void sf_disk_unprotect(BlockDriverState *bs)
{
    GRAPH_RDLOCK_GUARD_MAINLOOP();
    BlockDriverState *file = bdrv_primary_bs(bs);

    bs->sf_disk_managed = false;
    bdrv_op_unblock_all(bs, sf_disk.reason);
    if (file) {
        file->sf_disk_managed = false;
        bdrv_op_unblock_all(file, sf_disk.reason);
    }
}

bool sf_disk_attach(Error **errp)
{
    g_auto(GStrv) source_dirs = NULL;
    const SfConfig *cfg = sf_config();
    g_autofree char *base_path = NULL, *snap_dir = NULL, *disk_dir = NULL;
    g_autofree char *manifest = NULL, *digest = NULL, *path = NULL;
    BlockDriverState *base = NULL, *leaf = NULL;
    DeviceState *frontend;
    Error *reason = NULL;
    struct stat before, after;
    int64_t size;

    if (!sf_disk_enabled()) {
        return true;
    }
    if (!sf_disk_check_frontends(errp)) {
        return false;
    }
    base_path = realpath(cfg->disk_base, NULL);
    if (!base_path) {
        error_setg_errno(errp, errno, "sf-disk: resolve base %s", cfg->disk_base);
        return false;
    }
    digest = sf_disk_sha256(base_path, &before, errp);
    if (!digest) {
        return false;
    }
    base = sf_disk_open(base_path, BDRV_O_NO_BACKING, NULL, errp);
    if (!base) {
        return false;
    }
    if (stat(base_path, &after) < 0 || !sf_disk_same_file(&before, &after)) {
        error_setg(errp, "sf-disk: base %s changed while opening", base_path);
        goto out;
    }
    size = bdrv_getlength(base);
    if (size <= 0 || size % BDRV_SECTOR_SIZE) {
        error_setg(errp, "sf-disk: invalid virtual size %" PRId64 " for %s",
                   size, base_path);
        goto out;
    }
    if (g_mkdir_with_parents(cfg->snap_dir, 0700) < 0 ||
        !(snap_dir = realpath(cfg->snap_dir, NULL))) {
        error_setg_errno(errp, errno, "sf-disk: prepare snap.dir %s", cfg->snap_dir);
        goto out;
    }
    manifest = g_build_filename(snap_dir, "manifest.json", NULL);
    bool has_manifest = lstat(manifest, &after) == 0;
    if (!has_manifest && errno != ENOENT) {
        error_setg_errno(errp, errno, "sf-disk: inspect %s", manifest);
        goto out;
    }
    sf_disk.base_path = g_strdup(base_path);
    sf_disk.base_digest = g_strdup(digest);
    sf_disk.size = size;
    sf_disk.must_load = has_manifest || cfg->ro_dirs[0];
    source_dirs = g_strsplit(cfg->ro_dirs, ":", -1);
    for (size_t i = 0; i <= g_strv_length(source_dirs); i++) {
        const char *owner = source_dirs[i];
        g_autofree char *mpath = NULL;
        g_autofree char *json = NULL;
        QObject *parsed;
        bool valid;

        if (!owner) {
            if (!has_manifest) {
                break;
            }
            mpath = g_strdup(manifest);
        } else if (*owner) {
            mpath = g_build_filename(owner, "manifest.json", NULL);
        } else {
            continue;
        }
        if (!g_file_get_contents(mpath, &json, NULL, NULL)) {
            error_setg(errp, "sf-disk: read %s", mpath);
            goto out;
        }
        parsed = qobject_from_json(json, errp);
        valid = parsed && sf_disk_check_manifest(qobject_to(QDict, parsed), errp);
        qobject_unref(parsed);
        if (!valid) {
            error_prepend(errp, "sf-disk: %s: ", mpath);
            goto out;
        }
    }
    disk_dir = g_build_filename(snap_dir, "disk", NULL);
    if (mkdir(disk_dir, 0700) < 0 && errno != EEXIST) {
        error_setg_errno(errp, errno, "sf-disk: mkdir %s", disk_dir);
        goto out;
    }
    if (lstat(disk_dir, &after) < 0 || !S_ISDIR(after.st_mode)) {
        error_setg(errp, "sf-disk: %s must be a directory inside snap.dir", disk_dir);
        goto out;
    }
    if (cfg->disk_memory) {
        leaf = sf_disk_memory_open(base, size, disk_dir,
                                   (uint64_t)cfg->disk_memory_mb * MiB, errp);
    } else {
        path = sf_disk_new_leaf(disk_dir, base_path, size, errp);
        if (!path) {
            goto out;
        }
        leaf = sf_disk_open(path, BDRV_O_RDWR, base, errp);
    }
    if (!leaf) {
        goto out;
    }
    {
        GRAPH_RDLOCK_GUARD_MAINLOOP();
        if (!bdrv_is_read_only(base) || !bdrv_is_writable(leaf) ||
            (!cfg->disk_memory && bdrv_cow_bs(leaf) != base) ||
            bdrv_getlength(leaf) != size) {
            error_setg(errp, "sf-disk: invalid backend geometry or permissions for %s",
                       base_path);
            goto out;
        }
    }
    frontend = sf_disk_realize(leaf, errp);
    if (!frontend) {
        goto out;
    }
    error_setg(&reason, "node belongs to the SF data disk");
    qdev_add_unplug_blocker(frontend, reason);
    sf_disk_protect(base, reason);
    sf_disk_protect(leaf, reason);
    sf_disk.base = base;
    sf_disk.base_identity = before;
    sf_disk.leaf = leaf;
    sf_disk.leaf_path = cfg->disk_memory
        ? g_build_filename(disk_dir, "(memory)", NULL) : g_steal_pointer(&path);
    sf_disk.frontend = frontend;
    sf_disk.device = VIRTIO_BLK(virtio_bus_get_device(&VIRTIO_PCI(frontend)->bus));
    VIRTIO_DEVICE(sf_disk.device)->sf_tracked_dma = true;
    sf_disk.device->sf_hold_sector = cfg->fault_inject_disk_hold_sector;
    sf_disk.reason = reason;
    info_report("sf-disk: boot base=%s sha256=%s size=%" PRId64 " leaf=%s pci=00:05.0",
                base_path, digest, size, sf_disk.leaf_path);
    return true;
out:
    g_clear_pointer(&sf_disk.base_digest, g_free);
    g_clear_pointer(&sf_disk.base_path, g_free);
    if (leaf) {
        bdrv_unref(leaf);
    }
    bdrv_unref(base);
    if (path) {
        unlink(path);
    }
    return false;
}

QDict *sf_disk_manifest(void)
{
    QDict *disk = qdict_new();

    qdict_put_str(disk, "base", sf_disk.base_path);
    qdict_put_str(disk, "sha256", sf_disk.base_digest);
    qdict_put_int(disk, "virtual_size", sf_disk.size);
    qdict_put_str(disk, "bus", SF_DISK_BUS);
    qdict_put_str(disk, "address", "00:05.0");
    qdict_put_str(disk, "frontend", "virtio-blk-pci");
    qdict_put_str(disk, "id", SF_DISK_DEVICE);
    qdict_put_str(disk, "serial", SF_DISK_SERIAL);
    qdict_put_int(disk, "queues", 1);
    qdict_put_int(disk, "sector_size", BDRV_SECTOR_SIZE);
    qdict_put_bool(disk, "packed", false);
    qdict_put_bool(disk, "legacy", false);
    return disk;
}

bool sf_disk_check_manifest(const QDict *manifest, Error **errp)
{
    g_autoptr(QDict) expected = NULL;

    if (sf_disk_enabled()) {
        expected = sf_disk_manifest();
    }
    if (!manifest || qdict_get_try_int(manifest, "version", -1) !=
        (expected ? SF_DISK_MANIFEST_VERSION : 1) ||
        (expected ? !qobject_is_equal(QOBJECT(expected), qdict_get(manifest, "disk")) :
                    qdict_haskey(manifest, "disk"))) {
        error_setg(errp, "sf-disk: manifest version, base identity or fixed topology mismatch");
        return false;
    }
    return true;
}

bool sf_disk_can_save(Error **errp)
{
    if (!sf_active && sf_disk.must_load) {
        error_setg(errp, "sf-disk: load the archived tree before saving a node");
        return false;
    }
    return true;
}

static void sf_disk_trace_irq_state(const char *stage)
{
    PCIDevice *pci = PCI_DEVICE(sf_disk.frontend);
    unsigned vector = virtio_queue_vector(VIRTIO_DEVICE(sf_disk.device), 0);

    if (sf_disk.device->sf_hold_sector && msix_enabled(pci) &&
        vector < msix_nr_vectors_allocated(pci)) {
        info_report("sf-disk: %s MSI-X vector=%u masked=%d pending=%d",
                    stage, vector, msix_is_masked(pci, vector),
                    !!msix_is_pending(pci, vector));
    }
}

bool sf_disk_quiesce_and_flush(Error **errp)
{
    Error *local_err = NULL;
    unsigned fault = sf_config()->fault_inject_disk_stage;
    int64_t start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    int64_t drained;
    int ret;

    sf_disk.flushed = false;
    /* Keep completion interrupts in PCI VMState across CPU capture and replay.
     * The guest's MSI-X masks stay as programmed. */
    PCI_DEVICE(sf_disk.frontend)->sf_defer_msix = true;
    if (fault == SF_DISK_FAULT_DRAIN) {
        fprintf(stderr, "sf-disk: injected stalled drain for %s\n", sf_disk.leaf_path);
    }
    if (!virtio_blk_sf_quiesce(sf_disk.device, fault == SF_DISK_FAULT_DRAIN, &local_err)) {
        error_reportf_err(local_err, "sf-disk: quiesce: ");
        exit(EXIT_FAILURE);
    }
    drained = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (fault == SF_DISK_FAULT_FLUSH) {
        error_setg_errno(errp, EIO, "sf-disk: injected flush failure for %s", sf_disk.leaf_path);
        return false;
    }
    /* A TEMP memory version is stable after drain. Guest flush/FUA reaches
     * the memory backend before drain completes, independently of this cut. */
    ret = sf_config()->disk_memory ? 0 : blk_flush(sf_disk.device->blk);
    if (ret < 0) {
        error_setg_errno(errp, -ret, "sf-disk: flush %s", sf_disk.leaf_path);
        return false;
    }
    sf_disk.flushed = true;
    if (sf_disk_timing()) {
        info_report("sf-disk: quiesced drain_us=%.1f flush_us=%.1f",
                    (drained - start) / 1000.0,
                    (qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - drained) / 1000.0);
    }
    sf_disk_trace_irq_state("quiesced");
    return true;
}

/* With the source still drained, detach the failed candidate's backing edge
 * before giving the original node the frontend's write permissions again. */
static void sf_disk_rollback_pivot(BlockBackend *blk, BlockDriverState *old,
                                   BlockDriverState *candidate)
{
    Error *err = NULL;
    int ret;

    bdrv_drained_begin(candidate);
    bdrv_graph_wrlock_drained();
    ret = bdrv_set_backing_hd(candidate, NULL, &err);
    bdrv_graph_wrunlock();
    if (ret == 0) {
        ret = blk_replace_bs(blk, old, &err);
    }
    bdrv_drained_end(candidate);
    if (ret < 0) {
        error_reportf_err(err, "sf-disk: pivot rollback failed for %s: ",
                          sf_disk.leaf_path);
        exit(EXIT_FAILURE);
    }
    {
        GRAPH_RDLOCK_GUARD_MAINLOOP();

        if (blk_bs(blk) != old || !bdrv_is_writable(old)) {
            error_report("sf-disk: pivot rollback did not restore writable source %s",
                         sf_disk.leaf_path);
            exit(EXIT_FAILURE);
        }
    }
}

/* The queue pause spans this entire transaction, including nested drain ends.
 * bdrv_append updates the existing BlockBackend's graph edge transactionally. */
static bool sf_disk_seal_and_pivot(bool fail_seal, Error **errp)
{
    BlockBackend *blk = sf_disk.device->blk;
    BlockDriverState *old = sf_disk.leaf;
    BlockDriverState *candidate;
    g_autofree char *dir = g_path_get_dirname(sf_disk.leaf_path);
    g_autofree char *backing = g_path_get_basename(sf_disk.leaf_path);
    g_autofree char *path = NULL;
    int64_t start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    int64_t ready, size = blk_getlength(blk);
    bool valid, ok = false;
    int ret;

    assert(sf_disk.device->sf_queue_paused && sf_disk.flushed);
    if (size <= 0) {
        error_setg(errp, "sf-disk: read source geometry for %s", sf_disk.leaf_path);
        return false;
    }
    path = sf_disk_new_leaf(dir, backing, size, errp);
    if (!path) {
        return false;
    }
    candidate = sf_disk_open(path, BDRV_O_RDWR | BDRV_O_NO_BACKING, NULL, errp);
    if (!candidate) {
        error_prepend(errp, "sf-disk: open new overlay %s: ", path);
        goto discard;
    }
    ready = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    bdrv_drained_begin(old);
    if (bdrv_append(candidate, old, errp) < 0) {
        error_prepend(errp, "sf-disk: pivot %s: ", path);
        goto finish_drain;
    }
    if (fail_seal) {
        error_setg(errp, "injected seal failure after backend pivot");
        ret = -EIO;
    } else {
        ret = bdrv_reopen_set_read_only(old, true, errp);
    }
    if (ret < 0) {
        error_prepend(errp, "sf-disk: seal %s: ", sf_disk.leaf_path);
        sf_disk_rollback_pivot(blk, old, candidate);
        goto finish_drain;
    }
    {
        GRAPH_RDLOCK_GUARD_MAINLOOP();
        valid = blk_bs(blk) == candidate && bdrv_cow_bs(candidate) == old &&
                bdrv_is_read_only(old) && bdrv_is_writable(candidate) &&
                bdrv_getlength(candidate) == size && bdrv_getlength(old) == size;
    }
    if (!valid) {
        error_report("sf-disk: could not verify sealed layer %s after pivot to %s",
                     sf_disk.leaf_path, path);
        exit(EXIT_FAILURE);
    }
    sf_disk_protect(candidate, sf_disk.reason);
    info_report("sf-disk: pivot sealed=%s leaf=%s overlay_us=%.1f pivot_us=%.1f",
                sf_disk.leaf_path, path, (ready - start) / 1000.0,
                (qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - ready) / 1000.0);
    sf_disk.leaf = candidate;
    g_free(sf_disk.leaf_path);
    sf_disk.leaf_path = g_steal_pointer(&path);
    sf_disk.flushed = false;
    ok = true;
finish_drain:
    bdrv_drained_end(old);
    if (ok) {
        bdrv_unref(old);
        return true;
    }
    bdrv_unref(candidate);
discard:
    if (unlink(path) < 0) {
        warn_report("sf-disk: keep abandoned private overlay %s: %s", path, strerror(errno));
    }
    return false;
}

static char *sf_disk_test_memory(Error **errp);

void hmp_sf_test_disk_quiesce(Monitor *mon, const QDict *qdict)
{
    Error *err = NULL;

    if (!sf_disk.device || !sf_disk.device->sf_hold_sector || !sf_gate_at_checkpoint()) {
        error_setg(&err, "sf-disk: quiesce probe requires a parked cutoff-test worker");
    } else if (sf_disk_quiesce_and_flush(&err)) {
        monitor_printf(mon, "sf-disk: cutoff quiesced\n");
        return;
    }
    hmp_handle_error(mon, err);
}

void hmp_sf_test_disk_pivot(Monitor *mon, const QDict *qdict)
{
    Error *err = NULL;

    if (!sf_disk.device || !sf_disk.device->sf_hold_sector ||
        !sf_disk.device->sf_queue_paused || !sf_disk.flushed) {
        error_setg(&err, "sf-disk: pivot probe requires a paused and flushed cutoff test disk");
    } else if (sf_config()->disk_memory) {
        g_autofree char *image = NULL;

        if (sf_active || qdict_get_try_bool(qdict, "fail", false)) {
            error_setg(&err, "sf-disk: memory version probe requires an empty test tree");
        } else {
            image = sf_disk_test_memory(&err);
        }

        if (image) {
            monitor_printf(mon, "sf-disk: memory versions validated image=%s\n", image);
            return;
        }
    } else if (sf_disk_seal_and_pivot(qdict_get_try_bool(qdict, "fail", false), &err)) {
        monitor_printf(mon, "sf-disk: pivot complete\n");
        return;
    }
    hmp_handle_error(mon, err);
}

static void sf_disk_collect_section(const char *id, uint32_t instance,
                                    const VMStateDescription *vmsd,
                                    void *opaque, void *user)
{
    SfDiskSection *sections = user;

    for (size_t i = 0; i < SF_DISK_N_SECTIONS; i++) {
        SfDiskSection *s = &sections[i];

        if (opaque == s->opaque && vmsd && !strcmp(vmsd->name, s->name)) {
            assert(!s->vmsd);
            s->vmsd = vmsd;
        }
    }
}

static bool sf_disk_device_sections(SfDiskSection sections[SF_DISK_N_SECTIONS],
                                    Error **errp)
{
    PCIDevice *pci = PCI_DEVICE(sf_disk.frontend);
    PCIBus *bus = pci_get_bus(pci);

    if (sf_disk.sections[0].vmsd) {
        memcpy(sections, sf_disk.sections, sizeof(sf_disk.sections));
        return true;
    }
    /* Match the live registered objects as well as the VMState names. */
    sections[0] = (SfDiskSection) { "PCIBUS", bus };
    sections[1] = (SfDiskSection) { "gpex_root", pci_find_device(bus, 0, 0) };
    sections[2] = (SfDiskSection) { "virtio-blk", sf_disk.device };
    sf_savevm_for_each_vmsd(sf_disk_collect_section, sections);
    for (size_t i = 0; i < SF_DISK_N_SECTIONS; i++) {
        if (!sections[i].vmsd) {
            error_setg(errp, "sf-disk: missing VMState section %s", sections[i].name);
            return false;
        }
    }
    memcpy(sf_disk.sections, sections, sizeof(sf_disk.sections));
    return true;
}

/* Keep stock PCIBUS, root and virtio-blk sections in separate buffers. In
 * particular, the opaque virtio loader must run only after target RAM is live:
 * it reconstructs derived queue indices by reading the guest's split rings. */
static GPtrArray *sf_disk_device_capture(const SfDiskSection *sections,
                                         Error **errp)
{
    g_autoptr(GPtrArray) state =
        g_ptr_array_new_full(SF_DISK_N_SECTIONS, (GDestroyNotify)g_bytes_unref);

    assert(sf_disk.device->sf_queue_paused && sf_disk.flushed);
    for (size_t i = 0; i < SF_DISK_N_SECTIONS; i++) {
        const SfDiskSection *s = &sections[i];
        g_autofree uint8_t *data = NULL;
        size_t len;
        g_autoptr(QEMUFile) f = sf_qemufile_from_buffer_output();
        int ret;

        if (vmstate_save_state(f, s->vmsd, s->opaque, NULL, errp) < 0) {
            return NULL;
        }
        qemu_put_byte(f, QEMU_VM_EOF);
        data = sf_qemufile_take_output(f, &len);
        ret = qemu_file_get_error(f);
        if (ret < 0) {
            error_setg_errno(errp, -ret, "sf-disk: capture %s", s->name);
            return NULL;
        }
        g_ptr_array_add(state, g_bytes_new_take(g_steal_pointer(&data), len));
    }
    return g_steal_pointer(&state);
}

static void sf_disk_stop_notifiers(void)
{
    /* PCI VMState restores MSI-X routes as on a migration destination. Drop
     * the source's host kicks and irqfds before changing vector state. */
    if (sf_disk.device->ioeventfd_started) {
        virtio_bus_stop_ioeventfd(&VIRTIO_PCI(sf_disk.frontend)->bus);
        sf_disk.restart_ioeventfd = true;
    }
}

static bool sf_disk_device_replay(const SfDiskSection *sections,
                                   const GPtrArray *state, Error **errp)
{
    assert(sf_disk.device->sf_queue_paused && sf_disk.flushed);
    sf_disk_stop_notifiers();
    for (size_t i = 0; i < SF_DISK_N_SECTIONS; i++) {
        const SfDiskSection *s = &sections[i];
        size_t len = g_bytes_get_size(state->pdata[i]);
        QEMUFile *f = sf_qemufile_from_bytes(state->pdata[i]);
        int ret = vmstate_load_state(f, s->vmsd, s->opaque, s->vmsd->version_id, errp);

        if (ret >= 0) {
            int marker = qemu_get_byte(f);
            int file_error = qemu_file_get_error(f);
            size_t consumed = sf_qemufile_buffer_input_pos(f);

            if (marker != QEMU_VM_EOF || file_error || consumed != len) {
                error_setg(errp, "invalid VMState end (marker=0x%02x file_error=%d "
                           "consumed=%zu expected=%zu)", marker, file_error, consumed, len);
                ret = -EINVAL;
            }
        }
        qemu_fclose(f);
        if (ret < 0) {
            error_prepend(errp, "sf-disk: replay %s: ", s->name);
            return false;
        }
    }
    return true;
}

/* Capture PCI sections separately, without running their load callbacks over
 * live devices while constructing the ordinary CPU/device replay tables. */
static bool sf_disk_skip_section(const VMStateDescription *vmsd, void *opaque)
{
    PCIBus *bus = pci_get_bus(PCI_DEVICE(sf_disk.frontend));

    return (opaque == bus && !strcmp(vmsd->name, "PCIBUS")) ||
           (opaque == pci_find_device(bus, 0, 0) && !strcmp(vmsd->name, "gpex_root")) ||
           (opaque == sf_disk.device && !strcmp(vmsd->name, "virtio-blk"));
}

int sf_disk_capture_common(uint8_t **bytes, size_t *len, Error **errp)
{
    return sf_device_stream_capture_filtered(bytes, len, sf_disk_skip_section, errp);
}

SfDiskSnapshot *sf_disk_snapshot_seal(Error **errp)
{
    SfDiskSection sections[SF_DISK_N_SECTIONS];
    g_autoptr(GPtrArray) vmstate = NULL;
    g_autofree SfDiskSnapshot *state = NULL;
    g_autofree char *path = NULL;
    BlockDriverState *sealed = sf_disk.leaf;
    int64_t start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);

    if (!sf_disk_device_sections(sections, errp) ||
        !(vmstate = sf_disk_device_capture(sections, errp))) {
        return NULL;
    }
    if (sf_disk_timing()) {
        info_report("sf-disk: captured devices capture_us=%.1f",
                    (qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - start) / 1000.0);
    }
    if (sf_config()->disk_memory) {
        if (sf_config()->fault_inject_disk_stage == SF_DISK_FAULT_PIVOT) {
            error_setg(errp, "sf-disk: injected memory version seal failure");
            return NULL;
        }
        state = g_new0(SfDiskSnapshot, 1);
        state->version = sf_disk_memory_capture(sf_disk.leaf);
        state->vmstate = g_steal_pointer(&vmstate);
        return g_steal_pointer(&state);
    }
    state = g_new0(SfDiskSnapshot, 1);
    path = g_strdup(sf_disk.leaf_path);
    bdrv_ref(sealed);
    if (!sf_disk_seal_and_pivot(sf_config()->fault_inject_disk_stage == SF_DISK_FAULT_PIVOT,
                               errp)) {
        bdrv_unref(sealed);
        return NULL;
    }
    if (lstat(path, &state->identity) < 0 || !S_ISREG(state->identity.st_mode)) {
        error_report("sf-disk: sealed layer disappeared during save: %s", path);
        exit(EXIT_FAILURE);
    }
    state->sealed = sealed;
    state->path = g_steal_pointer(&path);
    state->name = g_path_get_basename(state->path);
    state->vmstate = g_steal_pointer(&vmstate);
    return g_steal_pointer(&state);
}

void sf_disk_snapshot_free(SfDiskSnapshot *state)
{
    if (state) {
        BQL_LOCK_GUARD();
        if (state->sealed) {
            sf_disk_unprotect(state->sealed);
            bdrv_unref(state->sealed);
        }
        sf_disk_version_free(state->version);
        g_clear_pointer(&state->vmstate, g_ptr_array_unref);
        g_free(state->path);
        g_free(state->name);
        g_free(state);
    }
}

const char *sf_disk_snapshot_name(const SfDiskSnapshot *state)
{
    return state->name;
}

bool sf_disk_layer_name_valid(const char *name)
{
    if (strlen(name) != 42 || strcmp(name + 36, ".qcow2")) {
        return false;
    }
    g_autofree char *uuid = g_strndup(name, 36);
    return g_uuid_string_is_valid(uuid);
}

SfDiskSnapshot *sf_disk_snapshot_from_record(const char *dir, const char *name)
{
    SfDiskSnapshot *disk = g_new0(SfDiskSnapshot, 1);
    g_autofree char *owner = g_canonicalize_filename(dir, NULL);

    assert(sf_disk_layer_name_valid(name));
    disk->path = g_build_filename(owner, "disk", name, NULL);
    disk->name = g_strdup(name);
    return disk;
}

/* v2 .dev = four LE32 lengths followed by the common stream, PCI bus,
 * GPEX root and virtio-blk payloads. The node record checksums the whole file. */
GBytes *sf_disk_pack_dev(const SfSnapNode *node)
{
    g_autoptr(GByteArray) buf = g_byte_array_new();
    uint32_t lengths[SF_DISK_N_SECTIONS + 1];

    assert(node->dev.stream && node->disk->vmstate);
    lengths[0] = cpu_to_le32(node->dev.stream_len);
    for (size_t i = 0; i < SF_DISK_N_SECTIONS; i++) {
        lengths[i + 1] = cpu_to_le32(g_bytes_get_size(node->disk->vmstate->pdata[i]));
    }
    g_byte_array_append(buf, (const uint8_t *)lengths, sizeof(lengths));
    g_byte_array_append(buf, node->dev.stream, node->dev.stream_len);
    for (size_t i = 0; i < SF_DISK_N_SECTIONS; i++) {
        size_t len;
        const uint8_t *part = g_bytes_get_data(node->disk->vmstate->pdata[i], &len);

        g_byte_array_append(buf, part, len);
    }
    return g_byte_array_free_to_bytes(g_steal_pointer(&buf));
}

bool sf_disk_unpack_dev(SfSnapNode *node, const void *data, size_t len, Error **errp)
{
    const uint8_t *buf = data;
    size_t off = (SF_DISK_N_SECTIONS + 1) * sizeof(uint32_t);
    size_t starts[SF_DISK_N_SECTIONS + 1];
    size_t sizes[SF_DISK_N_SECTIONS + 1];

    if (len >= off) {
        for (size_t i = 0; i < G_N_ELEMENTS(starts); i++) {
            size_t size = ldl_le_p(buf + i * sizeof(uint32_t));

            if (!size || size > len - off || buf[off + size - 1] != QEMU_VM_EOF) {
                goto bad;
            }
            starts[i] = off;
            sizes[i] = size;
            off += size;
        }
        if (off == len) {
            node->dev.stream = g_memdup2(buf + starts[0], sizes[0]);
            node->dev.stream_len = sizes[0];
            node->disk->vmstate = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
            for (size_t i = 1; i < G_N_ELEMENTS(starts); i++) {
                g_ptr_array_add(node->disk->vmstate, g_bytes_new(buf + starts[i], sizes[i]));
            }
            return true;
        }
    }
bad:
    error_setg(errp, "sf-disk: invalid device payload for node %u", node->id);
    return false;
}

static char *sf_disk_backing_name(const char *dir, const char *parent)
{
    g_autofree char *parent_dir = g_path_get_dirname(parent);

    return !strcmp(dir, parent_dir) ? g_path_get_basename(parent) : g_strdup(parent);
}

static bool sf_disk_open_sealed(SfSnapNode *node, BlockDriverState *parent,
                               const char *parent_path, Error **errp)
{
    SfDiskSnapshot *disk = node->disk;
    g_autofree char *dir = g_path_get_dirname(disk->path);
    g_autofree char *canonical = realpath(dir, NULL);
    g_autofree char *expected = NULL;
    g_autofree char *actual = NULL;
    QCowHeader header;
    struct stat st;
    uint32_t len;
    uint64_t off;
    int fd;

    /* Resolve the archive owner, never an alternate disk/ symlink. */
    if (!canonical || strcmp(dir, canonical)) {
        error_setg(errp, "sf-disk: non-canonical disk directory %s", dir);
        return false;
    }
    expected = sf_disk_backing_name(dir, parent_path);
    fd = open(disk->path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        error_setg_errno(errp, errno, "sf-disk: open sealed image for node %u", node->id);
        return false;
    }
    if (fstat(fd, &disk->identity) < 0 || !S_ISREG(disk->identity.st_mode) ||
        RETRY_ON_EINTR(pread(fd, &header, sizeof(header), 0)) != sizeof(header)) {
        goto bad;
    }
    len = be32_to_cpu(header.backing_file_size);
    off = be64_to_cpu(header.backing_file_offset);
    if (be32_to_cpu(header.magic) != QCOW_MAGIC || len != strlen(expected) ||
        off > INT64_MAX - len || be64_to_cpu(header.size) != sf_disk.size) {
        goto bad;
    }
    actual = g_malloc(len);
    if (RETRY_ON_EINTR(pread(fd, actual, len, off)) != len ||
        memcmp(actual, expected, len)) {
        goto bad;
    }
    close(fd);
    disk->sealed = sf_disk_open(disk->path, 0, parent, errp);
    if (!disk->sealed) {
        return false;
    }
    if (lstat(disk->path, &st) < 0 || !sf_disk_same_file(&disk->identity, &st)) {
        bdrv_unref(g_steal_pointer(&disk->sealed));
        error_setg(errp, "sf-disk: sealed image changed while opening node %u", node->id);
        return false;
    }
    sf_disk_protect(disk->sealed, sf_disk.reason);
    return true;

bad:
    close(fd);
    error_setg(errp, "sf-disk: wrong qcow2 geometry or backing for node %u (%s)",
               node->id, disk->path);
    return false;
}

static bool sf_disk_check_chain(SfSnapNode *dst, Error **errp)
{
    GRAPH_RDLOCK_GUARD_MAINLOOP();
    struct stat actual;

    for (SfSnapNode *n = dst; n; n = n->parent) {
        SfDiskSnapshot *disk = n->disk;
        BlockDriverState *parent = n->parent && n->parent->disk ?
            n->parent->disk->sealed : sf_disk.base;

        if (!disk || !disk->sealed || !bdrv_is_read_only(disk->sealed) ||
            bdrv_cow_bs(disk->sealed) != parent ||
            bdrv_getlength(disk->sealed) != sf_disk.size ||
            lstat(disk->path, &actual) < 0 ||
            !sf_disk_same_file(&disk->identity, &actual)) {
            error_setg(errp, "sf-disk: missing or modified sealed image for node %u", n->id);
            return false;
        }
    }
    if (lstat(sf_disk.base_path, &actual) < 0 ||
        !sf_disk_same_file(&sf_disk.base_identity, &actual)) {
        error_setg(errp, "sf-disk: base image changed: %s", sf_disk.base_path);
        return false;
    }
    return true;
}

bool sf_disk_restore_preflight(SfSnapNode *dst, Error **errp)
{
    g_autoptr(GPtrArray) pending = NULL;
    SfDiskSection sections[SF_DISK_N_SECTIONS];

    if (!dst->disk || !dst->disk->vmstate || !sf_disk_device_sections(sections, errp)) {
        if (!dst->disk || !dst->disk->vmstate) {
            error_setg(errp, "sf-disk: no device state for target node %u", dst->id);
        }
        return false;
    }
    if (dst->disk->version) {
        return true;
    }
    pending = g_ptr_array_new();
    for (SfSnapNode *n = dst; n; n = n->parent) {
        if (!n->disk) {
            error_setg(errp, "sf-disk: no sealed image for node %u", n->id);
            return false;
        }
        if (!n->disk->sealed) {
            g_ptr_array_add(pending, n);
        }
    }
    for (size_t i = pending->len; i > 0; i--) {
        SfSnapNode *n = pending->pdata[i - 1];
        SfDiskSnapshot *parent = n->parent ? n->parent->disk : NULL;

        if (!sf_disk_open_sealed(n, parent ? parent->sealed : sf_disk.base,
                                 parent ? parent->path : sf_disk.base_path, errp)) {
            return false;
        }
    }
    if (!sf_disk_check_chain(dst, errp)) {
        return false;
    }
    if (sf_config()->disk_memory) {
        dst->disk->version = sf_disk_memory_import(dst->disk->sealed, errp);
        return dst->disk->version != NULL;
    }
    return true;
}

/* Explicit persistence is the only writer of qcow2 for a memory TEMP node.
 * Retaining the version makes retries and descendants independent of publication. */
static bool sf_disk_materialize(SfSnapNode *node, const char *owner, Error **errp)
{
    SfDiskSnapshot *disk = node->disk;
    SfDiskSnapshot *parent = node->parent ? node->parent->disk : NULL;
    BlockDriverState *backing = parent ? parent->sealed : sf_disk.base;
    const char *parent_path = parent ? parent->path : sf_disk.base_path;
    g_autofree char *dir = g_build_filename(owner, "disk", NULL);
    g_autofree char *canonical = realpath(dir, NULL);
    g_autofree char *name = NULL;
    g_autofree char *path = NULL;
    BlockDriverState *image;
    BlockBackend *writer;
    int ret;

    if (!disk->version || !backing) {
        error_setg(errp, "sf-disk: missing version or committed backing for node %u",
                   node->id);
        return false;
    }
    if (!canonical || strcmp(dir, canonical)) {
        error_setg(errp, "sf-disk: invalid write-domain directory %s", dir);
        return false;
    }
    name = sf_disk_backing_name(dir, parent_path);
    path = sf_disk_new_leaf(dir, name, sf_disk.size, errp);
    if (!path) {
        return false;
    }
    image = sf_disk_open(path, BDRV_O_RDWR, backing, errp);
    if (!image) {
        goto fail;
    }
    writer = blk_new(qemu_get_aio_context(),
                     BLK_PERM_CONSISTENT_READ | BLK_PERM_WRITE, BLK_PERM_ALL);
    ret = blk_insert_bs(writer, image, errp);
    if (ret >= 0) {
        ret = sf_disk_version_write(disk->version, parent ? parent->version : NULL,
                                    writer, sf_disk.size);
        if (ret >= 0) {
            ret = blk_flush(writer);
        }
        if (ret < 0) {
            error_setg_errno(errp, -ret, "sf-disk: materialize node %u", node->id);
        }
    }
    blk_unref(writer);
    bdrv_unref(image);
    if (ret < 0) {
        goto fail;
    }
    disk->path = g_strdup(path);
    if (!sf_disk_open_sealed(node, backing, parent_path, errp)) {
        g_clear_pointer(&disk->path, g_free);
        goto fail;
    }
    disk->name = g_path_get_basename(path);
    return true;

fail:
    unlink(path);
    return false;
}

/* The cutoff probe is also usable with TCG. Exercise the block version and
 * materializer there without requiring a KVM CPU/RAM snapshot. */
static char *sf_disk_test_memory(Error **errp)
{
    BlockBackend *blk = sf_disk.device->blk;
    SfDiskVersion *original = sf_disk_memory_capture(sf_disk.leaf);
    SfDiskSnapshot *disk = g_new0(SfDiskSnapshot, 1);
    SfSnapNode node = { .disk = disk };
    g_autofree char *disk_dir = g_path_get_dirname(sf_disk.leaf_path);
    g_autofree char *owner = g_path_get_dirname(disk_dir);
    char *image = NULL;
    uint8_t initial[BDRV_SECTOR_SIZE], trial[BDRV_SECTOR_SIZE];
    uint8_t observed[BDRV_SECTOR_SIZE];
    int64_t offset = sf_disk.size - sizeof(initial);

    if (blk_pread(blk, offset, sizeof(initial), initial, 0) < 0) {
        goto io_error;
    }
    for (unsigned i = 0; i < sizeof(trial); i++) {
        trial[i] = initial[i] ^ 0xff;
    }
    if (blk_pwrite(blk, offset, sizeof(trial), trial, 0) < 0) {
        goto io_error;
    }
    disk->version = sf_disk_memory_capture(sf_disk.leaf);
    sf_disk_memory_select(sf_disk.leaf, original);
    if (blk_pread(blk, offset, sizeof(observed), observed, 0) < 0 ||
        memcmp(initial, observed, sizeof(initial))) {
        goto io_error;
    }
    sf_disk_memory_select(sf_disk.leaf, disk->version);
    if (blk_pread(blk, offset, sizeof(observed), observed, 0) < 0 ||
        memcmp(trial, observed, sizeof(trial))) {
        goto io_error;
    }
    if (sf_disk_materialize(&node, owner, errp)) {
        image = g_strdup(disk->path);
    }
    goto out;

io_error:
    error_setg(errp, "sf-disk: version probe could not read back the selected sector");
out:
    sf_disk_memory_select(sf_disk.leaf, original);
    sf_disk_version_free(original);
    sf_disk_snapshot_free(disk);
    return image;
}

bool sf_disk_sync_snapshot(SfSnapNode *node, const char *dir, Error **errp)
{
    g_autofree char *owner = realpath(dir, NULL);
    g_autofree char *expected = NULL;
    g_autofree char *disk_dir = NULL;
    int fd;
    int ret;

    if (owner && !node->disk->sealed && node->disk->version &&
        !sf_disk_materialize(node, owner, errp)) {
        return false;
    }
    if (owner && node->disk->name) {
        expected = g_build_filename(owner, "disk", node->disk->name, NULL);
    }
    if (!expected || strcmp(expected, node->disk->path)) {
        error_setg(errp, "sf-disk: sealed image is outside the node's write domain");
        return false;
    }
    if (!sf_disk_check_chain(node, errp)) {
        return false;
    }
    fd = open(expected, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    ret = fd < 0 ? -1 : RETRY_ON_EINTR(fsync(fd));
    if (ret < 0) {
        error_setg_errno(errp, errno, "sf-disk: sync sealed image %s", expected);
    }
    if (fd >= 0) {
        close(fd);
    }
    if (ret < 0) {
        return false;
    }
    disk_dir = g_path_get_dirname(expected);
    fd = open(disk_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    ret = fd < 0 ? -1 : RETRY_ON_EINTR(fsync(fd));
    if (ret < 0) {
        error_setg_errno(errp, errno, "sf-disk: sync %s", disk_dir);
    }
    if (fd >= 0) {
        close(fd);
    }
    return ret == 0;
}

bool sf_disk_restore_begin(SfSnapNode *dst, Error **errp)
{
    BlockBackend *blk = sf_disk.device->blk;
    BlockDriverState *candidate;
    g_autofree char *dir = NULL;
    g_autofree char *backing = NULL;
    g_autofree char *path = NULL;
    int64_t start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    int64_t ready, pivot;

    assert(!sf_disk.restore_source);
    if (!sf_disk_restore_preflight(dst, errp)) {
        return false;
    }
    if (dst->disk->version) {
        if (!sf_disk_quiesce_and_flush(errp)) {
            return false;
        }
        if (sf_config()->fault_inject_disk_stage == SF_DISK_FAULT_PIVOT) {
            error_setg(errp, "sf-disk: injected memory version restore failure");
            return false;
        }
        sf_disk_stop_notifiers();
        sf_disk_memory_select(sf_disk.leaf, dst->disk->version);
        return true;
    }
    dir = g_path_get_dirname(sf_disk.leaf_path);
    backing = sf_disk_backing_name(dir, dst->disk->path);
    path = sf_disk_new_leaf(dir, backing, sf_disk.size, errp);
    if (!path) {
        return false;
    }
    candidate = sf_disk_open(path, BDRV_O_RDWR, dst->disk->sealed, errp);
    if (!candidate) {
        goto discard;
    }
    ready = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (!sf_disk_quiesce_and_flush(errp)) {
        goto close;
    }
    sf_disk_stop_notifiers();
    pivot = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (blk_replace_bs(blk, candidate, errp) < 0) {
        error_prepend(errp, "sf-disk: restore pivot to node %u: ", dst->id);
        goto close;
    }
    {
        GRAPH_RDLOCK_GUARD_MAINLOOP();

        if (blk_bs(blk) != candidate || bdrv_cow_bs(candidate) != dst->disk->sealed ||
            !bdrv_is_writable(candidate) || bdrv_getlength(candidate) != sf_disk.size) {
            error_report("sf-disk: invalid restore pivot to node %u: %s", dst->id, path);
            exit(EXIT_FAILURE);
        }
    }
    sf_disk_protect(candidate, sf_disk.reason);
    info_report("sf-disk: restore pivot node=%u source=%s leaf=%s overlay_us=%.1f pivot_us=%.1f",
                dst->id, sf_disk.leaf_path, path, (ready - start) / 1000.0,
                (qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - pivot) / 1000.0);
    sf_disk.restore_source = sf_disk.leaf;
    sf_disk.leaf = candidate;
    g_free(sf_disk.leaf_path);
    sf_disk.leaf_path = g_steal_pointer(&path);
    return true;

close:
    bdrv_unref(candidate);
discard:
    if (unlink(path) < 0) {
        warn_report("sf-disk: keep abandoned private overlay %s: %s", path, strerror(errno));
    }
    return false;
}

void sf_disk_restore_replay(SfSnapNode *dst)
{
    Error *err = NULL;
    SfDiskSection sections[SF_DISK_N_SECTIONS];
    int64_t start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);

    assert(sf_disk.restore_source || dst->disk->version);
    if (!sf_disk_device_sections(sections, &err) ||
        !sf_disk_device_replay(sections, dst->disk->vmstate, &err)) {
        error_reportf_err(err, "sf-disk: restore replay of node %u failed: ", dst->id);
        exit(EXIT_FAILURE);
    }
    if (sf_disk_timing()) {
        info_report("sf-disk: restored devices node=%u replay_us=%.1f", dst->id,
                    (qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - start) / 1000.0);
    }
    sf_disk_trace_irq_state("restored");
}

void sf_disk_restore_finish(void)
{
    if (sf_disk.restore_source) {
        sf_disk_unprotect(sf_disk.restore_source);
        bdrv_unref(g_steal_pointer(&sf_disk.restore_source));
    }
}

void hmp_sf_test_disk_replay(Monitor *mon, const QDict *qdict)
{
    Error *err = NULL;
    SfDiskSection sections[SF_DISK_N_SECTIONS];
    g_autoptr(GPtrArray) saved = NULL;
    g_autoptr(GPtrArray) check = NULL;
    bool arm = qdict_get_try_bool(qdict, "arm", false);
    bool masked = sf_disk.replay_test_irq_masked;
    VirtIODevice *vdev;
    VirtQueue *vq;
    PCIDevice *pci;
    unsigned vector;
    unsigned avail_idx;
    uint16_t command;
    int64_t capture_start, capture_ns, replay_start, replay_ns;

    if (!sf_disk.device || !sf_disk.device->sf_hold_sector ||
        !sf_gate_at_checkpoint()) {
        error_setg(&err, "sf-disk: replay probe requires a parked cutoff-test worker");
        goto fail;
    }
    vdev = VIRTIO_DEVICE(sf_disk.device);
    vq = virtio_get_queue(vdev, 0);
    pci = PCI_DEVICE(sf_disk.frontend);
    vector = virtio_queue_vector(vdev, 0);
    if (!msix_enabled(pci) || vector >= msix_nr_vectors_allocated(pci)) {
        error_setg(&err, "sf-disk: replay probe requires a configured MSI-X queue vector");
        goto fail;
    }
    if (arm) {
        if (!sf_disk.device->sf_held_req || sf_disk.device->sf_queue_paused ||
            sf_disk.replay_test_irq_masked || msix_is_masked(pci, vector) ||
            msix_is_pending(pci, vector)) {
            error_setg(&err, "sf-disk: expected an accepted write and a clear, unmasked MSI-X vector");
            goto fail;
        }
        msix_set_mask(pci, vector, true);
        sf_disk.replay_test_irq_masked = true;
        monitor_printf(mon, "sf-disk: queue MSI-X vector %u masked before drain\n", vector);
        return;
    }
    if (!sf_disk.device->sf_queue_paused || !sf_disk.flushed ||
        msix_is_masked(pci, vector) != masked ||
        !msix_is_pending(pci, vector) ||
        virtio_queue_get_inuse(vq) || virtio_queue_empty(vq)) {
        error_setg(&err, "sf-disk: invalid replay boundary (paused=%d flushed=%d "
                   "masked=%d pending_irq=%d inuse=%u empty=%d)",
                   sf_disk.device->sf_queue_paused, sf_disk.flushed,
                   msix_is_masked(pci, vector), !!msix_is_pending(pci, vector),
                   virtio_queue_get_inuse(vq), virtio_queue_empty(vq));
        goto fail;
    }
    if (!sf_disk_device_sections(sections, &err)) {
        goto fail;
    }
    capture_start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    saved = sf_disk_device_capture(sections, &err);
    capture_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - capture_start;
    if (!saved) {
        goto fail;
    }
    if (sf_config()->disk_memory) {
        g_autoptr(GPtrArray) stock = NULL;

        /* The queue is drained, so no DMA can run while selecting the stock
         * encoder. Verify that the hot codec emits the existing v2 bytes. */
        vdev->sf_tracked_dma = false;
        stock = sf_disk_device_capture(sections, &err);
        vdev->sf_tracked_dma = true;
        if (!stock) {
            goto fail;
        }
        for (unsigned i = 0; i < SF_DISK_N_SECTIONS; i++) {
            if (!g_bytes_equal(saved->pdata[i], stock->pdata[i])) {
                error_setg(&err, "sf-disk: stock VMState differs for %s",
                           sections[i].name);
                goto fail;
            }
        }
        monitor_printf(mon, "sf-disk: stock VMState bytes match\n");
    }

    /* Change one PCI bit, the queue consumption index and the pending bit.
     * The vCPU, backend and ring memory stay at the same boundary. */
    command = pci_get_word(pci->config + PCI_COMMAND);
    avail_idx = virtio_queue_get_last_avail_idx(vdev, 0);
    pci_default_write_config(pci, PCI_COMMAND, command ^ PCI_COMMAND_MASTER, 2);
    virtio_queue_set_last_avail_idx(vdev, 0, avail_idx + 1);
    msix_clr_pending(pci, vector);
    if (pci_get_word(pci->config + PCI_COMMAND) == command ||
        virtio_queue_get_last_avail_idx(vdev, 0) == avail_idx ||
        msix_is_pending(pci, vector)) {
        error_setg(&err, "sf-disk: replay probe could not perturb the boundary state");
        goto mixed;
    }
    replay_start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (!sf_disk_device_replay(sections, saved, &err)) {
        goto mixed;
    }
    replay_ns = qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - replay_start;
    check = sf_disk_device_capture(sections, &err);
    if (!check) {
        goto mixed;
    }
    for (size_t i = 0; i < SF_DISK_N_SECTIONS; i++) {
        if (!g_bytes_equal(saved->pdata[i], check->pdata[i])) {
            error_setg(&err, "sf-disk: replay changed VMState bytes in %s", sections[i].name);
            goto mixed;
        }
    }
    if (pci_get_word(pci->config + PCI_COMMAND) != command ||
        virtio_queue_get_last_avail_idx(vdev, 0) != avail_idx ||
        virtio_queue_get_inuse(vq) || virtio_queue_empty(vq) ||
        msix_is_masked(pci, vector) != masked || !msix_is_pending(pci, vector)) {
        error_setg(&err, "sf-disk: PCI, queue or MSI-X state did not return to the boundary");
        goto mixed;
    }
    msix_set_mask(pci, vector, false);
    sf_disk.replay_test_irq_masked = false;
    if (msix_is_masked(pci, vector) || !msix_is_pending(pci, vector)) {
        error_setg(&err, "sf-disk: replayed MSI-X interrupt was not held across unmask");
        goto mixed;
    }
    monitor_printf(mon, "sf-disk: replay restored 3 VMState sections, PCI command=0x%x "
                   "avail=%u, MSI-X vector=%u pending until release, "
                   "capture_us=%.1f replay_us=%.1f\n",
                   command, avail_idx, vector, capture_ns / 1000.0, replay_ns / 1000.0);
    return;

mixed:
    error_reportf_err(err, "sf-disk: unusable VMState replay probe: ");
    exit(EXIT_FAILURE);
fail:
    hmp_handle_error(mon, err);
}

void hmp_sf_test_disk_dma(Monitor *mon, const QDict *qdict)
{
    Error *err = NULL;
    bool check = qdict_haskey(qdict, "gpa");
    size_t psize = qemu_real_host_page_size();
    uint8_t *live;
    const SfRestorePlan *plan;
    size_t matches = 0;

    if (!sf_disk.device || !sf_disk.device->sf_hold_sector ||
        !sf_gate_at_checkpoint() || !kvm_enabled() || sf_track_mode() != SF_WP_COLD) {
        error_setg(&err, "sf-disk: DMA probe requires a parked wp-cold KVM cutoff-test worker");
        goto fail;
    }
    if (!sf_disk_quiesce_and_flush(&err)) {
        goto fail;
    }
    if (!check) {
        if (sf_active) {
            error_setg(&err, "sf-disk: DMA probe requires an empty RAM tree");
            goto fail;
        }
        if (!sf_snap_test_dma_baseline(&err)) {
            goto fail;
        }
        sf_disk.dma_test_armed = true;
        monitor_printf(mon, "sf-disk: DMA baseline armed\n");
        return;
    }
    if (!sf_disk.dma_test_armed || !sf_active) {
        error_setg(&err, "sf-disk: DMA probe baseline is missing");
        goto fail;
    }
    live = sf_gpa_to_host(qdict_get_int(qdict, "gpa"));
    if (!live || (uintptr_t)live % psize) {
        error_setg(&err, "sf-disk: DMA probe requires an aligned guest RAM page");
        goto fail;
    }
    sf_track_drain(SF_DRAIN_EVENT_NONE, sf_active->id, sf_active->id);
    if (!sf_track_test_dma_only(live)) {
        error_setg(&err, "sf-disk: probe page did not originate solely in DMA tracking");
        goto fail;
    }
    plan = sf_track_plan(sf_active);
    for (size_t i = 0; i < plan->n; i++) {
        const SfPlanPage *page = &plan->pages[i];

        if (page->dst != live) {
            continue;
        }
        matches++;
        for (size_t j = 0; j < psize; j++) {
            if (!page->src || page->src[j] != 0xcc || live[j] != 0x3c) {
                error_setg(&err, "sf-disk: wrong DMA probe bytes at offset %zu", j);
                goto fail;
            }
        }
    }
    if (matches != 1) {
        error_setg(&err, "sf-disk: expected one DMA probe page in restore plan, got %zu", matches);
        goto fail;
    }
    monitor_printf(mon, "sf-disk: DMA-only page merged once baseline=0xcc live=0x3c\n");
    return;

fail:
    hmp_handle_error(mon, err);
}

void sf_disk_resume(void)
{
    if (sf_disk.device) {
        PCIDevice *pci = PCI_DEVICE(sf_disk.frontend);

        sf_disk.flushed = false;
        if (sf_disk.restart_ioeventfd) {
            VirtIODevice *vdev = VIRTIO_DEVICE(sf_disk.device);

            sf_disk.restart_ioeventfd = false;
            if (virtio_device_started(vdev, vdev->status)) {
                /* The queue is still paused. Its normal resume attaches the
                 * handler and rechecks the restored ring after route setup. */
                virtio_device_start_ioeventfd(vdev);
            }
        }
        if (pci->sf_defer_msix) {
            pci->sf_defer_msix = false;
            if (msix_enabled(pci)) {
                for (unsigned vector = 0; vector < msix_nr_vectors_allocated(pci); vector++) {
                    if (pci->msix_entry_used[vector] && !msix_is_masked(pci, vector) &&
                        msix_is_pending(pci, vector)) {
                        msix_clr_pending(pci, vector);
                        msix_notify(pci, vector);
                        if (sf_disk.device->sf_hold_sector) {
                            info_report("sf-disk: released pending MSI-X vector=%u", vector);
                        }
                    }
                }
            }
        }
        virtio_blk_sf_resume(sf_disk.device);
    }
}

void sf_disk_cleanup(void)
{
    if (!sf_disk.frontend) {
        return;
    }
    qdev_del_unplug_blocker(sf_disk.frontend, sf_disk.reason);
    if (sf_active) {
        SfSnapNode *root = sf_active;

        while (root->parent) {
            root = root->parent;
        }
        sf_node_destroy(root);
        sf_active = NULL;
    }
    sf_disk_restore_finish();
    {
        GRAPH_RDLOCK_GUARD_MAINLOOP();

        for (BlockDriverState *bs = sf_disk.leaf; bs; bs = bdrv_cow_bs(bs)) {
            bdrv_op_unblock_all(bs, sf_disk.reason);
            if (bdrv_primary_bs(bs)) {
                bdrv_op_unblock_all(bdrv_primary_bs(bs), sf_disk.reason);
            }
        }
        if (sf_config()->disk_memory) {
            bdrv_op_unblock_all(sf_disk.base, sf_disk.reason);
            bdrv_op_unblock_all(bdrv_primary_bs(sf_disk.base), sf_disk.reason);
        }
    }
    object_unref(OBJECT(sf_disk.frontend));
    bdrv_unref(sf_disk.leaf);
    bdrv_unref(sf_disk.base);
    g_free(sf_disk.leaf_path);
    g_free(sf_disk.base_path);
    g_free(sf_disk.base_digest);
    error_free(sf_disk.reason);
}
