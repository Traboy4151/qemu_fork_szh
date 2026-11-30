#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/coroutine.h"
#include "qemu/crc32c.h"
#include "qemu/iov.h"
#include "qemu/main-loop.h"
#include "qemu/module.h"
#include "qemu/units.h"
#include "block/block-io.h"
#include "block/block_int.h"
#include "block/thread-pool.h"
#include "qapi/error.h"
#include "qobject/qdict.h"
#include "system/block-backend.h"
#include "sf/snap/disk-memory.h"

#define SF_BLOCK_SHIFT 12
#define SF_BLOCK_SIZE (1U << SF_BLOCK_SHIFT)
#define SF_RADIX_BITS 6
#define SF_RADIX_SIZE (1U << SF_RADIX_BITS)
#define SF_RADIX_MASK (SF_RADIX_SIZE - 1)

typedef struct SfRadix {
    unsigned refs;
    uint8_t level;
    void *slot[SF_RADIX_SIZE];
} SfRadix;

typedef struct SfDiskBlock {
    unsigned refs;
    uint8_t bytes[SF_BLOCK_SIZE];
} SfDiskBlock;

typedef struct SfDiskBacking {
    unsigned refs;
    BlockBackend *reader;
    char *filename;
} SfDiskBacking;

struct SfDiskVersion {
    SfDiskBacking *backing;
    SfRadix *root;
};

typedef struct SfMemoryDisk {
    SfDiskVersion live;
    SfDiskVersion *durable;
    int64_t size;
    uint64_t memory_limit;
    unsigned level;
    CoMutex lock;
    char *journal;
    int journal_fd;
    int dir_fd;
    bool sync_dir;
    bool journal_updated;
    off_t tail;
} SfMemoryDisk;

/* Dropping the last reference to a densely written version can enqueue its
 * root at the parked boundary. Reclaim a bounded slice per main-loop turn. */
static GQueue sf_retired_radix = G_QUEUE_INIT;
static QEMUBH *sf_radix_bh;
static bool sf_radix_reaping;
static uint64_t sf_disk_memory_bytes;

static SfRadix *sf_radix_ref(SfRadix *node)
{
    if (node) {
        node->refs++;
    }
    return node;
}

static void sf_disk_block_unref(SfDiskBlock *block)
{
    if (block && !--block->refs) {
        g_free(block);
        sf_disk_memory_bytes -= sizeof(*block);
    }
}

static void sf_radix_unref(SfRadix *node)
{
    if (!node || --node->refs) {
        return;
    }
    g_queue_push_tail(&sf_retired_radix, node);
    if (!sf_radix_reaping) {
        qemu_bh_schedule(sf_radix_bh);
    }
}

static void sf_radix_free(SfRadix *node)
{
    for (unsigned i = 0; i < SF_RADIX_SIZE; i++) {
        if (node->level) {
            sf_radix_unref(node->slot[i]);
        } else {
            sf_disk_block_unref(node->slot[i]);
        }
    }
    g_free(node);
    sf_disk_memory_bytes -= sizeof(*node);
}

static void sf_radix_reap(void *opaque)
{
    sf_radix_reaping = true;
    for (unsigned i = 0; i < SF_RADIX_SIZE; i++) {
        SfRadix *node = g_queue_pop_head(&sf_retired_radix);

        if (!node) {
            break;
        }
        sf_radix_free(node);
    }
    sf_radix_reaping = false;
    if (!g_queue_is_empty(&sf_retired_radix)) {
        qemu_bh_schedule_idle(sf_radix_bh);
    }
}

static SfDiskBlock *sf_radix_get(SfRadix *node, uint64_t index)
{
    while (node && node->level) {
        node = node->slot[(index >> (node->level * SF_RADIX_BITS)) & SF_RADIX_MASK];
    }
    return node ? node->slot[index & SF_RADIX_MASK] : NULL;
}

/* The caller owns one reference to @node and transfers @block into the tree. */
static SfRadix *sf_radix_set(SfRadix *node, unsigned level, uint64_t index,
                           SfDiskBlock *block)
{
    unsigned slot = (index >> (level * SF_RADIX_BITS)) & SF_RADIX_MASK;

    if (!node) {
        node = g_new0(SfRadix, 1);
        sf_disk_memory_bytes += sizeof(*node);
        node->level = level;
        node->refs = 1;
    } else if (node->refs > 1) {
        SfRadix *copy = g_memdup2(node, sizeof(*copy));

        sf_disk_memory_bytes += sizeof(*copy);
        for (unsigned i = 0; i < SF_RADIX_SIZE; i++) {
            if (level) {
                sf_radix_ref(copy->slot[i]);
            } else if (copy->slot[i]) {
                ((SfDiskBlock *)copy->slot[i])->refs++;
            }
        }
        node->refs--;
        copy->refs = 1;
        node = copy;
    }
    if (level) {
        node->slot[slot] = sf_radix_set(node->slot[slot], level - 1, index, block);
    } else {
        sf_disk_block_unref(node->slot[slot]);
        node->slot[slot] = block;
    }
    return node;
}

static void sf_disk_backing_free(void *opaque)
{
    SfDiskBacking *backing = opaque;

    blk_unref(backing->reader);
    g_free(backing->filename);
    g_free(backing);
}

static void sf_disk_version_clear(SfDiskVersion *version)
{
    sf_radix_unref(version->root);
    if (!--version->backing->refs) {
        if (qemu_in_coroutine()) {
            aio_bh_schedule_oneshot(qemu_get_aio_context(),
                                    sf_disk_backing_free, version->backing);
        } else {
            sf_disk_backing_free(version->backing);
        }
    }
}

void sf_disk_version_free(SfDiskVersion *version)
{
    if (version) {
        sf_disk_version_clear(version);
        g_free(version);
    }
}

SfDiskVersion *sf_disk_memory_import(BlockDriverState *base, Error **errp)
{
    BlockBackend *reader = blk_new(qemu_get_aio_context(),
                                  BLK_PERM_CONSISTENT_READ, BLK_PERM_ALL);
    SfDiskVersion *version;

    if (blk_insert_bs(reader, base, errp) < 0) {
        blk_unref(reader);
        return NULL;
    }
    version = g_new0(SfDiskVersion, 1);
    version->backing = g_new(SfDiskBacking, 1);
    *version->backing = (SfDiskBacking) {
        .refs = 1,
        .reader = reader,
        .filename = g_strdup(base->filename),
    };
    return version;
}

static SfDiskVersion *sf_disk_version_ref(const SfDiskVersion *version)
{
    SfDiskVersion *copy = g_new(SfDiskVersion, 1);

    copy->backing = version->backing;
    copy->backing->refs++;
    copy->root = sf_radix_ref(version->root);
    return copy;
}

SfDiskVersion *sf_disk_memory_capture(BlockDriverState *bs)
{
    SfMemoryDisk *disk = bs->opaque;

    return sf_disk_version_ref(&disk->live);
}

void sf_disk_memory_select(BlockDriverState *bs, SfDiskVersion *version)
{
    SfMemoryDisk *disk = bs->opaque;
    SfDiskVersion source = disk->live;

    disk->live = *version;
    disk->live.backing->refs++;
    sf_radix_ref(disk->live.root);
    qatomic_inc(&bs->write_gen);
    sf_disk_version_clear(&source);
}

static int64_t coroutine_fn sf_mem_length(BlockDriverState *bs)
{
    SfMemoryDisk *disk = bs->opaque;

    return disk->size;
}

static coroutine_fn int sf_mem_read(BlockDriverState *bs, int64_t offset,
                                   int64_t len, QEMUIOVector *qiov,
                                   BdrvRequestFlags flags)
{
    SfMemoryDisk *disk = bs->opaque;
    size_t pos = 0;
    int ret = 0;

    qemu_co_mutex_lock(&disk->lock);
    while (len) {
        uint64_t index = offset >> SF_BLOCK_SHIFT;
        size_t off = offset & (SF_BLOCK_SIZE - 1);
        size_t count = MIN(len, SF_BLOCK_SIZE - off);
        SfDiskBlock *block = sf_radix_get(disk->live.root, index);

        if (block) {
            qemu_iovec_from_buf(qiov, pos, block->bytes + off, count);
        } else {
            ret = blk_co_preadv_part(disk->live.backing->reader, offset, count,
                                    qiov, pos, 0);
            if (ret < 0) {
                break;
            }
        }
        pos += count;
        offset += count;
        len -= count;
    }
    qemu_co_mutex_unlock(&disk->lock);
    return ret;
}

static coroutine_fn int sf_mem_update(BlockDriverState *bs, int64_t offset,
                                     int64_t len, QEMUIOVector *qiov)
{
    SfMemoryDisk *disk = bs->opaque;
    size_t pos = 0;
    int ret = 0;

    qemu_co_mutex_lock(&disk->lock);
    while (len) {
        uint64_t index = offset >> SF_BLOCK_SHIFT;
        size_t off = offset & (SF_BLOCK_SIZE - 1);
        int64_t base = index << SF_BLOCK_SHIFT;
        size_t valid = MIN(disk->size - base, SF_BLOCK_SIZE);
        size_t count = MIN(len, valid - off);
        uint64_t reserve = sizeof(SfDiskBlock) +
                           (disk->level + 1) * sizeof(SfRadix);
        SfDiskBlock *block;

        if (disk->memory_limit && sf_disk_memory_bytes + reserve > disk->memory_limit) {
            sf_radix_reap(NULL);
            if (sf_disk_memory_bytes + reserve > disk->memory_limit) {
                ret = -ENOSPC;
                break;
            }
        }
        block = g_try_new0(SfDiskBlock, 1);
        if (!block) {
            ret = -ENOMEM;
            break;
        }
        if (off || count != valid) {
            SfDiskBlock *old = sf_radix_get(disk->live.root, index);

            if (old) {
                memcpy(block->bytes, old->bytes, valid);
            } else {
                ret = blk_co_pread(disk->live.backing->reader, base, valid,
                                   block->bytes, 0);
                if (ret < 0) {
                    g_free(block);
                    break;
                }
            }
        }
        if (qiov) {
            qemu_iovec_to_buf(qiov, pos, block->bytes + off, count);
        } else {
            memset(block->bytes + off, 0, count);
        }
        block->refs = 1;
        sf_disk_memory_bytes += sizeof(*block);
        disk->live.root = sf_radix_set(disk->live.root, disk->level, index, block);
        pos += count;
        offset += count;
        len -= count;
    }
    qemu_co_mutex_unlock(&disk->lock);
    return ret;
}

static coroutine_fn int sf_mem_write(BlockDriverState *bs, int64_t offset,
                                    int64_t len, QEMUIOVector *qiov,
                                    BdrvRequestFlags flags)
{
    return sf_mem_update(bs, offset, len, qiov);
}

static coroutine_fn int sf_mem_zero(BlockDriverState *bs, int64_t offset,
                                   int64_t len, BdrvRequestFlags flags)
{
    return sf_mem_update(bs, offset, len, NULL);
}

/* Returning success without changing bytes is a valid discard hint. Explicit
 * write-zeroes never uses this path and always obscures backing bytes. */
static coroutine_fn int sf_mem_discard(BlockDriverState *bs, int64_t off,
                                      int64_t len)
{
    return 0;
}

typedef int (*SfDiskVisit)(void *opaque, uint64_t index, const SfDiskBlock *block);

/* A NULL block for the visitor means the previous entry fell back to backing. */
static int sf_radix_diff(const SfRadix *node, const SfRadix *prior, uint64_t base,
                         SfDiskVisit visit, void *opaque)
{
    if (node == prior) {
        return 0;
    }
    unsigned level = (node ? node : prior)->level;

    for (unsigned i = 0; i < SF_RADIX_SIZE; i++) {
        const void *next = node ? node->slot[i] : NULL;
        const void *old = prior ? prior->slot[i] : NULL;
        uint64_t index = base + ((uint64_t)i << (level * SF_RADIX_BITS));
        int ret;

        if (next == old) {
            continue;
        }
        ret = level ? sf_radix_diff(next, old, index, visit, opaque)
                    : visit(opaque, index, next);
        if (ret < 0) {
            return ret;
        }
    }
    return 0;
}

typedef struct SfDiskMaterialize {
    BlockBackend *output;
    int64_t size;
} SfDiskMaterialize;

static int sf_write_block(void *opaque, uint64_t index, const SfDiskBlock *block)
{
    SfDiskMaterialize *copy = opaque;
    int64_t offset = index << SF_BLOCK_SHIFT;
    int64_t len = MIN(copy->size - offset, SF_BLOCK_SIZE);

    /* A saved child only adds blocks or changes their contents. */
    assert(block);
    return blk_pwrite(copy->output, offset, len, block->bytes, 0);
}

int sf_disk_version_write(SfDiskVersion *version, SfDiskVersion *parent,
                          BlockBackend *output, int64_t size)
{
    SfDiskMaterialize copy = { .output = output, .size = size };
    SfRadix *prior = NULL;

    if (parent && parent->backing == version->backing) {
        prior = parent->root;
    }
    return sf_radix_diff(version->root, prior, 0, sf_write_block, &copy);
}

typedef struct SfDiskJournal {
    int fd;
    off_t pos;
    uint64_t records;
    uint32_t crc;
} SfDiskJournal;

static int sf_journal_write(SfDiskJournal *journal, const void *buf, size_t len)
{
    const uint8_t *bytes = buf;

    while (len) {
        ssize_t written = RETRY_ON_EINTR(pwrite(journal->fd, bytes, len, journal->pos));

        if (written <= 0) {
            return written < 0 ? -errno : -EIO;
        }
        journal->pos += written;
        bytes += written;
        len -= written;
    }
    return 0;
}

static int sf_journal_block(void *opaque, uint64_t index, const SfDiskBlock *block)
{
    SfDiskJournal *journal = opaque;
    uint64_t tag = cpu_to_le64(index | (block ? 0 : UINT64_C(1) << 63));
    int ret = sf_journal_write(journal, &tag, sizeof(tag));

    journal->crc = crc32c(journal->crc, (const uint8_t *)&tag, sizeof(tag));
    journal->records++;
    if (ret >= 0 && block) {
        journal->crc = crc32c(journal->crc, block->bytes, SF_BLOCK_SIZE);
        ret = sf_journal_write(journal, block->bytes, SF_BLOCK_SIZE);
    }
    return ret;
}

/* Only guest-requested flush (including block-layer FUA emulation) uses the
 * journal. A frame has an initially empty header, the backing path and changes
 * to the previous stable view. A nonzero length delimits a completed frame.
 * If the file grows beyond the live disk size plus headroom, replace it with
 * one self-contained frame. The old file survives a failed replacement. */
static int sf_journal_flush(void *opaque)
{
    SfMemoryDisk *disk = opaque;
    bool rewrite = disk->tail >= 64 * MiB && disk->tail - 64 * MiB >= disk->size;
    bool same_base = !rewrite && disk->durable &&
                     disk->durable->backing == disk->live.backing;
    g_autofree char *tmp = NULL;
    SfDiskJournal journal = { .fd = disk->journal_fd, .pos = disk->tail };
    const char *filename = disk->live.backing->filename;
    uint64_t header[6] = {
        cpu_to_le64(UINT64_C(0x314c4e4a445346)), 0, 0,
        cpu_to_le64(strlen(filename)), cpu_to_le64(!same_base),
    };
    off_t start;
    int ret;

    if (same_base && disk->durable->root == disk->live.root) {
        if (disk->sync_dir && RETRY_ON_EINTR(fsync(disk->dir_fd)) < 0) {
            return -errno;
        }
        disk->sync_dir = false;
        return 0;
    }
    if (rewrite) {
        tmp = g_strdup_printf("%s.XXXXXX", disk->journal);
        journal.fd = g_mkstemp_full(tmp, O_RDWR | O_CLOEXEC, 0600);
        if (journal.fd < 0) {
            return -errno;
        }
        journal.pos = 0;
    }
    start = journal.pos;
    ret = sf_journal_write(&journal, header, sizeof(header));
    if (ret >= 0) {
        journal.crc = crc32c(0, (const uint8_t *)filename, strlen(filename));
        ret = sf_journal_write(&journal, filename, strlen(filename));
    }
    if (ret >= 0) {
        ret = sf_radix_diff(disk->live.root,
                            same_base ? disk->durable->root : NULL, 0,
                            sf_journal_block, &journal);
    }
    if (ret >= 0) {
        SfDiskJournal commit = { .fd = journal.fd, .pos = start };

        header[1] = cpu_to_le64(journal.pos - start);
        header[2] = cpu_to_le64(journal.records);
        header[5] = cpu_to_le64(journal.crc);
        ret = sf_journal_write(&commit, header, sizeof(header));
    }
    if (ret >= 0 && (RETRY_ON_EINTR(ftruncate(journal.fd, journal.pos)) < 0 ||
                     RETRY_ON_EINTR(fdatasync(journal.fd)) < 0)) {
        ret = -errno;
    }
    if (ret >= 0 && rewrite) {
        if (rename(tmp, disk->journal) < 0) {
            ret = -errno;
        } else {
            close(disk->journal_fd);
            disk->journal_fd = journal.fd;
            disk->sync_dir = true;
        }
    }
    if (ret >= 0) {
        disk->tail = journal.pos;
        disk->journal_updated = true;
        if (disk->sync_dir && RETRY_ON_EINTR(fsync(disk->dir_fd)) < 0) {
            return -errno;
        }
        disk->sync_dir = false;
    } else if (rewrite) {
        close(journal.fd);
        unlink(tmp);
    } else {
        /* A failed frame is retried at its original position. */
        if (RETRY_ON_EINTR(ftruncate(journal.fd, start)) < 0) {
            return -errno;
        }
    }
    return ret;
}

static coroutine_fn int sf_mem_flush(BlockDriverState *bs)
{
    SfMemoryDisk *disk = bs->opaque;
    int ret = 0;

    qemu_co_mutex_lock(&disk->lock);
    if (disk->durable && disk->durable->backing == disk->live.backing &&
        disk->durable->root == disk->live.root && !disk->sync_dir) {
        goto out;
    }
    disk->journal_updated = false;
    ret = thread_pool_submit_co(sf_journal_flush, disk);
    /* A renamed or newly created journal can have a valid appended frame
     * even when synchronizing its directory failed. Keep the actual last
     * view as the delta base and retry the directory sync before success. */
    if (disk->journal_updated) {
        sf_disk_version_free(disk->durable);
        disk->durable = sf_disk_version_ref(&disk->live);
    }
out:
    qemu_co_mutex_unlock(&disk->lock);
    return ret;
}

static void sf_mem_close(BlockDriverState *bs)
{
    SfMemoryDisk *disk = bs->opaque;

    sf_disk_version_free(disk->durable);
    if (disk->live.backing) {
        sf_disk_version_clear(&disk->live);
    }
    if (disk->journal) {
        close(disk->journal_fd);
        close(disk->dir_fd);
        g_free(disk->journal);
    }
    if (sf_radix_bh) {
        sf_radix_reaping = true;
        while (!g_queue_is_empty(&sf_retired_radix)) {
            sf_radix_free(g_queue_pop_head(&sf_retired_radix));
        }
        qemu_bh_delete(sf_radix_bh);
        sf_radix_bh = NULL;
        sf_radix_reaping = false;
    }
}

/* The internal constructor supplies the base and journal atomically. Reject
 * external blockdev-add callers rather than exposing a writable data disk. */
static SfMemoryDisk *sf_opening_disk;

static int sf_mem_open(BlockDriverState *bs, QDict *options, int flags,
                       Error **errp)
{
    if (!sf_opening_disk) {
        error_setg(errp, "sf-memory is internal to the SF data disk");
        return -EINVAL;
    }
    *(SfMemoryDisk *)bs->opaque = *sf_opening_disk;
    assert(!sf_radix_bh);
    sf_radix_bh = qemu_bh_new(sf_radix_reap, NULL);
    qemu_co_mutex_init(&((SfMemoryDisk *)bs->opaque)->lock);
    sf_opening_disk = NULL;
    return 0;
}

static BlockDriver sf_memory_driver = {
    .format_name           = "sf-memory",
    .protocol_name         = "sf-memory",
    .instance_size         = sizeof(SfMemoryDisk),
    .bdrv_open             = sf_mem_open,
    .bdrv_close            = sf_mem_close,
    .bdrv_co_getlength     = sf_mem_length,
    .bdrv_co_preadv        = sf_mem_read,
    .bdrv_co_pwritev       = sf_mem_write,
    .bdrv_co_pwrite_zeroes = sf_mem_zero,
    .bdrv_co_pdiscard      = sf_mem_discard,
    .bdrv_co_flush_to_disk = sf_mem_flush,
};

static void sf_disk_memory_register(void)
{
    bdrv_register(&sf_memory_driver);
}
block_init(sf_disk_memory_register);

BlockDriverState *sf_disk_memory_open(BlockDriverState *base, int64_t size,
                                    const char *dir, uint64_t memory_limit,
                                    Error **errp)
{
    SfMemoryDisk disk = {
        .size = size,
        .memory_limit = memory_limit,
        .journal_fd = -1,
        .dir_fd = -1,
    };
    SfDiskVersion *version = sf_disk_memory_import(base, errp);
    QDict *options;
    BlockDriverState *bs;
    uint64_t last = (size - 1) >> SF_BLOCK_SHIFT;

    if (!version) {
        return NULL;
    }
    disk.live = *version;
    g_free(version);
    while (last >>= SF_RADIX_BITS) {
        disk.level++;
    }
    disk.dir_fd = open(dir, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
    if (disk.dir_fd < 0) {
        error_setg_errno(errp, errno, "sf-disk: open guest flush journal directory");
        sf_disk_version_clear(&disk.live);
        return NULL;
    }
    disk.journal = g_build_filename(dir, "sf-memory-journal.XXXXXX", NULL);
    disk.journal_fd = g_mkstemp_full(disk.journal, O_RDWR | O_CLOEXEC, 0600);
    if (disk.journal_fd < 0) {
        error_setg_errno(errp, errno, "sf-disk: create guest flush journal");
        g_free(disk.journal);
        close(disk.dir_fd);
        sf_disk_version_clear(&disk.live);
        return NULL;
    }
    options = qdict_new();
    qdict_put_str(options, "driver", "sf-memory");
    disk.sync_dir = true;
    assert(!sf_opening_disk);
    sf_opening_disk = &disk;
    bs = bdrv_open(NULL, NULL, options, BDRV_O_RDWR | BDRV_O_UNMAP, errp);
    if (sf_opening_disk) {
        sf_opening_disk = NULL;
        close(disk.journal_fd);
        close(disk.dir_fd);
        unlink(disk.journal);
        g_free(disk.journal);
        sf_disk_version_clear(&disk.live);
    }
    return bs;
}
