/*
 * sf/vmstate_replay/buffer — in-memory buffer <-> QEMUFile helpers.
 * See buffer.h for the contract.
 */
#include "qemu/osdep.h"
#include "io/channel-buffer.h"
#include "migration/qemu-file.h"
#include "sf/vmstate_replay/buffer.h"

QEMUFile *sf_qemufile_from_buffer_output(void)
{
    QIOChannelBuffer *bioc = qio_channel_buffer_new(0);
    QEMUFile *f = qemu_file_new_output(QIO_CHANNEL(bioc));

    /* The QEMUFile now holds the only reference we care about. */
    object_unref(OBJECT(bioc));
    return f;
}

QEMUFile *sf_qemufile_from_buffer_input(const void *data, size_t len)
{
    QIOChannelBuffer *bioc = qio_channel_buffer_new(len);

    if (len) {
        memcpy(bioc->data, data, len);
        bioc->usage = len;
    }
    bioc->offset = 0;

    QEMUFile *f = qemu_file_new_input(QIO_CHANNEL(bioc));
    object_unref(OBJECT(bioc));
    return f;
}

QEMUFile *sf_qemufile_from_bytes(GBytes *bytes)
{
    QIOChannelBuffer *bioc = qio_channel_buffer_new_readonly(bytes);
    QEMUFile *f = qemu_file_new_input(QIO_CHANNEL(bioc));

    object_unref(OBJECT(bioc));
    return f;
}

size_t sf_qemufile_buffer_input_pos(QEMUFile *f)
{
    QIOChannelBuffer *bioc = QIO_CHANNEL_BUFFER(qemu_file_get_ioc(f));
    size_t unread = sf_qemu_file_input_bufsize(f) - sf_qemu_file_input_pos(f);

    return bioc->offset - unread;
}

void sf_qemufile_get_output(QEMUFile *f, const uint8_t **data, size_t *len)
{
    QIOChannelBuffer *bioc;

    /* Push anything still sitting in the QEMUFile's own buffer into the channel. */
    qemu_fflush(f);

    bioc = QIO_CHANNEL_BUFFER(qemu_file_get_ioc(f));
    *data = bioc->data;
    *len = bioc->usage;
}

uint8_t *sf_qemufile_take_output(QEMUFile *f, size_t *len)
{
    QIOChannelBuffer *bioc = QIO_CHANNEL_BUFFER(qemu_file_get_ioc(f));

    qemu_fflush(f);
    *len = bioc->usage;
    bioc->usage = bioc->offset = bioc->capacity = 0;
    return g_steal_pointer(&bioc->data);
}
