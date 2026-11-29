/*
 * sf/snap/tripwire — host-write-to-snapshot-RAM enforcement. See tripwire.h.
 * Clean-room: no QEMU-Nyx code (Nyx hooks the same funnel in 4.2 for user-fdl).
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "system/memory.h"
#include "sf/snap/tripwire.h"
#include "sf/shm.h"
#include "sf/snap/node.h"   /* sf_host_to_key_safe (snapshot-semantic membership) */
#include "sf/control/config.h"   /* snap.tripwire (abort | count) */
#include "sf/track/tracker.h"

static bool          g_armed;
static bool          g_inject_disable;
static bool          g_mode_override;   /* true once sf_tripwire_set_mode used */
static bool          g_mode_abort;
static unsigned long g_count;

/* snap.tripwire=abort (default) → abort on violation; =count → count + log.
 * sf_tripwire_set_mode overrides the config (selftest runs count). */
static bool sf_trip_abort_mode(void)
{
    return g_mode_override ? g_mode_abort : sf_config()->tripwire_abort;
}

void sf_tripwire_arm(bool arm) { g_armed = arm; }
bool sf_tripwire_armed(void) { return g_armed; }
unsigned long sf_tripwire_count(void) { return g_count; }
void sf_tripwire_reset_count(void) { g_count = 0; }
void sf_tripwire_inject_disable(bool disable) { g_inject_disable = disable; }
void sf_tripwire_set_mode(bool abort_mode) { g_mode_override = true; g_mode_abort = abort_mode; }

void sf_tripwire_hit(MemoryRegion *mr, hwaddr addr, hwaddr length)
{
    /* Caller (invalidate_and_set_dirty) already gated on sf_tripwire_armed(). */
    if (g_inject_disable) {
        return;
    }
    /* Host address of the written byte (resolve aliases via get_ram_ptr). */
    uint8_t *host = (uint8_t *)memory_region_get_ram_ptr(mr) + addr;

    /* Not snapshot-semantic RAM (e.g. device mmio, non-tracked region) → 放行. */
    SfPageKey key;
    if (!sf_host_to_key_safe(host, &key)) {
        return;
    }
    /* NO_RESTORE-excluded (task buffer etc.) → legitimate host write → 放行. */
    if (sf_shm_contains(host)) {
        return;
    }

    /* Untagged host writes are outside the snapshot dirty set. */
    g_count++;
    error_report("sf_tripwire: host write to snapshot RAM %p (mr=%s addr=0x%"
                 HWADDR_PRIx " len=%" HWADDR_PRIx ") — host writes bypass the KVM"
                 " dirty ring; snapshot would silently miss this page",
                 host, memory_region_name(mr), addr, length);
    if (sf_trip_abort_mode()) {
        abort();
    }
}

void sf_tripwire_virtio_dma(MemoryRegion *mr, hwaddr addr, hwaddr length)
{
    sf_track_note_dma((uint8_t *)memory_region_get_ram_ptr(mr) + addr, length);
}
