/*
 * sf/offer — the SF_CP_OFFER handler. See offer.h for the shape and design
 * pointers. Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/memfd.h"
#include "qapi/error.h"
#include "hw/core/cpu.h"           /* current_cpu, cpu_memory_rw_debug */
#include "sf/offer.h"
#include "sf/shm.h"
#include "sf/control/gate.h"       /* sf_gate_park_offer */

/* 64 MiB — "guest 报个荒唐的 len 会打爆 host 内存" (arch/control-channel.md). Not a
 * hard ABI constant, just a sane default; SF_OFFER_MAX_BYTES overrides it (same
 * getenv-a-cap convention as SF_SHM_SCN_PAGES / SF_MAPS_DUMP). */
#define SF_OFFER_MAX_DEFAULT (64u * 1024u * 1024u)

static uint32_t sf_offer_max_bytes(void)
{
    const char *s = getenv("SF_OFFER_MAX_BYTES");
    if (s && *s) {
        return (uint32_t)strtoul(s, NULL, 10);
    }
    return SF_OFFER_MAX_DEFAULT;
}

void sf_offer_boundary(void)
{
    uint8_t *ctl = sf_shm_ctl();
    uint64_t va;
    uint32_t len, cap;
    int fd;
    void *map;
    Error *err = NULL;

    if (!ctl) {
        /* The guest issued OFFER but there is no sf-shm region to have staged
         * (VA,len) in — a config contradiction (no region ⇒ the guest could not
         * have written the descriptor either), not a degraded run. */
        error_report("sf-offer: SF_CP_OFFER with no sf-shm region");
        exit(1);
    }
    memcpy(&va, ctl + SF_SHM_CTL_OFFER_VA_OFF, sizeof(va));
    memcpy(&len, ctl + SF_SHM_CTL_OFFER_LEN_OFF, sizeof(len));

    /* Trust boundary: the guest wrote both fields. A bogus length must not turn
     * into an oversized memfd (host OOM) or an empty transfer that looks like
     * success. Fail-loud, not a silent clamp — the ADR is explicit that this is
     * not in the simplification budget. */
    cap = sf_offer_max_bytes();
    if (len == 0 || len > cap) {
        error_report("sf-offer: SF_CP_OFFER len=%u out of (0, %u] (SF_OFFER_MAX_BYTES)",
                     len, cap);
        exit(1);
    }

    fd = qemu_memfd_create("sf-offer", len, false, 0, 0, &err);
    if (fd < 0) {
        error_report("sf-offer: memfd_create(%u bytes): %s", len, error_get_pretty(err));
        exit(1);
    }
    map = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        error_report("sf-offer: mmap memfd (%u bytes): %s", len, strerror(errno));
        close(fd);
        exit(1);
    }
    /* current_cpu IS the vcpu whose outl we are inside (sf_control_boundary's
     * caller already asserted this) — cpu_memory_rw_debug's cpu_synchronize_state
     * therefore self-targets and executes inline (offer.h). cpu_memory_rw_debug
     * itself walks the translation page by page internally; one call covers the
     * whole [va, va+len) range. */
    if (cpu_memory_rw_debug(current_cpu, va, map, len, false) != 0) {
        error_report("sf-offer: cpu_memory_rw_debug(va=0x%" PRIx64 ", len=%u) failed "
                     "— bad or unmapped guest VA", va, len);
        munmap(map, len);
        close(fd);
        exit(1);
    }
    munmap(map, len);
    fprintf(stderr, "sf-offer: staged %u bytes from guest VA 0x%" PRIx64 " into a fresh memfd\n",
            len, va);
    sf_gate_park_offer(len, fd);   /* takes ownership of fd: sends it, then closes it */
}
