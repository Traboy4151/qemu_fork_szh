/*
 * sf/offer — the SF_CP_OFFER handler. See offer.h for the shape and design
 * pointers. Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/memfd.h"
#include "qapi/error.h"
#include "exec/target_page.h"
#include "hw/core/cpu.h"           /* current_cpu, cpu_get_phys_page_attrs_debug */
#include "system/hw_accel.h"       /* cpu_synchronize_state */
#include "sf/offer.h"
#include "sf/shm.h"
#include "sf/snap/node.h"          /* sf_gpa_to_host, sf_active */
#include "sf/control/gate.h"       /* sf_gate_park_offer */
#include "sf/control/config.h"     /* sf_config()->offer_dir (self-execute sink) */

/* The cap is offer.max_bytes (64 MiB by default — "guest 报个荒唐的 len 会打爆
 * host 内存", arch/control-channel.md). It is a sane default, not a hard ABI
 * constant. Config-table u32, so a non-numeric value dies at startup naming the
 * key, instead of parsing to 0 and making every later OFFER fail while pointing
 * at the guest's len. */

/*
 * Copy [va, va+len) of the current vcpu's guest address space into @fd.
 *
 * No intermediate buffer: each target page of the range is translated
 * VA -> GPA (cpu_get_phys_page_attrs_debug) -> host VA (sf_gpa_to_host), the
 * physically adjacent ones are merged, and the resulting iovec array is handed
 * straight to pwritev(). The kernel does the one and only copy, out of guest RAM
 * into the target fd. @fd may be a memfd or an ordinary file — nothing here
 * assumes either.
 *
 * ⚠ PRECONDITION of the zero-buffer form: the host pointers must stay valid AND
 * their contents unchanged for the whole call. That holds only because (a) we run
 * on this vcpu's own thread with the guest stopped inside its outl, so no guest
 * code can rewrite the pages, and (b) no restore happens in between — a restore
 * MAP_FIXED-remaps root.ram, which swaps the pages out from under exactly these
 * addresses. Both are properties of the ONE call site (the OFFER intercept in
 * sf_gate_boundary_enter, before the boundary parks), not defaults: move OFFER to
 * another point in the control flow and this has to be re-proven.
 *
 * pwritev (not writev) because the IOV_MAX batching below needs an explicit
 * offset: a 16k-segment range (64 MiB of 4 KiB pages, the cap) takes 16 calls,
 * and an implicit file offset would have to be tracked anyway.
 *
 * Returns 0 on success (and logs the segment/call counts), -1 after reporting why.
 */
/* Translate [va, va+len) of the current vcpu's guest address space into host-VA
 * iovec segments (physically adjacent pages merged). Fills @iov (caller sizes it
 * at one entry per touched page — merging only shrinks the count), returns the
 * segment count, or -1 after reporting the unmapped/non-RAM page. Shared by the
 * pwritev sink below and sf_offer_read_guest (the dump detour's in-memory
 * consumer) — one walk, two sinks. */
static int sf_offer_iov_build(uint64_t va, uint32_t len, struct iovec *iov)
{
    CPUState *cpu = current_cpu;
    size_t psize = qemu_target_page_size();
    uint64_t pmask = ~(uint64_t)(psize - 1);
    uint64_t addr = va;
    uint32_t left = len;
    int n = 0;

    /* cpu_get_phys_page_attrs_debug walks the guest page tables out of the vcpu's
     * register state (CR3 & co), so that state must be synchronized first. We are
     * on this vcpu's own thread, so cpu_synchronize_state's run_on_cpu self-branch
     * executes inline — that is the whole reason this path exists (offer.h). */
    cpu_synchronize_state(cpu);

    while (left > 0) {
        MemTxAttrs attrs;
        uint64_t page = addr & pmask;
        hwaddr gpa = cpu_get_phys_page_attrs_debug(cpu, page, &attrs);
        uint32_t l;
        uint8_t *host;

        if (gpa == (hwaddr)-1) {
            error_report("sf-offer: guest VA 0x%" PRIx64 " is not mapped", addr);
            return -1;
        }
        l = (uint32_t)MIN((uint64_t)left, page + psize - addr);
        /* sf_gpa_to_host resolves against get_system_memory(), the same address
         * space the snapshot engine walks — guest RAM by construction. A GPA that
         * is not RAM (MMIO) has no host pointer to hand the sink, so it fails loud
         * rather than silently transferring zeros. */
        host = sf_gpa_to_host(gpa + (addr - page));
        if (!host) {
            error_report("sf-offer: GPA 0x%" HWADDR_PRIx " (guest VA 0x%" PRIx64
                         ") is not RAM", gpa + (addr - page), addr);
            return -1;
        }
        if (n > 0 && (uint8_t *)iov[n - 1].iov_base + iov[n - 1].iov_len == host) {
            iov[n - 1].iov_len += l;    /* host-adjacent — one segment, not two */
        } else {
            iov[n].iov_base = host;
            iov[n].iov_len = l;
            n++;
        }
        addr += l;
        left -= l;
    }
    return n;
}

/* One iovec entry per touched target page is the ceiling for sf_offer_iov_build. */
static int sf_offer_max_iov(uint64_t va, uint32_t len)
{
    size_t psize = qemu_target_page_size();
    return (int)(((uint64_t)len + (va & (psize - 1)) + psize - 1) / psize);
}

static int sf_offer_write_guest(int fd, uint64_t va, uint32_t len)
{
    struct iovec *iov = g_new(struct iovec, sf_offer_max_iov(va, len));
    int n, calls = 0, i = 0, ret = -1;
    off_t off = 0;

    n = sf_offer_iov_build(va, len, iov);
    if (n < 0) {
        goto out;
    }

    while (i < n) {
        int cnt = MIN(n - i, IOV_MAX);
        ssize_t w = pwritev(fd, iov + i, cnt, off);

        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            error_report("sf-offer: pwritev(%d iov, off=%" PRId64 "): %s",
                         cnt, (int64_t)off, strerror(errno));
            goto out;
        }
        if (w == 0) {
            error_report("sf-offer: pwritev wrote 0 bytes at off=%" PRId64
                         " (%d segments left)", (int64_t)off, n - i);
            goto out;
        }
        calls++;
        off += w;
        /* Short writes are legal: drop the fully written segments, trim the one
         * that got cut in half, and re-issue from there. */
        while (w > 0) {
            if ((size_t)w >= iov[i].iov_len) {
                w -= iov[i].iov_len;
                i++;
            } else {
                iov[i].iov_base = (uint8_t *)iov[i].iov_base + w;
                iov[i].iov_len -= (size_t)w;
                w = 0;
            }
        }
    }
    if (off != (off_t)len) {
        error_report("sf-offer: wrote %" PRId64 " of %u bytes", (int64_t)off, len);
        goto out;
    }
    fprintf(stderr, "sf-offer: staged %u bytes from guest VA 0x%" PRIx64
            " via %d iovec segment(s) in %d pwritev call(s) (IOV_MAX=%d)\n",
            len, va, n, calls, (int)IOV_MAX);
    ret = 0;
out:
    g_free(iov);
    return ret;
}

/* Copy [va, va+len) of the current vcpu's guest address space into @dst — the
 * dump detour's sink (sf/dump.c consumes the bytes in memory: merge + land as a
 * file artifact). Same walk, same preconditions, same fail-loud discipline as the
 * fd sinks; returns 0 or -1 after reporting. */
int sf_offer_read_guest(void *dst, uint64_t va, uint32_t len)
{
    struct iovec *iov = g_new(struct iovec, sf_offer_max_iov(va, len));
    uint8_t *p = dst;
    int n = sf_offer_iov_build(va, len, iov);

    if (n < 0) {
        g_free(iov);
        return -1;
    }
    for (int i = 0; i < n; i++) {
        memcpy(p, iov[i].iov_base, iov[i].iov_len);
        p += iov[i].iov_len;
    }
    g_free(iov);
    return 0;
}

/* Read + validate the guest-staged (VA,len) descriptor from the sf-shm framework
 * control segment. Shared by every sink (memfd hand-off / self-execute file /
 * dump-detour consume); every failure is fail-loud exit(1) — see the
 * trust-boundary comments inline. */
void sf_offer_read_desc(uint64_t *va, uint32_t *len, bool allow_empty)
{
    uint8_t *ctl = sf_shm_ctl();
    uint32_t cap;

    if (!ctl) {
        /* The guest issued OFFER but there is no sf-shm region to have staged
         * (VA,len) in — a config contradiction (no region ⇒ the guest could not
         * have written the descriptor either), not a degraded run. */
        error_report("sf-offer: SF_CP_OFFER with no sf-shm region");
        exit(1);
    }
    memcpy(va, ctl + SF_SHM_CTL_OFFER_VA_OFF, sizeof(*va));
    memcpy(len, ctl + SF_SHM_CTL_OFFER_LEN_OFF, sizeof(*len));

    /* Trust boundary: the guest wrote both fields. A bogus length must not turn
     * into an oversized memfd/file (host OOM / disk bomb) or an empty transfer
     * that looks like success. Fail-loud, not a silent clamp — the ADR is
     * explicit that this is not in the simplification budget. */
    cap = sf_config()->offer_max_bytes;
    if ((*len == 0 && !allow_empty) || *len > cap) {
        error_report("sf-offer: SF_CP_OFFER len=%u out of (0, %u] (offer.max_bytes)",
                     *len, cap);
        exit(1);
    }
}

void sf_offer_boundary(void)
{
    uint64_t va;
    uint32_t len;
    int fd;
    Error *err = NULL;

    sf_offer_read_desc(&va, &len, false);

    fd = qemu_memfd_create("sf-offer", len, false, 0, 0, &err);
    if (fd < 0) {
        error_report("sf-offer: memfd_create(%u bytes): %s", len, error_get_pretty(err));
        exit(1);
    }
    if (sf_offer_write_guest(fd, va, len) < 0) {
        close(fd);
        exit(1);   /* the helper already reported which page/call failed */
    }
    sf_gate_park_offer(len, fd);   /* takes ownership of fd: sends it, then closes it */
}

void sf_offer_boundary_exec(void)
{
    uint64_t va;
    uint32_t len;
    int fd;
    Error *err = NULL;

    sf_offer_read_desc(&va, &len, true);

    fd = qemu_memfd_create("sf-offer", len ? len : 1, false, 0, 0, &err);
    if (fd < 0) {
        error_report("sf-offer: memfd_create(%u bytes): %s", len, error_get_pretty(err));
        exit(1);
    }
    /* len==0 is a command with no stdout — an everyday case (`echo hi > /tmp/x`).
     * The frame still goes out: it is what tells the host the detour completed. */
    if (len && sf_offer_write_guest(fd, va, len) < 0) {
        close(fd);
        exit(1);   /* the helper already reported which page/call failed */
    }
    sf_gate_park_offer_at_node(len, fd);
}

void sf_offer_selfexec(void)
{
    /* Per-node dump sequence numbers (「多次 dump 依次编号」— the reconciliation
     * key is (node, seq), so the counter is per node, not process-global). Host
     * process memory: naturally NO_RESTORE, survives every guest restore. */
    static GHashTable *seq_by_node;
    uint32_t node = sf_active ? sf_active->id : 0;
    uint64_t va;
    uint32_t len, seq;
    char *path;
    int fd;

    sf_offer_read_desc(&va, &len, false);

    if (!seq_by_node) {
        seq_by_node = g_hash_table_new(NULL, NULL);
    }
    seq = GPOINTER_TO_UINT(g_hash_table_lookup(seq_by_node, GUINT_TO_POINTER(node)));
    g_hash_table_insert(seq_by_node, GUINT_TO_POINTER(node), GUINT_TO_POINTER(seq + 1));

    /* O_EXCL: a colliding name means a stale run's products are being mixed into
     * this one — refuse loudly (跑挂现场不许删 / non-empty-out fail-stop discipline),
     * never overwrite experiment data. */
    path = g_strdup_printf("%s/offer-n%u-i%u.bin", sf_config()->offer_dir, node, seq);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) {
        error_report("sf-offer: open(%s): %s", path, strerror(errno));
        exit(1);
    }
    if (sf_offer_write_guest(fd, va, len) < 0) {
        close(fd);
        exit(1);
    }
    close(fd);
    fprintf(stderr, "sf-offer: self-executed %u bytes -> %s (node=%u seq=%u)\n",
            len, path, node, seq);
    g_free(path);
}
