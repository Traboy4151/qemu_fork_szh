/*
 * sf/perf/stacks — guest stack sampler sink. See stacks.h. Clean-room.
 */
#include "qemu/osdep.h"
#include <linux/kvm.h>
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include "system/kvm.h"
#include "system/system.h"   /* qemu_add_exit_notifier: final drain */
#include "sf/perf/stacks.h"

#define SF_STACK_BATCH 4096    /* samples drained per ioctl (~2.4 MB at 600 B/record) */

static int        g_fd = -1;
/* dump-window empty markers seen on the way out to the file (nframes == 0 — the
 * sampler ticked but deliberately did not walk, see sf_stacks_dump_window). Counted
 * here rather than in KVM so the harvest ABI stays put; reported at flush because
 * "the window was open and nothing got suppressed" and "the window never closed" are
 * both silent failures otherwise. */
static uint64_t   g_markers;
static QEMUTimer *g_timer;
static int64_t    g_period_ms;
static void      *g_batch;
static uint64_t   g_written;

static void sf_stacks_drain(void)
{
    for (;;) {
        struct kvm_sf_stack_harvest h = {
            .buf = (uint64_t)(uintptr_t)g_batch,
            .cap = SF_STACK_BATCH,
        };
        ssize_t want;
        int r = kvm_vm_ioctl(kvm_state, KVM_SF_STACK_HARVEST, &h);

        if (r < 0) {
            error_report("sf-stacks: harvest failed: %s", strerror(-r));
            return;
        }
        if (!h.count) {
            return;
        }
        for (uint32_t i = 0; i < h.count; i++) {
            const struct kvm_sf_stack_sample *rec =
                (const struct kvm_sf_stack_sample *)g_batch + i;
            g_markers += rec->nframes == 0;
        }
        want = (ssize_t)((size_t)h.count * sizeof(struct kvm_sf_stack_sample));
        if (write(g_fd, g_batch, want) != want) {
            /* Losing samples silently would make a thin stack look like a real
             * measurement. Stop the sampler for real — the kernel side too:
             * leaving it armed would keep kicking the vCPU at SF_STACK_HZ
             * (pure perturbation) with nobody collecting. The truncated file
             * has no trailer, which is the designed "cannot audit" outcome. */
            struct kvm_sf_stack_arm off = { .hz = 0 };

            error_report("sf-stacks: short write, disarming: %s", strerror(errno));
            kvm_vm_ioctl(kvm_state, KVM_SF_STACK_ARM, &off);
            close(g_fd);
            g_fd = -1;
            return;
        }
        g_written += h.count;
        if (h.count < SF_STACK_BATCH) {
            return;
        }
    }
}

static void sf_stacks_tick(void *unused)
{
    if (g_fd < 0) {
        return;
    }
    sf_stacks_drain();
    timer_mod(g_timer, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + g_period_ms);
}

void sf_stacks_dump_window(bool open)
{
    __u32 on = open ? 1 : 0;
    int r;

    if (g_fd < 0) {
        return;   /* sampler never armed: nothing to suppress */
    }
    r = kvm_vm_ioctl(kvm_state, KVM_SF_STACK_DUMP_WINDOW, &on);
    if (r < 0) {
        error_report("sf-stacks: KVM_SF_STACK_DUMP_WINDOW failed: %s — rebuild and "
                     "hot-swap the kvm modules (vendor/linux/sf-kvm-npt-dbit/"
                     "build-and-load.sh); a dump detour would otherwise walk the "
                     "stack and attribute its frames to the measured run",
                     strerror(-r));
        exit(1);
    }
}

bool sf_stacks_flush(void)
{
    struct kvm_sf_stack_arm off = { .hz = 0 };
    struct kvm_sf_stack_harvest h = { .buf = (uint64_t)(uintptr_t)g_batch, .cap = 0 };
    int cpl;

    if (g_fd < 0) {
        return false;
    }
    kvm_vm_ioctl(kvm_state, KVM_SF_STACK_ARM, &off);
    sf_stacks_drain();
    /* cap=0 harvests nothing but returns the counters — a drop is a hole in the
     * profile, so say so rather than let a thinner-than-expected result pass. */
    if (kvm_vm_ioctl(kvm_state, KVM_SF_STACK_HARVEST, &h) == 0) {
        SfStackFileTrailer tr;

        if (h.dropped) {
            error_report("sf-stacks: WARNING %" PRIu64 " samples dropped (ring too small "
                         "or SF_STACK_FLUSH_MS too long)", (uint64_t)h.dropped);
        }
        /* plan 2026-07-28-02: frame-table verdict. seam_bad is not a quality
         * metric to eyeball later — nonzero means the table and the running
         * guest kernel are different builds, so every frame it put back is
         * suspect. Shout, do not whisper.
         *
         * plan 2026-07-29-02 T1: reported per CPL, because the counters are now
         * kept per CPL — one line names ONE table. Today only [0] can be
         * nonzero (the kernel table is the only one installed), and a nonzero
         * [1] before T8 lands would itself be the news. */
        for (cpl = 0; cpl < 2; cpl++) {
            if (!h.ftab_hits[cpl] && !h.ftab_ret_hits[cpl] &&
                !h.ftab_seam_bad[cpl] && !h.ftab_regs_hits[cpl]) {
                continue;
            }
            fprintf(stderr, "sf-stacks: frame table put back %" PRIu64 " %s frames "
                    "(%" PRIu64 " via ret, %" PRIu64 " register frames of which "
                    "%" PRIu64 " iret-only), seam_bad=%" PRIu64 "\n",
                    (uint64_t)h.ftab_hits[cpl], cpl ? "user" : "kernel",
                    (uint64_t)h.ftab_ret_hits[cpl],
                    (uint64_t)h.ftab_regs_hits[cpl],
                    (uint64_t)h.ftab_regs_partial[cpl],
                    (uint64_t)h.ftab_seam_bad[cpl]);
        }
        /* plan 2026-07-28-02 ①: how often the user context was recovered from the
         * top of the thread stack, and why it was not. Reported unconditionally
         * once anything was sampled — "no user context" that quietly grew from 2%
         * to 40% is exactly what a silent counter would hide. */
        if (h.top_regs_ok || h.top_regs_no_read || h.top_regs_not_user) {
            fprintf(stderr, "sf-stacks: top-of-stack pt_regs: %" PRIu64 " recovered, "
                    "%" PRIu64 " unreadable (IRQ/IST stack), %" PRIu64 " not a user "
                    "frame (kernel thread)\n",
                    (uint64_t)h.top_regs_ok, (uint64_t)h.top_regs_no_read,
                    (uint64_t)h.top_regs_not_user);
        }
        if (h.ftab_seam_bad[0] || h.ftab_seam_bad[1]) {
            error_report("sf-stacks: WARNING seam self-check failed %" PRIu64 " times on "
                         "kernel frames, %" PRIu64 " on user frames — that table does not "
                         "match the binary it describes. Regenerate it from THIS guest's "
                         "vmlinux (kernel) / THIS binary (user); the recovered frames in "
                         "this profile are not trustworthy.",
                         (uint64_t)h.ftab_seam_bad[0], (uint64_t)h.ftab_seam_bad[1]);
        }
        /* plan 2026-07-26-02: closes the file for an offline self-consistency
         * check (no live QEMU/ioctl needed to read these). Written here rather
         * than only at exit: plan 2026-07-29-02 T1 made this function the HMP
         * `sf_stacks_flush` command precisely so a SIGKILL'd QEMU still gets one. */
        memcpy(tr.magic, SF_STACK_FILE_TRAILER_MAGIC, sizeof(tr.magic));
        tr.end_tsc_wall = h.now_tsc_wall;
        tr.end_cyc_guest = h.now_cyc_guest;
        tr.taken = h.taken;
        tr.dropped = h.dropped;
        if (write(g_fd, &tr, sizeof(tr)) != sizeof(tr)) {
            error_report("sf-stacks: trailer write failed: %s", strerror(errno));
        }
    }
    fprintf(stderr, "sf-stacks: wrote %" PRIu64 " samples (%" PRIu64 " dump-window "
            "markers)\n", g_written, g_markers);
    close(g_fd);
    g_fd = -1;
    return true;
}

static void sf_stacks_exit(Notifier *n, void *unused)
{
    sf_stacks_flush();
}

static Notifier sf_stacks_exit_notifier = { .notify = sf_stacks_exit };

void sf_stacks_init(void)
{
    const char *hz_s = getenv("SF_STACK_HZ");
    const char *out = getenv("SF_STACK_OUT");
    const char *ftab_path;
    struct kvm_sf_stack_arm arm = { 0 };
    struct kvm_sf_stack_harvest h0;
    SfStackFileHdr hdr = { 0 };   /* pad must go out as 0 */
    g_autofree char *path = NULL;
    uint32_t hz;
    char *end;
    int r;

    if (!hz_s || !hz_s[0]) {
        return;
    }
    /* A typo'd value ("4khz") must not silently mean "off": the recipe's provenance
     * records the raw env, so a silent no-arm here would leave a fingerprint that
     * claims the sampler ran when it didn't. Unset/empty/"0" = off; garbage = die. */
    hz = (uint32_t)strtoul(hz_s, &end, 10);
    if (*end) {
        error_report("sf-stacks: SF_STACK_HZ=\"%s\" is not a number", hz_s);
        exit(1);
    }
    if (!hz) {
        return;
    }
    if (!out || !out[0]) {
        error_report("sf-stacks: SF_STACK_HZ set but SF_STACK_OUT missing");
        exit(1);
    }

    arm.hz = hz;
    arm.max_frames = (uint32_t)strtoul(getenv("SF_STACK_FRAMES") ?: "0", NULL, 10);
    arm.ring_cap = (uint32_t)strtoul(getenv("SF_STACK_RING") ?: "0", NULL, 10);
    g_period_ms = (int64_t)strtoll(getenv("SF_STACK_FLUSH_MS") ?: "100", NULL, 10);
    if (g_period_ms <= 0) {
        g_period_ms = 100;
    }

    path = g_strdup_printf("%s.%d.sfstk", out, getpid());
    g_fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (g_fd < 0) {
        error_report("sf-stacks: open %s: %s", path, strerror(errno));
        exit(1);
    }

    /* plan 2026-07-28-02: upload the frame table before arming (KVM refuses it
     * while armed — the sampler reads it lockless). Without a table the walk
     * still runs, just without putting back the frames a frame-pointer chain
     * skips, so an unset SF_FRAME_TABLE is a legal configuration. A path that IS
     * set but unusable is a hard error: silently profiling with no table is
     * exactly the "looks armed, isn't" failure mode this rig keeps hitting. */
    ftab_path = getenv("SF_FRAME_TABLE");
    if (ftab_path && *ftab_path) {
        struct kvm_sf_frame_table ft = { 0 };
        GError *err = NULL;
        gsize blob_len = 0;
        char *blob = NULL;

        if (!g_file_get_contents(ftab_path, &blob, &blob_len, &err)) {
            error_report("sf-stacks: SF_FRAME_TABLE=%s: %s", ftab_path, err->message);
            exit(1);
        }
        ft.blob = (uint64_t)(uintptr_t)blob;
        ft.len = (uint32_t)blob_len;
        r = kvm_vm_ioctl(kvm_state, KVM_SF_FRAME_TABLE, &ft);
        if (r < 0) {
            error_report("sf-stacks: KVM_SF_FRAME_TABLE(%s, %zu bytes) failed: %s "
                         "(regenerate it from THIS guest's vmlinux with "
                         "tools/sf/analysis/gen_frame_table.py)",
                         ftab_path, (size_t)blob_len, strerror(-r));
            exit(1);
        }
        g_free(blob);
        fprintf(stderr, "sf-stacks: frame table %s (%zu bytes)\n",
                ftab_path, (size_t)blob_len);
    }

    /* plan 2026-07-26-02: arm BEFORE the header write (was after) — the header
     * now carries the arm baseline/tsc_khz, which only exist once armed. */
    g_batch = g_malloc(SF_STACK_BATCH * sizeof(struct kvm_sf_stack_sample));
    r = kvm_vm_ioctl(kvm_state, KVM_SF_STACK_ARM, &arm);
    if (r < 0) {
        error_report("sf-stacks: KVM_SF_STACK_ARM failed: %s (sf-kvm patch with the "
                     "stack sampler loaded?)", strerror(-r));
        exit(1);
    }

    /* cap=0 harvests no records but still returns the counters — same trick
     * sf_stacks_exit() uses. This is the only place these two values are
     * read; they never change again until the next arm. */
    h0 = (struct kvm_sf_stack_harvest){ .buf = (uint64_t)(uintptr_t)g_batch, .cap = 0 };
    r = kvm_vm_ioctl(kvm_state, KVM_SF_STACK_HARVEST, &h0);
    if (r < 0) {
        error_report("sf-stacks: post-arm harvest failed: %s", strerror(-r));
        exit(1);
    }

    memcpy(hdr.magic, SF_STACK_FILE_MAGIC, sizeof(hdr.magic));
    hdr.rec_bytes = sizeof(struct kvm_sf_stack_sample);
    hdr.max_frames = arm.max_frames ?: KVM_SF_STACK_MAX_FRAMES;
    hdr.arm_tsc_wall = h0.arm_tsc_wall;
    hdr.tsc_khz = h0.tsc_khz;
    if (write(g_fd, &hdr, sizeof(hdr)) != sizeof(hdr)) {
        error_report("sf-stacks: header write failed: %s", strerror(errno));
        exit(1);
    }

    /* Probe the dump-window ioctl once, here, rather than discovering at the first
     * dump that this kvm module does not have it: a missing suppression is silent
     * (the detour's frames land in the profile as if they were measured work), and
     * the run it would spoil is minutes in by then. */
    sf_stacks_dump_window(false);

    qemu_add_exit_notifier(&sf_stacks_exit_notifier);
    g_timer = timer_new_ms(QEMU_CLOCK_REALTIME, sf_stacks_tick, NULL);
    timer_mod(g_timer, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + g_period_ms);
    fprintf(stderr, "sf-stacks: armed hz=%u frames=%u ring=%u flush=%" PRId64 "ms "
                     "rec_bytes=%u tsc_khz=%u -> %s\n",
            hz, hdr.max_frames, arm.ring_cap ?: 16384, g_period_ms,
            hdr.rec_bytes, hdr.tsc_khz, path);
}
