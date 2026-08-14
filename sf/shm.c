/*
 * sf/shm — the single NO_RESTORE shared-memory region. See shm.h.
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/memfd.h"
#include "qemu/notify.h"
#include "qapi/error.h"
#include "system/system.h"       /* qemu_add_exit_notifier: the save-on-exit hook */
#include "sf/shm.h"
#include "sf/snap/node.h"        /* sf_gpa_to_host */
#include "sf/control/config.h"   /* sf_config: tsc_khz / scale_ppm / scale_str / shm.* */

uint64_t sf_shm_host;
uint64_t sf_shm_len;
static int g_shm_fd = -1;

void sf_shm_register(uint64_t host_start, uint64_t size)
{
    size_t psize = qemu_real_host_page_size();

    /* Page-aligned registration (plan -06 §1: 页粒度断言). Every caller computes
     * these from page-sized constants, so a miss is a programming error — and
     * returning would leave the process with no region, which only surfaces much
     * later as a NULL sf_shm_ctl() or a guest reading magic=0. */
    if (host_start & (psize - 1)) {
        error_report("sf_shm_register: host_start %lx not page-aligned", host_start);
        exit(1);
    }
    if (size & (psize - 1)) {
        error_report("sf_shm_register: size %lx not page-aligned", size);
        exit(1);
    }
    sf_shm_host = host_start;
    sf_shm_len = size;
}

bool sf_shm_get(uint64_t *host_start, uint64_t *size)
{
    if (!sf_shm_len) {
        return false;
    }
    *host_start = sf_shm_host;
    *size = sf_shm_len;
    return true;
}

uint8_t *sf_shm_ctl(void)
{
    if (!sf_shm_len) {
        return NULL;
    }
    return (uint8_t *)(uintptr_t)sf_shm_host + SF_SHM_HEADER_LEN;
}

uint32_t sf_shm_read_exec_cap(void)
{
    uint8_t *ctl = sf_shm_ctl();
    uint32_t cap = 0;

    if (ctl) {
        memcpy(&cap, ctl + SF_SHM_CTL_EXEC_CAP_OFF, sizeof(cap));
    }
    return cap;
}

void sf_shm_write_exec_cap(uint32_t cap)
{
    uint8_t *ctl = sf_shm_ctl();

    if (ctl) {
        memcpy(ctl + SF_SHM_CTL_EXEC_CAP_OFF, &cap, sizeof(cap));
    }
}

void sf_shm_clear(void)
{
    if (g_shm_fd >= 0) {
        close(g_shm_fd);
        g_shm_fd = -1;
    }
    sf_shm_host = 0;
    sf_shm_len = 0;
}

/* ---- memfd backing (plan 04 §2.4 / S5, 07-29-01 T1) ---- */

char *sf_shm_path(const char *dir)
{
    return g_build_filename(dir, "shm.buf", NULL);
}

int sf_shm_fd(void)
{
    return g_shm_fd;
}

int sf_shm_save(const char *dir)
{
    uint64_t host, size;
    GError *gerr = NULL;
    uint8_t *exp;
    size_t exp_len;
    char *path;
    ssize_t got;
    int fd, ret = -1;

    if (!sf_shm_get(&host, &size)) {
        error_report("sf-shm: save: no region registered");
        return -1;
    }
    fd = sf_shm_fd();
    if (fd < 0) {
        error_report("sf-shm: save: region has no memfd backing");
        return -1;
    }
    exp_len = size - SF_SHM_EXP_OFF;
    exp = g_malloc(exp_len);
    path = sf_shm_path(dir);
    got = pread(fd, exp, exp_len, SF_SHM_EXP_OFF);
    if (got != (ssize_t)exp_len) {
        error_report("sf-shm: save: read experiment segment (%zd/%zu): %s",
                     got, exp_len, strerror(errno));
        goto out;
    }
    /* g_file_set_contents is tmp+rename: a torn shm.buf would fail every worker
     * cold-starting off this store. */
    if (!g_file_set_contents(path, (const char *)exp, exp_len, &gerr)) {
        error_report("sf-shm: save: write %s: %s", path, gerr->message);
        g_error_free(gerr);
        goto out;
    }
    fprintf(stderr, "sf-shm: saved experiment segment (%zu bytes) -> %s\n",
            exp_len, path);
    ret = 0;
out:
    g_free(path);
    g_free(exp);
    return ret;
}

static void sf_shm_save_exit(Notifier *n, void *unused)
{
    const char *dir = sf_config()->private_dir;

    if (!dir[0]) {
        error_report("sf-shm: shm.save is set but there is no snap.private_dir — "
                     "the experiment segment was NOT saved");
        return;
    }
    sf_shm_save(dir);   /* reports its own failures; an exit hook must not abort */
}

static Notifier sf_shm_save_notifier = { .notify = sf_shm_save_exit };

void sf_shm_save_on_exit(void)
{
    if (sf_config()->shm_save) {
        qemu_add_exit_notifier(&sf_shm_save_notifier);
    }
}

static int sf_shm_write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;
    while (len) {
        ssize_t w = write(fd, p, len);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        p += w;
        len -= (size_t)w;
    }
    return 0;
}

int sf_shm_remap(const void *seed, bool map_fixed, Error **errp)
{
    int fd;

    if (!sf_shm_len) {
        error_setg(errp, "sf_shm_remap: no region registered");
        return -1;
    }
    fd = qemu_memfd_create(SF_SHM_MEMFD_NAME, sf_shm_len, false, 0, 0, errp);
    if (fd < 0) {
        return -1;
    }
    if (sf_shm_write_all(fd, seed, sf_shm_len) < 0) {
        error_setg_errno(errp, errno, "sf_shm_remap: seed");
        close(fd);
        return -1;
    }
    if (map_fixed) {
        /* MAP_FIXED returns the requested address or fails — no need to re-check. */
        if (mmap((void *)(uintptr_t)sf_shm_host, sf_shm_len,
                 PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED) {
            error_setg_errno(errp, errno, "sf_shm_remap: mmap");
            close(fd);
            return -1;
        }
        if (mlock((void *)(uintptr_t)sf_shm_host, sf_shm_len) < 0) {
            /* Hygiene only (page migration / reclaim still zap through the
             * notifier; SFA5's zap record channel carries correctness). Deliberately
             * NOT the exit(3) that whole-machine vm.mlock takes — see adr. */
            warn_report("sf_shm_remap: mlock failed: %s (zap hygiene only)",
                        strerror(errno));
        }
    }
    if (g_shm_fd >= 0) {
        close(g_shm_fd);   /* replacing an earlier memfd of the same name */
    }
    g_shm_fd = fd;
    return 0;
}

/* ---- region setup + HEADER ---- */

/* Whole-region size for @exp_pages experiment pages: the three packed segments,
 * rounded up to a page (sf_shm_register requires page granularity). exit()s
 * rather than clamping if it would not fit the constant memmap= window — a
 * silently smaller region is an experiment writing past the reserved area. */
static uint32_t sf_shm_total_for(uint32_t exp_pages)
{
    size_t psize = qemu_real_host_page_size();
    uint64_t total = ROUND_UP(SF_SHM_EXP_OFF + (uint64_t)exp_pages * psize, psize);

    if (exp_pages == 0 || total > SF_SHM_MAX_SIZE) {
        error_report("sf-shm: shm.exp_pages=%u ⇒ %" PRIu64 " bytes, outside "
                     "(0, %u] (the memmap= window)", exp_pages, total,
                     SF_SHM_MAX_SIZE);
        exit(1);
    }
    return (uint32_t)total;
}

void sf_shm_fill_header(void *hdr_out, uint32_t total)
{
    const SfConfig *c = sf_config();
    uint8_t *p = hdr_out;
    uint32_t magic = SF_SHM_MAGIC;
    uint64_t khz = c->tsc_khz;
    uint32_t ppm = c->scale_ppm;
    uint32_t ctl_off = SF_SHM_HEADER_LEN, ctl_len = SF_SHM_CTL_LEN;
    uint32_t exp_off = SF_SHM_EXP_OFF, exp_len = total - SF_SHM_EXP_OFF;
    char str[SF_SHM_SCALE_STR_LEN];

    memset(p, 0, SF_SHM_HEADER_LEN);
    memset(str, 0, sizeof(str));
    g_strlcpy(str, c->scale_str, sizeof(str)); /* NUL-terminated; rest stays 0 */

    memcpy(p + SF_SHM_MAGIC_OFF, &magic, sizeof(magic));
    memcpy(p + SF_SHM_TSC_KHZ_OFF, &khz, sizeof(khz));
    memcpy(p + SF_SHM_SCALE_PPM_OFF, &ppm, sizeof(ppm));
    memcpy(p + SF_SHM_SCALE_STR_OFF, str, sizeof(str));
    memcpy(p + SF_SHM_TOTAL_OFF, &total, sizeof(total));
    memcpy(p + SF_SHM_CTL_OFF_OFF, &ctl_off, sizeof(ctl_off));
    memcpy(p + SF_SHM_CTL_LEN_OFF, &ctl_len, sizeof(ctl_len));
    memcpy(p + SF_SHM_EXP_OFF_OFF, &exp_off, sizeof(exp_off));
    memcpy(p + SF_SHM_EXP_LEN_OFF, &exp_len, sizeof(exp_len));
}

/* Stamp HEADER into both views of the region. Writing @host is enough in the
 * normal case (it IS the memfd, MAP_FIXED), but under the shm.no_remap tooth
 * it is not — and that tooth isolates the remap, not the HEADER's reachability:
 * a control process must still be able to read the layout out of the memfd
 * (it does, to find the experiment segment) and then observe that its write does
 * not reach the guest. Same bytes twice in the normal case, harmless. */
static void sf_shm_write_header(void *host, uint32_t total)
{
    uint8_t hdr[SF_SHM_HEADER_LEN];

    sf_shm_fill_header(hdr, total);
    memcpy(host, hdr, sizeof(hdr));
    if (g_shm_fd >= 0 && pwrite(g_shm_fd, hdr, sizeof(hdr), 0) != (ssize_t)sizeof(hdr)) {
        error_report("sf-shm: stamping HEADER into the memfd failed: %s",
                     strerror(errno));
        exit(1);
    }
}

void sf_shm_stamp_header(void)
{
    void *host = sf_gpa_to_host(SF_SHM_GPA);
    uint32_t exp_pages = sf_config()->shm_exp_pages;

    if (!host) {
        error_report("sf-shm: GPA 0x%x not in RAM at stamp", SF_SHM_GPA);
        exit(1);
    }
    /* The size is baked into the base (manifest + the guest's mapping of it), so
     * the worker takes it from there. A knob that disagrees would silently do
     * nothing — the exact "same site, different run" divergence the knob is
     * least likely to be suspected of. */
    if (exp_pages && sf_shm_total_for(exp_pages) != sf_shm_len) {
        error_report("sf-shm: shm.exp_pages=%u contradicts the base's region "
                     "(%" PRIu64 " bytes); the size is fixed when the base is built",
                     exp_pages, sf_shm_len);
        exit(1);
    }
    sf_shm_write_header(host, (uint32_t)sf_shm_len);
}

void sf_shm_setup(void)
{
    uint32_t exp_pages = sf_config()->shm_exp_pages;
    uint32_t total = sf_shm_total_for(exp_pages ? exp_pages
                                                : SF_SHM_EXP_PAGES_DEFAULT);
    void *host = sf_gpa_to_host(SF_SHM_GPA);
    Error *err = NULL;
    /* shm.no_remap = S5 tooth: create+seed the memfd but skip MAP_FIXED, so a
     * host write cannot reach the guest page (proves the remap is load-bearing). */
    bool map_fixed = !sf_config()->shm_no_remap;

    /* Both ends: sf_gpa_to_host only resolves the address handed to it, and a
     * region straddling the end of RAM would map fine here and fault in the guest. */
    if (!host || !sf_gpa_to_host(SF_SHM_GPA + total - 1)) {
        /* A guest small enough to miss the window is a misconfiguration (the
         * memmap= reservation and this GPA are constants); continuing would
         * boot a region-less QEMU whose first symptom is an experiment probe
         * reading magic=0 from inside the guest. */
        error_report("sf-shm: [0x%x, 0x%x) not in RAM", SF_SHM_GPA,
                     SF_SHM_GPA + total);
        exit(1);
    }
    sf_shm_register((uint64_t)(uintptr_t)host, total);

    /* Back the region with a memfd, seeded from the bytes already there. Needs no
     * workdir, so it is unconditional: an out-of-process controller reaches the
     * experiment segment through /proc/<pid>/fd, and persist carries the content
     * into the store for cold start. Every experiment depends on that channel —
     * fail loud. */
    if (sf_shm_remap(host, map_fixed, &err) < 0) {
        error_report("sf-shm: remap failed: %s", error_get_pretty(err));
        exit(1);
    }
    sf_shm_write_header(host, total);
    fprintf(stderr, "sf-shm: region gpa=0x%x size=%u exp=[%u,+%u) host=%p scale=%s\n",
            SF_SHM_GPA, total, SF_SHM_EXP_OFF, total - SF_SHM_EXP_OFF, host,
            sf_config()->scale_str);
}
