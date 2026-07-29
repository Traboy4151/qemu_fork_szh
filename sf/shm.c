/*
 * sf/shm — the single NO_RESTORE shared-memory region. See shm.h.
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/memfd.h"
#include "qapi/error.h"
#include "sf/shm.h"
#include "sf/snap/node.h"        /* sf_gpa_to_host */
#include "sf/control/config.h"   /* sf_config: tsc_khz / scale_ppm / scale_str */

uint64_t sf_shm_host;
uint64_t sf_shm_len;
static int g_shm_fd = -1;

void sf_shm_register(uint64_t host_start, uint64_t size)
{
    size_t psize = qemu_real_host_page_size();

    /* Page-aligned registration (plan -06 §1: 页粒度断言). */
    if (host_start & (psize - 1)) {
        error_report("sf_shm_register: host_start %lx not page-aligned", host_start);
        return;
    }
    if (size & (psize - 1)) {
        error_report("sf_shm_register: size %lx not page-aligned", size);
        return;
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
             * NOT the exit(3) that whole-machine SF_MLOCK=1 takes — see adr. */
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

static void sf_shm_write_header(void *host)
{
    const SfConfig *c = sf_config();
    uint8_t *p = host;
    uint32_t magic = SF_SHM_MAGIC;
    uint64_t khz = c->tsc_khz;
    uint32_t ppm = c->scale_ppm;
    char str[SF_SHM_SCALE_STR_LEN];

    memset(str, 0, sizeof(str));
    g_strlcpy(str, c->scale_str, sizeof(str)); /* NUL-terminated; rest stays 0 */

    memcpy(p + SF_SHM_MAGIC_OFF, &magic, sizeof(magic));
    memcpy(p + SF_SHM_TSC_KHZ_OFF, &khz, sizeof(khz));
    memcpy(p + SF_SHM_SCALE_PPM_OFF, &ppm, sizeof(ppm));
    memcpy(p + SF_SHM_SCALE_STR_OFF, str, sizeof(str));
}

void sf_shm_stamp_header(void)
{
    void *host = sf_gpa_to_host(SF_SHM_GPA);
    if (!host) {
        error_report("sf-shm: GPA 0x%x not in RAM at stamp", SF_SHM_GPA);
        return;
    }
    sf_shm_write_header(host);
}

void sf_shm_setup(void)
{
    void *host = sf_gpa_to_host(SF_SHM_GPA);
    Error *err = NULL;
    /* SF_SHM_NO_REMAP = S5 tooth: create+seed the memfd but skip MAP_FIXED, so a
     * host write cannot reach the guest page (proves the remap is load-bearing). */
    bool map_fixed = !getenv("SF_SHM_NO_REMAP");

    if (!host) {
        error_report("sf-shm: GPA 0x%x not in RAM", SF_SHM_GPA);
        return;
    }
    sf_shm_register((uint64_t)(uintptr_t)host, SF_SHM_SIZE);

    /* Back the region with a memfd, seeded from the bytes already there. Needs no
     * workdir, so it is unconditional: an out-of-process controller reaches the
     * scenario-owned TAIL through /proc/<pid>/fd, and persist carries the content
     * into the store for cold start. Every scenario depends on that channel —
     * fail loud. */
    if (sf_shm_remap(host, map_fixed, &err) < 0) {
        error_report("sf-shm: remap failed: %s", error_get_pretty(err));
        exit(1);
    }
    sf_shm_write_header(host);
    fprintf(stderr, "sf-shm: region gpa=0x%x size=%u host=%p scale=%s\n",
            SF_SHM_GPA, SF_SHM_SIZE, host, sf_config()->scale_str);
}
