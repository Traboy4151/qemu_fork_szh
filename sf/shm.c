/*
 * sf/shm — the sf-shm window, cut by rollback semantics into a persistent and a
 * temporary segment. See shm.h.
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qemu/memfd.h"
#include "qemu/notify.h"
#include "qapi/error.h"
#include "system/system.h"       /* qemu_add_exit_notifier: the save-on-exit hook */
#include "sf/shm.h"
#include "sf/snap/node.h"        /* sf_gpa_to_host / sf_node_peek_next_id */
#include "sf/control/config.h"   /* sf_config: tsc_khz / scale_ppm / scale_str / shm.* */

uint64_t sf_shm_host;            /* exclusion range = the temporary segment */
uint64_t sf_shm_len;
static int g_pers_fd = -1;
static int g_temp_fd = -1;

void sf_shm_register(uint64_t host_start, uint64_t size)
{
    size_t psize = qemu_real_host_page_size();

    /* Page-aligned registration (plan -06 §1: 页粒度断言). Every caller computes
     * these from page-sized constants, so a miss is a programming error — and
     * returning would leave the process with no exclusion range, which only
     * surfaces much later as a guest reading magic=0. */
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

/* Both segments are found from the window's fixed GPA, not from the registered
 * exclusion range: selftest registers arbitrary pages to exercise exclusion, and
 * the engine's own fields must keep pointing at the real window regardless. */
static uint8_t *sf_shm_window(void)
{
    return sf_gpa_to_host(SF_SHM_GPA);
}

uint8_t *sf_shm_pers(void)
{
    uint8_t *w = sf_shm_window();

    return w ? w + SF_SHM_PERS_OFF : NULL;
}

uint8_t *sf_shm_temp(void)
{
    uint8_t *w = sf_shm_window();

    return w ? w + SF_SHM_TEMP_OFF : NULL;
}

void sf_shm_clear(void)
{
    if (g_pers_fd >= 0) {
        close(g_pers_fd);
        g_pers_fd = -1;
    }
    if (g_temp_fd >= 0) {
        close(g_temp_fd);
        g_temp_fd = -1;
    }
    sf_shm_host = 0;
    sf_shm_len = 0;
}

/* ---- memfd backing (plan 04 §2.4 / S5, 07-29-01 T1) ---- */

char *sf_shm_path(const char *dir)
{
    return g_build_filename(dir, "shm.buf", NULL);
}

int sf_shm_pers_fd(void)
{
    return g_pers_fd;
}

int sf_shm_temp_fd(void)
{
    return g_temp_fd;
}

int sf_shm_save(const char *dir)
{
    GError *gerr = NULL;
    uint8_t *exp;
    char *path;
    ssize_t got;
    int ret = -1;

    if (g_temp_fd < 0) {
        error_report("sf-shm: save: no temporary segment memfd");
        return -1;
    }
    exp = g_malloc(SF_SHM_TEMP_EXP_LEN);
    path = sf_shm_path(dir);
    got = pread(g_temp_fd, exp, SF_SHM_TEMP_EXP_LEN, SF_SHM_TEMP_EXP_OFF);
    if (got != (ssize_t)SF_SHM_TEMP_EXP_LEN) {
        error_report("sf-shm: save: read temporary experiment zone (%zd/%u): %s",
                     got, (unsigned)SF_SHM_TEMP_EXP_LEN, strerror(errno));
        goto out;
    }
    /* g_file_set_contents is tmp+rename: a torn shm.buf would fail every worker
     * cold-starting off this store. */
    if (!g_file_set_contents(path, (const char *)exp, SF_SHM_TEMP_EXP_LEN, &gerr)) {
        error_report("sf-shm: save: write %s: %s", path, gerr->message);
        g_error_free(gerr);
        goto out;
    }
    fprintf(stderr, "sf-shm: saved temporary experiment zone (%u bytes) -> %s\n",
            (unsigned)SF_SHM_TEMP_EXP_LEN, path);
    ret = 0;
out:
    g_free(path);
    g_free(exp);
    return ret;
}

static void sf_shm_save_exit(Notifier *n, void *unused)
{
    const char *dir = sf_config()->snap_dir;

    if (!dir[0]) {
        error_report("sf-shm: shm.save is set but there is no snap.dir — "
                     "the temporary experiment zone was NOT saved");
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

/* One segment's half of sf_shm_map_segments: create the memfd, seed it, and (in
 * a normal run) MAP_FIXED it over the segment's guest pages. */
static int sf_shm_map_one(const char *name, uint64_t host, uint64_t len,
                          const void *seed, bool map_fixed, int *fd_out,
                          Error **errp)
{
    int fd = qemu_memfd_create(name, len, false, 0, 0, errp);

    if (fd < 0) {
        return -1;
    }
    if (sf_shm_write_all(fd, seed, len) < 0) {
        error_setg_errno(errp, errno, "sf_shm_map_segments: seed %s", name);
        close(fd);
        return -1;
    }
    if (map_fixed) {
        /* MAP_FIXED returns the requested address or fails — no need to re-check. */
        if (mmap((void *)(uintptr_t)host, len, PROT_READ | PROT_WRITE,
                 MAP_SHARED | MAP_FIXED, fd, 0) == MAP_FAILED) {
            error_setg_errno(errp, errno, "sf_shm_map_segments: mmap %s", name);
            close(fd);
            return -1;
        }
        if (mlock((void *)(uintptr_t)host, len) < 0) {
            /* Hygiene only (page migration / reclaim still zap through the
             * notifier; SFA5's zap record channel carries correctness). Deliberately
             * NOT the exit(3) that whole-machine vm.mlock takes — see adr. */
            warn_report("sf_shm_map_segments: mlock %s failed: %s (zap hygiene only)",
                        name, strerror(errno));
        }
    }
    if (*fd_out >= 0) {
        close(*fd_out);   /* replacing an earlier memfd of the same name */
    }
    *fd_out = fd;
    return 0;
}

int sf_shm_map_segments(const void *pers_seed, const void *temp_seed,
                        bool map_fixed, Error **errp)
{
    uint8_t *w = sf_shm_window();

    if (!w) {
        error_setg(errp, "sf_shm_map_segments: GPA 0x%x not in RAM", SF_SHM_GPA);
        return -1;
    }
    if (sf_shm_map_one(SF_SHM_MEMFD_PERS_NAME,
                       (uint64_t)(uintptr_t)(w + SF_SHM_PERS_OFF), SF_SHM_PERS_LEN,
                       pers_seed, map_fixed, &g_pers_fd, errp) < 0) {
        return -1;
    }
    return sf_shm_map_one(SF_SHM_MEMFD_TEMP_NAME,
                          (uint64_t)(uintptr_t)(w + SF_SHM_TEMP_OFF), SF_SHM_TEMP_LEN,
                          temp_seed, map_fixed, &g_temp_fd, errp);
}

/* ---- window setup + the two engine-owned openings ---- */

void sf_shm_fill_desc(void *desc_out)
{
    uint8_t *p = desc_out;
    uint32_t magic = SF_SHM_MAGIC, ver = SF_SHM_VER;
    uint32_t pers_exp_off = SF_SHM_PERS_EXP_OFF, pers_exp_len = SF_SHM_PERS_EXP_LEN;
    uint32_t temp_exp_off = SF_SHM_TEMP_EXP_OFF, temp_exp_len = SF_SHM_TEMP_EXP_LEN;

    memcpy(p + SF_SHM_MAGIC_OFF, &magic, sizeof(magic));
    memcpy(p + SF_SHM_VER_OFF, &ver, sizeof(ver));
    memcpy(p + SF_SHM_PERS_EXP_OFF_OFF, &pers_exp_off, sizeof(pers_exp_off));
    memcpy(p + SF_SHM_PERS_EXP_LEN_OFF, &pers_exp_len, sizeof(pers_exp_len));
    memcpy(p + SF_SHM_TEMP_EXP_OFF_OFF, &temp_exp_off, sizeof(temp_exp_off));
    memcpy(p + SF_SHM_TEMP_EXP_LEN_OFF, &temp_exp_len, sizeof(temp_exp_len));
}

void sf_shm_fill_params(void *params_out)
{
    const SfConfig *c = sf_config();
    uint8_t *p = params_out;
    uint64_t khz = c->tsc_khz;
    uint32_t ppm = c->scale_ppm;
    uint32_t next_id = sf_node_peek_next_id();
    char str[SF_SHM_SCALE_STR_LEN];

    memset(str, 0, sizeof(str));
    g_strlcpy(str, c->scale_str, sizeof(str)); /* NUL-terminated; rest stays 0 */

    memcpy(p + SF_SHM_TSC_KHZ_OFF, &khz, sizeof(khz));
    memcpy(p + SF_SHM_SCALE_PPM_OFF, &ppm, sizeof(ppm));
    memcpy(p + SF_SHM_SCALE_STR_OFF, str, sizeof(str));
    memcpy(p + SF_SHM_NEXT_ID_OFF, &next_id, sizeof(next_id));
}

/* Publish the id the next snapshot will carry, so the guest knows it BEFORE it takes
 * that snapshot (the return value only exists at the return site, and a driver has to
 * write the id into its own tables on the way in). Called on every path that hands the
 * vcpu back to the guest — boundary self-execution (sf/checkpoint.c) and the gate's
 * resume (sf/control/gate.c) — plus the seed written by sf_shm_fill_params, which is
 * what the first snapshot of a fresh boot and the boot cold-start read.
 *
 * Writes the GUEST's view of the segment (sf_shm_temp), the same bytes the memfd
 * carries in every normal run; no window yet = nothing to publish. */
void sf_shm_publish_next_id(void)
{
    uint8_t *temp = sf_shm_temp();
    uint32_t next_id = sf_node_peek_next_id();

    if (temp) {
        memcpy(temp + SF_SHM_NEXT_ID_OFF, &next_id, sizeof(next_id));
    }
}

/* Stamp an engine opening into both views of its segment. Writing the guest page
 * is enough in the normal case (it IS the memfd, MAP_FIXED), but under the
 * shm.fault_inject_no_remap tooth it is not — and that tooth isolates the remap,
 * not the descriptor's reachability: a control process must still be able to read
 * the layout out of the memfd (it does, to find the experiment zones) and then
 * observe that its write does not reach the guest. Same bytes twice in the normal
 * case, harmless. */
static void sf_shm_stamp_one(const char *what, uint8_t *host, int fd,
                             const void *bytes, size_t len, size_t off)
{
    memcpy(host + off, bytes, len);
    if (fd >= 0 && pwrite(fd, bytes, len, off) != (ssize_t)len) {
        error_report("sf-shm: stamping %s into the memfd failed: %s",
                     what, strerror(errno));
        exit(1);
    }
}

void sf_shm_stamp(void)
{
    uint8_t desc[SF_SHM_DESC_LEN];
    uint8_t params[SF_SHM_NEXT_ID_OFF + sizeof(uint32_t)];
    uint8_t *pers = sf_shm_pers(), *temp = sf_shm_temp();

    if (!pers || !temp) {
        error_report("sf-shm: GPA 0x%x not in RAM at stamp", SF_SHM_GPA);
        exit(1);
    }
    sf_shm_fill_desc(desc);
    sf_shm_fill_params(params);
    uint32_t mark_on = sf_config()->mark;

    sf_shm_stamp_one("the layout descriptor", pers, g_pers_fd, desc, sizeof(desc), 0);
    sf_shm_stamp_one("the run parameters", temp, g_temp_fd, params, sizeof(params), 0);
    sf_shm_stamp_one("the mark switch", temp, g_temp_fd, &mark_on, sizeof(mark_on),
                     SF_SHM_MARK_ON_OFF);
}

void sf_shm_setup(void)
{
    uint8_t *w = sf_shm_window();
    Error *err = NULL;
    /* shm.fault_inject_no_remap = S5 tooth: create+seed BOTH memfds but skip
     * MAP_FIXED on both, so a host write cannot reach either guest page (proves
     * the remap is load-bearing). */
    bool map_fixed = !sf_config()->shm_fault_inject_no_remap;

    /* Both ends: sf_gpa_to_host only resolves the address handed to it, and a
     * window straddling the end of RAM would map fine here and fault in the guest. */
    if (!w || !sf_gpa_to_host(SF_SHM_GPA + SF_SHM_MAX_SIZE - 1)) {
        /* A guest small enough to miss the window is a misconfiguration (the
         * memmap= reservation and this GPA are constants); continuing would
         * boot a window-less QEMU whose first symptom is an experiment probe
         * reading magic=0 from inside the guest. */
        error_report("sf-shm: [0x%x, 0x%x) not in RAM", SF_SHM_GPA,
                     SF_SHM_GPA + SF_SHM_MAX_SIZE);
        exit(1);
    }
    /* The exclusion range is the temporary segment alone: the persistent segment
     * is diffed and rolled back like ordinary RAM — that is what makes it ride
     * the tree. */
    sf_shm_register((uint64_t)(uintptr_t)(w + SF_SHM_TEMP_OFF), SF_SHM_TEMP_LEN);

    /* Back both segments with memfds, seeded from the bytes already there. Needs
     * no workdir, so it is unconditional: an out-of-process controller reaches the
     * experiment zones through /proc/<pid>/fd, and persist carries the temporary
     * one into the store for cold start. Every experiment depends on that channel
     * — fail loud. */
    if (sf_shm_map_segments(w + SF_SHM_PERS_OFF, w + SF_SHM_TEMP_OFF,
                            map_fixed, &err) < 0) {
        error_report("sf-shm: mapping the segments failed: %s", error_get_pretty(err));
        exit(1);
    }
    sf_shm_stamp();
    fprintf(stderr, "sf-shm: window gpa=0x%x size=%u pers_exp=[%u,+%u) "
            "temp_exp=[%u,+%u) host=%p scale=%s\n",
            SF_SHM_GPA, (unsigned)SF_SHM_MAX_SIZE,
            (unsigned)SF_SHM_PERS_EXP_OFF, (unsigned)SF_SHM_PERS_EXP_LEN,
            (unsigned)SF_SHM_TEMP_EXP_OFF, (unsigned)SF_SHM_TEMP_EXP_LEN,
            w, sf_config()->scale_str);
}
