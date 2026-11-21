#include "qemu/osdep.h"
#include "qemu/cutils.h"
#include "qemu/error-report.h"
#include "sf/control/config.h"
#include "sf/perf/intel.h"

#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#if defined(__i386__) || defined(__x86_64__)
#include <cpuid.h>
#endif

#define SF_INTEL_PMU_REVISION "ec4b9528fc7bf7f77a37e7aa8e21df5f9547e5f8"
#define SF_INTEL_MAX_EVENTS 5

typedef struct {
    const char *id;
    const char *event;
    const char *unit;
    uint64_t config;
    bool raw;
    bool optional;
} SfIntelMetric;

#define INTEL_P_DRAM(prefix) \
    { prefix "_intel_p_retired_load_local_dram", "MEM_LOAD_L3_MISS_RETIRED.LOCAL_DRAM", \
      "load_instructions", 0x01d3, true, true }
#define INTEL_E_DRAM(prefix) \
    { prefix "_intel_e_retired_load_uops_dram", "MEM_LOAD_UOPS_RETIRED.DRAM_HIT", \
      "load_uops", 0x80d1, true, true }

static const SfIntelMetric guest_core_events[] = {
    { "g_insns", "instructions", "instructions", PERF_COUNT_HW_INSTRUCTIONS, false, false },
    { "g_cycles", "cpu-cycles", "cycles", PERF_COUNT_HW_CPU_CYCLES, false, false },
};
static const SfIntelMetric p_guest_memory[] = { INTEL_P_DRAM("g") };
static const SfIntelMetric e_guest_memory[] = { INTEL_E_DRAM("g") };
static const SfIntelMetric p_walk_events[] = {
    { "g_intel_p_dtlb_load_walk_completed", "DTLB_LOAD_MISSES.WALK_COMPLETED", "walks", 0x0e12, true, false },
    { "g_intel_p_dtlb_store_walk_completed", "DTLB_STORE_MISSES.WALK_COMPLETED", "walks", 0x0e13, true, false },
};
static const SfIntelMetric e_walk_events[] = {
    { "g_intel_e_dtlb_load_walk_completed", "DTLB_LOAD_MISSES.WALK_COMPLETED", "walks", 0x0e08, true, false },
    { "g_intel_e_dtlb_store_walk_completed", "DTLB_STORE_MISSES.WALK_COMPLETED", "walks", 0x0e49, true, false },
};
static const SfIntelMetric restore_core_events[] = {
    { "r_cycles", "cpu-cycles", "cycles", PERF_COUNT_HW_CPU_CYCLES, false, false },
};
static const SfIntelMetric p_restore_memory[] = {
    INTEL_P_DRAM("r"),
    { "r_intel_p_retired_load_l3_hit", "MEM_LOAD_RETIRED.L3_HIT", "load_instructions", 0x04d1, true, true },
};
static const SfIntelMetric e_restore_memory[] = {
    INTEL_E_DRAM("r"),
    { "r_intel_e_retired_load_uops_l3_hit", "MEM_LOAD_UOPS_RETIRED.L3_HIT", "load_uops", 0x04d1, true, true },
};
static const SfIntelMetric p_stall_restore_events[] = {
    { "r_intel_p_store_buffer_stall_cycles", "RESOURCE_STALLS.SB", "cycles", 0x08a2, true, false },
};
static const SfIntelMetric e_stall_restore_events[] = {
    { "r_intel_e_store_buffer_full_cycles", "MEM_SCHEDULER_BLOCK.ST_BUF", "cycles", 0x0104, true, false },
    { "r_intel_e_load_buffer_full_cycles", "MEM_SCHEDULER_BLOCK.LD_BUF", "cycles", 0x0204, true, false },
};
static const char * const amd_metrics[] = { "g_dram", "r_dram", "r_l3", "r_ccx" };
static const char p_load_buffer_id[] = "r_intel_p_load_buffer_full_cycles";

typedef struct {
    uint64_t nr, enabled, running;
    uint64_t raw[SF_INTEL_MAX_EVENTS];
} SfIntelSnapshot;

typedef struct {
    SfIntelMetric metrics[SF_INTEL_MAX_EVENTS];
    size_t count;
    int fds[SF_INTEL_MAX_EVENTS];
    int open_errno[SF_INTEL_MAX_EVENTS];
    size_t slot[SF_INTEL_MAX_EVENTS];
    size_t nr_open;
    bool active;
    bool have_delta;
    int error;
    const char *status;
    const char *reason;
    SfIntelSnapshot before;
    SfIntelSnapshot delta;
} SfIntelGroup;

struct SfIntelPmu {
    char *descriptor_set;
    bool missing_load_stall;
    SfIntelGroup guest;
    SfIntelGroup restore;
};

bool sf_host_is_intel(void)
{
#if defined(__i386__) || defined(__x86_64__)
    unsigned eax, ebx, ecx, edx;

    __cpuid(0, eax, ebx, ecx, edx);
    return ebx == 0x756e6547 && edx == 0x49656e69 && ecx == 0x6c65746e;
#else
    return false;
#endif
}

/* CPUID.1AH: native core type on the pinned vCPU thread. */
static unsigned sf_intel_core_type(unsigned *stepping)
{
#if defined(__i386__) || defined(__x86_64__)
    unsigned eax, ebx, ecx, edx;

    if (__get_cpuid_max(0, NULL) < 0x1a) {
        return 0;
    }
    __cpuid(1, eax, ebx, ecx, edx);
    *stepping = eax & 0xf;
    if (((eax >> 8) & 0xf) != 6 ||
        (((eax >> 12) & 0xf0) | ((eax >> 4) & 0xf)) != 0xba) {
        return 0;
    }
    __cpuid_count(0x1a, 0, eax, ebx, ecx, edx);
    return eax >> 24;
#else
    return 0;
#endif
}

static uint32_t sf_intel_pmu_type(const char *name)
{
    g_autofree char *type_path = g_strdup_printf("/sys/bus/event_source/devices/%s/type", name);
    g_autofree char *cpus_path = g_strdup_printf("/sys/bus/event_source/devices/%s/cpus", name);
    g_autofree char *type = NULL;
    g_autofree char *cpus = NULL;
    unsigned long pmu;
    cpu_set_t supported, effective;

    if (!g_file_get_contents(type_path, &type, NULL, NULL) ||
        qemu_strtoul(g_strstrip(type), NULL, 10, &pmu) || pmu > UINT32_MAX || !pmu ||
        !g_file_get_contents(cpus_path, &cpus, NULL, NULL) ||
        !sf_parse_cpu_mask(g_strstrip(cpus), &supported)) {
        error_report("sf-pmu: Intel counters require a readable %s PMU type and CPU list", name);
        exit(1);
    }
    if (sched_getaffinity(0, sizeof(effective), &effective) < 0) {
        error_report("sf-pmu: read vCPU affinity: %s", strerror(errno));
        exit(1);
    }
    for (size_t cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        if (CPU_ISSET(cpu, &effective) && !CPU_ISSET(cpu, &supported)) {
            error_report("sf-pmu: CPU %zu of the vCPU affinity is outside %s", cpu, name);
            exit(1);
        }
    }
    return pmu;
}

static uint64_t sf_intel_group_config(const SfIntelMetric *metric, uint32_t pmu)
{
    /* Linux's hybrid hardware-event ABI puts PMU type in config[63:32]. */
    return metric->raw ? metric->config : ((uint64_t)pmu << 32) | metric->config;
}

static void sf_intel_group_add(SfIntelGroup *group, const SfIntelMetric *metrics,
                               size_t count)
{
    assert(count <= ARRAY_SIZE(group->metrics) - group->count);
    memcpy(group->metrics + group->count, metrics, count * sizeof(*metrics));
    group->count += count;
}

static void sf_intel_group_open(SfIntelGroup *group, const char *name, uint32_t pmu,
                                bool guest, bool strict)
{
    assert(group->count && group->count <= SF_INTEL_MAX_EVENTS);
    for (size_t i = 0; i < group->count; i++) {
        const SfIntelMetric *metric = &group->metrics[i];
        struct perf_event_attr attr = {
            .size = sizeof(attr),
            .type = metric->raw ? pmu : PERF_TYPE_HARDWARE,
            .config = sf_intel_group_config(metric, pmu),
            .read_format = PERF_FORMAT_GROUP | PERF_FORMAT_TOTAL_TIME_ENABLED |
                           PERF_FORMAT_TOTAL_TIME_RUNNING,
            .disabled = i == 0,
            .exclude_host = guest,
            .exclude_guest = !guest,
        };
        int fd;

        if (i && !group->nr_open) {
            group->open_errno[i] = group->open_errno[0];
            continue;
        }
        fd = syscall(__NR_perf_event_open, &attr, 0, -1,
                     i == 0 ? -1 : group->fds[0], PERF_FLAG_FD_CLOEXEC);

        if (fd < 0) {
            int err = errno;
            if (strict && !metric->optional) {
                error_report("sf-pmu: required %s (%s, %s) perf_event_open failed errno=%d: %s",
                             metric->id, metric->event, name, err, strerror(err));
                exit(1);
            }
            group->open_errno[i] = err;
            continue;
        }
        group->slot[i] = group->nr_open;
        group->fds[group->nr_open++] = fd;
    }
    group->status = "not_running";
    group->reason = "no_window";
}

static void sf_intel_group_describe(GString *json, const SfIntelGroup *group,
                              const char *scope, const char *name, uint32_t pmu)
{
    for (size_t i = 0; i < group->count; i++) {
        const SfIntelMetric *metric = &group->metrics[i];
        g_string_append_printf(json,
            "{\"id\":\"%s\",\"event\":\"%s\",\"unit\":\"%s\",\"scope\":\"%s\","
            "\"pmu\":\"%s\",\"type\":%u,\"config\":%" PRIu64 ",\"config1\":0,\"config2\":0,"
            "\"source_revision\":\"" SF_INTEL_PMU_REVISION "\"},",
            metric->id, metric->event, metric->unit, scope, name,
            metric->raw ? pmu : PERF_TYPE_HARDWARE, sf_intel_group_config(metric, pmu));
    }
}

static void sf_intel_describe_absent(GString *json, const char *id, const char *name,
                                    const char *unit_and_scope)
{
    g_string_append_printf(json,
        "{\"id\":\"%s\",\"event\":null,%s,\"pmu\":\"%s\","
        "\"type\":null,\"config\":null,\"config1\":null,\"config2\":null,\"source_revision\":null},",
        id, unit_and_scope, name);
}

SfIntelPmu *sf_intel_pmu_open(void)
{
    const SfConfig *cfg = sf_config();
    const char *name, *core, *preset;
    unsigned stepping;
    unsigned native_type;
    bool atom;
    uint32_t pmu;
    SfIntelPmu *profile;
    g_autoptr(GString) json = NULL;

    if (!cfg->vcpu_cpus[0]) {
        error_report("sf-pmu: Intel PMU requires a vCPU mask from --sf-core-type=p or --sf-core-type=e");
        if (cfg->guest_pmc || cfg->stall_pmc) {
            exit(1);
        }
        return NULL;
    }
    sf_check_vcpu_affinity();
    native_type = sf_intel_core_type(&stepping);
    if (native_type != 0x20 && native_type != 0x40) {
        error_report("sf-pmu: no Intel PMU profile for this model and native core type (expected family 6 model 0xba)");
        if (cfg->guest_pmc || cfg->stall_pmc) {
            exit(1);
        }
        return NULL;
    }
    atom = native_type == 0x20;
    core = atom ? "e" : "p";
    name = atom ? "cpu_atom" : "cpu_core";
    pmu = sf_intel_pmu_type(name);
    profile = g_new0(SfIntelPmu, 1);
    sf_intel_group_add(&profile->guest, guest_core_events, ARRAY_SIZE(guest_core_events));
    sf_intel_group_add(&profile->restore, restore_core_events, ARRAY_SIZE(restore_core_events));
    if (cfg->guest_pmc) {
        sf_intel_group_add(&profile->guest, atom ? e_walk_events : p_walk_events,
                           atom ? ARRAY_SIZE(e_walk_events) : ARRAY_SIZE(p_walk_events));
    }
    if (cfg->stall_pmc) {
        preset = cfg->guest_pmc ? "walk-stall" : "stall";
        profile->missing_load_stall = !atom;
        sf_intel_group_add(&profile->restore,
                           atom ? e_stall_restore_events : p_stall_restore_events,
                           atom ? ARRAY_SIZE(e_stall_restore_events) : ARRAY_SIZE(p_stall_restore_events));
    } else {
        preset = cfg->guest_pmc ? "memory-walk" : "memory";
        sf_intel_group_add(&profile->guest, atom ? e_guest_memory : p_guest_memory,
                           atom ? ARRAY_SIZE(e_guest_memory) : ARRAY_SIZE(p_guest_memory));
        sf_intel_group_add(&profile->restore, atom ? e_restore_memory : p_restore_memory,
                           atom ? ARRAY_SIZE(e_restore_memory) : ARRAY_SIZE(p_restore_memory));
    }
    profile->descriptor_set = g_strdup_printf("intel-6-ba-%s-%s", core, preset);
    sf_intel_group_open(&profile->guest, name, pmu, true, cfg->guest_pmc || cfg->stall_pmc);
    sf_intel_group_open(&profile->restore, name, pmu, false, cfg->stall_pmc);

    json = g_string_new("sf-pmu: {\"metrics_schema\":2,");
    g_string_append_printf(json,
        "\"descriptor_set\":\"%s\",\"vendor\":\"GenuineIntel\",\"family\":6,\"model\":186,"
        "\"core_type\":\"%s\",\"pmu\":\"%s\",\"stepping\":%u,\"pmu_type\":%u,\"events\":[",
        profile->descriptor_set, core, name, stepping, pmu);
    sf_intel_group_describe(json, &profile->guest, "guest_active", name, pmu);
    sf_intel_group_describe(json, &profile->restore, "restore_memcpy_vcpu", name, pmu);
    for (size_t i = 0; i < ARRAY_SIZE(amd_metrics); i++) {
        sf_intel_describe_absent(json, amd_metrics[i], name, "\"unit\":null,\"scope\":null");
    }
    if (profile->missing_load_stall) {
        sf_intel_describe_absent(json, p_load_buffer_id, name,
                               "\"unit\":\"cycles\",\"scope\":\"restore_memcpy_vcpu\"");
    }
    g_string_truncate(json, json->len - 1);
    g_string_append(json, "]}\n");
    fputs(json->str, stderr);
    return profile;
}

static int sf_intel_group_read(const SfIntelGroup *group, SfIntelSnapshot *snapshot)
{
    size_t len = offsetof(SfIntelSnapshot, raw) + group->nr_open * sizeof(uint64_t);
    ssize_t rc;

    do {
        rc = read(group->fds[0], snapshot, len);
    } while (rc < 0 && errno == EINTR);
    if (rc < 0) {
        return errno;
    }
    return rc == len && snapshot->nr == group->nr_open ? 0 : EIO;
}

static void sf_intel_group_error(SfIntelGroup *group, int err, const char *reason)
{
    group->error = err;
    group->status = (err == EACCES || err == EPERM) ? "permission_denied" : "read_error";
    group->reason = reason;
    group->have_delta = false;
    memset(&group->delta, 0, sizeof(group->delta));
}

void sf_intel_pmu_begin(SfIntelPmu *profile, bool guest)
{
    SfIntelGroup *group = guest ? &profile->guest : &profile->restore;
    int err;

    if (!group->nr_open) {
        return;
    }
    sf_check_vcpu_affinity();
    assert(!group->active);
    err = sf_intel_group_read(group, &group->before);
    if (err) {
        sf_intel_group_error(group, err, "read_start");
        return;
    }
    if (ioctl(group->fds[0], PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP) < 0) {
        sf_intel_group_error(group, errno, "enable");
        return;
    }
    group->active = true;
}

void sf_intel_pmu_end(SfIntelPmu *profile, bool guest)
{
    SfIntelGroup *group = guest ? &profile->guest : &profile->restore;
    SfIntelSnapshot after;
    int err;

    if (!group->active) {
        return;
    }
    if (ioctl(group->fds[0], PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP) < 0) {
        error_report("sf-pmu: disable %s group: %s", guest ? "guest" : "restore", strerror(errno));
        exit(1);
    }
    group->active = false;
    sf_check_vcpu_affinity();
    err = sf_intel_group_read(group, &after);
    if (err) {
        sf_intel_group_error(group, err, "read_end");
        return;
    }
    if (after.enabled < group->before.enabled || after.running < group->before.running) {
        sf_intel_group_error(group, 0, "counter_reset");
        return;
    }
    for (size_t i = 0; i < group->nr_open; i++) {
        if (after.raw[i] < group->before.raw[i]) {
            sf_intel_group_error(group, 0, "counter_reset");
            return;
        }
        group->delta.raw[i] = after.raw[i] - group->before.raw[i];
    }
    group->delta.enabled = after.enabled - group->before.enabled;
    group->delta.running = after.running - group->before.running;
    group->error = 0;
    group->have_delta = true;
    if (group->delta.running > group->delta.enabled) {
        sf_intel_group_error(group, 0, "invalid_running_time");
    } else if (!group->delta.running) {
        group->status = "not_running";
        group->reason = "no_running_time";
    } else if (group->delta.running != group->delta.enabled) {
        group->status = "multiplexed";
        group->reason = "partial_running_time";
    } else {
        group->status = "valid";
        group->reason = "none";
    }
}

static void sf_intel_group_fields(GString *line, const SfIntelGroup *group)
{
    for (size_t i = 0; i < group->count; i++) {
        const char *id = group->metrics[i].id;
        int err = group->open_errno[i];
        size_t slot = group->slot[i];

        if (err) {
            const char *status = "read_error";

            switch (err) {
            case EACCES:
            case EPERM:
                status = "permission_denied";
                break;
            case ENOENT:
            case ENODEV:
            case EOPNOTSUPP:
            case EINVAL:
                status = "unsupported";
                break;
            }
            g_string_append_printf(line,
                " %s=NA %s_status=%s %s_reason=%s %s_errno=%d"
                " %s_enabled_ns=0 %s_running_ns=0 %s_raw=NA",
                id, id, status, id,
                i && !group->nr_open ? "group_leader_open" : "perf_event_open",
                id, err, id, id, id);
            continue;
        }

        if (!strcmp(group->status, "valid")) {
            g_string_append_printf(line, " %s=%" PRIu64, id, group->delta.raw[slot]);
        } else {
            g_string_append_printf(line, " %s=NA", id);
        }
        g_string_append_printf(line,
            " %s_status=%s %s_reason=%s %s_errno=%d %s_enabled_ns=%" PRIu64
            " %s_running_ns=%" PRIu64,
            id, group->status, id, group->reason, id, group->error,
            id, group->delta.enabled, id, group->delta.running);
        if (group->have_delta) {
            g_string_append_printf(line, " %s_raw=%" PRIu64, id, group->delta.raw[slot]);
        } else {
            g_string_append_printf(line, " %s_raw=NA", id);
        }
    }
}

static void sf_intel_absent_fields(GString *line, const char *id, const char *reason)
{
    g_string_append_printf(line,
        " %s=NA %s_status=not_equivalent %s_reason=%s"
        " %s_errno=0 %s_enabled_ns=0 %s_running_ns=0 %s_raw=NA",
        id, id, id, reason, id, id, id, id);
}

char *sf_intel_pmu_fields(const SfIntelPmu *profile)
{
    GString *line = g_string_new(" metrics_schema=2 descriptor_set=");

    g_string_append(line, profile->descriptor_set);
    sf_intel_group_fields(line, &profile->guest);
    sf_intel_group_fields(line, &profile->restore);
    for (size_t i = 0; i < ARRAY_SIZE(amd_metrics); i++) {
        sf_intel_absent_fields(line, amd_metrics[i], "no_amd_fill_semantics");
    }
    if (profile->missing_load_stall) {
        sf_intel_absent_fields(line, p_load_buffer_id, "no_p_load_buffer_full_event");
    }
    return g_string_free(line, false);
}
