/*
 * sf/control/config — the sf configuration table. See config.h for the entry
 * points and tools/sf/arch/config-model.md for why they look like this.
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "sf/control/config.h"

static SfConfig sf_cfg;
static bool sf_cfg_loaded;

typedef enum {
    SF_T_STR,
    SF_T_BOOL,
    SF_T_U32,
    SF_T_U64,
    SF_T_I64,
    SF_T_ENUM,
    SF_T_SCALE,   /* float > 0, kept both as ppm (numeric) and raw text */
} SfCfgType;

static const char *const sf_type_name[] = {
    [SF_T_STR] = "str",   [SF_T_BOOL] = "bool", [SF_T_U32] = "u32",
    [SF_T_U64] = "u64",   [SF_T_I64]  = "i64",  [SF_T_ENUM] = "enum",
    [SF_T_SCALE] = "scale",
};

typedef struct {
    const char *key;
    SfCfgType   type;
    const char *def;
    bool        runtime;    /* false = boot tier: fixed before the machine is built */
    void       *dst;        /* the field in sf_cfg this row owns */
    size_t      cap;        /* SF_T_STR: sizeof(that field) */
    const char *vals;       /* SF_T_ENUM: "a|b|c", position = enum value */
    int64_t     min;        /* SF_T_I64 lower bound; 0 unless the row says otherwise */
    const char *help;
    char       *cur;        /* value in effect, as written (for `sf_config`) */
    char       *src;        /* where that value came from (see item_set) */
} SfCfgItem;

/* SF_CONF_OVERRIDE is the ONE environment variable this process reads: `k = v`
 * lines, same syntax as -sf-conf, applied LAST — on top of the conf files AND
 * the command line (see sf_config_load).
 * Everything else named SF_* is a launcher's leak (sf_config_assert_no_sf_env).
 * The name is spelled out at every use on purpose — `verify.py` #17 greps the
 * whole QEMU tree for env reads of SF_* names and whitelists exactly one line
 * (the getenv below); a macro would hide that line from the grep enforcing it.
 */

/* THE table. A knob that is not here does not exist: unclaimed keys are fatal.
 * Groups are modules (config-model.md): ctl.* = control-plane behaviour,
 * snap.* = snapshot/restore/cold-start, offer.* = OFFER sink, vm.* = how the
 * process/machine is built. */
static SfCfgItem sf_cfg_table[] = {
    { .key = "ctl.gate", .type = SF_T_ENUM, .def = "allow", .runtime = true,
      .dst = &sf_cfg.gate_mode, .vals = "allow|disable|strict",
      .help = "boundary gate: allow = guest self-drives, disable = always park for the host, strict = a non-stop guest cmd panics" },
    { .key = "ctl.pause_on_exit", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.pause_on_exit,
      .help = "SF_CP_EXIT parks as PARKED_EXIT ('q' + the guest's rc) in EVERY gate mode instead of ending the process; the host then decides (snapshot/persist/restore back, or `c` = agree and exit with that rc)" },
    { .key = "ctl.resume_timeout_ms", .type = SF_T_I64, .def = "0", .runtime = true,
      .dst = &sf_cfg.resume_timeout_ms,
      .help = "how long a parked boundary waits for the host, 0 = forever" },
    { .key = "ctl.restore_fail_policy", .type = SF_T_ENUM, .def = "panic", .runtime = true,
      .dst = &sf_cfg.restore_fail_policy, .vals = "panic|notify|pause",
      .help = "restore failure: panic = abort, notify = SF_ST_ERROR + park, pause = vm_stop for triage" },
    { .key = "ctl.fatal_exit_code", .type = SF_T_U32, .def = "0", .runtime = true,
      .dst = &sf_cfg.fatal_exit_code,
      .help = "caller declares THIS run's fatal is expected: end with exit(<code>) instead of abort(), so no core is written (0 = off, abort as usual). For gates that drive a fatal path on purpose; the code doubles as their verdict" },
    { .key = "snap.common_dir", .type = SF_T_STR, .def = "", .runtime = true,
      .dst = sf_cfg.common_dir, .cap = sizeof(sf_cfg.common_dir),
      .help = "read-only shared snapshot dir (empty = none; single-dir when it equals snap.private_dir)" },
    { .key = "snap.private_dir", .type = SF_T_STR, .def = "", .runtime = true,
      .dst = sf_cfg.private_dir, .cap = sizeof(sf_cfg.private_dir),
      .help = "this worker's writable dir (persist/promote target, root.ram backing)" },
    { .key = "snap.cold_start_on_boot", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.cold_start_on_boot,
      .help = "1 = restore snap.initial_node at machine_init_done instead of booting fresh" },
    { .key = "snap.initial_node", .type = SF_T_U32, .def = "0", .runtime = false,
      .dst = &sf_cfg.initial_node,
      .help = "node id the boot cold-start restores" },
    { .key = "offer.dir", .type = SF_T_STR, .def = "", .runtime = true,
      .dst = sf_cfg.offer_dir, .cap = sizeof(sf_cfg.offer_dir),
      .help = "OFFER self-execute sink (empty = park and hand the memfd to the host)" },
    { .key = "vm.tsc_khz", .type = SF_T_U64, .def = "2449999", .runtime = false,
      .dst = &sf_cfg.tsc_khz,
      .help = "TSC kHz the guest is told to believe (stamped into the sf-shm HEADER)" },
    { .key = "vm.tsc_scale", .type = SF_T_SCALE, .def = "1", .runtime = false,
      .dst = &sf_cfg.scale_ppm,
      .help = "perceived-time scale: delivered TSC = scale × vm.tsc_khz (1 = matched)" },
    { .key = "vm.worker_id", .type = SF_T_U32, .def = "0", .runtime = false,
      .dst = &sf_cfg.worker_id,
      .help = "this process' worker identity 0..254 — the high field of every node id it mints" },
    { .key = "vm.mlock", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.mlock,
      .help = "the launcher pinned guest RAM (-overcommit mem-lock): track.spill_teeth then asserts madvise-class zaps really are refused" },
    { .key = "vm.time_freeze", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.time_freeze,
      .help = "arm KVM_SF_TSC_FREEZE once the first vCPU exists: guest TSC advances only in guest mode (fatal if the sf-kvm patch is missing)" },
    { .key = "vm.tsc_freq_allow_mismatch", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.tsc_freq_allow_mismatch,
      .help = "a migrated tsc_khz differing from -cpu tsc-frequency keeps the cmdline rate instead of aborting the load (vm.tsc_scale matrix)" },

    /* track.* — dirty tracking + the restore apply memcpy. */
    { .key = "track.mode", .type = SF_T_ENUM, .def = "wp-cold", .runtime = false,
      .dst = &sf_cfg.track_mode, .vals = "wp-all|wp-all-every-n|npt-scan|wp-cold",
      .help = "dirty-tracking backend; the D-bit ones (npt-scan/wp-cold) need the patched KVM" },
    { .key = "track.reset_every_n", .type = SF_T_I64, .def = "-1", .runtime = false,
      .dst = &sf_cfg.reset_every_n, .min = -1,
      .help = "wp-all-every-n only, mandatory: reprotect every N in-place restores (0 = pure blind, -1 = not chosen)" },
    { .key = "track.warmup_reset", .type = SF_T_U32, .def = "0", .runtime = false,
      .dst = &sf_cfg.warmup_reset,
      .help = "wp-all-every-n only: one-shot reset after the Kth in-place restore, rebuilding the blind baseline (0 = off)" },
    { .key = "track.evict_after", .type = SF_T_U32, .def = "64", .runtime = true,
      .dst = &sf_cfg.evict_after,
      .help = "wp-cold: evict a candidate clean for this many rounds (0 = never evict)" },
    { .key = "track.spill_teeth", .type = SF_T_I64, .def = "-1", .runtime = true,
      .dst = &sf_cfg.spill_teeth, .min = -1,
      .help = "tooth: mprotect-zap every candidate's NPT leaf right before the Nth doorbell (-1 = off)" },
    { .key = "track.ring_debug", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.ring_debug,
      .help = "diagnostic: one sf-ring: line per dirty-ring mark/reset, plus a warning when KVM resets fewer entries than sf counted" },
    { .key = "track.harvest_noflush", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.harvest_noflush,
      .help = "diagnostic, INCORRECT for real runs: kernel skips the post-D-clear TLB flush" },
    { .key = "track.harvest_prewarm", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.harvest_prewarm,
      .help = "diagnostic: kernel read-sweeps every leaf SPTE before harvesting" },
    { .key = "track.hybrid_dbg", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.hybrid_dbg,
      .help = "diagnostic: one sf-hybrid: line per wp-cold round (candidates/new/tail/spill)" },
    { .key = "track.dbit1_log", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.dbit1_log,
      .help = "diagnostic: also arm memslot dirty logging under the dbit=1 full scan, which never consumes it" },
    { .key = "track.dirty_trace", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.dirty_trace,
      .help = "diagnostic: three extra flat-store bitmaps for the per-round common/union dirty stats" },
    { .key = "track.apply_merge_trace", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.apply_merge_trace,
      .help = "diagnostic (needs track.apply_merge): one sf-apply-merge: line per apply with the achieved extent count" },
    { .key = "track.apply_nt", .type = SF_T_BOOL, .def = "1", .runtime = true,
      .dst = &sf_cfg.apply_nt,
      .help = "restore memcpy uses non-temporal stores, skipping the destination RFO (0 for low-C diagnostic runs)" },
    { .key = "track.apply_merge", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.apply_merge,
      .help = "coalesce dst+src-contiguous pages into one larger copy (address-sorts a scratch plan first)" },
    { .key = "track.apply_threads", .type = SF_T_ENUM, .def = "auto", .runtime = true,
      .dst = &sf_cfg.apply_threads, .vals = "auto|1|2",
      .help = "apply memcpy threads; auto = 2 when this process may run on >=2 CPUs, else 1" },
    { .key = "track.apply_sibling", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.apply_sibling,
      .help = "pin the background apply thread to this CPU's SMT sibling (read once, when that thread starts)" },

    /* snap.* — snapshot / restore / cold-start (the four dirs are above). */
    { .key = "snap.root_backing", .type = SF_T_ENUM, .def = "file", .runtime = false,
      .dst = &sf_cfg.root_backing, .vals = "file|anon",
      .help = "root RAM shadow: file = <snap.private_dir>/root.ram, anon = anonymous (debug; persist then costs a full-RAM write)" },
    { .key = "snap.store_verify", .type = SF_T_BOOL, .def = "1", .runtime = true,
      .dst = &sf_cfg.store_verify,
      .help = "crc32c the whole ramstore when opening it (0 = magic/version/size only, for latency-sensitive runs)" },
    { .key = "snap.prefault", .type = SF_T_ENUM, .def = "off", .runtime = true,
      .dst = &sf_cfg.prefault, .vals = "off|diff|store|live",
      .help = "warm the restore SOURCES after a cold-start: diff = ancestor diffs, store = + root.ram, live = + the live range" },
    { .key = "snap.cold_allow_any_rip", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.cold_allow_any_rip,
      .help = "resume a cold-start at whatever RIP the snapshot holds, instead of requiring the 0x520 checkpoint outl" },
    { .key = "snap.cp_skip_device", .type = SF_T_STR, .def = "", .runtime = true,
      .dst = sf_cfg.cp_skip_device, .cap = sizeof(sf_cfg.cp_skip_device),
      .help = "tooth: device-replay skip spec (skip-mblock=N|skip-get=N|skip-pre=N), empty = replay everything" },
    { .key = "snap.cp_skip_tsc", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.cp_skip_tsc,
      .help = "tooth: skip the TSC refreeze at the end of restore (proves the T-TSC gate bites)" },
    { .key = "snap.cp_skip_kvmclock", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.cp_skip_kvmclock,
      .help = "tooth: skip the kvmclock re-anchor at the end of restore (proves the T-CLK gate bites)" },
    { .key = "snap.diff_unsure_only", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.diff_unsure_only,
      .help = "confirm only the carried/unsure prefix when building a diff — faster saves, keeps some write-same pages" },
    { .key = "snap.diff_stat", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.diff_stat,
      .help = "diagnostic: one sf-diff-stat: line per save (write-same hit rates), timed outside the four save buckets" },
    { .key = "snap.restore_delay_us", .type = SF_T_U32, .def = "0", .runtime = true,
      .dst = &sf_cfg.restore_delay_us,
      .help = "diagnostic: idle-sleep this many us after every restore, to equalise guest duty cycle across modes" },
    { .key = "snap.mmu_stats", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.mmu_stats,
      .help = "diagnostic (needs perf.restore_time): dump KVM's hugepage-vs-4K pagestats each timed restore" },
    { .key = "snap.tripwire", .type = SF_T_ENUM, .def = "abort", .runtime = true,
      .dst = &sf_cfg.tripwire_abort, .vals = "count|abort",
      .help = "a host write reaching snapshot RAM: abort, or just count + log" },
    { .key = "snap.tripwire_teeth", .type = SF_T_I64, .def = "-1", .runtime = true,
      .dst = &sf_cfg.tripwire_teeth, .min = -1,
      .help = "tooth: at the Nth drain, host-write gpa 0x100000 through the memory API — it must trip the tripwire (-1 = off)" },

    /* perf.* — sampling / symbol tables / PMC. perf.out unset disarms the whole
     * sampler, and with it every perf.* row below except restore_time. */
    { .key = "perf.out", .type = SF_T_STR, .def = "", .runtime = false,
      .dst = sf_cfg.perf_out, .cap = sizeof(sf_cfg.perf_out),
      .help = "output path PREFIX (<out>.<pid>.sfstk per process, <out>.maps shared); empty = sampler disarmed" },
    { .key = "perf.trig", .type = SF_T_STR, .def = "", .runtime = false,
      .dst = sf_cfg.perf_trig, .cap = sizeof(sf_cfg.perf_trig),
      .help = "triggers armed at startup, ';'-separated `sf_trig add` argument lists (e.g. timer:997)" },
    { .key = "perf.frames", .type = SF_T_U32, .def = "0", .runtime = false,
      .dst = &sf_cfg.perf_frames,
      .help = "max stack frames walked per sample (0 = the kernel's KVM_SF_STACK_MAX_FRAMES)" },
    { .key = "perf.ring", .type = SF_T_U32, .def = "0", .runtime = false,
      .dst = &sf_cfg.perf_ring,
      .help = "kernel-side sample ring capacity in entries (0 = the kernel default, 16384)" },
    { .key = "perf.flush_ms", .type = SF_T_I64, .def = "100", .runtime = false,
      .dst = &sf_cfg.perf_flush_ms, .min = 1,
      .help = "how often the host drains the sample ring into the .sfstk file" },
    { .key = "perf.ident", .type = SF_T_ENUM, .def = "exact", .runtime = false,
      .dst = &sf_cfg.perf_ident, .vals = "exact|cached",
      .help = "process-identity resolution mode (needs perf.kernel_offsets)" },
    { .key = "perf.kernel_offsets", .type = SF_T_STR, .def = "", .runtime = false,
      .dst = sf_cfg.kernel_offsets, .cap = sizeof(sf_cfg.kernel_offsets),
      .help = "guest kernel struct offsets (vmlinux.sfkoff); empty = no process identity, set-but-broken is fatal" },
    { .key = "perf.frame_table", .type = SF_T_STR, .def = "", .runtime = false,
      .dst = sf_cfg.frame_table, .cap = sizeof(sf_cfg.frame_table),
      .help = "kernel-side frame table blob; empty = FP-chain only, set-but-broken is fatal" },
    { .key = "perf.user_ftabs", .type = SF_T_STR, .def = "", .runtime = false,
      .dst = sf_cfg.user_ftabs, .cap = sizeof(sf_cfg.user_ftabs),
      .help = "per-binary user frame-table dir, unioned into one SFUTAB1 upload (needs perf.out for the maps)" },
    { .key = "perf.utab_selftest", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.utab_selftest,
      .help = "selftest: hexdump the synthesised user frame table to stdout and exit(0)" },
    { .key = "perf.guest_pmc", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.guest_pmc,
      .help = "guest PMC group swaps its insns slot for Zen3 ls_tablewalker.dside, splitting DRAM fill into walk vs data" },
    { .key = "perf.stall_pmc", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.stall_pmc,
      .help = "host PMC group swaps the miss hierarchy for Zen3 backend-stall events (relabel offline)" },
    { .key = "perf.restore_time", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.restore_time,
      .help = "the sf-time: line per restore/save; also the one trigger that opens the PMC groups" },

    /* shm.* / dump.* / offer.* */
    { .key = "shm.exp_pages", .type = SF_T_U32, .def = "0", .runtime = false,
      .dst = &sf_cfg.shm_exp_pages,
      .help = "experiment segment pages, which fixes the whole sf-shm region size (0 = the built-in default)" },
    { .key = "shm.no_remap", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.shm_no_remap,
      .help = "tooth: seed the memfd but skip the MAP_FIXED remap, so host writes cannot reach the guest page" },
    { .key = "shm.save", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.shm_save,
      .help = "on the way out, write the experiment segment back into the store (needs snap.private_dir)" },
    { .key = "dump.maps", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.maps_dump,
      .help = "arm the detour that makes the guest dump /proc/*/maps once (needs perf.out + dump.maps_fp)" },
    { .key = "dump.maps_fp", .type = SF_T_STR, .def = "", .runtime = false,
      .dst = sf_cfg.maps_fp, .cap = sizeof(sf_cfg.maps_fp),
      .help = "opaque fingerprint the maps cache is keyed on; the caller computes it, this side only compares" },
    { .key = "offer.max_bytes", .type = SF_T_U32, .def = "67108864", .runtime = true,
      .dst = &sf_cfg.offer_max_bytes,
      .help = "trust boundary: largest OFFER length the guest may ask for; over it the run stops" },
};

/* QEMU takes no configuration from the environment except SF_CONF_OVERRIDE, and
 * every launcher wipes the whole SF_* family before exec'ing it. So a surviving
 * SF_* name is not a knob to translate — it is proof that some launcher on this
 * path did not wipe, and whatever it was meant to do is already not happening.
 * Fail here rather than run the batch with that knob silently on its default.
 * (Wiping the family instead of unsetting names one by one is the point: a
 * hand-kept unset list goes silent the first time someone forgets an entry.) */
static void sf_config_assert_no_sf_env(void)
{
    g_auto(GStrv) names = g_listenv();

    for (char **n = names; *n; n++) {
        if (strncmp(*n, "SF_", 3) || !strcmp(*n, "SF_CONF_OVERRIDE")) {
            continue;
        }
        error_report("sf-config: %s is set in QEMU's environment. QEMU reads no "
                     "configuration from env except SF_CONF_OVERRIDE, and "
                     "every launcher clears SF_* before exec — so this name means "
                     "a launcher on this path did not clear it, and whatever it "
                     "was supposed to configure is running on the default. Set "
                     "knobs with `-sf <key>=<value>`, a `k = v` line in -sf-conf, "
                     "or SF_CONF_OVERRIDE; the whole table is printed at "
                     "startup and by HMP `sf_config`.", *n);
        exit(1);
    }
}

static SfCfgItem *find_item(const char *key)
{
    for (size_t i = 0; i < ARRAY_SIZE(sf_cfg_table); i++) {
        if (!strcmp(key, sf_cfg_table[i].key)) {
            return &sf_cfg_table[i];
        }
    }
    return NULL;
}

/* Levenshtein, two rows — only ever runs on the way to exit(1). */
static size_t key_distance(const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    g_autofree size_t *prev = g_new(size_t, lb + 1);
    g_autofree size_t *cur = g_new(size_t, lb + 1);

    for (size_t j = 0; j <= lb; j++) {
        prev[j] = j;
    }
    for (size_t i = 1; i <= la; i++) {
        cur[0] = i;
        for (size_t j = 1; j <= lb; j++) {
            size_t sub = prev[j - 1] + (a[i - 1] != b[j - 1]);
            cur[j] = MIN(sub, MIN(prev[j] + 1, cur[j - 1] + 1));
        }
        memcpy(prev, cur, (lb + 1) * sizeof(*prev));
    }
    return prev[lb];
}

static const char *nearest_key(const char *key)
{
    const char *best = sf_cfg_table[0].key;
    size_t best_d = SIZE_MAX;

    for (size_t i = 0; i < ARRAY_SIZE(sf_cfg_table); i++) {
        size_t d = key_distance(key, sf_cfg_table[i].key);
        if (d < best_d) {
            best_d = d;
            best = sf_cfg_table[i].key;
        }
    }
    return best;
}

/* @src is the provenance label carried into the startup dump: "default",
 * "conf:<file>:<line>", "env SF_CONF_OVERRIDE", "cmdline -sf" or
 * "monitor sf_config". Set together with the value so the two cannot drift. */
static int item_set(SfCfgItem *it, const char *val, const char *src, Error **errp)
{
    char *end = NULL;

    switch (it->type) {
    case SF_T_STR:
        /* Truncation would silently point at the wrong dir; refuse instead. */
        if (strlen(val) >= it->cap) {
            error_setg(errp, "%s: value too long (>= %zu)", it->key, it->cap);
            return -1;
        }
        g_strlcpy(it->dst, val, it->cap);
        break;

    case SF_T_BOOL:
        if (!strcmp(val, "1") || !strcmp(val, "on")) {
            *(bool *)it->dst = true;
        } else if (!strcmp(val, "0") || !strcmp(val, "off")) {
            *(bool *)it->dst = false;
        } else {
            error_setg(errp, "%s=%s invalid (0|1|on|off)", it->key, val);
            return -1;
        }
        break;

    case SF_T_U32:
    case SF_T_U64: {
        uint64_t u = g_ascii_strtoull(val, &end, 0);
        if (!val[0] || *end || val[0] == '-') {
            error_setg(errp, "%s=%s invalid (want an unsigned integer)", it->key, val);
            return -1;
        }
        if (it->type == SF_T_U32) {
            if (u > UINT32_MAX) {
                error_setg(errp, "%s=%s out of range (u32)", it->key, val);
                return -1;
            }
            *(uint32_t *)it->dst = (uint32_t)u;
        } else {
            *(uint64_t *)it->dst = u;
        }
        break;
    }

    case SF_T_I64: {
        /* Durations clamp at 0 (a negative used to be clamped silently, which hid
         * the typo that produced it); the rows whose "off"/"unset" state IS a
         * negative say so with .min. */
        int64_t v = g_ascii_strtoll(val, &end, 0);
        if (!val[0] || *end || v < it->min) {
            error_setg(errp, "%s=%s invalid (want an integer >= %" PRId64 ")",
                       it->key, val, it->min);
            return -1;
        }
        *(int64_t *)it->dst = v;
        break;
    }

    case SF_T_ENUM: {
        g_auto(GStrv) opts = g_strsplit(it->vals, "|", 0);
        for (unsigned i = 0; opts[i]; i++) {
            if (!strcmp(val, opts[i])) {
                *(unsigned *)it->dst = i;
                goto done;
            }
        }
        error_setg(errp, "%s=%s invalid (%s)", it->key, val, it->vals);
        return -1;
    }

    case SF_T_SCALE: {
        double s = g_ascii_strtod(val, &end);
        if (!val[0] || *end || !(s > 0.0)) {
            error_setg(errp, "%s=%s invalid (want a float > 0)", it->key, val);
            return -1;
        }
        if (strlen(val) >= sizeof(sf_cfg.scale_str)) {
            error_setg(errp, "%s=%s too long (>= %zu)", it->key, val,
                       sizeof(sf_cfg.scale_str));
            return -1;
        }
        g_strlcpy(sf_cfg.scale_str, val, sizeof(sf_cfg.scale_str));
        *(uint32_t *)it->dst = (uint32_t)(s * 1e6 + 0.5);
        break;
    }
    }

done:
    g_free(it->cur);
    it->cur = g_strdup(val);
    g_free(it->src);
    it->src = g_strdup(src);
    return 0;
}

/* Startup path: an unclaimed key or a bad value kills the process. @origin is
 * where the pair came from ("-sf" / "<file>:<line>"), so the fix is one read. */
static void apply_or_die(const char *key, const char *val, const char *origin)
{
    SfCfgItem *it = find_item(key);
    Error *err = NULL;

    if (!it) {
        error_report("sf-config: %s: unclaimed key '%s' — closest legal key is "
                     "'%s' (HMP `sf_config` lists the whole table)",
                     origin, key, nearest_key(key));
        exit(1);
    }
    if (item_set(it, val, origin, &err) < 0) {
        error_report("sf-config: %s: %s", origin, error_get_pretty(err));
        exit(1);
    }
}

/* One `k = v` line, `#` starts a comment, blank lines ignored. @line is edited
 * in place. Shared by -sf-conf and $SF_CONF_OVERRIDE so the file format and the
 * environment format cannot drift apart. Deliberately not QEMU's -readconfig:
 * that one needs a [group] header and quoted values. */
static void apply_line_or_die(char *line, const char *origin)
{
    char *hash = strchr(line, '#');
    char *eq, *key, *val;

    if (hash) {
        *hash = '\0';
    }
    g_strstrip(line);
    if (!line[0]) {
        return;
    }
    eq = strchr(line, '=');
    if (!eq) {
        error_report("sf-config: %s: not a `key = value` line: %s", origin, line);
        exit(1);
    }
    *eq = '\0';
    key = g_strstrip(line);
    val = g_strstrip(eq + 1);
    apply_or_die(key, val, origin);
}

static void load_file(const char *path)
{
    char line[2048];
    int lno = 0;
    FILE *f = fopen(path, "r");

    if (!f) {
        error_report("sf-config: cannot open %s: %s", path, strerror(errno));
        exit(1);
    }
    while (fgets(line, sizeof(line), f)) {
        g_autofree char *origin = g_strdup_printf("conf:%s:%d", path, ++lno);

        apply_line_or_die(line, origin);
    }
    if (ferror(f)) {
        error_report("sf-config: read error on %s: %s", path, strerror(errno));
        exit(1);
    }
    fclose(f);
}

/* $SF_CONF_OVERRIDE: the same `k = v` lines, newline-separated. Newline rather
 * than spaces or ';' because knob values contain both (perf.trig is a ';'-list
 * of space-separated trigger specs), and a separator that can appear inside a
 * value is a silent truncation waiting to happen. */
static void load_env_override(void)
{
    const char *env = getenv("SF_CONF_OVERRIDE");
    g_auto(GStrv) lines = NULL;

    if (!env) {
        return;
    }
    lines = g_strsplit(env, "\n", 0);
    for (char **l = lines; *l; l++) {
        apply_line_or_die(*l, "env SF_CONF_OVERRIDE");
    }
}

static GPtrArray *sf_cfg_files;   /* -sf-conf paths, in order */
static GPtrArray *sf_cfg_args;    /* -sf key=val, in order */

void sf_config_add_file(const char *path)
{
    if (!sf_cfg_files) {
        sf_cfg_files = g_ptr_array_new();
    }
    g_ptr_array_add(sf_cfg_files, g_strdup(path));
}

void sf_config_add_arg(const char *kv)
{
    if (!sf_cfg_args) {
        sf_cfg_args = g_ptr_array_new();
    }
    g_ptr_array_add(sf_cfg_args, g_strdup(kv));
}

void sf_config_load(void)
{
    if (sf_cfg_loaded) {
        return;
    }
    /* SF_T_ENUM writes its rows through `unsigned *`. */
    QEMU_BUILD_BUG_ON(sizeof(SfCtlGateMode) != sizeof(unsigned));
    QEMU_BUILD_BUG_ON(sizeof(SfRestoreFailPolicy) != sizeof(unsigned));
    QEMU_BUILD_BUG_ON(sizeof(SfRootBacking) != sizeof(unsigned));
    QEMU_BUILD_BUG_ON(sizeof(SfPrefault) != sizeof(unsigned));
    QEMU_BUILD_BUG_ON(sizeof(SfIdentMode) != sizeof(unsigned));

    sf_config_assert_no_sf_env();
    for (size_t i = 0; i < ARRAY_SIZE(sf_cfg_table); i++) {
        /* The table's own defaults must parse — a typo there is a build bug. */
        item_set(&sf_cfg_table[i], sf_cfg_table[i].def, "default", &error_abort);
    }
    for (guint i = 0; sf_cfg_files && i < sf_cfg_files->len; i++) {
        load_file(g_ptr_array_index(sf_cfg_files, i));
    }
    for (guint i = 0; sf_cfg_args && i < sf_cfg_args->len; i++) {
        g_autofree char *kv = g_strdup(g_ptr_array_index(sf_cfg_args, i));
        char *eq = strchr(kv, '=');

        if (!eq) {
            error_report("sf-config: cmdline -sf %s: want <key>=<value>", kv);
            exit(1);
        }
        *eq = '\0';
        apply_or_die(kv, eq + 1, "cmdline -sf");
    }
    /* LAST, on top of the command line (human 2026-08-10): an override that
     * cannot outrank anything has no reason to exist — the real use is a recipe
     * that hardcoded a value in its conf or its `-sf`, and a human one shell out
     * wanting to try another setting without editing the script. The cost of env
     * (it is inherited, silently) is paid off by the startup dump: the row shows
     * `src=env SF_CONF_OVERRIDE` on every single run. */
    load_env_override();
    sf_cfg_loaded = true;

    /* Print the WHOLE table, every row with where its value came from. All of it,
     * not just the non-defaults: "why was it this value this run" is answered by
     * grepping one qemu.err, without also having to go read the default out of
     * this file (human 2026-08-10). */
    g_autofree char *dump = sf_config_dump();
    fprintf(stderr, "sf-config: %zu keys in effect (src = which entry point set it):\n%s",
            ARRAY_SIZE(sf_cfg_table), dump);
}

const SfConfig *sf_config(void)
{
    return &sf_cfg;
}

int sf_config_set(const char *key, const char *val, Error **errp)
{
    SfCfgItem *it = find_item(key);

    if (!it) {
        error_setg(errp, "unclaimed key '%s' — closest legal key is '%s'",
                   key, nearest_key(key));
        return -1;
    }
    if (!it->runtime) {
        error_setg(errp, "%s is a boot-tier key: it is fixed before the machine "
                   "is built, so set it with -sf %s=%s at launch", key, key, val);
        return -1;
    }
    return item_set(it, val, "monitor sf_config", errp);
}

char *sf_config_dump(void)
{
    GString *s = g_string_new(NULL);

    for (size_t i = 0; i < ARRAY_SIZE(sf_cfg_table); i++) {
        const SfCfgItem *it = &sf_cfg_table[i];
        g_string_append_printf(s, "  %-26s = %-14s src=%-24s [%s,%s] %s\n", it->key,
                               (it->cur && it->cur[0]) ? it->cur : "(none)",
                               it->src ? it->src : "(unset)",
                               sf_type_name[it->type],
                               it->runtime ? "runtime" : "boot", it->help);
    }
    return g_string_free(s, false);
}
