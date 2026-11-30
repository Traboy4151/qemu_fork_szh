/*
 * sf/control/config — the sf configuration table (design:
 * tools/sf/doc/usage/config.md).
 *
 * One table, one row per knob: key / type / default / boot|runtime / one-line
 * help. The table (config.c) is the single source of truth; every entry point
 * feeds it and `sf_config` (no args) prints all of it.
 *
 * Entry points, later wins:
 *   1. the table's own defaults
 *   2. `-sf-conf <file>`  — `k = v` per line, `#` comments; repeatable,
 *                           applied in the order given (base.conf + arm.conf)
 *   3. `-sf <key>=<val>`  — repeatable
 *   4. $SF_CONF_OVERRIDE  — the same `k = v` syntax, one per line; the ONE
 *                           environment variable this process reads, and the
 *                           highest of the startup entries: a recipe is nested
 *                           shells, env is the only thing that gets through all
 *                           of them, and an override that cannot outrank the
 *                           recipe's own `-sf` would have no use at all
 *   5. `sf_config <key> <val>` (HMP) — runtime-tier keys only
 *
 * An unclaimed key is fatal at startup (exit(1), pointing at the closest legal
 * key): a typo used to run the whole batch on the default value and was
 * invisible afterwards. Any OTHER SF_* variable in the environment is fatal too
 * — every launcher wipes the family before exec'ing QEMU, so one that survived
 * means some launcher did not. The whole table, with where each value came
 * from, goes to stderr at startup.
 *
 * Include qemu/osdep.h before this header. Clean-room: no QEMU-Nyx code.
 */
#ifndef SF_CONTROL_CONFIG_H
#define SF_CONTROL_CONFIG_H


/* How a restore failure is handled (ctl.restore_fail_policy). A failed restore
 * (bad id / engine error) is fatal to the run — never a guest-visible sentinel:
 * the guest is powerless, so fail loud at the host level. */
typedef enum {
    SF_RFP_PANIC = 0,   /* default: error_report + abort */
    SF_RFP_NOTIFY,      /* reply SF_ST_ERROR to the host pipe + park; no chardev -> panic */
    SF_RFP_PAUSE,       /* vm_stop(PAUSED) — freeze the VM for manual triage (HMP/gdb) */
} SfRestoreFailPolicy;

/* ctl.flight_timeout_clock: which clock the flight watchdog counts in.
 *
 * HOST is the default because the watchdog is the HOST's backstop: it answers
 * "has this run wedged", and the guest timeline is something the engine itself
 * freezes and rewinds at every snapshot/restore — a deadline measured on it can
 * sit unreached for unbounded wall time while the guest happily self-drives.
 * GUEST is kept for the case where the question really is about guest-visible
 * time (a deadline that must not count the host's own snapshot work). */
typedef enum {
    SF_FLIGHT_CLOCK_HOST = 0,   /* QEMU_CLOCK_REALTIME: wall time, never frozen */
    SF_FLIGHT_CLOCK_GUEST,      /* QEMU_CLOCK_VIRTUAL: stops with the VM, moves with the guest */
} SfFlightClock;

/* snap.root_backing: where the root RAM shadow lives. */
typedef enum { SF_ROOT_BACKING_FILE = 0, SF_ROOT_BACKING_ANON } SfRootBacking;

typedef enum {
    SF_DISK_FAULT_OFF = 0,
    SF_DISK_FAULT_DRAIN,
    SF_DISK_FAULT_FLUSH,
    SF_DISK_FAULT_PIVOT,
    SF_DISK_FAULT_BEFORE_PUBLISH,
    SF_DISK_FAULT_AFTER_SYNC,
} SfDiskFault;

/* snap.prefault: which restore *sources* to warm after a cold-start. */
typedef enum {
    SF_PREFAULT_OFF = 0,
    SF_PREFAULT_DIFF,    /* ancestor diff stores only (skip root.ram) */
    SF_PREFAULT_STORE,   /* + root.ram */
    SF_PREFAULT_LIVE,    /* + the live MAP_PRIVATE range */
} SfPrefault;

/* `sf_perf arm ident=`: how a sampled user frame's process identity is resolved. */
typedef enum { SF_IDENT_EXACT = 0, SF_IDENT_CACHED } SfIdentMode;

typedef struct {
    /* snap.ro_dirs: the read-only layers, ':'-separated, bottom (root.ram) first. */
    char          ro_dirs[1024];
    char          snap_dir[1024];
    char          disk_base[1024];
    bool          disk_memory;
    uint32_t      disk_memory_mb;
    uint32_t      fault_inject_disk_hold_sector;
    unsigned      fault_inject_disk_stage;
    int64_t       flight_timeout_ms;    /* 0 = infinite */
    SfFlightClock flight_timeout_clock;
    uint32_t      gate_mask;
    bool          pause_on_exit;       /* SF_CP_EXIT parks instead of ending the process */
    SfRestoreFailPolicy restore_fail_policy;
    /* ctl.restore_fatal_exit_code: 0 = a fatal aborts (core dump, the default). Non-zero =
     * the CALLER has declared that this run's fatal is expected, so end with
     * exit(code) — no core, and the code itself is a verdict the caller can check.
     * Deliberately orthogonal to restore_fail_policy: that one picks WHAT a restore
     * failure does, this one only says whether the resulting death leaves a core,
     * so a gate driving a fatal on purpose still exercises the DEFAULT policy.
     * Range 1..255 (0 = off): exit() keeps only the low 8 bits, so a wider code
     * would end the process with 0 and report the declared fatal as success. */
    uint32_t      restore_fatal_exit_code;
    bool          cold_start_on_boot;
    uint32_t      initial_node;
    char          offer_dir[1024];   /* OFFER self-execute sink; empty = hand fd */
    /* sf-shm HEADER source (single-source: QEMU stamps these into the region).
     * vm.tsc_khz = guest-believed TSC kHz; vm.tsc_scale = perceived-time scale. */
    uint64_t      tsc_khz;
    uint32_t      scale_ppm;      /* scale ×1e6 (1e6 = 1x), numeric for real_sleep */
    char          scale_str[16];  /* raw vm.tsc_scale string, for shell dd */

    /* track.* — dirty tracking + restore apply */
    unsigned      track_mode;          /* SfTrackMode (sf/track/tracker.h) */
    int64_t       reset_every_n;       /* -1 = not chosen; 0 = pure blind */
    uint32_t      warmup_reset;
    uint32_t      evict_after;
    int64_t       fault_inject_spill_at_round;         /* 0 = off (doorbells count from 1) */
    bool          ring_debug;          /* dirty-ring mark/reset diagnostics */
    bool          harvest_noflush;
    bool          harvest_prewarm;
    bool          hybrid_dbg;
    uint32_t      probe_order;         /* arena hdr probe_order: 0/1/2, diagnostic */
    uint32_t      probe_prefetch;      /* arena hdr prefetch_dist: 0 = off, diagnostic */
    bool          dbit1_log;
    bool          overlap_trace;       /* flat-store common/union bitmaps */
    char          dirty_trace[256];    /* wp-cold per-round dirty trace: output DIR */
    bool          apply_merge_trace;   /* the achieved-merge-rate line */
    bool          apply_nt;
    bool          apply_merge;
    uint32_t      apply_prefetch;      /* head lines of the next page to prefetch; 0 = off */
    unsigned      apply_threads;       /* 0 = auto (by affinity), else 1 or 2 */
    bool          apply_sibling;

    /* snap.* — snapshot / restore / cold-start */
    SfRootBacking root_backing;
    bool          store_verify;
    SfPrefault    prefault;
    bool          cold_allow_any_rip;
    char          fault_inject_replay_skip[256];   /* device-replay skip spec (sf_parse_restore_debug) */
    bool          fault_inject_cp_skip_tsc;
    bool          fault_inject_cp_skip_kvmclock;
    uint32_t      slot_pool_mb;
    uint32_t      hugepage_wait_s;
    bool          slot_pool_wait_expired;
    bool          save_nt;
    bool          diff_memcmp;
    bool          diff_stat;
    uint32_t      restore_delay_us;
    bool          mmu_stats;
    unsigned      tripwire_abort;      /* 0 = count + log, 1 = abort */
    int64_t       fault_inject_tripwire_at_drain;      /* 0 = off (drains count from 1) */

    /* perf.* — restore timing + PMC. The SAMPLER has no conf keys: arming it,
     * uploading frame tables and registering triggers are all things a command can
     * do at run time, so they live in the init script instead (sf/control/init_script.h,
     * plan 2026-08-24-01 T3/T7). */
    bool          guest_pmc;
    bool          stall_pmc;
    bool          restore_time;        /* the sf-time: line + the PMC groups */
    bool          rusage;              /* + minflt/rss_kb per op on the sf-time line */
    bool          mark;                /* SF_CP_MARK traps and prints its sf-mark: line */

    /* shm.* / dump.* / offer.* / vm.* */
    char          vcpu_cpus[4096];    /* launcher-selected CPU list */
    bool          shm_fault_inject_no_remap;
    bool          shm_save;
    uint32_t      offer_max_bytes;
    uint32_t      worker_id;
    bool          mlock;               /* the host launcher pinned guest RAM */
    bool          time_freeze;         /* KVM_SF_TSC_FREEZE: guest TSC only runs in guest mode */
    bool          tsc_freq_allow_mismatch;  /* migrated tsc_khz != -cpu rate: take the cmdline one */
    bool          ram_thp;             /* guest RAM gets MADV_HUGEPAGE (observation knob) */

    /* init.* — the batch of monitor commands run at machine_done (init_script.h) */
    char          init_script[1024];
} SfConfig;

/* `-sf-conf <file>` / `-sf <key>=<val>` as seen on the command line; recorded in
 * argv order and applied by sf_config_load() (all files first, then all args). */
void sf_config_add_file(const char *path);
void sf_config_add_arg(const char *kv);

/* Apply defaults + files + args (once, from qemu_init before the machine is
 * built). Idempotent. An unclaimed key or a bad value exits(1) right here. */
void sf_config_load(void);

/* The live config (never NULL after sf_config_load; zero-valued before). */
const SfConfig *sf_config(void);
void sf_apply_vcpu_affinity(int cpu_index);
void sf_check_vcpu_affinity(void);
#ifdef CONFIG_LINUX
bool sf_parse_cpu_mask(const char *list, cpu_set_t *mask);
#endif

/* Runtime setter for `sf_config <key> <val>` (HMP). Returns 0, or -1 with errp
 * set on an unclaimed key, a bad value, or a boot-tier key (those are fixed
 * before the machine is built and refuse to change afterwards). */
int sf_config_set(const char *key, const char *val, Error **errp);

/* True when @key still carries the table's own default, i.e. no conf file, no
 * -sf, no $SF_CONF_OVERRIDE and no monitor set touched it. @key must be in the
 * table (a literal at every call site). */

/* The whole table with the values in effect, one row per line. g_free() it. */
char *sf_config_dump(void);

#endif /* SF_CONTROL_CONFIG_H */
