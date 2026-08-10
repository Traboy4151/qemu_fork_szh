/*
 * sf/control/config — the sf configuration table (design:
 * tools/sf/arch/config-model.md「一张表 + 分层入口」).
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
 *   4. `sf_config <key> <val>` (HMP) — runtime-tier keys only
 *
 * An unclaimed key is fatal at startup (exit(1), pointing at the closest legal
 * key): a typo used to run the whole batch on the default value and was
 * invisible afterwards. The QEMU process reads no SF_* environment variable —
 * host-side shells and the controller still use env among themselves, but the
 * apparatus' input face is the four entries above.
 *
 * Include qemu/osdep.h before this header. Clean-room: no QEMU-Nyx code.
 */
#ifndef SF_CONTROL_CONFIG_H
#define SF_CONTROL_CONFIG_H

#include "sf/control/channel.h"   /* SfCtlGateMode */

/* How a restore failure is handled (ctl.restore_fail_policy). A failed restore
 * (bad id / engine error) is fatal to the run — never a guest-visible sentinel:
 * the guest is powerless, so fail loud at the host level. */
typedef enum {
    SF_RFP_PANIC = 0,   /* default: error_report + abort */
    SF_RFP_NOTIFY,      /* reply SF_ST_ERROR to the host pipe + park; no chardev -> panic */
    SF_RFP_PAUSE,       /* vm_stop(PAUSED) — freeze the VM for manual triage (HMP/gdb) */
} SfRestoreFailPolicy;

typedef struct {
    char          common_dir[1024];
    char          private_dir[1024];
    int64_t       resume_timeout_ms;   /* 0 = infinite */
    SfCtlGateMode gate_mode;
    SfRestoreFailPolicy restore_fail_policy;
    bool          cold_start_on_boot;
    uint32_t      initial_node;
    char          offer_dir[1024];   /* OFFER self-execute sink; empty = hand fd */
    /* sf-shm HEADER source (single-source: QEMU stamps these into the region).
     * vm.tsc_khz = guest-believed TSC kHz; vm.tsc_scale = perceived-time scale. */
    uint64_t      tsc_khz;
    uint32_t      scale_ppm;      /* scale ×1e6 (1e6 = 1x), numeric for real_sleep */
    char          scale_str[16];  /* raw vm.tsc_scale string, for shell dd */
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

/* Runtime setter for `sf_config <key> <val>` (HMP). Returns 0, or -1 with errp
 * set on an unclaimed key, a bad value, or a boot-tier key (those are fixed
 * before the machine is built and refuse to change afterwards). */
int sf_config_set(const char *key, const char *val, Error **errp);

/* The whole table with the values in effect, one row per line. g_free() it. */
char *sf_config_dump(void);

#endif /* SF_CONTROL_CONFIG_H */
