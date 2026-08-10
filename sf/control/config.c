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
    const char *help;
    char       *cur;        /* value in effect, as written (for `sf_config`) */
} SfCfgItem;

/* THE table. A knob that is not here does not exist: unclaimed keys are fatal.
 * Groups are modules (config-model.md): ctl.* = control-plane behaviour,
 * snap.* = snapshot/restore/cold-start, offer.* = OFFER sink, vm.* = how the
 * process/machine is built. */
static SfCfgItem sf_cfg_table[] = {
    { .key = "ctl.gate", .type = SF_T_ENUM, .def = "allow", .runtime = true,
      .dst = &sf_cfg.gate_mode, .vals = "allow|disable|strict",
      .help = "boundary gate: allow = guest self-drives, disable = always park for the host, strict = a non-stop guest cmd panics" },
    { .key = "ctl.resume_timeout_ms", .type = SF_T_I64, .def = "0", .runtime = true,
      .dst = &sf_cfg.resume_timeout_ms,
      .help = "how long a parked boundary waits for the host, 0 = forever" },
    { .key = "ctl.restore_fail_policy", .type = SF_T_ENUM, .def = "panic", .runtime = true,
      .dst = &sf_cfg.restore_fail_policy, .vals = "panic|notify|pause",
      .help = "restore failure: panic = abort, notify = SF_ST_ERROR + park, pause = vm_stop for triage" },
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
};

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

static int item_set(SfCfgItem *it, const char *val, Error **errp)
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
        /* Every i64 knob so far is a duration; a negative used to be clamped to
         * 0 silently, which hid the typo that produced it. */
        int64_t v = g_ascii_strtoll(val, &end, 0);
        if (!val[0] || *end || v < 0) {
            error_setg(errp, "%s=%s invalid (want an integer >= 0)", it->key, val);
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
    if (item_set(it, val, &err) < 0) {
        error_report("sf-config: %s: %s", origin, error_get_pretty(err));
        exit(1);
    }
}

/* `k = v` per line, `#` starts a comment, blank lines ignored. Deliberately not
 * QEMU's -readconfig: that one needs a [group] header and quoted values. */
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
        g_autofree char *origin = NULL;
        char *hash, *eq, *key, *val;

        lno++;
        hash = strchr(line, '#');
        if (hash) {
            *hash = '\0';
        }
        g_strstrip(line);
        if (!line[0]) {
            continue;
        }
        origin = g_strdup_printf("%s:%d", path, lno);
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
    if (ferror(f)) {
        error_report("sf-config: read error on %s: %s", path, strerror(errno));
        exit(1);
    }
    fclose(f);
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

    for (size_t i = 0; i < ARRAY_SIZE(sf_cfg_table); i++) {
        /* The table's own defaults must parse — a typo there is a build bug. */
        item_set(&sf_cfg_table[i], sf_cfg_table[i].def, &error_abort);
    }
    for (guint i = 0; sf_cfg_files && i < sf_cfg_files->len; i++) {
        load_file(g_ptr_array_index(sf_cfg_files, i));
    }
    for (guint i = 0; sf_cfg_args && i < sf_cfg_args->len; i++) {
        g_autofree char *kv = g_strdup(g_ptr_array_index(sf_cfg_args, i));
        char *eq = strchr(kv, '=');

        if (!eq) {
            error_report("sf-config: -sf %s: want <key>=<value>", kv);
            exit(1);
        }
        *eq = '\0';
        apply_or_die(kv, eq + 1, "-sf");
    }
    sf_cfg_loaded = true;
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
    return item_set(it, val, errp);
}

char *sf_config_dump(void)
{
    GString *s = g_string_new(NULL);

    for (size_t i = 0; i < ARRAY_SIZE(sf_cfg_table); i++) {
        const SfCfgItem *it = &sf_cfg_table[i];
        g_string_append_printf(s, "%-24s = %-12s [%s,%s] %s\n", it->key,
                               (it->cur && it->cur[0]) ? it->cur : "(none)",
                               sf_type_name[it->type],
                               it->runtime ? "runtime" : "boot", it->help);
    }
    return g_string_free(s, false);
}
