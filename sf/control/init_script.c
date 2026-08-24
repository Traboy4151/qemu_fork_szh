/*
 * sf/control/init_script — see init_script.h. Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "sf/control/init_script.h"
#include "sf/control/config.h"
#include "sf/perf/stacks.h"
#include "sf/dump.h"
#include "sf/snap/persist.h"

/* The commands a script line may use. Each takes the rest of the line and
 * returns false when it refused (having already reported why), which is what
 * the fail-stop below turns into an exit. They are the same functions the HMP
 * seats call (sf/sf.c), so a line here and a line typed at the monitor cannot
 * drift apart. */
static bool sf_init_trig(const char *args)
{
    /* mon == NULL: the verb reports to stderr, where the rest of the startup
     * record already is. */
    return sf_stacks_trig_cmd(NULL, args);
}

static const struct {
    const char *verb;
    bool (*fn)(const char *args);
} sf_init_cmds[] = {
    { "sf_perf", sf_stacks_perf_cmd },
    { "sf_trig", sf_init_trig },
    { "sf_dump", sf_dump_cmd },
    { "sf_tag", sf_snap_tag_cmd },
};

void sf_init_script_run(void)
{
    const char *path = sf_config()->init_script;
    g_autofree char *text = NULL;
    g_auto(GStrv) lines = NULL;
    GError *err = NULL;
    unsigned lno = 0, ran = 0;

    if (!path[0]) {
        return;
    }
    if (!g_file_get_contents(path, &text, NULL, &err)) {
        error_report("sf-init: init.script=%s: %s", path, err->message);
        exit(1);
    }
    /* Same `sf-config:` prefix as the table dump: one grep answers "what did this
     * run set", table and script together. */
    fprintf(stderr, "sf-config: init.script %s — the commands below run at "
            "machine_done and are part of this run's effective configuration:\n",
            path);
    lines = g_strsplit(text, "\n", 0);
    for (char **l = lines; *l; l++) {
        char *hash = strchr(*l, '#');
        char *line, *sp;
        const char *args;
        size_t i;

        lno++;
        if (hash) {
            *hash = '\0';
        }
        line = g_strstrip(*l);
        if (!line[0]) {
            continue;
        }
        /* Printed BEFORE it runs, so a line that ends the process names itself. */
        fprintf(stderr, "sf-config:   %s:%u: %s\n", path, lno, line);
        sp = strpbrk(line, " \t");
        args = sp ? sp + 1 : "";
        if (sp) {
            *sp = '\0';
        }
        for (i = 0; i < ARRAY_SIZE(sf_init_cmds); i++) {
            if (!strcmp(line, sf_init_cmds[i].verb)) {
                break;
            }
        }
        if (i == ARRAY_SIZE(sf_init_cmds)) {
            error_report("sf-init: %s:%u: unknown command '%s' — an init script "
                         "takes %s", path, lno, line,
                         "sf_perf / sf_trig / sf_dump / sf_tag");
            exit(1);
        }
        if (!sf_init_cmds[i].fn(args)) {
            error_report("sf-init: %s:%u: command failed — the run stops here "
                         "rather than continue with a setting that did not land",
                         path, lno);
            exit(1);
        }
        ran++;
    }
    /* The `sf_trig` lines edited the registry; this is the boundary that installs
     * it. Standing at machine_done, no vCPU has ever run, so breakpoints land in
     * hardware right now — that is the whole point of doing this here rather than
     * leaving it to the guest's first checkpoint. */
    sf_stacks_triggers_apply();
    fprintf(stderr, "sf-config: init.script %s: %u command(s) ok\n", path, ran);
}
