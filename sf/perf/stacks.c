/*
 * sf/perf/stacks — guest stack sampler sink. See stacks.h. Clean-room.
 */
#include "qemu/osdep.h"
#include <linux/kvm.h>
#include "qemu/error-report.h"
#include "qemu/timer.h"
#include "qemu/main-loop.h"  /* bql_lock/bql_locked: the boundary runs BQL-free */
#include "monitor/monitor.h"  /* monitor_printf: the sf_trig verb */
#include "system/kvm.h"
#include "system/system.h"   /* qemu_add_exit_notifier: final drain */
#include "hw/core/cpu.h"     /* first_cpu / current_cpu: KVM_SF_TRIGGERS is per-vCPU */
#include "sf/kvm_tsc.h"      /* sf_kvm_triggers: the per-vCPU ioctl lives in target/i386 */
#include "sf/perf/stacks.h"
#include "sf/perf/utab.h"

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
/* plan 2026-07-29-02 T5: the identity table, mirrored from KVM on every drain.
 * KVM's copy is append-only and reports its full count each time, so the last
 * harvest's copy is always the complete one — no merging needed here. The cap
 * is the uapi constant, so this buffer and KVM's table cannot disagree. */
static struct kvm_sf_ident g_ident[KVM_SF_IDENT_MAX];
static uint32_t   g_ident_count;
static uint64_t   g_ident_miss;
/* plan 2026-07-31-03: switch-window consistency check counters (see
 * KVM_SF_IDENT_MISATTRIB in linux-headers/linux/kvm.h). Same
 * read-every-drain-keep-the-last-value pattern as g_ident_miss above —
 * these are KVM-side cumulative counters, not deltas. */
static uint64_t   g_ident_misattrib;
static uint64_t   g_ident_no_anchor;
static uint32_t   g_ident_mode;   /* KVM_SF_IDENT_* as armed */

/* plan 2026-08-09-01: the breakpoint trigger set. `g_trig` is what the operator
 * has ASKED for; KVM only learns about it at a CHECKPOINT boundary, so a change
 * made over HMP mid-run lands at a definite point instead of somewhere inside
 * whatever the guest was doing. g_trig_dr7 is KVM's answer from the last push —
 * 0 means nothing of ours is armed in hardware. */
static struct kvm_sf_triggers g_trig;
static bool     g_trig_dirty;
static uint64_t g_trig_dr7;
static uint8_t  g_trig_next_id = 1;   /* 0 is the hrtimer trigger's id */
/* plan 2026-08-09-01 S2c: the hrtimer trigger is part of the same set, id 0. It
 * lives in its own variable rather than in g_trig[] because the hardware differs
 * — KVM takes it through KVM_SF_PERF_TIMER (VM scope, software timer) while the
 * breakpoints go through the per-vCPU KVM_SF_TRIGGERS, and because trig[i] owning
 * DR<i> is what makes a #DB's DR6 bit name its trigger with no side table. What
 * is unified is the model the operator sees: one `sf_trig` verb, one id space. */
static uint32_t g_trig_hz;
static bool     g_trig_hz_dirty;
/* plan 2026-08-09-01 S4:断点触发器的**轮窗口**。事件流是全量因果边,不是采样 —— 要的是
 * 稳态里的几轮,不是整趟。前几轮还是 warmup(cold-start 后的第一批 restore 明显更贵),所以
 * 由 host 数着 checkpoint 边界:到第 g_win_at 个才装上断点,再过 g_win_len 个就卸下。
 * 0 = 不用窗口(env 里的断点在第一个边界就装上,S3 的行为)。timer 触发器不受影响。 */
static uint32_t g_win_at, g_win_len;
static uint64_t g_cp_seq;          /* 走过的 checkpoint 边界数 = 轮数 */
static bool     g_trig_held;       /* 断点集合已解析但按窗口压着没下发 */
static FILE    *g_marks;           /* 每轮一行:轮号 + 当时的取样计数,给读侧切轮用 */

/* The sf_trig verbs report through the monitor when a human typed them and to
 * stderr when SF_PERF_TRIG did at startup — a parse error that only a monitor
 * would have seen is a run that samples nothing and says nothing. */
static G_GNUC_PRINTF(2, 3) void sf_trig_msg(Monitor *mon, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    if (mon) {
        monitor_vprintf(mon, fmt, ap);
    } else {
        vfprintf(stderr, fmt, ap);
    }
    va_end(ap);
}

/* x86 register-number order (VCPU_REGS_*), which is also the instruction
 * encoding order — index == the number KVM_SF_TRIGGERS wants. */
static const char *const sf_trig_regs[16] = {
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
    "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15",
};

static int sf_trig_reg(const char *name)
{
    for (int i = 0; i < 16; i++) {
        if (!strcmp(name, sf_trig_regs[i])) {
            return i;
        }
    }
    return -1;
}

void sf_stacks_triggers_apply(void)
{
    struct kvm_sf_triggers t;
    bool take_bql;
    int r;

    /* The hrtimer trigger goes first and goes anywhere: it is VM-scope and needs
     * no parked vCPU, which is what lets sf_stacks_init push a boot-time
     * `timer:` trigger before any vCPU exists. Without that, every profile would
     * start at the first CHECKPOINT and boot — the part of the run this project
     * measures most — would go unsampled. */
    if (g_trig_hz_dirty) {
        uint32_t hz = g_trig_hz;

        g_trig_hz_dirty = false;
        r = kvm_vm_ioctl(kvm_state, KVM_SF_PERF_TIMER, &hz);
        if (r < 0) {
            error_report("sf-stacks: KVM_SF_PERF_TIMER(hz=%u) failed: %s",
                         hz, strerror(-r));
            exit(1);
        }
        fprintf(stderr, "sf-stacks: timer trigger hz=%u\n", hz);
    }
    /* 每个 CHECKPOINT 边界走一次这里,所以这就是"第几轮"的唯一权威计数点。标记行让读侧能
     * 按轮切事件流,而不是靠时间戳去猜边界(restore 只有几 ms,时间上根本切不开)。 */
    g_cp_seq++;
    if (g_marks) {
        struct kvm_sf_perf_harvest h = { .buf = (uint64_t)(uintptr_t)g_batch, .cap = 0 };
        uint64_t taken = 0;

        /* cap=0 只取计数、不消费 ring(sf_stacks_init 用同一招读 arm 基线)。 */
        if (kvm_vm_ioctl(kvm_state, KVM_SF_PERF_HARVEST, &h) == 0) {
            taken = h.taken;
        }
        fprintf(g_marks, "%" PRIu64 "\t%" PRIu64 "\t%s\n", g_cp_seq, taken,
                g_trig_held ? "held" : (g_trig.n ? "armed" : "off"));
        fflush(g_marks);   /* 跑挂时这份标记还得能读 */
    }
    /* 窗口到点:装上 / 卸下。两个动作都只是把期望集合置脏,下面照原路下发。 */
    if (g_win_at && g_trig_held && g_cp_seq >= g_win_at) {
        g_trig_held = false;
        g_trig_dirty = true;
        fprintf(stderr, "sf-stacks: trigger window OPEN at round %" PRIu64
                " (n=%u)\n", g_cp_seq, g_trig.n);
    } else if (g_win_at && !g_trig_held && g_win_len && g_trig.n &&
               g_cp_seq >= (uint64_t)g_win_at + g_win_len) {
        g_trig.n = 0;
        g_trig_dirty = true;
        fprintf(stderr, "sf-stacks: trigger window CLOSE at round %" PRIu64 "\n", g_cp_seq);
    }
    /* Unlocked peek. g_trig_dirty is set by the monitor thread under the BQL, so
     * the worst a stale read here can do is defer the change by one boundary. */
    if (!g_trig_dirty) {
        return;
    }
    /* Breakpoints need this vCPU parked (below). At machine_init_done there is
     * no vCPU at all, so a boot-time breakpoint from SF_PERF_TRIG stays pending
     * until the first CHECKPOINT — announced there, not silently. */
    if (!current_cpu) {
        return;
    }
    /* The CHECKPOINT boundary runs BQL-free (lockless_io) while `sf_trig` edits
     * the set from the monitor thread under the BQL — so the COPY has to be
     * locked, or a half-written set gets installed in hardware. Same
     * take-if-not-held shape the snapshot/restore cases in sf/checkpoint.c use
     * (TCG enters the I/O path with the BQL already held). The ioctl itself is
     * outside the lock: it touches only this vCPU. */
    take_bql = !bql_locked();
    if (take_bql) {
        bql_lock();
    }
    t = g_trig;
    g_trig_dirty = false;
    if (take_bql) {
        bql_unlock();
    }
    /* Per-vCPU ioctl, and it must run on that vCPU's own thread with the vCPU out
     * of KVM_RUN — from any other thread it would block on vcpu->mutex until the
     * vCPU exits, which for a running guest is never. The CHECKPOINT boundary is
     * exactly that: current_cpu is the parked vCPU (sf_cp_write refuses to run
     * anywhere else), which is why this has one caller and it is there. */
    r = sf_kvm_triggers(current_cpu, &t);
    if (r < 0) {
        /* A trigger that silently did not arm looks exactly like a trigger whose
         * site never executes, and the run it spoils is minutes long. */
        error_report("sf-stacks: KVM_SF_TRIGGERS(n=%u) failed: %s", t.n, strerror(-r));
        exit(1);
    }
    g_trig_dr7 = t.dr7;
    fprintf(stderr, "sf-stacks: triggers applied n=%u dr7=0x%" PRIx64 "\n",
            t.n, g_trig_dr7);
}

static void sf_trig_list(Monitor *mon)
{
    sf_trig_msg(mon, "sf_trig: %u trigger(s), dr7=0x%" PRIx64 "%s\n",
                   g_trig.n + (g_trig_hz ? 1 : 0), g_trig_dr7,
                   (g_trig_dirty || g_trig_hz_dirty) ? " (pending)" : "");
    if (g_trig_hz) {
        sf_trig_msg(mon, "  id=0 timer:%u\n", g_trig_hz);
    }
    for (uint32_t i = 0; i < g_trig.n; i++) {
        const struct kvm_sf_trigger *tr = &g_trig.trig[i];

        sf_trig_msg(mon, "  id=%u addr=0x%" PRIx64 " collect=%u", tr->id,
                       (uint64_t)tr->addr, tr->n_collect);
        for (uint32_t j = 0; j < tr->n_collect; j++) {
            const struct kvm_sf_collect *c = &tr->collect[j];

            sf_trig_msg(mon, " %s:%d", sf_trig_regs[c->reg], (int)c->off[0]);
            for (uint32_t k = 1; k < c->n_off; k++) {
                sf_trig_msg(mon, ".%d", (int)c->off[k]);
            }
            sf_trig_msg(mon, ":%u", c->width);
        }
        sf_trig_msg(mon, "\n");
    }
}

/* `<reg>:<off>[.<off>...]:<width>` — one rich-collector reading. The offsets are
 * a dereference chain: all but the last are 8-byte pointer hops (see struct
 * kvm_sf_collect). A single offset is the flat case, so the old two-colon syntax
 * keeps working unchanged. Offsets are signed and accept 0x; width is 1/2/4/8
 * (KVM re-checks everything — this is only for a readable message). */
static bool sf_trig_parse_collect(Monitor *mon, char *spec, struct kvm_sf_collect *out)
{
    static const char *want = "want <reg>:<off>[.<off>...]:<width>";
    g_auto(GStrv) offs = NULL;
    char *off_s, *w_s, *end;
    int reg;
    guint64 w;
    guint n;

    off_s = strchr(spec, ':');
    w_s = off_s ? strrchr(off_s + 1, ':') : NULL;
    if (!off_s || !w_s) {
        sf_trig_msg(mon, "sf_trig: bad collect '%s' — %s\n", spec, want);
        return false;
    }
    *off_s++ = '\0';
    *w_s++ = '\0';
    reg = sf_trig_reg(spec);
    if (reg < 0) {
        sf_trig_msg(mon, "sf_trig: unknown register '%s'\n", spec);
        return false;
    }
    offs = g_strsplit(off_s, ".", 0);
    n = g_strv_length(offs);
    if (!n || n > KVM_SF_DEREF_MAX) {
        sf_trig_msg(mon, "sf_trig: %u offsets in '%s' — 1..%d (each but the last "
                       "is a pointer hop)\n", n, off_s, KVM_SF_DEREF_MAX);
        return false;
    }
    memset(out, 0, sizeof(*out));
    for (guint i = 0; i < n; i++) {
        gint64 off = g_ascii_strtoll(offs[i], &end, 0);

        if (!offs[i][0] || *end || off < INT32_MIN || off > INT32_MAX) {
            sf_trig_msg(mon, "sf_trig: bad offset '%s'\n", offs[i]);
            return false;
        }
        out->off[i] = (int32_t)off;
    }
    w = g_ascii_strtoull(w_s, &end, 0);
    if (*end || (w != 1 && w != 2 && w != 4 && w != 8)) {
        sf_trig_msg(mon, "sf_trig: bad width '%s' — want 1|2|4|8\n", w_s);
        return false;
    }
    out->reg = (uint8_t)reg;
    out->width = (uint8_t)w;
    out->n_off = (uint8_t)n;
    return true;
}

bool sf_stacks_trig_cmd(Monitor *mon, const char *args)
{
    g_autofree char *line = g_strdup(args ?: "");
    g_auto(GStrv) tok = g_strsplit_set(line, " \t", 0);
    g_autoptr(GPtrArray) w = g_ptr_array_new();

    for (char **p = tok; *p; p++) {
        if (**p) {
            g_ptr_array_add(w, *p);
        }
    }
    if (w->len == 0 || !strcmp(g_ptr_array_index(w, 0), "list")) {
        sf_trig_list(mon);
        return true;
    }
    if (g_fd < 0) {
        /* Triggers feed the session's ring; with no session there is nothing for
         * an event to land in. Say so rather than arm hardware for nobody. */
        sf_trig_msg(mon, "sf_trig: no perf session is open (SF_PERF_OUT)\n");
        return false;
    }
    if (!strcmp(g_ptr_array_index(w, 0), "add")) {
        struct kvm_sf_trigger *tr;
        char *end;

        if (w->len < 2) {
            sf_trig_msg(mon, "sf_trig: add timer:<hz> | add <addr> "
                        "[<reg>:<off>[.<off>...]:<width>]...\n");
            return false;
        }
        /* The frequency sampler is a trigger like any other, added and removed
         * with the same verb. It carries id 0 — the id a record already uses for
         * "produced by the hrtimer" — so there is one id space, not two. */
        if (g_str_has_prefix(g_ptr_array_index(w, 1), "timer:")) {
            const char *hz_s = (char *)g_ptr_array_index(w, 1) + 6;
            uint64_t hz = g_ascii_strtoull(hz_s, &end, 0);

            if (w->len > 2) {
                sf_trig_msg(mon, "sf_trig: the timer trigger takes no collect items "
                            "— it samples the stack it is standing on\n");
                return false;
            }
            if (!*hz_s || *end || !hz || hz > 100000) {
                sf_trig_msg(mon, "sf_trig: bad rate '%s' — want 1..100000\n", hz_s);
                return false;
            }
            if (g_trig_hz) {
                sf_trig_msg(mon, "sf_trig: the timer trigger is already registered "
                            "at %u Hz — `del 0` first (one rate, one id)\n", g_trig_hz);
                return false;
            }
            g_trig_hz = (uint32_t)hz;
            g_trig_hz_dirty = true;
            sf_trig_msg(mon, "sf_trig: added id=0 timer:%u — takes effect at the "
                        "next checkpoint\n", g_trig_hz);
            return true;
        }
        if (g_trig.n >= KVM_SF_TRIG_MAX) {
            sf_trig_msg(mon, "sf_trig: all %d breakpoint slots are taken "
                           "(hardware debug registers)\n", KVM_SF_TRIG_MAX);
            return false;
        }
        if (w->len - 2 > KVM_SF_COLLECT_MAX) {
            sf_trig_msg(mon, "sf_trig: at most %d collect items per trigger\n",
                           KVM_SF_COLLECT_MAX);
            return false;
        }
        tr = &g_trig.trig[g_trig.n];
        memset(tr, 0, sizeof(*tr));
        tr->addr = g_ascii_strtoull(g_ptr_array_index(w, 1), &end, 0);
        if (*end || !tr->addr) {
            sf_trig_msg(mon, "sf_trig: bad address '%s'\n",
                           (char *)g_ptr_array_index(w, 1));
            return false;
        }
        for (guint i = 2; i < w->len; i++) {
            if (!sf_trig_parse_collect(mon, g_ptr_array_index(w, i),
                                       &tr->collect[i - 2])) {
                return false;
            }
        }
        tr->n_collect = (uint8_t)(w->len - 2);
        /* Ids are never reused within a run: a `.sfstk` reader joins events to
         * triggers by id, so recycling one would silently merge two sites. */
        if (!g_trig_next_id) {
            g_trig_next_id = 1;         /* wrapped; 0 stays the hrtimer's */
        }
        tr->id = g_trig_next_id++;
        g_trig.n++;
        g_trig_dirty = true;
        sf_trig_msg(mon, "sf_trig: added id=%u addr=0x%" PRIx64
                       " collect=%u — takes effect at the next checkpoint\n",
                       tr->id, (uint64_t)tr->addr, tr->n_collect);
        return true;
    }
    if (!strcmp(g_ptr_array_index(w, 0), "del")) {
        const char *what = w->len > 1 ? g_ptr_array_index(w, 1) : "";
        char *end;
        uint64_t id;

        if (!strcmp(what, "all")) {
            g_trig.n = 0;
            g_trig_dirty = true;
            g_trig_hz = 0;              /* "all" means all: the timer trigger too */
            g_trig_hz_dirty = true;
            sf_trig_msg(mon, "sf_trig: all removed — takes effect at the next checkpoint\n");
            return true;
        }
        id = g_ascii_strtoull(what, &end, 0);
        if (!*what || *end) {
            sf_trig_msg(mon, "sf_trig: del <id>|all\n");
            return false;
        }
        if (id == 0) {
            if (!g_trig_hz) {
                sf_trig_msg(mon, "sf_trig: the timer trigger is not registered\n");
                return false;
            }
            g_trig_hz = 0;
            g_trig_hz_dirty = true;
            sf_trig_msg(mon, "sf_trig: removed id=0 (timer) — takes effect at the "
                        "next checkpoint\n");
            return true;
        }
        for (uint32_t i = 0; i < g_trig.n; i++) {
            if (g_trig.trig[i].id == id) {
                g_trig.trig[i] = g_trig.trig[g_trig.n - 1];
                g_trig.n--;
                g_trig_dirty = true;
                sf_trig_msg(mon, "sf_trig: removed id=%" PRIu64
                               " — takes effect at the next checkpoint\n", id);
                return true;
            }
        }
        sf_trig_msg(mon, "sf_trig: no trigger with id=%" PRIu64 "\n", id);
        return false;
    }
    sf_trig_msg(mon, "sf_trig: [list] | add timer:<hz> "
                   "| add <addr> [<reg>:<off>[.<off>...]:<width>]... | del <id>|all\n");
    return false;
}

static void sf_stacks_drain(void)
{
    for (;;) {
        struct kvm_sf_perf_harvest h = {
            .buf = (uint64_t)(uintptr_t)g_batch,
            .cap = SF_STACK_BATCH,
            .ident_buf = (uint64_t)(uintptr_t)g_ident,
            .ident_cap = KVM_SF_IDENT_MAX,
        };
        ssize_t want;
        int r = kvm_vm_ioctl(kvm_state, KVM_SF_PERF_HARVEST, &h);

        if (r < 0) {
            error_report("sf-stacks: harvest failed: %s", strerror(-r));
            return;
        }
        /* Take the table before the early-out: identities can be added by a
         * sample that was itself dropped for ring-full, and slot numbers in
         * already-written records must resolve either way. */
        if (h.ident_count > KVM_SF_IDENT_MAX) {
            /* Truncating would leave written samples pointing at slots the file
             * never carries — an unresolvable id reads as corruption later.
             * Reachable only against a kvm module built with a LARGER cap than
             * this header's (both sides size off KVM_SF_IDENT_MAX). */
            error_report("sf-stacks: identity table overflow (%u slots > %u) — "
                         "kvm module and QEMU disagree on KVM_SF_IDENT_MAX",
                         h.ident_count, KVM_SF_IDENT_MAX);
            exit(1);
        }
        g_ident_count = h.ident_count;
        g_ident_miss = h.ident_miss;
        g_ident_misattrib = h.ident_misattrib;
        g_ident_no_anchor = h.ident_no_anchor;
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
             * leaving it armed would keep kicking the vCPU on every timer tick
             * (pure perturbation) with nobody collecting. The truncated file
             * has no trailer, which is the designed "cannot audit" outcome. */
            struct kvm_sf_perf_arm off = { .on = 0 };

            error_report("sf-stacks: short write, disarming: %s", strerror(errno));
            kvm_vm_ioctl(kvm_state, KVM_SF_PERF_ARM, &off);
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

void sf_stacks_ident_flush(void)
{
    int r;

    /* Nothing cached to drop: identity off, or exact mode (which re-reads the
     * comm on every sample and therefore never consults the cache). */
    if (g_fd < 0 || g_ident_mode != KVM_SF_IDENT_CACHED) {
        return;
    }
    r = kvm_vm_ioctl(kvm_state, KVM_SF_IDENT_FLUSH, 0);
    if (r < 0) {
        /* Silently keeping a stale cache is the failure this call exists to
         * prevent: a recycled pgd would attribute a new process's frames to the
         * dead one, and nothing downstream could tell. */
        error_report("sf-stacks: KVM_SF_IDENT_FLUSH failed: %s — rebuild and hot-swap "
                     "the kvm modules (vendor/linux/sf-kvm-npt-dbit/build-and-load.sh)",
                     strerror(-r));
        exit(1);
    }
}

bool sf_stacks_flush(void)
{
    struct kvm_sf_perf_arm off = { .on = 0 };
    struct kvm_sf_perf_harvest h = { .buf = (uint64_t)(uintptr_t)g_batch, .cap = 0 };
    int cpl;

    if (g_fd < 0) {
        return false;
    }
    kvm_vm_ioctl(kvm_state, KVM_SF_PERF_ARM, &off);
    sf_stacks_drain();
    /* cap=0 harvests nothing but returns the counters — a drop is a hole in the
     * profile, so say so rather than let a thinner-than-expected result pass. */
    if (kvm_vm_ioctl(kvm_state, KVM_SF_PERF_HARVEST, &h) == 0) {
        SfStackFileTrailer tr;

        if (h.dropped) {
            error_report("sf-stacks: WARNING %" PRIu64 " samples dropped (ring too small "
                         "or SF_PERF_FLUSH_MS too long)", (uint64_t)h.dropped);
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
        /* plan 2026-07-26-02: the trailer carries the end-of-run counters so an
         * offline self-consistency check needs no live QEMU/ioctl to read them. */
        memcpy(tr.magic, SF_STACK_FILE_TRAILER_MAGIC, sizeof(tr.magic));
        tr.end_tsc_wall = h.now_tsc_wall;
        tr.end_cyc_guest = h.now_cyc_guest;
        tr.taken = h.taken;
        tr.dropped = h.dropped;
        if (write(g_fd, &tr, sizeof(tr)) != sizeof(tr)) {
            error_report("sf-stacks: trailer write failed: %s", strerror(errno));
        }
    }
    /* plan 2026-07-29-02 T5: the identity section, after the trailer. Written
     * whenever identity was armed — including with zero entries, because "the
     * section is absent" and "no process was ever resolved" are different
     * failures and the reader must be able to tell them apart. */
    if (g_ident_mode != KVM_SF_IDENT_OFF) {
        SfStackFileIdentHdr ih = { 0 };
        size_t n = g_ident_count * sizeof(g_ident[0]);

        memcpy(ih.magic, SF_STACK_FILE_IDENT_MAGIC, sizeof(ih.magic));
        ih.count = g_ident_count;
        ih.entry_bytes = sizeof(g_ident[0]);
        if (write(g_fd, &ih, sizeof(ih)) != sizeof(ih) ||
            (n && write(g_fd, g_ident, n) != (ssize_t)n)) {
            error_report("sf-stacks: identity section write failed: %s", strerror(errno));
        }
        fprintf(stderr, "sf-stacks: %u process identities (%" PRIu64 " samples "
                "unresolved)\n", g_ident_count, g_ident_miss);
        /* plan 2026-07-31-03: switch-window consistency check verdict. Shout
         * like the frame-table/top-of-stack counters above, not a trailer
         * field — same "diagnostic, not part of the sample stream" treatment
         * as g_ident_miss just above. misattrib withheld a real chain's
         * identity on purpose (see KVM_SF_IDENT_MISATTRIB); no_anchor is the
         * check's known blind spot (the syscall entry/exit crossing has no
         * pt_regs to verify against) passing through unchecked. */
        if (g_ident_misattrib || g_ident_no_anchor) {
            fprintf(stderr, "sf-stacks: switch-window check: %" PRIu64
                    " misattributed (identity withheld), %" PRIu64
                    " crossed with no anchor to check (resolved anyway)\n",
                    g_ident_misattrib, g_ident_no_anchor);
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
    /* plan 2026-08-09-01 S2c: SF_STACK_* became SF_PERF_*, and the rate stopped
     * being a session setting — it is a trigger now (SF_PERF_TRIG=timer:<hz>).
     * The old names are refused rather than ignored: a recipe still exporting
     * SF_STACK_HZ would otherwise produce a run with no profile and no complaint,
     * which is the exact failure this rig has been bitten by before. */
    static const char *const retired[] = {
        "SF_STACK_HZ", "SF_STACK_OUT", "SF_STACK_FRAMES",
        "SF_STACK_RING", "SF_STACK_FLUSH_MS", "SF_STACK_IDENT",
    };
    const char *out = getenv("SF_PERF_OUT");
    const char *trig_s = getenv("SF_PERF_TRIG");
    const char *ftab_path;
    const char *koff_path;
    struct kvm_sf_perf_arm arm = { 0 };
    struct kvm_sf_perf_harvest h0;
    SfStackFileHdr hdr = { 0 };   /* pad must go out as 0 */
    g_autofree char *path = NULL;
    g_autofree char *path2 = NULL;
    int r;

    for (size_t i = 0; i < ARRAY_SIZE(retired); i++) {
        if (getenv(retired[i])) {
            error_report("sf-stacks: %s is retired (plan 2026-08-09-01 S2c) — "
                         "SF_STACK_* are now SF_PERF_*, and SF_STACK_HZ=<n> is now "
                         "SF_PERF_TRIG=timer:<n>", retired[i]);
            exit(1);
        }
    }
    /* The output file IS the session: no path, nothing to open, no ring. Triggers
     * are a separate question (SF_PERF_TRIG, or `sf_trig add` later on). */
    if (!out || !out[0]) {
        return;
    }

    arm.on = 1;
    arm.max_frames = (uint32_t)strtoul(getenv("SF_PERF_FRAMES") ?: "0", NULL, 10);
    /* plan 2026-07-29-02 T5: process identity. Needs this guest kernel's struct
     * offsets ($(KDIR)/vmlinux.sfkoff, build.mk `koff`), so an unset
     * SF_KERNEL_OFFSETS means identity off — same shape as SF_FRAME_TABLE: the
     * profile is still valid, user frames just carry no process. A path that IS
     * set but unusable is a hard error. SF_PERF_IDENT picks the mode
     * (exact|cached, default exact); costs are in plan 07-29-02 T5. */
    koff_path = getenv("SF_KERNEL_OFFSETS");
    if (koff_path && *koff_path) {
        const char *mode = getenv("SF_PERF_IDENT") ?: "exact";
        g_autofree char *blob = NULL;
        GError *err = NULL;
        char *line;

        if (!strcmp(mode, "exact")) {
            arm.ident_mode = KVM_SF_IDENT_EXACT;
        } else if (!strcmp(mode, "cached")) {
            arm.ident_mode = KVM_SF_IDENT_CACHED;
        } else {
            error_report("sf-stacks: SF_PERF_IDENT=\"%s\" — want exact|cached", mode);
            exit(1);
        }
        if (!g_file_get_contents(koff_path, &blob, NULL, &err)) {
            error_report("sf-stacks: SF_KERNEL_OFFSETS=%s: %s", koff_path, err->message);
            exit(1);
        }
        /* The generator stamps its format as the first line. Checking it is the
         * only defense against key-name drift the offset checks below can't
         * see: `current_task` missing reads the same as a legitimate offset 0. */
        if (!g_str_has_prefix(blob, "# sf-koffsets 1\n")) {
            error_report("sf-stacks: %s does not start with \"# sf-koffsets 1\" — "
                         "regenerate it (tools/sf/analysis/gen_kernel_offsets.py, "
                         "build.mk `koff`)", koff_path);
            exit(1);
        }
        for (line = strtok(blob, "\n"); line; line = strtok(NULL, "\n")) {
            unsigned long v;
            char key[64];

            if (sscanf(line, "%63s %lu", key, &v) != 2 || key[0] == '#') {
                continue;
            }
            if (!strcmp(key, "pcpu_hot_percpu")) {
                arm.koff_pcpu_hot = (uint32_t)v;
            } else if (!strcmp(key, "current_task")) {
                arm.koff_current_task = (uint32_t)v;
            } else if (!strcmp(key, "task_group_leader")) {
                arm.koff_group_leader = (uint32_t)v;
            } else if (!strcmp(key, "task_comm")) {
                arm.koff_task_comm = (uint32_t)v;
            } else if (!strcmp(key, "task_comm_len")) {
                arm.koff_comm_len = (uint32_t)v;
            } else if (!strcmp(key, "task_stack")) {
                arm.koff_task_stack = (uint32_t)v;
            } else if (!strcmp(key, "task_tgid")) {
                arm.koff_task_tgid = (uint32_t)v;
            }
        }
        /* pcpu_hot at 0 would be as wrong as a missing key (it is a real per-cpu
         * offset), current_task at 0 is legitimately its first member.
         * task_stack (plan 2026-07-31-03) has no such exception: struct
         * thread_info must be task_struct's first member (asm reads it that
         * way), so `stack` right after it is never legitimately at offset 0. */
        /* task_tgid shares task_stack's no-zero-exception argument: struct
         * thread_info is task_struct's first member, so no real field after
         * it sits at offset 0. */
        if (!arm.koff_pcpu_hot || !arm.koff_group_leader || !arm.koff_task_comm ||
            !arm.koff_comm_len || !arm.koff_task_stack || !arm.koff_task_tgid) {
            error_report("sf-stacks: %s is missing offsets (regenerate with "
                         "tools/sf/analysis/gen_kernel_offsets.py)", koff_path);
            exit(1);
        }
        g_ident_mode = arm.ident_mode;
        fprintf(stderr, "sf-stacks: process identity %s (offsets from %s)\n",
                mode, koff_path);
    }
    arm.ring_cap = (uint32_t)strtoul(getenv("SF_PERF_RING") ?: "0", NULL, 10);
    g_period_ms = (int64_t)strtoll(getenv("SF_PERF_FLUSH_MS") ?: "100", NULL, 10);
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

    /* plan 2026-07-29-02 T8.2: the user-space frame table union (SFUTAB1), one
     * upload covering every binary the maps artifact knows about. Same "unset is
     * legal, set-but-broken is fatal" convention as SF_FRAME_TABLE above; see
     * sf/perf/utab.h. Must land before KVM_SF_PERF_ARM for the same reason the
     * kernel table does — KVM only accepts a table upload while disarmed. */
    sf_utab_init();

    /* plan 2026-07-26-02: arm BEFORE the header write (was after) — the header
     * now carries the arm baseline/tsc_khz, which only exist once armed. */
    g_batch = g_malloc(SF_STACK_BATCH * sizeof(struct kvm_sf_stack_sample));
    r = kvm_vm_ioctl(kvm_state, KVM_SF_PERF_ARM, &arm);
    if (r < 0) {
        error_report("sf-stacks: KVM_SF_PERF_ARM failed: %s (sf-kvm patch with the "
                     "stack sampler loaded?)", strerror(-r));
        exit(1);
    }

    /* cap=0 harvests no records but still returns the counters — same trick
     * sf_stacks_exit() uses. This is the only place these two values are
     * read; they never change again until the next arm. */
    h0 = (struct kvm_sf_perf_harvest){ .buf = (uint64_t)(uintptr_t)g_batch, .cap = 0 };
    r = kvm_vm_ioctl(kvm_state, KVM_SF_PERF_HARVEST, &h0);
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

    /* plan 2026-08-09-01: probe the triggers ioctl once, with an empty set. It is
     * also the record-layout handshake — this QEMU writes SFSTACK8 records
     * (trig_id + collect[], a BIGGER record than SFSTACK7), and a kvm module
     * without KVM_SF_TRIGGERS is a module that still writes the old ones. Nothing
     * downstream would notice: the harvest ioctl number did not change, so the
     * module would happily fill each 632-byte slot with 600 bytes of sample and
     * 32 bytes of the next one. -ENOTTY here is the only place that is visible. */
    {
        /* The one place this is issued off the vCPU's own thread. Safe only here:
         * sf_stacks_init runs at machine_init_done, before vm_start, so no vCPU is
         * inside KVM_RUN holding the mutex this would otherwise wait on. An empty
         * set is also a no-op on the hardware, so nothing is left armed. */
        struct kvm_sf_triggers probe = { .n = 0 };

        r = sf_kvm_triggers(first_cpu, &probe);
        if (r < 0) {
            error_report("sf-stacks: KVM_SF_TRIGGERS probe failed: %s — rebuild and "
                         "hot-swap the kvm modules (vendor/linux/sf-kvm-npt-dbit/"
                         "build-and-load.sh); this QEMU writes SFSTACK8 records that "
                         "an older module does not produce", strerror(-r));
            exit(1);
        }
    }

    /* Probe the dump-window ioctl once, here, rather than discovering at the first
     * dump that this kvm module does not have it: a missing suppression is silent
     * (the detour's frames land in the profile as if they were measured work), and
     * the run it would spoil is minutes in by then. */
    sf_stacks_dump_window(false);

    qemu_add_exit_notifier(&sf_stacks_exit_notifier);
    g_timer = timer_new_ms(QEMU_CLOCK_REALTIME, sf_stacks_tick, NULL);
    timer_mod(g_timer, qemu_clock_get_ms(QEMU_CLOCK_REALTIME) + g_period_ms);
    fprintf(stderr, "sf-stacks: armed frames=%u ring=%u flush=%" PRId64 "ms "
                     "rec_bytes=%u tsc_khz=%u -> %s\n",
            hdr.max_frames, arm.ring_cap ?: 16384, g_period_ms,
            hdr.rec_bytes, hdr.tsc_khz, path);

    /* plan 2026-08-09-01 S4:`SF_PERF_TRIG_AT=<起始轮>:<轮数>` —— 断点不在第一个边界就装,
     * 而是等到第 <起始轮> 个 CHECKPOINT 再装、过 <轮数> 个就卸。事件流是全量因果边,要的是
     * 稳态里的几轮:前几轮是 warmup,整趟又会把载体多做的那一段淹进累积量里。timer 不受影响
     * (它要从头采,剖面才有完整的时间轴)。同时开一份 `<SF_PERF_OUT>.marks`,每个边界一行,
     * 读侧据此按轮切事件流 —— restore 只有几 ms,靠时间戳切不开轮。 */
    {
        const char *at = getenv("SF_PERF_TRIG_AT");

        if (at && *at) {
            char *end;

            g_win_at = (uint32_t)strtoul(at, &end, 10);
            g_win_len = (*end == ':') ? (uint32_t)strtoul(end + 1, &end, 10) : 0;
            if (*end || !g_win_at || !g_win_len) {
                error_report("sf-stacks: SF_PERF_TRIG_AT=\"%s\" — 要 <起始轮>:<轮数>,两者都 >0", at);
                exit(1);
            }
            g_trig_held = true;   /* 压住,等窗口到点再下发 */
        }
        path2 = g_strdup_printf("%s.%d.marks", out, getpid());
        g_marks = fopen(path2, "w");
        if (!g_marks) {
            error_report("sf-stacks: open %s: %s", path2, strerror(errno));
            exit(1);
        }
        fprintf(g_marks, "# round\ttaken\tstate\n");
    }

    /* Triggers come last: the session — ring, tables, time origin — has to exist
     * before anything can fire into it. SF_PERF_TRIG is a `;`-separated list of
     * `sf_trig add` arguments, i.e. the scaffolding form of typing the verb, so
     * there is one syntax and one parser rather than a privileged env for the
     * timer and a monitor-only path for everything else. */
    if (trig_s && *trig_s) {
        g_auto(GStrv) specs = g_strsplit(trig_s, ";", 0);

        for (char **p = specs; *p; p++) {
            g_autofree char *cmd = NULL;

            if (!**p) {
                continue;
            }
            cmd = g_strdup_printf("add %s", *p);
            if (!sf_stacks_trig_cmd(NULL, cmd)) {
                error_report("sf-stacks: SF_PERF_TRIG: bad trigger \"%s\"", *p);
                exit(1);
            }
        }
        /* 推 timer(VM 作用域,立即)。断点要么等第一个 CHECKPOINT(无窗口),要么被
         * g_trig_held 压到窗口起点 —— 两种都由 apply 那条路统一处理。 */
        if (g_trig_held) {
            g_trig_dirty = false;      /* 压住:等 g_win_at 到点再置脏 */
            fprintf(stderr, "sf-stacks: %u breakpoint trigger(s) held until round %u"
                    " (window %u..%u)\n", g_trig.n, g_win_at, g_win_at, g_win_at + g_win_len);
        }
        sf_stacks_triggers_apply();
    }
}
