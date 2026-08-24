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
#include "system/runstate.h" /* runstate_is_running: is any vCPU inside KVM_RUN */
#include "hw/core/cpu.h"     /* first_cpu / current_cpu: KVM_SF_TRIGGERS is per-vCPU */
#include "sf/kvm_tsc.h"      /* sf_kvm_triggers: the per-vCPU ioctl lives in target/i386 */
#include "sf/perf/stacks.h"
#include "sf/control/config.h"   /* the perf.* rows of the config table */
#include "sf/perf/utab.h"

#define SF_STACK_BATCH 4096    /* max records drained per ioctl */
/* plan 2026-08-18-02: records are variable-length, so the batch buffer is sized
 * in BYTES — for the worst case, every record in the batch being a max-size one.
 * The kernel fills it up to whichever bound it hits first (records or bytes) and
 * leaves the rest in the ring for the next call. */
#define SF_STACK_BATCH_BYTES ((size_t)SF_STACK_BATCH * SF_STACK_MAX_REC)
#define SF_STACK_MAX_REC (sizeof(struct kvm_sf_stack_sample) + \
                          8ul * KVM_SF_STACK_MAX_FRAMES)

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
/* The session's output path PREFIX as armed — from perf.out, or from `sf_perf arm
 * out=`. Anything landing an artifact beside the session (sf/dump.c's maps) reads
 * THIS, not the conf key: the two agree only when the session came from conf. */
static char       g_out[1024];
/* 内核帧表装进 KVM 没有。这是 sf_wtab_required_or_die() 的判据之一 —— 判**装载状态**,
 * 不判 conf 键给没给:表有两条来路(conf 与控制通道),而 QEMU 是它们唯一的汇合点,所以
 * 每个上传成功处置一下位,闸就与来路无关。用户表那半边的位住 sf/perf/utab.c
 * (sf_uwtab_loaded()),身份偏移那半边就是 g_ident_mode 本身。 */
static bool       g_wtab_kernel_loaded;
/* 这一趟的采样会话明说「我知道没帧表,照采」(`sf_perf arm dangerously_skip_wtab=1`)。
 * 豁免跟着采样会话走:它是会话级策略,arm 那一发是它唯一的落点。读它的两处 ——
 * sf_wtab_required_or_die() 与 sf/perf/utab.c 的「有表目录却没有 maps」那道 —— 都经
 * sf_stacks_skip_wtab()。 */
static bool       g_skip_wtab;

/* plan 2026-08-09-01 S2d: the trigger REGISTRY. Defining a trigger is rare and
 * heavy (an address plus a collector description); switching one on and off is
 * frequent and cheap. So the two are separate state: `g_slot[]` is what has been
 * REGISTERED (`sf_trig add`, perf.trig) and `g_trig_mask` is which of those are
 * ENABLED — bit i is slot i, and the control pipe's SF_CTL_TRIG_MASK carries
 * exactly that u32.
 *
 * Slots never move: `del` frees its slot and leaves every other slot where it
 * is, and the next `add` takes the lowest free one. Otherwise a mask the host
 * computed from a `sf_trig list` would, after some unrelated trigger went away,
 * silently switch on a different trigger than it meant to.
 *
 * The hrtimer trigger is an ordinary slot with an ordinary mask bit, added and
 * removed and enabled with the same verbs. Its id is 0 because that is what KVM
 * stamps into every hrtimer sample (linux/kvm.h: trig_id "0 = the hrtimer
 * trigger"), which is also why only one may be registered — two would be one id
 * in the file. What differs is the DOWNSTREAM CHANNEL (KVM_SF_PERF_TIMER is VM
 * scope and needs no parked vCPU; breakpoints go through the per-vCPU
 * KVM_SF_TRIGGERS), and that split lives in sf_stacks_triggers_apply alone. */
#define SF_TRIG_SLOTS    32     /* one per bit of the enable mask */
#define SF_TRIG_TIMER_ID 0      /* KVM's record ABI for hrtimer samples */

typedef struct {
    bool     used;
    bool     timer;
    uint32_t hz;                  /* timer slot */
    struct kvm_sf_trigger bp;     /* breakpoint slot (bp.id is 1..255) */
} SfTrigSlot;

static SfTrigSlot g_slot[SF_TRIG_SLOTS];
static uint32_t   g_trig_mask;        /* enabled slots; `add` sets its own bit */
static bool       g_trig_dirty;
static uint8_t    g_trig_next_id = 1; /* ids are never reused; 0 is the timer's */

/* What KVM already has. Both ioctls are declarative (each call replaces the
 * whole channel), so "did anything change" is a compare against these — which is
 * what keeps a boundary that changed nothing from re-registering the hrtimer or
 * re-programming DR7. g_trig_dr7 is KVM's answer from the last push; 0 means
 * nothing of ours is armed in hardware. */
static uint32_t g_pushed_hz;
static struct kvm_sf_trigger g_pushed_bp[KVM_SF_TRIG_MAX];
static uint32_t g_pushed_n;
static uint64_t g_trig_dr7;


/* The sf_trig verbs report through the monitor when a human typed them and to
 * stderr when perf.trig did at startup — a parse error that only a monitor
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

void sf_stacks_perf_mark(uint32_t tag)
{
    /* 装置在自己的边界上打一条标记,让"这里发生了一次装置动作"在事件流里可见。
     * **只记事实,不解释**:tag 是什么意思由调用方定,读侧愿意把两条标记之间读成一段
     * 什么,也是读侧的事 —— 装置知道"有人打了标记",不知道那是"第几轮"。 */
    if (g_fd < 0) {
        return;                     /* 没开 session,无处可落 */
    }
    kvm_vm_ioctl(kvm_state, KVM_SF_PERF_MARK, &tag);
}

static uint8_t sf_trig_slot_id(const SfTrigSlot *s)
{
    return s->timer ? SF_TRIG_TIMER_ID : s->bp.id;
}

/* Breakpoint slots that @mask would enable — the DR-slot budget (timer slots do
 * not consume one). */
static uint32_t sf_trig_enabled_bp(uint32_t mask)
{
    uint32_t n = 0;

    for (uint32_t i = 0; i < SF_TRIG_SLOTS; i++) {
        if (g_slot[i].used && !g_slot[i].timer && (mask & (1u << i))) {
            n++;
        }
    }
    return n;
}

static uint32_t sf_trig_registered_mask(void)
{
    uint32_t m = 0;

    for (uint32_t i = 0; i < SF_TRIG_SLOTS; i++) {
        m |= g_slot[i].used ? (1u << i) : 0;
    }
    return m;
}

void sf_stacks_triggers_apply(void)
{
    struct kvm_sf_triggers t;
    CPUState *cpu;
    uint32_t hz = 0;
    bool take_bql;
    int r;

    /* Unlocked peek. g_trig_dirty is set under the BQL by whoever edited, so the
     * worst a stale read here can do is defer the change by one boundary. */
    if (!g_trig_dirty) {
        return;
    }
    /* Snapshot the enabled set under the BQL, or a half-written registry gets
     * installed in hardware — this runs on the parked vCPU thread (BQL-free
     * lockless_io) while the monitor thread edits the registry under the BQL.
     * Take-if-not-held because TCG enters the I/O path with it already held,
     * same shape as the snapshot/restore cases in sf/checkpoint.c. The ioctls
     * below run outside the lock: they touch KVM, not this state. */
    take_bql = !bql_locked();
    if (take_bql) {
        bql_lock();
    }
    g_trig_dirty = false;
    memset(&t, 0, sizeof(t));
    for (uint32_t i = 0; i < SF_TRIG_SLOTS; i++) {
        if (!g_slot[i].used || !(g_trig_mask & (1u << i))) {
            continue;
        }
        if (g_slot[i].timer) {
            hz = g_slot[i].hz;
        } else {
            /* Every edit path refuses to enable a fifth breakpoint, so this
             * cannot overflow; truncating silently would arm a trigger set
             * nobody asked for. */
            assert(t.n < KVM_SF_TRIG_MAX);
            t.trig[t.n++] = g_slot[i].bp;
        }
    }
    if (take_bql) {
        bql_unlock();
    }

    /* The hrtimer channel goes first and goes anywhere: VM scope, no parked vCPU
     * needed, which is what lets sf_stacks_init push a boot-time `timer:`
     * trigger before any vCPU exists. Without that, every profile would start at
     * the first CHECKPOINT and boot — the part of the run this project measures
     * most — would go unsampled. */
    if (hz != g_pushed_hz) {
        uint32_t arg = hz;

        r = kvm_vm_ioctl(kvm_state, KVM_SF_PERF_TIMER, &arg);
        if (r < 0) {
            error_report("sf-stacks: KVM_SF_PERF_TIMER(hz=%u) failed: %s",
                         hz, strerror(-r));
            exit(1);
        }
        g_pushed_hz = hz;
        fprintf(stderr, "sf-stacks: timer trigger hz=%u\n", hz);
    }

    if (t.n == g_pushed_n &&
        !memcmp(t.trig, g_pushed_bp, t.n * sizeof(t.trig[0]))) {
        return;                     /* breakpoint channel unchanged */
    }
    /* Per-vCPU ioctl whose one precondition is that the vCPU is NOT RUNNING: from
     * a thread other than its own it blocks on vcpu->mutex until the vCPU leaves
     * KVM_RUN, which for a running guest is never. Three callers, all standing on
     * that predicate: the CHECKPOINT boundary (current_cpu is the parked vCPU,
     * sf_cp_write refuses to run anywhere else), the parked vCPU's own gate
     * command loop, and the machine_done boot boundary — there the vCPU fd exists
     * and has never entered KVM_RUN, so the mutex is free and the ioctl lands from
     * the main thread (plan 2026-08-24-01 T3: a boot-time breakpoint arms right
     * there, it does not wait for a checkpoint that a boot-only run never reaches).
     * The runstate guard is what keeps a future fourth caller from hanging QEMU
     * instead of arming. */
    cpu = current_cpu;
    if (!cpu) {
        if (runstate_is_running()) {
            g_trig_dirty = true;
            fprintf(stderr, "sf-stacks: %u breakpoint trigger(s) pending — the "
                    "guest is running and this is not a vCPU thread; they arm at "
                    "the next checkpoint\n", t.n);
            return;
        }
        cpu = first_cpu;
    }
    r = sf_kvm_triggers(cpu, &t);
    if (r < 0) {
        /* A trigger that silently did not arm looks exactly like a trigger whose
         * site never executes, and the run it spoils is minutes long. */
        error_report("sf-stacks: KVM_SF_TRIGGERS(n=%u) failed: %s", t.n, strerror(-r));
        exit(1);
    }
    memcpy(g_pushed_bp, t.trig, sizeof(g_pushed_bp));
    g_pushed_n = t.n;
    g_trig_dr7 = t.dr7;
    fprintf(stderr, "sf-stacks: triggers applied n=%u dr7=0x%" PRIx64 "\n",
            t.n, g_trig_dr7);
}

/* 帧表是**走查**的必需输入,不是可选增强(人类拍板 2026-08-18)。没有表时走查退成纯
 * frame-pointer,而纯 FP 看不见序言还没 `push %rbp` 的那个函数的调用者 —— 断点打在函数入口
 * 的那条栈恰好少一帧,而采回来的每一帧都还是正常函数名、看不出缺。实证:同一份 park 现场,
 * 断点侧走出 `gopark ← chanrecv1 ← …`、从 gobuf 侧走出 `gopark ← chanrecv ← chanrecv1 ← …`
 * (plan 2026-08-18-02 S5,现场 runs/0818-s5-smoke)。
 *
 * **射程 = 装触发器这一下,不是开 session**。会走查的只有触发器(定频的和断点的都从这儿装,
 * `perf.trig` 与运行时 `sf_trig add` 同一条路),所以闸蹲在这里:一个触发器都不装的会话
 * —— 典型是 maps 预跑,它只要 `perf.out` 当输出前缀 —— 压根不走查,闸不该碰它。
 * `perf.kernel_offsets` 也在名单里:用户表按**进程身份**路由到具体二进制,而身份要靠它读
 * guest 的 task_struct。少了它 `utab_idx` 恒 0xff,`sf_uwtab_lookup()` 第一行就返回 —— 表照样
 * 上传成功、日志照样打「N tables M bytes」,却一次都查不到(实撞 plan 2026-08-18-02 S5)。
 *
 * **表的内容覆盖不全不在射程内**(人类:那个我们无能为力):`.eh_frame` 覆盖不到的地方
 * 走查退回纯 FP,那是能力边界,这里不看。
 *
 * **判的是三样东西装进 KVM 没有**,不是 conf 键给没给。给了键却没装成的路径是有的
 * (用户表:maps 里一个二进制都解析不到具体表),那种趟走查照样退回纯 FP,闸必须照拦;
 * 而装载状态与来路无关,conf 与控制通道两条路同一道闸。 */
static void sf_wtab_required_or_die(void)
{
    const char *miss;

    if (g_skip_wtab) {
        return;
    }
    miss = !g_wtab_kernel_loaded             ? "内核帧表(perf.kernel_wtab)"
         : !sf_uwtab_loaded()                ? "用户帧表(perf.user_wtabs)"
         : g_ident_mode == KVM_SF_IDENT_OFF  ? "进程身份要的 guest 结构偏移"
                                               "(perf.kernel_offsets)" : NULL;
    if (!miss) {
        return;
    }
    error_report("sf-stacks: %s 没装进 KVM,但这一趟要装触发器 —— 采样必须装帧表。没有表时"
                 "走查退成纯 FP,断点打在函数入口的那条栈会静默少一帧(调用者的返回地址在 "
                 "[rsp] 上、不在 BP 链上),而榜上每一帧都还是正常函数名。"
                 "内核表与用户表都由 tools/sf/trace 的 sf-wtab 出(用户表走 `--batch`,"
                 "它还要 <perf.out>.maps,"
                 "由一趟只开 dump.maps 的预跑产出);"
                 "确实要量无表走查就显式给 `sf_perf arm … dangerously_skip_wtab=1`", miss);
    exit(1);
}


SfTrigMaskRc sf_stacks_trig_set_mask(uint32_t and_mask, uint32_t or_mask,
                                     uint32_t *effective)
{
    bool take_bql;
    uint32_t eff;

    if (g_fd < 0) {
        return SF_TRIG_MASK_NO_SESSION;
    }
    take_bql = !bql_locked();   /* called on the parked vCPU thread (gate.c) */
    if (take_bql) {
        bql_lock();
    }
    /* Read-modify-write inside the lock: g_trig_mask is the one live copy, and
     * the whole point of the |= / &= verbs is that a party edits its own bits
     * without ever holding (and therefore without ever staling) the others'.
     *
     * Bits with no registered trigger are dropped rather than refused, so
     * "0xffffffff = everything I registered" is a usable idiom; the caller is
     * told what actually took effect instead of having to assume. */
    eff = ((g_trig_mask & and_mask) | or_mask) & sf_trig_registered_mask();
    if (sf_trig_enabled_bp(eff) > KVM_SF_TRIG_MAX) {
        if (take_bql) {
            bql_unlock();
        }
        return SF_TRIG_MASK_TOO_MANY;
    }
    if (g_trig_mask != eff) {
        g_trig_mask = eff;
        g_trig_dirty = true;
    }
    if (take_bql) {
        bql_unlock();
    }
    *effective = eff;
    return SF_TRIG_MASK_OK;
}

static void sf_trig_list(Monitor *mon)
{
    uint32_t n = 0;

    for (uint32_t i = 0; i < SF_TRIG_SLOTS; i++) {
        n += g_slot[i].used;
    }
    sf_trig_msg(mon, "sf_trig: %u registered, mask=0x%08x, dr7=0x%" PRIx64 "%s\n",
                n, g_trig_mask, g_trig_dr7, g_trig_dirty ? " (pending)" : "");
    for (uint32_t i = 0; i < SF_TRIG_SLOTS; i++) {
        const SfTrigSlot *s = &g_slot[i];
        const char *on = (g_trig_mask & (1u << i)) ? "on " : "off";

        if (!s->used) {
            continue;
        }
        if (s->timer) {
            sf_trig_msg(mon, "  slot=%u %s id=%u timer:%u\n", i, on,
                        sf_trig_slot_id(s), s->hz);
            continue;
        }
        sf_trig_msg(mon, "  slot=%u %s id=%u addr=0x%" PRIx64 " collect=%u", i, on,
                    s->bp.id, (uint64_t)s->bp.addr, s->bp.n_collect);
        for (uint32_t j = 0; j < s->bp.n_collect; j++) {
            const struct kvm_sf_collect *c = &s->bp.collect[j];

            sf_trig_msg(mon, " %s:%d", sf_trig_regs[c->reg], (int)c->off[0]);
            for (uint32_t k = 1; k < c->n_off; k++) {
                sf_trig_msg(mon, ".%d", (int)c->off[k]);
            }
            sf_trig_msg(mon, ":%u", c->width);
        }
        /* Echo the extra stacks too: `list` is how an operator confirms what is
         * actually registered, and a second stack coming back on every event is
         * exactly the thing you want stated out loud. */
        for (uint32_t j = 0; j < s->bp.n_stack; j++) {
            const struct kvm_sf_stackreq *rq = &s->bp.stack[j];

            sf_trig_msg(mon, " stack=%u/%u", rq->pc, rq->fp);
            if (rq->sp) {                       /* 1-based; 0 = 没给 sp */
                sf_trig_msg(mon, "/%u", rq->sp - 1);
            }
        }
        sf_trig_msg(mon, "\n");
    }
}

/* `<reg>:<off>[.<off>...]:<width>` — one chain. The offsets are a dereference
 * chain: all but the last are 8-byte pointer hops (see struct kvm_sf_collect).
 * A single offset is the flat case, so the old two-colon syntax keeps working
 * unchanged. Offsets are signed and accept 0x; width is 1/2/4/8 (KVM re-checks
 * everything — this is only for a readable message).
 *
 * plan 2026-08-18-02: the base can also be `@<n>` — the value chain n already
 * resolved to, n counted from 0 in the order the chains were written. Chains
 * that share a prefix then walk it once: the four readings off `g0 -> m -> curg`
 * become one chain plus three leaf reads, and they can no longer disagree about
 * WHICH curg they read, which walking the prefix separately allowed.
 */
static bool sf_trig_parse_collect(Monitor *mon, char *spec, struct kvm_sf_collect *out)
{
    static const char *want = "want <reg|@n>:<off>[.<off>...]:<width>";
    g_auto(GStrv) offs = NULL;
    char *off_s, *w_s, *end;
    int reg, src_idx = 0;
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
    if (spec[0] == '@') {
        guint64 src = g_ascii_strtoull(spec + 1, &end, 0);

        if (*end || spec[1] == '\0' || src >= KVM_SF_COLLECT_MAX) {
            sf_trig_msg(mon, "sf_trig: bad chain reference '%s' — @0..@%d\n",
                        spec, KVM_SF_COLLECT_MAX - 1);
            return false;
        }
        reg = -1;                       /* base is a chain, not a register */
        src_idx = (int)src + 1;         /* 0 means "use reg", so store 1-based */
    } else {
        reg = sf_trig_reg(spec);
        if (reg < 0) {
            sf_trig_msg(mon, "sf_trig: unknown register '%s'\n", spec);
            return false;
        }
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
    out->reg = src_idx ? 0 : (uint8_t)reg;   /* KVM rejects a non-zero reg with src */
    out->src = (uint8_t)src_idx;
    out->width = (uint8_t)w;
    out->n_off = (uint8_t)n;
    return true;
}

/* `stack=<pc>/<fp>[/<sp>]` — one extra stack to walk, naming the chains that
 * produced its starting (pc, fp) — and OPTIONALLY its sp — by their index
 * (0-based, in the order the collect items were written). A frame-pointer walk
 * stops where the chain stops, and on a runtime that parks one stack to run on
 * another the interesting half is on the other side of that stop — but the parked
 * context is a couple of words the guest itself saved, so a chain is exactly what
 * reads it.
 *
 * The third item is optional because a parked context does not always have a
 * saved sp to read. Given one, the walk of that stack gets window correction and
 * CFA-class table steps (same treatment as the sample point's own stack); without
 * one it stays a plain FP chain, consulting no table at all — every table kind
 * states its CFA relative to sp, so a made-up sp turns every frame's CFA into
 * fiction. `sp` goes to KVM 1-based, so "not given" stays distinct from "chain 0".
 *
 * The Go case reads `g.sched.pc` / `.bp` / `.sp`, and the offsets are looked up in
 * DWARF by the caller (tools/sf/analysis/gen_wake_triggers.py), never written
 * here: nothing in QEMU or KVM knows this is Go.
 */
static bool sf_trig_parse_stack(Monitor *mon, char *spec, struct kvm_sf_stackreq *out)
{
    g_auto(GStrv) idx = g_strsplit(spec, "/", 0);
    guint n = g_strv_length(idx);
    guint64 v[3];

    if (n < 2 || n > 3) {
        sf_trig_msg(mon, "sf_trig: bad stack '%s' — want stack=<pc>/<fp>[/<sp>] "
                    "(collect-item indices)\n", spec);
        return false;
    }
    for (guint i = 0; i < n; i++) {
        static const char *const what[3] = { "pc", "fp", "sp" };
        char *end;

        v[i] = g_ascii_strtoull(idx[i], &end, 0);
        if (*end || idx[i][0] == '\0') {
            sf_trig_msg(mon, "sf_trig: bad stack %s index '%s'\n", what[i], idx[i]);
            return false;
        }
        if (v[i] >= KVM_SF_COLLECT_MAX) {
            sf_trig_msg(mon, "sf_trig: stack index out of range — 0..%d\n",
                        KVM_SF_COLLECT_MAX - 1);
            return false;
        }
    }
    memset(out, 0, sizeof(*out));
    out->pc = (uint8_t)v[0];
    out->fp = (uint8_t)v[1];
    out->sp = n > 2 ? (uint8_t)v[2] + 1 : 0;    /* 1-based; 0 = 没给 */
    return true;
}

bool sf_stacks_trig_cmd(Monitor *mon, const char *args)
{
    g_autofree char *line = g_strdup(args ?: "");
    g_auto(GStrv) tok = g_strsplit_set(line, " \t", 0);
    g_autoptr(GPtrArray) w = g_ptr_array_new();
    const char *verb;

    /* Registry edits run on the monitor thread (HMP) or in machine_init_done
     * (perf.trig); the parked vCPU reads the registry in
     * sf_stacks_triggers_apply. The BQL is what keeps those two apart, and both
     * callers already hold it. */
    assert(bql_locked());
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
        sf_trig_msg(mon, "sf_trig: no perf session is open (perf.out)\n");
        return false;
    }
    verb = g_ptr_array_index(w, 0);
    if (!strcmp(verb, "add")) {
        sf_wtab_required_or_die();
        SfTrigSlot *s = NULL;
        uint32_t slot = 0;
        char *end;

        if (w->len < 2) {
            sf_trig_msg(mon, "sf_trig: add timer:<hz> | add <addr> "
                        "[<reg>:<off>[.<off>...]:<width>]...\n");
            return false;
        }
        for (uint32_t i = 0; i < SF_TRIG_SLOTS; i++) {
            if (!g_slot[i].used) {           /* lowest free slot; freed slots are
                                              * reused, occupied ones never move */
                s = &g_slot[i];
                slot = i;
                break;
            }
        }
        if (!s) {
            sf_trig_msg(mon, "sf_trig: all %d registry slots are taken — `del` one "
                        "first (the enable mask has one bit per slot)\n", SF_TRIG_SLOTS);
            return false;
        }
        /* Registering ENABLES: `perf.trig` recipes and a typed `add` both mean
         * "start observing this", and an add that landed switched-off while the
         * console said "added" is exactly the looks-armed-isn't failure this rig
         * keeps paying for. Switching off is an explicit act (disable / mask). */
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
            for (uint32_t i = 0; i < SF_TRIG_SLOTS; i++) {
                if (g_slot[i].used && g_slot[i].timer) {
                    /* Not a privilege: KVM stamps trig_id=0 into every hrtimer
                     * sample, so a second one would be the same trigger in the
                     * file. Rate changes are `del 0` + `add timer:<hz>`; what the
                     * mask is for is switching the registered one on and off. */
                    sf_trig_msg(mon, "sf_trig: a timer trigger is already registered "
                                "at %u Hz (slot %u) — every hrtimer sample carries "
                                "trig_id=0, so there can only be one; `del 0` "
                                "first\n", g_slot[i].hz, i);
                    return false;
                }
            }
            memset(s, 0, sizeof(*s));
            s->used = true;
            s->timer = true;
            s->hz = (uint32_t)hz;
            g_trig_mask |= 1u << slot;
            g_trig_dirty = true;
            sf_trig_msg(mon, "sf_trig: added slot=%u id=%u timer:%u (enabled) — takes "
                        "effect at the next push (init script: at its end)\n", slot, SF_TRIG_TIMER_ID, s->hz);
            return true;
        }
        if (sf_trig_enabled_bp(g_trig_mask) >= KVM_SF_TRIG_MAX) {
            /* More may be REGISTERED than the hardware has debug registers, but
             * an add arrives enabled, so this one has nowhere to go. */
            sf_trig_msg(mon, "sf_trig: %d breakpoint triggers are already enabled "
                        "(one hardware debug register each) — `disable <id>` one "
                        "first\n", KVM_SF_TRIG_MAX);
            return false;
        }
        memset(s, 0, sizeof(*s));
        s->bp.addr = g_ascii_strtoull(g_ptr_array_index(w, 1), &end, 0);
        if (*end || !s->bp.addr) {
            sf_trig_msg(mon, "sf_trig: bad address '%s'\n",
                           (char *)g_ptr_array_index(w, 1));
            return false;
        }
        /* Trailing args are collect items, except `stack=…` which asks for one
         * more stack (it is not a reading, so it does not spend a collect slot —
         * it names two of them). Order matters for the chains: `@n` may only
         * point at one written earlier, and KVM rejects anything else. */
        for (guint i = 2; i < w->len; i++) {
            char *a = g_ptr_array_index(w, i);

            if (g_str_has_prefix(a, "stack=")) {
                if (s->bp.n_stack >= KVM_SF_STACK_MAX) {
                    sf_trig_msg(mon, "sf_trig: at most %d stack= per trigger\n",
                                KVM_SF_STACK_MAX);
                    memset(s, 0, sizeof(*s));
                    return false;
                }
                if (!sf_trig_parse_stack(mon, a + strlen("stack="),
                                         &s->bp.stack[s->bp.n_stack])) {
                    memset(s, 0, sizeof(*s));
                    return false;
                }
                s->bp.n_stack++;
                continue;
            }
            if (s->bp.n_collect >= KVM_SF_COLLECT_MAX) {
                sf_trig_msg(mon, "sf_trig: at most %d collect items per trigger\n",
                            KVM_SF_COLLECT_MAX);
                memset(s, 0, sizeof(*s));
                return false;
            }
            if (!sf_trig_parse_collect(mon, a, &s->bp.collect[s->bp.n_collect])) {
                memset(s, 0, sizeof(*s));   /* a rejected add registers nothing */
                return false;
            }
            s->bp.n_collect++;
        }
        /* Ids are never reused within a run: a `.sfstk` reader joins events to
         * triggers by id, so recycling one would silently merge two sites. The
         * id travels to KVM in the descriptor and comes back stamped on every
         * event — it is NOT the slot number and NOT the DR index, both of which
         * move as the enabled subset changes. */
        if (!g_trig_next_id) {
            g_trig_next_id = 1;         /* wrapped; 0 stays the hrtimer's */
        }
        s->bp.id = g_trig_next_id++;
        s->used = true;
        g_trig_mask |= 1u << slot;
        g_trig_dirty = true;
        sf_trig_msg(mon, "sf_trig: added slot=%u id=%u addr=0x%" PRIx64
                       " collect=%u stacks=%u (enabled) — armed at the next push "
                       "(an init script pushes at its end, a run at its next "
                       "checkpoint)\n",
                       slot, s->bp.id, (uint64_t)s->bp.addr, s->bp.n_collect,
                       s->bp.n_stack);
        return true;
    }
    /* del / enable / disable all address a trigger the same way — by id, or
     * `all`. Never by slot: the id is the handle that also appears in the file. */
    if (!strcmp(verb, "del") || !strcmp(verb, "enable") || !strcmp(verb, "disable")) {
        const char *what = w->len > 1 ? g_ptr_array_index(w, 1) : "";
        bool all = !strcmp(what, "all");
        SfTrigSlot *s = NULL;
        uint32_t slot = 0, want;
        uint64_t id = 0;
        char *end;

        if (!all) {
            id = g_ascii_strtoull(what, &end, 0);
            if (!*what || *end) {
                sf_trig_msg(mon, "sf_trig: %s <id>|all\n", verb);
                return false;
            }
            for (uint32_t i = 0; i < SF_TRIG_SLOTS; i++) {
                if (g_slot[i].used && sf_trig_slot_id(&g_slot[i]) == id) {
                    s = &g_slot[i];
                    slot = i;
                    break;
                }
            }
            if (!s) {
                sf_trig_msg(mon, "sf_trig: no trigger with id=%" PRIu64 "\n", id);
                return false;
            }
        }
        if (!strcmp(verb, "del")) {
            if (all) {
                memset(g_slot, 0, sizeof(g_slot));
                g_trig_mask = 0;
            } else {
                /* Frees this slot ONLY: every other slot keeps its number, so a
                 * mask the host is holding still means the triggers it meant. */
                memset(s, 0, sizeof(*s));
                g_trig_mask &= ~(1u << slot);
            }
            g_trig_dirty = true;
            if (all) {
                sf_trig_msg(mon, "sf_trig: all removed — takes effect at the next "
                            "push (init script: at its end)\n");
            } else {
                sf_trig_msg(mon, "sf_trig: removed id=%" PRIu64 " (slot %u is free "
                            "for the next add) — takes effect at the next "
                            "push (init script: at its end)\n", id, slot);
            }
            return true;
        }
        if (!strcmp(verb, "enable")) {
            want = all ? sf_trig_registered_mask() : (g_trig_mask | (1u << slot));
        } else {
            want = all ? 0 : (g_trig_mask & ~(1u << slot));
        }
        if (sf_trig_enabled_bp(want) > KVM_SF_TRIG_MAX) {
            sf_trig_msg(mon, "sf_trig: that would enable %u breakpoint triggers and "
                        "the hardware has %d debug registers — `disable <id>` one "
                        "first\n", sf_trig_enabled_bp(want), KVM_SF_TRIG_MAX);
            return false;
        }
        if (want != g_trig_mask) {
            g_trig_mask = want;
            g_trig_dirty = true;
        }
        /* "Recorded", not "done": the hardware only learns about this at the next
         * boundary (the host pipe's SF_CTL_TRIG_MASK is the form that lands on the
         * spot, because it is already standing on one). */
        sf_trig_msg(mon, "sf_trig: mask=0x%08x recorded — takes effect at the next "
                    "push (init script: at its end)\n", g_trig_mask);
        return true;
    }
    sf_trig_msg(mon, "sf_trig: [list] | add timer:<hz> "
                   "| add <addr> [<reg|@n>:<off>[.<off>...]:<width>]... "
                   "[stack=<pc>/<fp>[/<sp>]]... "
                   "| del <id>|all | enable <id>|all | disable <id>|all\n");
    return false;
}

static void sf_stacks_drain(void)
{
    for (;;) {
        struct kvm_sf_perf_harvest h = {
            .buf = (uint64_t)(uintptr_t)g_batch,
            .cap = SF_STACK_BATCH,
            .bytes = SF_STACK_BATCH_BYTES,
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
        /* 变长记录:按每条自己的 len 步进,不能再当定长数组索引。 */
        for (uint32_t i = 0, off = 0; i < h.count; i++) {
            const struct kvm_sf_stack_sample *rec =
                (const struct kvm_sf_stack_sample *)((char *)g_batch + off);

            if (rec->len < sizeof(*rec) || off + rec->len > h.bytes) {
                /* 内核那边已经把长度校验过一遍并会 -EIO;到这里还不合法只可能是
                 * 两边结构体不同源。继续写下去会往文件里塞进一段从此错位的流。 */
                error_report("sf-stacks: record len=%u at +%u (bytes=%u) — "
                             "kvm module and QEMU disagree on the record layout",
                             rec->len, off, h.bytes);
                exit(1);
            }
            /* 只数**dump-window** 的空 marker。装置打的标记(`KVM_SF_PERF_MARK`,
             * 2026-08-09 起每条 CHECKPOINT 边界一条)同样是 nframes=0,但它与"绕行期间
             * 抑制了走查"毫无关系 —— 混在一起数,这个读数就恒等于「边界数 + 抑制数」,
             * 而 e2e/race-loop.sh 的存档命中臂正是靠「一个都没有」判定绕行没跑
             * (2026-08-10 撞到:cache hit 那趟报 7 个 marker,7 = 那一趟的边界数)。 */
            g_markers += rec->nframes == 0 && rec->trig_id != KVM_SF_TRIG_MARK;
            off += rec->len;
        }
        want = (ssize_t)h.bytes;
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
                         "or perf.flush_ms too long)", (uint64_t)h.dropped);
        }
        /* plan 2026-08-19-02 T7: where every frame came from, one line per CPL
         * (i.e. per table). Each frame the walk emitted is in exactly one
         * bucket, so this line accounts for the whole chain rather than
         * highlighting a couple of paths — and in particular `bare_ret` stands
         * apart from `table` because that shortcut reads one opcode and
         * consults no table at all. A tableless arm prints bare_ret and
         * fp_no_table and a table= of zero, which is the honest answer.
         *
         * plan 2026-07-28-02: seam_bad rides on the same line and is not a
         * quality metric to eyeball later — nonzero means the table and the
         * binary it describes are different builds, so every frame that table
         * put back is suspect. Shout, do not whisper. Per CPL is what lets it
         * name WHICH table ([0] kernel, [1] the routed per-binary user ones). */
        {
            static const char *const wsrc[KVM_SF_WSRC_MAX] = {
                [KVM_SF_WSRC_LEAF]        = "leaf",
                [KVM_SF_WSRC_TABLE]       = "table",
                [KVM_SF_WSRC_TABLE_REGS]  = "table_regs",
                [KVM_SF_WSRC_TABLE_IRET]  = "table_iret",
                [KVM_SF_WSRC_TAG_REGS]    = "tag_regs",
                [KVM_SF_WSRC_TAG_IRET]    = "tag_iret",
                [KVM_SF_WSRC_RECIPE]      = "recipe",
                [KVM_SF_WSRC_BARE_RET]    = "bare_ret",
                [KVM_SF_WSRC_TOP_REGS]    = "top_regs",
                [KVM_SF_WSRC_FP_CLEAR]    = "fp_clear",
                [KVM_SF_WSRC_FP_NO_TABLE] = "fp_no_table",
                [KVM_SF_WSRC_FP_NO_SP]    = "fp_no_sp",
                [KVM_SF_WSRC_FP_GRANULE]  = "fp_granule",
            };
            int i;

            for (cpl = 0; cpl < 2; cpl++) {
                GString *line;
                uint64_t total = 0;

                for (i = 0; i < KVM_SF_WSRC_MAX; i++) {
                    total += h.walk_src[i][cpl];
                }
                if (!total && !h.wtab_seam_bad[cpl]) {
                    continue;
                }
                line = g_string_new(NULL);
                g_string_append_printf(line, "sf-stacks: %s frames %" PRIu64 " from:",
                                       cpl ? "user" : "kernel", total);
                for (i = 0; i < KVM_SF_WSRC_MAX; i++) {
                    if (h.walk_src[i][cpl]) {
                        g_string_append_printf(line, " %s=%" PRIu64,
                                               wsrc[i], (uint64_t)h.walk_src[i][cpl]);
                    }
                }
                g_string_append_printf(line, ", seam_bad=%" PRIu64,
                                       (uint64_t)h.wtab_seam_bad[cpl]);
                fprintf(stderr, "%s\n", line->str);
                g_string_free(line, TRUE);
            }
        }
        /* plan 2026-08-19-02 T6a: why the chains ended. A profile whose chains
         * quietly got shorter and one whose chains are genuinely complete look
         * the same in the sample stream, so the walker keeps a bucket per
         * mechanism and they are printed together — a histogram is readable,
         * eleven scattered numbers are not. Printed whenever anything was
         * walked; zero buckets are dropped so the line stays short. Every
         * bucket here is a real termination — a frame that merely fell back to
         * the rbp chain is a provenance fact and prints on the frames line. */
        {
            static const char *const wstop[KVM_SF_WSTOP_MAX] = {
                [KVM_SF_WSTOP_FP_ALIGN]  = "fp_align",
                [KVM_SF_WSTOP_FP_DELTA]  = "fp_delta",
                [KVM_SF_WSTOP_NO_RET]    = "no_ret",
                [KVM_SF_WSTOP_FP_BACK]   = "fp_back",
                [KVM_SF_WSTOP_READ]      = "read_fail",
                [KVM_SF_WSTOP_CFA_SPAN]  = "cfa_span",
                [KVM_SF_WSTOP_NO_CFA]    = "no_cfa",
                [KVM_SF_WSTOP_TOP]       = "stop_top",
                [KVM_SF_WSTOP_OPAQUE]    = "stop_opaque",
                [KVM_SF_WSTOP_REC_SRC]   = "recipe_src",
                [KVM_SF_WSTOP_REC_LAND]  = "recipe_land",
            };
            GString *line = g_string_new("sf-stacks: walk stops:");
            int i, any = 0;

            for (i = 0; i < KVM_SF_WSTOP_MAX; i++) {
                if (h.walk_stop[i]) {
                    g_string_append_printf(line, " %s=%" PRIu64,
                                           wstop[i], (uint64_t)h.walk_stop[i]);
                    any = 1;
                }
            }
            if (any) {
                fprintf(stderr, "%s\n", line->str);
            }
            g_string_free(line, TRUE);
        }
        /* plan 2026-07-28-02 ①: the two ways recovering the user context from the
         * top of the thread stack FAILS. "No user context" that quietly grew
         * from 2% to 40% is exactly what a silent counter would hide, and one
         * merged number could not say which way it was failing. The successes
         * are frames like any other and are counted as top_regs on the frames
         * line above. */
        if (h.top_regs_no_read || h.top_regs_not_user) {
            fprintf(stderr, "sf-stacks: top-of-stack pt_regs not recovered: %" PRIu64
                    " unreadable (IRQ/IST stack), %" PRIu64 " not a user frame "
                    "(kernel thread)\n",
                    (uint64_t)h.top_regs_no_read, (uint64_t)h.top_regs_not_user);
        }
        /* plan 2026-08-19-02 T7: what the walking cost, host clock. cyc_guest
         * cannot answer this — the walk runs at an exit boundary, outside every
         * interval that accumulator is made of, which is also why guest time
         * freeze leaves it untouched. The number includes its own two rdtsc()s
         * (~40-60 cycles); at this scale that is worth knowing, not hiding. */
        if (h.walk_n) {
            fprintf(stderr, "sf-stacks: walk cost: %" PRIu64 " walks, %" PRIu64
                    " host cycles total, %.0f cycles (%.0f ns) per walk\n",
                    (uint64_t)h.walk_n, (uint64_t)h.walk_cyc,
                    (double)h.walk_cyc / h.walk_n,
                    h.tsc_khz ? (double)h.walk_cyc / h.walk_n * 1e6 / h.tsc_khz
                              : 0.0);
        }
        if (h.wtab_seam_bad[0] || h.wtab_seam_bad[1]) {
            error_report("sf-stacks: WARNING seam self-check failed %" PRIu64 " times on "
                         "kernel frames, %" PRIu64 " on user frames — that table does not "
                         "match the binary it describes. Regenerate it from THIS guest's "
                         "vmlinux (kernel) / THIS binary (user); the recovered frames in "
                         "this profile are not trustworthy.",
                         (uint64_t)h.wtab_seam_bad[0], (uint64_t)h.wtab_seam_bad[1]);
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

/* ---- the session's landing code: one implementation, two entry points --------
 * The conf keys (sf_stacks_init, at machine_done) and the `sf_perf` command
 * (an init script line, or a human at the monitor) go through the SAME upload,
 * the same validation and the same arm below — a second copy would be a second
 * set of preconditions to keep in step, and the two paths differ only in WHEN
 * they run. Failures report through error_report, which reaches the monitor when
 * a human typed the command and stderr otherwise; the caller decides whether a
 * failure is fatal (both of today's callers say yes). */

/* KVM_SF_WTAB: this guest kernel's frame table, so the walk can put back the
 * frames a frame-pointer chain skips. Unusable = failure, never a silent
 * downgrade: profiling with no table is the "looks armed, isn't" failure mode
 * this rig keeps hitting. */
static bool sf_wtab_kernel_load(const char *path)
{
    struct kvm_sf_wtab ft = { 0 };
    g_autofree char *blob = NULL;
    GError *err = NULL;
    gsize blob_len = 0;
    int r;

    if (!g_file_get_contents(path, &blob, &blob_len, &err)) {
        error_report("sf-stacks: kernel frame table %s: %s", path, err->message);
        g_error_free(err);
        return false;
    }
    ft.blob = (uint64_t)(uintptr_t)blob;
    ft.len = (uint32_t)blob_len;
    r = kvm_vm_ioctl(kvm_state, KVM_SF_WTAB, &ft);
    if (r < 0) {
        error_report("sf-stacks: KVM_SF_WTAB(%s, %zu bytes) failed: %s "
                     "(regenerate it from THIS guest's vmlinux with "
                     "tools/sf/trace sf-wtab)",
                     path, (size_t)blob_len, strerror(-r));
        return false;
    }
    g_wtab_kernel_loaded = true;
    fprintf(stderr, "sf-stacks: frame table %s (%zu bytes)\n",
            path, (size_t)blob_len);
    return true;
}

/* plan 2026-07-29-02 T5: process identity. It needs this guest kernel's struct
 * offsets ($(KDIR)/vmlinux.sfkoff, build.mk `koff`), and it is a parameter of the
 * arm rather than an upload of its own — the offsets travel to KVM inside
 * KVM_SF_PERF_ARM, so changing them means re-arming, and re-arming puts a second
 * time origin in one file. No offsets = identity off: the profile is still valid,
 * user frames just carry no process. */
static bool sf_koff_parse(const char *path, SfIdentMode mode,
                          struct kvm_sf_perf_arm *arm)
{
    g_autofree char *blob = NULL;
    GError *err = NULL;
    char *line;

    arm->ident_mode = mode == SF_IDENT_CACHED ? KVM_SF_IDENT_CACHED
                                              : KVM_SF_IDENT_EXACT;
    if (!g_file_get_contents(path, &blob, NULL, &err)) {
        error_report("sf-stacks: kernel offsets %s: %s", path, err->message);
        g_error_free(err);
        return false;
    }
    /* The generator stamps its format as the first line. Checking it is the
     * only defense against key-name drift the offset checks below can't
     * see: `current_task` missing reads the same as a legitimate offset 0. */
    if (!g_str_has_prefix(blob, "# sf-koffsets 1\n")) {
        error_report("sf-stacks: %s does not start with \"# sf-koffsets 1\" — "
                     "regenerate it (tools/sf/trace sf-koff, "
                     "build.mk `koff`)", path);
        return false;
    }
    for (line = strtok(blob, "\n"); line; line = strtok(NULL, "\n")) {
        unsigned long v;
        char key[64];

        if (sscanf(line, "%63s %lu", key, &v) != 2 || key[0] == '#') {
            continue;
        }
        if (!strcmp(key, "pcpu_hot_percpu")) {
            arm->koff_pcpu_hot = (uint32_t)v;
        } else if (!strcmp(key, "current_task")) {
            arm->koff_current_task = (uint32_t)v;
        } else if (!strcmp(key, "task_group_leader")) {
            arm->koff_group_leader = (uint32_t)v;
        } else if (!strcmp(key, "task_comm")) {
            arm->koff_task_comm = (uint32_t)v;
        } else if (!strcmp(key, "task_comm_len")) {
            arm->koff_comm_len = (uint32_t)v;
        } else if (!strcmp(key, "task_stack")) {
            arm->koff_task_stack = (uint32_t)v;
        } else if (!strcmp(key, "task_tgid")) {
            arm->koff_task_tgid = (uint32_t)v;
        }
    }
    /* pcpu_hot at 0 would be as wrong as a missing key (it is a real per-cpu
     * offset), current_task at 0 is legitimately its first member.
     * task_stack (plan 2026-07-31-03) has no such exception: struct
     * thread_info must be task_struct's first member (asm reads it that
     * way), so `stack` right after it is never legitimately at offset 0.
     * task_tgid shares that argument: no real field after thread_info sits
     * at offset 0. */
    if (!arm->koff_pcpu_hot || !arm->koff_group_leader || !arm->koff_task_comm ||
        !arm->koff_comm_len || !arm->koff_task_stack || !arm->koff_task_tgid) {
        error_report("sf-stacks: %s is missing offsets (regenerate with "
                     "tools/sf/trace sf-koff)", path);
        return false;
    }
    g_ident_mode = arm->ident_mode;
    fprintf(stderr, "sf-stacks: process identity %s (offsets from %s)\n",
            mode == SF_IDENT_CACHED ? "cached" : "exact", path);
    return true;
}

/* KVM_SF_PERF_ARM plus everything that only exists once armed: the output file,
 * the ring, the time origin, the file header, the drain timer. The frame tables
 * are NOT part of it — they are uploads of their own and belong before this call,
 * so the very first sample can already use them. */
typedef struct {
    const char *out;        /* output path PREFIX; the session is this file */
    const char *koff;       /* "" = identity off */
    SfIdentMode ident;
    uint32_t    frames;     /* 0 = the kernel's cap */
    uint32_t    ring;       /* 0 = 16384 */
    int64_t     flush_ms;
    bool        skip_wtab;  /* 明说「没帧表也照采」,见 g_skip_wtab */
} SfPerfArmReq;

static bool sf_perf_arm(const SfPerfArmReq *req)
{
    struct kvm_sf_perf_arm arm = { 0 };
    struct kvm_sf_perf_harvest h0;
    SfStackFileHdr hdr = { 0 };   /* pad must go out as 0 */
    g_autofree char *path = NULL;
    int r;

    if (g_fd >= 0) {
        error_report("sf-stacks: a session is already armed (%s) — arming again "
                     "would reset the time origin (seq / cyc_guest / arm_tsc_wall) "
                     "and put two origins in one file", g_out);
        return false;
    }
    /* The KVM_SF_TRIGGERS handshake below is per-vCPU, so arming shares the
     * registry's precondition: no vCPU inside KVM_RUN. Refuse rather than issue
     * it and block on vcpu->mutex until a running guest exits, which is never —
     * a hung QEMU is a worse answer than "arm at a moment where this holds". */
    if (!current_cpu && runstate_is_running()) {
        error_report("sf-stacks: arm needs the guest stopped — the session's ABI "
                     "handshake is a per-vCPU ioctl. Arm from an init script "
                     "(machine_done, before the guest's first instruction) or with "
                     "the VM paused");
        return false;
    }
    if (!req->out[0]) {
        error_report("sf-stacks: arm needs an output prefix (out=<path>) — the "
                     "file IS the session");
        return false;
    }
    if (strlen(req->out) >= sizeof(g_out)) {
        error_report("sf-stacks: output prefix too long (>= %zu)", sizeof(g_out));
        return false;
    }
    g_skip_wtab = req->skip_wtab;
    arm.on = 1;
    arm.max_frames = req->frames;
    arm.ring_cap = req->ring;
    if (req->koff[0] && !sf_koff_parse(req->koff, req->ident, &arm)) {
        return false;
    }
    g_period_ms = req->flush_ms;

    path = g_strdup_printf("%s.%d.sfstk", req->out, getpid());
    g_fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (g_fd < 0) {
        error_report("sf-stacks: open %s: %s", path, strerror(errno));
        return false;
    }
    g_strlcpy(g_out, req->out, sizeof(g_out));

    /* plan 2026-07-26-02: arm BEFORE the header write — the header carries the
     * arm baseline/tsc_khz, which only exist once armed. */
    g_batch = g_malloc(SF_STACK_BATCH_BYTES);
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
     * also the record-layout handshake — this QEMU writes SF_STACK_FILE_MAGIC
     * records, and a kvm module without KVM_SF_TRIGGERS is a module that still
     * writes an older layout. Nothing downstream would notice: the harvest ioctl
     * number did not change, so the module would happily fill each slot with a
     * sample of the wrong shape. -ENOTTY here is the only place that is visible. */
    {
        /* Off the vCPU's own thread, which is safe exactly when no vCPU is inside
         * KVM_RUN holding the mutex this would wait on — the check at the top of
         * this function is what establishes that. An empty set is also a no-op on
         * the hardware, so nothing is left armed. */
        struct kvm_sf_triggers probe = { .n = 0 };

        r = sf_kvm_triggers(current_cpu ?: first_cpu, &probe);
        if (r < 0) {
            error_report("sf-stacks: KVM_SF_TRIGGERS probe failed: %s — rebuild and "
                         "hot-swap the kvm modules (vendor/linux/sf-kvm-npt-dbit/"
                         "build-and-load.sh); this QEMU writes " SF_STACK_FILE_MAGIC
                         " records that an older module does not produce", strerror(-r));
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
    return true;
}

const char *sf_stacks_out(void)
{
    return g_out;
}

bool sf_stacks_skip_wtab(void)
{
    return g_skip_wtab;
}

/* `<key>=<value>` → the value, or NULL when @a is not that key. */
static const char *sf_kv(const char *a, const char *key)
{
    return g_str_has_prefix(a, key) ? a + strlen(key) : NULL;
}

/* `sf_perf` — the run-time form of the session settings (plan 2026-08-24-01 T3).
 * An init script line and a monitor command are the same thing at two moments,
 * so both come through here:
 *   arm out=<prefix> [frames=N] [ring=N] [flush_ms=N] [ident=exact|cached]
 *       [koff=<path>] [dangerously_skip_wtab=1]
 *   wtab kernel <path> | wtab user <dir>
 *   flush
 *   utab_selftest <dir>
 * Order is the caller's to get right and the frame-table gate is what checks it:
 * `sf_trig add` refuses to register a trigger until the tables are in KVM. */
bool sf_stacks_perf_cmd(const char *args)
{
    g_autofree char *line = g_strdup(args ?: "");
    g_auto(GStrv) tok = g_strsplit_set(line, " \t", 0);
    g_autoptr(GPtrArray) w = g_ptr_array_new();
    const char *verb;

    for (char **p = tok; *p; p++) {
        if (**p) {
            g_ptr_array_add(w, *p);
        }
    }
    if (w->len == 0) {
        error_report("sf_perf: arm out=<prefix> [frames=N] [ring=N] [flush_ms=N] "
                     "[ident=exact|cached] [koff=<path>] [dangerously_skip_wtab=1] "
                     "| wtab kernel <path> | wtab user <dir> | utab_selftest <dir> "
                     "| flush");
        return false;
    }
    verb = g_ptr_array_index(w, 0);
    if (!strcmp(verb, "arm")) {
        SfPerfArmReq req = { .out = "", .koff = "", .ident = SF_IDENT_EXACT,
                             .flush_ms = 100 };

        for (guint i = 1; i < w->len; i++) {
            const char *a = g_ptr_array_index(w, i);
            const char *v;
            char *end;

            if ((v = sf_kv(a, "out="))) {
                req.out = v;
            } else if ((v = sf_kv(a, "koff="))) {
                req.koff = v;
            } else if ((v = sf_kv(a, "ident="))) {
                if (!strcmp(v, "exact")) {
                    req.ident = SF_IDENT_EXACT;
                } else if (!strcmp(v, "cached")) {
                    req.ident = SF_IDENT_CACHED;
                } else {
                    error_report("sf_perf: ident=%s invalid (exact|cached)", v);
                    return false;
                }
            } else if ((v = sf_kv(a, "dangerously_skip_wtab="))) {
                /* 无表走查是**知情选择**,不是回退:没有帧表时断点打在函数入口的那条栈会
                 * 静默少一帧,而榜上每一帧都还是正常函数名。所以只认 0/1,不认「像真值的
                 * 任意串」。 */
                if (!strcmp(v, "1")) {
                    req.skip_wtab = true;
                } else if (strcmp(v, "0")) {
                    error_report("sf_perf: dangerously_skip_wtab=%s invalid (0|1)", v);
                    return false;
                }
            } else if ((v = sf_kv(a, "frames=")) || (v = sf_kv(a, "ring=")) ||
                       (v = sf_kv(a, "flush_ms="))) {
                uint64_t n = g_ascii_strtoull(v, &end, 0);

                if (!*v || *end || n > UINT32_MAX) {
                    error_report("sf_perf: %s: want an unsigned integer", a);
                    return false;
                }
                if (g_str_has_prefix(a, "frames=")) {
                    req.frames = (uint32_t)n;
                } else if (g_str_has_prefix(a, "ring=")) {
                    req.ring = (uint32_t)n;
                } else {
                    req.flush_ms = (int64_t)n;
                }
            } else {
                error_report("sf_perf: arm: unknown parameter '%s'", a);
                return false;
            }
        }
        return sf_perf_arm(&req);
    }
    if (!strcmp(verb, "wtab")) {
        const char *which = w->len > 1 ? g_ptr_array_index(w, 1) : "";
        const char *path = w->len > 2 ? g_ptr_array_index(w, 2) : "";

        if (w->len != 3 || (strcmp(which, "kernel") && strcmp(which, "user"))) {
            error_report("sf_perf: wtab kernel <path> | wtab user <dir>");
            return false;
        }
        if (!strcmp(which, "kernel")) {
            return sf_wtab_kernel_load(path);
        }
        /* The user table union is routed by <out>.maps, so it needs the session's
         * prefix — which only exists once armed. */
        if (!g_out[0]) {
            error_report("sf_perf: wtab user needs an armed session — the union is "
                         "built from \"<out>.maps\" (arm first)");
            return false;
        }
        return sf_uwtab_load(path, g_out, false);
    }
    if (!strcmp(verb, "flush")) {
        if (w->len != 1) {
            error_report("sf_perf: flush takes no arguments");
            return false;
        }
        if (g_fd < 0) {
            error_report("sf_perf: flush: no perf session is open (arm first)");
            return false;
        }
        /* Harvest the kernel ring and write everything it holds to the file,
         * NOW. `flush_ms` is a polling period, not a guarantee: whatever the
         * ring took since the last tick is still in the ring, so a reader that
         * stops the guest and opens the file sees a profile missing its tail.
         *
         * Deliberately orthogonal to the triggers: closing a sampling window is
         * `&=` on the mask, and it is a separate act from making the samples
         * readable. Folding the flush into a disable would mean a party that
         * turns off ITS triggers also flushes everybody's — and a party that
         * only wants to read cannot, without first switching something off. */
        sf_stacks_drain();
        fprintf(stderr, "sf-stacks: flushed, %" PRIu64 " sample(s) written so far\n",
                (uint64_t)g_written);
        return true;
    }
    if (!strcmp(verb, "utab_selftest")) {
        if (w->len != 2) {
            error_report("sf_perf: utab_selftest <dir>");
            return false;
        }
        if (!g_out[0]) {
            error_report("sf_perf: utab_selftest needs an armed session — the maps "
                         "artifact it builds the blob from lives at \"<out>.maps\"");
            return false;
        }
        /* Builds the blob, hexdumps it and exit(0)s; it never returns on success. */
        return sf_uwtab_load(g_ptr_array_index(w, 1), g_out, true);
    }
    error_report("sf_perf: unknown verb '%s' (arm | wtab | utab_selftest | flush)",
                 verb);
    return false;
}

void sf_stacks_init(void)
{
    const SfConfig *c = sf_config();
    SfPerfArmReq req = { .out = c->perf_out, .koff = c->kernel_offsets,
                         .ident = c->perf_ident, .frames = c->perf_frames,
                         .ring = c->perf_ring, .flush_ms = c->perf_flush_ms,
                         .skip_wtab = c->dangerously_skip_wtab };
    const char *trig_s = c->perf_trig;

    /* The output file IS the session: no path, nothing to open, no ring. Triggers
     * are a separate question (perf.trig, or `sf_trig add` later on).
     * This return is also the only thing between perf.utab_selftest and the blob
     * it promises to build and exit(0) on — the maps artifact it reads is
     * <perf.out>.maps — so say so instead of running the whole batch unprofiled
     * with a selftest that never fired (its other preconditions: sf/perf/utab.c). */
    g_skip_wtab = c->dangerously_skip_wtab;
    if (!c->perf_out[0]) {
        if (c->utab_selftest) {
            error_report("sf-stacks: perf.utab_selftest needs perf.out — the maps "
                         "artifact it builds the blob from lives at \"<perf.out>.maps\"");
            exit(1);
        }
        return;
    }

    /* Tables before the arm, so the very first sample already has them. An upload
     * only needs every vCPU out of KVM_RUN, and at machine_init_done none has ever
     * entered. Unset is a legal configuration (the walk runs without the table);
     * set-but-unusable is fatal — silently profiling with no table is exactly the
     * "looks armed, isn't" failure this rig keeps paying for. */
    if (c->kernel_wtab[0] && !sf_wtab_kernel_load(c->kernel_wtab)) {
        exit(1);
    }
    /* plan 2026-07-29-02 T8.2: the user-space frame table union (SFUTAB3), one
     * upload covering every binary the maps artifact knows about; see sf/perf/utab.h. */
    if (!sf_uwtab_load(c->user_wtabs, c->perf_out, c->utab_selftest)) {
        exit(1);
    }
    if (!sf_perf_arm(&req)) {
        exit(1);
    }

    /* Triggers come last: the session — ring, tables, time origin — has to exist
     * before anything can fire into it. perf.trig is a `;`-separated list of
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
                error_report("sf-stacks: perf.trig: bad trigger \"%s\"", *p);
                exit(1);
            }
        }
        /* perf.trig_mask: 注册与启用是两件事。`add` 是「注册即启用」,所以先全注册完再按
         * 掩码收一次 —— 这一趟晚些才要的触发器就此定义好、关着,等窗口到了用控制 pipe 的
         * `m` 打开。没有它就只能运行时再 `add`,而 HMP 的增删要等下一个 checkpoint 才装进
         * 硬件,一趟只在开头有一条边界的会话根本等不到。 */
        g_trig_mask &= c->perf_trig_mask;
        sf_stacks_triggers_apply();
    }
}
