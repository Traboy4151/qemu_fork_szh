/*
 * sf/perf/stacks — guest perf sink (plan 2026-07-25-01; renamed from the stack
 * sampler by 2026-08-09-01 S2c, when the device became triggers x collectors).
 *
 * The sampling itself lives in the patched KVM (a trigger kicks the vCPU, the
 * frame-pointer walk happens at the vCPU exit boundary, KVM_SF_PERF_ARM /
 * _HARVEST). This file is only the host-side sink: open the session from the
 * environment, drain the kernel ring on a timer, append fixed-size records to a
 * file that `sf-symbolize --stacks` reads. Off until something arms it.
 *
 * **The sampler has no conf keys.** Everything it needs is a thing a command can do
 * at run time, so it is said as a command — at machine_done from an init script
 * (sf/control/init_script.h), or by a human at the monitor (plan 2026-08-24-01 T3/T7):
 *
 *   sf_perf arm out=<prefix> [frames=N] [ring=N] [flush_ms=N] [ident=exact|cached]
 *                            [koff=<path>] [dangerously_skip_wtab=1]
 *                      out= IS the session: the file is "<prefix>.<pid>.sfstk", so
 *                      parallel workers sharing one prefix never collide. frames=0
 *                      takes the kernel's cap, ring=0 takes 16384, flush_ms defaults
 *                      to 100, ident= needs koff= to do anything.
 *   sf_perf wtab kernel <path>
 *                      the SFWTAB5 frame table built from THIS guest kernel's vmlinux
 *                      (tools/sf/trace sf-wtab). Lets the online walk put back the
 *                      caller that a frame-pointer chain skips in frameless code and
 *                      in prologue windows. Unreadable, or rejected by KVM = hard
 *                      error, never a silent downgrade.
 *   sf_perf wtab user <dir> / sf_perf flush / sf_perf utab_selftest <dir>
 *   sf_trig add <spec>  which triggers are registered — a separate question from what
 *                      the session is, and editable at any checkpoint boundary.
 *                      Registering ENABLES; switching off is an explicit act.
 *                      Both kinds take effect before the guest runs when an init
 *                      script registers them: the timer is VM-scope, the breakpoints
 *                      are per-vCPU and machine_done is a moment where no vCPU runs.
 *
 * File format (SF_STACK_FILE_MAGIC): a 32-byte header, then the records — each
 * one a struct kvm_sf_stack_sample of its own `len` bytes, hdr.rec_bytes being
 * the fixed part they all share — then an optional 40-byte trailer. The header carries the KVM_SF_PERF_ARM baseline (arm_tsc_wall) and the
 * host TSC frequency (tsc_khz) — both needed to turn every record's
 * tsc_wall/cyc_guest into a time-weighted profile, and both otherwise only
 * readable live via KVM_SF_PERF_HARVEST, which an offline analyzer reading
 * an archived .sfstk has no QEMU process left to ask. The trailer carries
 * the final counters (end_tsc_wall/end_cyc_guest/taken/dropped) so a
 * self-consistency check can run without a live ioctl. A QEMU killed
 * mid-run leaves no trailer — that is expected, not corruption: a reader
 * missing the trailer just cannot audit the tail and says so.
 *
 * Include qemu/osdep.h before this header.
 */
#ifndef SF_PERF_STACKS_H
#define SF_PERF_STACKS_H

/* 容器的 wire 定义(三个 magic + 三个头)由 tools/sf/wire 的 Rust 单源经 cbindgen 生成,
 * 读端(sf-symbolize)用的是同一份 —— 写端与读端绝不各抄一份数字。重生成 + cmp 的闸在
 * smoke 的 trace-test 里(tools/sf/wire/gen-header.sh --check)。
 *
 * **版本纪律**:记录布局变了就换 SF_STACK_FILE_MAGIC,旧 magic 在读端硬拒、不留兼容分支
 * (human 2026-07-29「旧的东西不要考虑兼容」)。长度不变的改动尤其必须换 —— 上一代那个字节
 * 恒 0,新读端按新口径读一份旧文件,得到的是一个读得通的错答案,而那正是 magic 存在的目的。 */
#include "sf/perf/sf-stacks.h"

/* Trigger management (plan 2026-08-09-01, tools/sf/doc/usage/sampling.md
 * 「定义与开关切两半」). A perf event is (trigger) x (collector); starting and
 * stopping observation is adding and removing triggers, not re-arming the
 * sampler — re-arming resets the session's time origin (seq / cyc_guest /
 * arm_tsc_wall) and would put a second origin inside one file.
 *
 * DEFINITION and SWITCHING are separate (S2d, human 2026-08-11), because they
 * have opposite costs: defining a trigger carries an address and a collector
 * description and happens rarely, switching one on or off is a bit and happens
 * on the hot path. So a trigger is REGISTERED into a numbered slot and the
 * enable MASK (bit i = slot i) says which registered triggers are live. Slots
 * are stable: `del` frees its own slot and moves no other, so a mask stays
 * meaningful across an unrelated removal.
 *
 * sf_stacks_trig_cmd runs the `sf_trig` verb (list / add / del / enable /
 * disable, all addressing triggers by id); a collect item is
 * `<reg>:<off>[.<off>...]:<width>`, the offsets being a dereference chain (all
 * but the last are 8-byte pointer hops). The frequency sampler is an ordinary
 * registered trigger with an ordinary mask bit; its id is 0 because that is the
 * id KVM stamps into every hrtimer sample, which is also why only one may be
 * registered at a time.
 *
 * The verb only edits the registry and the mask. sf_stacks_triggers_apply pushes
 * whatever changed to KVM: the timer through KVM_SF_PERF_TIMER (VM scope, needs
 * no vCPU, which is what lets an init script arm a boot-time `timer:` from
 * an init script's `timer:` before any vCPU exists — boot would go unsampled
 * otherwise) and the
 * breakpoints through the per-vCPU KVM_SF_TRIGGERS, which needs this vCPU parked
 * on its own thread. That channel split is a hardware fact and lives entirely
 * inside the apply; the verb and the pipe command treat both kinds alike.
 *
 * Apply's one precondition is that NO vCPU IS RUNNING (the per-vCPU ioctl would
 * otherwise block on vcpu->mutex until a running guest exits, i.e. never). Three
 * moments satisfy it: the CHECKPOINT boundary (sf/checkpoint.c) — a definite,
 * guest-visible-nowhere moment instead of "somewhere in the middle of whatever
 * was running" — the gate's own command loop right after SF_CTL_TRIG_MASK, which
 * is already standing on such a boundary, and machine_done, where the vCPU fd
 * exists and has never entered KVM_RUN. That last one is why a boot-time
 * breakpoint arms before the guest's first instruction instead of waiting for a
 * checkpoint a boot-only run never reaches.
 *
 * Returns false if the verb was rejected — mon == NULL prints to stderr and is
 * how an init script line reuses this parser at machine_done. */
bool sf_stacks_trig_cmd(Monitor *mon, const char *args);
void sf_stacks_triggers_apply(void);

/* Edit the enable mask: bit i enables registered slot i (`sf_trig list` prints
 * the slot numbers). This is what the control pipe's mask verbs land on — the
 * cheap, frequent half of trigger control, with the expensive half (what the
 * triggers ARE) registered from an init script line or HMP.
 *
 * The edit is a read-modify-write under the BQL: new = (current & @and_mask) |
 * @or_mask. One primitive covers the three verbs, and it is a primitive rather
 * than a plain setter because a run has SEVERAL parties holding triggers (the
 * experiment's own, a tracer's) and each may only move its own bits. A party
 * that had to send a whole mask would have to know the others' bits, i.e. keep a
 * shadow copy of state that lives here — and a shadow that drifts silently
 * switches someone else's trigger.
 *   set  <m>: and=0,  or=m     replace outright
 *   |=   <m>: and=~0, or=m     enable these
 *   &=   <m>: and=m,  or=0     keep only these (disable = &= ~bits)
 *
 * Bits with no registered trigger are dropped, so 0xffffffff means "everything I
 * registered"; @effective gets what actually took effect and is what the host is
 * answered with, so "the bit I set was not a trigger" is visible instead of
 * being assumed. The caller applies afterwards — this only edits the mask. */
typedef enum {
    SF_TRIG_MASK_OK,
    SF_TRIG_MASK_NO_SESSION,   /* nothing armed: no session to enable into */
    SF_TRIG_MASK_TOO_MANY,     /* > KVM_SF_TRIG_MAX breakpoints; mask unchanged */
} SfTrigMaskRc;
SfTrigMaskRc sf_stacks_trig_set_mask(uint32_t and_mask, uint32_t or_mask,
                                     uint32_t *effective);

/* 往事件流里打一条标记(记录 trig_id = KVM_SF_TRIG_MARK、collect[0] = tag)。装置只记 tag,
 * 不解释它 —— 谁在什么边界上打、把两条标记之间读成什么,都是调用方与读侧的事。走同一个
 * ring 同一个序,所以标记与事件的先后是确定的,不必拿时间戳去对齐。 */
void sf_stacks_perf_mark(uint32_t tag);

/* 装置自己会打的标记(tag 值)。调用方也可以用自己的 tag —— 这里只是把**装置动作**的编号
 * 定下来,免得两处各写一个魔数。 */
#define SF_MARK_CHECKPOINT 1u

/* Drop KVM's cr3 -> identity cache. Call wherever that mapping can have changed
 * under us: after every restore (page tables roll back with guest RAM) and when a
 * maps dump is taken (the identities it describes are being re-read anyway).
 * No-op when identity resolution is off or running in exact mode. */
void sf_stacks_ident_flush(void);

/* `sf_perf` — the same session settings as commands, for an init script line
 * (sf/control/init_script.h) or a human at the monitor:
 *   arm out=<prefix> [frames=N] [ring=N] [flush_ms=N] [ident=exact|cached]
 *       [koff=<path>] [dangerously_skip_wtab=1]
 *   wtab kernel <path> | wtab user <dir>
 *   utab_selftest <dir>
 * Same uploads, same validation and same arm the conf keys go through — the two
 * differ only in WHEN they run. False = rejected (the reason is already reported);
 * the caller decides whether that is fatal. */
bool sf_stacks_perf_cmd(const char *args);

/* The session's output path PREFIX as armed, "" when no session is open.
 * Whatever lands an artifact beside the session reads THIS — there is no conf key
 * carrying the prefix any more. */
const char *sf_stacks_out(void);

/* Did this session arm with `dangerously_skip_wtab=1`, i.e. "I know there is no
 * frame table, sample anyway"? The exemption is session-level policy and rides the
 * arm, so both places that honour it (the trigger gate here, the "tables but no
 * maps" refusal in sf/perf/utab.c) read it from here. */
bool sf_stacks_skip_wtab(void);

/* Disarm, drain the kernel ring one last time, report the counters, write the
 * trailer and close the file. Returns false if there was nothing open — the
 * sampler was never armed, or this already ran. Runs on the QEMU exit notifier,
 * which every teardown path reaches since the controller stopped SIGKILLing
 * QEMU (plan 07-29-01 T3b: Drop sends HMP `sf_exit`, and exit() runs the
 * notifiers even with a parked vCPU). */
bool sf_stacks_flush(void);

/* Open/close the walk-suppression window for a dump detour (sf/dump.c owns the flag;
 * this is the sampler's side of it). Inside the window a tick still takes a sample —
 * seq, tsc_wall, cyc_guest, cr3, rip — but does NOT walk the stack: it records an
 * nframes=0 empty marker.
 *
 * Why not walk: that guest work belongs to no measured run (the closing restore
 * throws the whole detour away). Why still record: dropping the ticks instead would
 * break Σattributed_guest_time == Σend_cyc_guest (a ~120 ms detour inside a 5 s
 * window is 2.4%, well past the ±0.1% smoke judge), so one change would force a
 * second one on the threshold or the denominator.
 *
 * Why a flag and not "remove the timer trigger": removing it stops the tick, and
 * the empty markers are what keep the detour's time visible in the file at all.
 *
 * No-op when the sampler was never armed. The ioctl is REQUIRED to exist when it was:
 * a stale kvm module means the window silently would not suppress anything, so this
 * fails loud instead (the arm probes it once). */
void sf_stacks_dump_window(bool open);

#endif /* SF_PERF_STACKS_H */
