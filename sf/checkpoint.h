/*
 * sf/checkpoint — guest→host CHECKPOINT channel ABI.
 *
 * 命令字本身住 tools/sf/layout(Rust 单源,cbindgen 出 sf-cp.h),host 与 guest 两侧都
 * include 生成物;这里是 host 侧的行为契约。
 */
#ifndef SF_CHECKPOINT_H
#define SF_CHECKPOINT_H

/* 命令字与端口号由 tools/sf/layout 的 Rust 单源经 cbindgen 生成 —— guest 侧(Rust 的
 * sf_layout::cp、C 探针的 csrc/sfabi.h)与这里用的是同一份数字。发出去的数与收进来的数
 * 对不上一位,就是「发了 SNAPSHOT、对面当 RESTORE 办」。重生成 + cmp 的闸在 smoke 的
 * trace-test 里(tools/sf/gen-headers.sh --check)。 */
#include "sf/sf-cp.h"
#define SF_CP_PORT_SIZE  4

/* eax 带命令、ebx 带完整的 32 位复合 node id(分开传才留得住 worker_id)。单站点 outl 地址
 * 是 terminal-restore 的地基。
 *
 * EXIT:guest 干完了 —— 跑 exit hook 后结束进程,ebx = 退出码(见 sf_exit_now)。它是自己
 * 执行还是先停成 PARKED_EXIT('q' + rc,host 决定),由 ctl.pause_on_exit + gate 模式定
 * (gate.c sf_gate_boundary_enter)。它共用那一发 outl:那条规矩护的是 RESTORE 的 longjmp
 * 目标,而 EXIT 既不返回也不碰树。
 *
 * OFFER:「(VA,len) 已 stage 在 sf-shm 临时段引擎区,来读」。共用同一发 outl(理由同 EXIT:
 * 不新增机械),而且 dump 绕行额外依赖它 —— 绕行以 restore 回 dump 节点收尾,vcpu 落回**这
 * 一发** outl,KVM 的 complete_fast_pio_out 才看得到 RIP 没动、把挂着的 PIO 补完。 */

/* The guest's second sf_cp argument: %ebx — the composite node id for RESTORE,
 * the exit code for EXIT, unused for the rest. 0 under TCG (no register
 * readback). Call on the vcpu thread inside the exit handler (current_cpu). */
uint32_t sf_cp_guest_arg(void);

/* The boundary's SEMANTIC ID: %ecx — an EXPERIMENT-layer number naming which trap
 * site the guest fell out of. The engine never interprets it; it only carries it
 * (out in the boundary reply's payload) and indexes the gate mask with it. 0 = no
 * semantic id, 1..SF_CP_SITE_MAX-1 usable; out of range is a build error and takes
 * the same loud dead end as an unknown intent. 0 under TCG. */
uint32_t sf_cp_guest_site(void);

/* Reply the guest reads back (in %rax on KVM, inl readback on TCG): the active
 * node id for every cmd. It is baked into %rax before the snapshot capture, so
 * snapshot() returns the id uniformly whether the guest just snapshotted, was
 * restored, or cold-started — the guest can always-write its restore target with
 * no first-arrival detection. A failed restore is fatal (ctl.restore_fail_policy),
 * never a readback. */

/* Execute a guest SNAPSHOT/RESTORE/NOP on the vcpu thread and push the reply the
 * guest reads back in %rax (always the active node id). THE single shared
 * execution path: the standalone port write and
 * the gate ALLOW self-execute both call it, so a gate=ALLOW guest with the control
 * chardev attached is indistinguishable from no host. A failed restore never
 * returns a guest sentinel — it routes through sf_restore_fail (fatal per policy);
 * the return is that policy's resume decision (true = guest resumes; false = a
 * notify-policy restore failure left the vcpu parked — only the gate caller cares,
 * the standalone path always returns to KVM_RUN). */
bool sf_cp_execute_and_reply(uint32_t val);

/* Terminal restore to an explicit node id (plan 2026-07-08 T1 §2.1). The engine
 * sf_snap_restore(dst_id) already supports any id; this wrapper replaces the
 * old fixed-`sf_active->id` call. Returns true on success, false on bad id /
 * restore error (the caller routes failure through sf_restore_fail — a failed
 * restore is fatal, never a guest sentinel). */
bool sf_checkpoint_restore(uint32_t id);

/* Require the current kernel patch ABI and feature bits before using sf KVM. */
void sf_kvm_require_caps(unsigned int required, const char *feature);

#endif /* SF_CHECKPOINT_H */
