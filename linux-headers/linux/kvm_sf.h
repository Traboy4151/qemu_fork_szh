/* KVM sf 采样记录族的 wire 定义 —— KVM 写、QEMU 搬运、tools/sf/trace 读三方共用。
 *
 * !! 生成的文件,别手改 !!  真相源是 tools/sf/wire/src/uapi.rs;
 * 重新生成:tools/sf/gen-headers.sh。smoke 的 trace-test 门重生成再 cmp。
 *
 * 这里只有数字(常量、结构体布局、ioctl 号)。_IOW(KVMIO, nr, struct ...) 那类宏 cbindgen
 * 出不了,消费侧各写各的,但号一律用下面导出的 KVM_SF_NR_* 常量写。 */


#ifndef _UAPI_LINUX_KVM_SF_H
#define _UAPI_LINUX_KVM_SF_H

#include <linux/types.h>


/**
 * sf guest stack sampler (plan 2026-07-25-01). An hrtimer kicks the vCPU out of
 * guest mode; at the (preemptible, vCPU-thread) exit boundary KVM snapshots
 * RIP/RSP/RBP/CR3/R14 and walks the guest frame-pointer chain through the
 * software page-table walker, so host `perf kvm --guest` no longer stops at the
 * leaf RIP. Records are VARIABLE-length: every record starts with its own byte
 * length, so userspace steps the file record by record instead of indexing it
 * as an array. Stacks are long or short, and one event carries several of them;
 * sizing every record for the deepest possible one costs bandwidth on every
 * record, and the harvest copy and the on-disk file are what pay it.
 *
 * 这个常量 = 一条记录最多走查几帧。
 */
#define KVM_SF_STACK_MAX_FRAMES 192

/**
 * plan 2026-08-18-02: how many dereference chains one trigger can take. A chain
 * may be based on an earlier chain's result, so the chains that share a prefix
 * (the four readings off `g0 -> m -> curg`) collapse to one walk plus three
 * leaf reads. Stacks name their (pc, fp) by chain index, so each stack spends
 * two of these slots.
 */
#define KVM_SF_COLLECT_MAX 8

/**
 * plan 2026-08-18-02: how many EXTRA stacks one trigger can ask for, on top of
 * stack 0 (the sample point itself), which every record always carries.
 */
#define KVM_SF_STACK_MAX 4

/**
 * `stack_off[]` 的条数 = 每条栈一个起点 + 一个收尾界。
 *
 * **不写成 `KVM_SF_STACK_MAX + 2`**:cbindgen 遇到带算式的数组长度会**整个结构体不导出**
 * (不报错、不警告),于是生成物里少一个 struct。数组长度一律用单独的常量。
 */
#define KVM_SF_STACK_OFF_N (KVM_SF_STACK_MAX + 2)

/**
 * `stack_nkf[]` / `stack_why[]` 的条数 = 栈 0(取样点)+ 至多 [`KVM_SF_STACK_MAX`] 条额外栈。
 */
#define KVM_SF_STACK_ALL (KVM_SF_STACK_MAX + 1)

/**
 * `comm` 字段的字节数。
 */
#define KVM_SF_COMM_LEN 16

/**
 * plan 2026-07-26-02: time-weighting. Every sample now also carries the raw host
 * TSC it was taken at (tsc_wall) and this vCPU's running guest-execution-cycle
 * total (cyc_guest), so an analyzer can turn "one sample = one unit" into "one
 * sample = however much time it represents": Δwall (real elapsed) and Δguest
 * (guest actually ran) between consecutive same-vCPU samples give Δhost = Δwall
 * − Δguest, i.e. how long the host spent handling the exit that produced this
 * sample. in_guest says whether the vCPU was still in guest mode at the tick
 * that triggered this sample (see the kernel-side hrtimer callback comment for
 * why it can be stale-but-correct during a long host stall).
 *
 * 变长记录:`frames[]` 是 `nframes` 个 `__u64` 的尾巴,C 侧那一行由 cbindgen 的
 * `export.body` 补(Rust 表达不了柔性数组成员),所以本结构的 `size_of` = 记录的**固定部**。
 */
struct kvm_sf_stack_sample {
  /**
   * plan 2026-08-18-02: this record's total byte length, ALWAYS the first
   * field and always a multiple of 8. Records are variable-length, so a
   * reader steps by this instead of by sizeof() — and it is read before
   * anything else in the record, which is why it cannot live anywhere but
   * the front. Equals sizeof(struct kvm_sf_stack_sample) + 8 * nframes.
   */
  __u32 len;
  /**
   * total frames across every stack in this record
   */
  __u32 nframes;
  /**
   * ktime_get_ns() (CLOCK_MONOTONIC) at sample time
   */
  __u64 ts_ns;
  /**
   * address-space id — separates same-base guest binaries
   */
  __u64 cr3;
  __u64 rip;
  __u64 rsp;
  __u64 rbp;
  /**
   * Go 1.17+ amd64 internal ABI: current g (P3 uses it)
   */
  __u64 r14;
  __u32 vcpu_id;
  __u32 pad0;
  /**
   * raw rdtsc() at sample time — NOT kvm_read_l1_tsc() converted, so it stays
   * comparable across samples without unwinding any guest-visible
   * tsc_offset/tsc-freeze state
   */
  __u64 tsc_wall;
  /**
   * this vCPU's accumulated guest-execution cycle as of this sample:
   * Σ(exit_tsc − entry_tsc) over every guest-mode session completed since
   * KVM_SF_PERF_ARM
   */
  __u64 cyc_guest;
  /**
   * 1 if IN_GUEST_MODE at the tick that produced this sample (latched on the
   * first tick of a possibly-coalesced host-stall run — see sf_stack_timer_fn)
   */
  __u8 in_guest;
  /**
   * plan 2026-08-18-02: stacks in this record, stack 0 (the sample point)
   * included. 0 only for an empty marker.
   */
  __u8 n_stacks;
  /**
   * plan 2026-07-29-02 T5: slot into the ident table this harvest returns
   * (0 = unknown: sampler disarmed for idents, or the comm read failed its
   * sanity check). The table maps slot -> (cr3, comm), i.e. WHICH GUEST
   * PROCESS this sample belongs to — a user frame's real identity is
   * (cr3, address range), and cr3 alone is a physical address that says
   * nothing about who owns it. Slots are allocated monotonically and never
   * reused, so an id stays valid across a cache flush (see KVM_SF_IDENT_FLUSH).
   */
  __u16 ident;
  /**
   * this vCPU's sampling-attempt sequence number: bumped on EVERY attempt
   * since KVM_SF_PERF_ARM, including ones dropped for ring-full. cyc_guest's
   * absolute-counter telescoping identity always closes across a drop (that
   * is the point of it), so it cannot by itself tell "no drop happened" from
   * "a drop happened and got silently absorbed into this sample's Δ" — a gap
   * in seq between two consecutive RECORDED samples is what tells them apart,
   * so the analyzer can discard that Δ interval instead of attributing it to
   * whichever stack landed
   */
  __u32 seq;
  /**
   * 0 = the hrtimer trigger (the frequency sampler that KVM_SF_PERF_TIMER
   * registers); otherwise the id KVM_SF_TRIGGERS gave the breakpoint trigger
   * that fired. A tick that got coalesced with a breakpoint hit reads as the
   * breakpoint: that is the event with a definite site, and the sample is
   * standing on it. [`KVM_SF_TRIG_MARK`] = 调用方打的标记,不是取样。
   */
  __u8 trig_id;
  /**
   * entries of collect[] this trigger's descriptor filled
   */
  __u8 n_collect;
  /**
   * bitmask of collect[] entries whose guest read faulted (value left 0). A
   * zero here and a zero value are different facts — a goid really can be 0.
   */
  __u8 collect_bad;
  /**
   * plan 2026-08-19-03「第四件」:本次取样时 vCPU **停在哪个断点站点**(rip 等于某个
   * 已装触发器的 addr 就填它的 id,否则 0)。它和 `trig_id` 问的是两件事 —— `trig_id` 是
   * 「谁置的 pending」,`bp_site` 是「停在哪儿」—— 一个 `__u8` 扛两个语义时,断点命中与
   * 定频 tick 合并的那一条只能二选一,泄漏样本(站点上停着、pending 却是 tick 置的)
   * 两个语义都丢。分开之后三类样本各自可辨:
   *   断点命中   `trig_id == bp_site != 0`
   *   泄漏       `trig_id == 0` 且 `bp_site != 0`
   *   干净定频   两者皆 0
   */
  __u8 bp_site;
  /**
   * plan 2026-08-18-02: where each stack starts in frames[], and how long its
   * kernel head is. Stack i owns frames[stack_off[i] .. stack_off[i+1]), with
   * stack_off[n_stacks] == nframes as the closing bound — so a stack that
   * could not be walked at all (its pc/fp chain failed, or the saved frame
   * pointer was 0) is an empty range rather than a missing entry, and
   * "nothing was parked here" stays distinct from "one stack short".
   */
  __u8 stack_off[KVM_SF_STACK_OFF_N];
  /**
   * stack_nkf[i] is that stack's own kernel-head length, the same turning
   * point the single n_kframes used to carry for the one stack there was.
   * It has to be per stack: each stack is walked separately and crosses
   * privilege on its own, so slicing stack i with stack 0's count would hand
   * back a kernel/user split that is legal-looking and wrong. 0 = a pure user
   * chain; == that stack's length = never crossed.
   *
   * The analyzer needs the split because "address in the lower canonical
   * half" does NOT mean "user frame": early boot runs the kernel at physical
   * addresses that collide with a guest binary's text.
   */
  __u8 stack_nkf[KVM_SF_STACK_ALL];
  /**
   * plan 2026-08-18-02: why stack i has the length it has (`KVM_SF_STACK_*`).
   * An empty stack has more than one cause and they do not mean the same
   * thing — "the guest had nothing parked there" is a fact about the guest,
   * "we could not read it" is a hole in the measurement — so the record
   * answers it directly instead of making a reader reconstruct it from the
   * trigger descriptor, which is not in the file at all.
   */
  __u8 stack_why[KVM_SF_STACK_ALL];
  __u8 pad2[4];
  /**
   * plan 2026-08-09-01: the rich collector's readings, in descriptor order.
   * Fixed-size and ahead of frames[], so its offset is a constant even though
   * the record is not.
   */
  __u64 collect[KVM_SF_COLLECT_MAX];
  /* Variable-length tail: nframes entries, sliced by stack_off[]. */
  __u64 frames[];
};

/**
 * One resolved process identity. Slot number = index in the array returned by
 * KVM_SF_PERF_HARVEST, which is what `kvm_sf_stack_sample.ident` carries. cr3 is
 * kept for diagnosis: two live slots with the same cr3 and different comms is
 * exactly pgd recycling, made visible instead of guessed at.
 */
struct kvm_sf_ident {
  __u64 cr3;
  /**
   * the THREAD GROUP LEADER's comm, i.e. the process name — a maps dump is
   * keyed by /proc/<tgid>/, so a thread's own comm (raftstore-1-0) would not
   * match it
   */
  char comm[KVM_SF_COMM_LEN];
  /**
   * the process id (task->tgid): cr3 only names an address space and pgd
   * pages get recycled; tgid pins WHICH process, incl. same-comm instances
   * (two tidb-server). In EXACT mode it is part of the slot match key, so a
   * recycled pgd reused by a same-name process still opens a fresh slot
   * instead of merging.
   */
  __u32 tgid;
  __u32 pad;
};

/**
 * plan 2026-07-28-02: the window table (SFWTAB7), generated offline from the guest
 * vmlinux by tools/sf/trace's sf-wtab.
 *
 * A frame-pointer walk silently skips one caller wherever rbp is not yet (or no
 * longer) this frame's frame pointer: frameless assembly, and every function's
 * prologue/epilogue window. Which addresses those are is a static property of
 * the guest image, so it is computed offline and uploaded here as a sorted,
 * block-delta-encoded interval table — the walk then binary-searches one address
 * per frame instead of carrying the whole ORC table into KVM.
 *
 * The table MUST match the running guest kernel: a stale one silently attributes
 * a wrong caller. Arming validates the header's text range and rejects a
 * mismatch, and the generating vmlinux goes into the run's provenance.
 */
struct kvm_sf_wtab {
  /**
   * in: user pointer to the SFWTAB7 image; 0 = drop the table
   */
  __u64 blob;
  /**
   * in: image bytes (0 with blob=0 to drop)
   */
  __u32 len;
  __u32 pad;
};

/**
 * sf user-space frame tables (plan 2026-07-29-02 T8.2): one SFUTAB3 union blob
 * (per-comm directory + routes + per-binary SFWTAB7 images) uploaded by QEMU
 * whenever no vCPU is running. Route key is comm (resolved online via the ident
 * mechanism); cr3 is only the entry point. Wire format = [`UtabHdr`] 那一族。
 */
struct kvm_sf_user_wtab {
  /**
   * in: user pointer to the SFUTAB3 image; 0 = drop
   */
  __u64 blob;
  /**
   * in: image bytes (0 with blob=0 to drop)
   */
  __u32 len;
  __u32 pad;
};

/**
 * plan 2026-08-09-01 S2c: this opens/closes a sampling SESSION — the ring, the
 * per-sample limits, the identity machinery, and the one time origin. It does
 * NOT start any trigger: the hrtimer trigger's rate moved to KVM_SF_PERF_TIMER
 * and breakpoint triggers to KVM_SF_TRIGGERS, so that adding or removing a
 * trigger mid-run cannot reset the origin (which is what makes "one .sfstk file
 * has exactly one time origin" structural rather than a convention).
 */
struct kvm_sf_perf_arm {
  /**
   * in: 1 = open the session, 0 = close it
   */
  __u32 on;
  /**
   * in: frames per sample (0 = MAX_FRAMES)
   */
  __u32 max_frames;
  /**
   * in: ring size in samples (0 = 16384)
   */
  __u32 ring_cap;
  /**
   * in: KVM_SF_IDENT_*
   */
  __u32 ident_mode;
  /**
   * Guest-kernel struct offsets, from the build-time vmlinux (tools/sf/trace's
   * sf-koff -> $(KDIR)/vmlinux.sfkoff). Required when ident_mode != OFF; the
   * kernel only sanity-checks the comm it reads back (printable +
   * NUL-terminated), because offsets that are merely wrong-but-plausible
   * cannot be detected from in here.
   * in: `pcpu_hot` offset within the per-cpu area
   */
  __u32 koff_pcpu_hot;
  /**
   * in: `current_task` within struct pcpu_hot
   */
  __u32 koff_current_task;
  /**
   * in: `group_leader` within struct task_struct
   */
  __u32 koff_group_leader;
  /**
   * in: `comm` within struct task_struct
   */
  __u32 koff_task_comm;
  /**
   * in: sizeof(comm); must be <= KVM_SF_COMM_LEN
   */
  __u32 koff_comm_len;
  /**
   * plan 2026-07-31-03: `stack` (the thread's kernel-stack base) within
   * struct task_struct. Used to verify the task read via current_task is
   * really the one the walker is standing on — see KVM_SF_IDENT_MISATTRIB.
   * Required when ident_mode != OFF, same as the fields above.
   */
  __u32 koff_task_stack;
  /**
   * `tgid` within struct task_struct: the process id stored per ident slot
   * (kvm_sf_ident.tgid). Read off the group leader together with comm, so it
   * is covered by the same switch-window anchor check. Required when
   * ident_mode != OFF, same as the fields above.
   */
  __u32 koff_task_tgid;
};

/**
 * Extended `PERF_ARM` argument at the same ioctl number with a larger size.
 */
struct kvm_sf_perf_arm_mm {
  struct kvm_sf_perf_arm arm;
  /**
   * Offset of `task_struct.mm` in the guest kernel. Zero disables the check.
   */
  __u32 koff_task_mm;
};

/**
 * `kvm_sf_stack_sample.stack_why[i]` — walked (a zero-length OK stack cannot
 * happen: stack 0 always has at least the sampled rip, and an extra stack
 * always gets its own pc).
 */
#define KVM_SF_STACK_OK 0

/**
 * The saved frame pointer read back as 0 — nothing was parked there. A fact
 * about the guest, not a failure.
 */
#define KVM_SF_STACK_NO_PARK 1

/**
 * The chain naming (pc, fp) failed; which one and why is in `collect_bad`.
 */
#define KVM_SF_STACK_UNREADABLE 2

/**
 * The frame pool ran out before this stack — raise `max_frames`, or the record
 * is deeper than [`KVM_SF_STACK_MAX_FRAMES`] allows.
 */
#define KVM_SF_STACK_NO_ROOM 3

/**
 * 保留 id:调用方打的标记(`KVM_SF_PERF_MARK`),不是任何触发器产的事件。
 * 取最大值而不是往小的排,免得和 `KVM_SF_TRIGGERS` 分配的 id 撞上。
 */
#define KVM_SF_TRIG_MARK 255

/**
 * plan 2026-07-31-03: switch-window identity consistency check. Sentinel value
 * for kvm_sf_stack_sample.ident, guaranteed to never collide with a real slot
 * (slots are < KVM_SF_IDENT_MAX == 1024, this is the top of the u16 range).
 * 它不是槽位号:一切按槽位查表的代码必须先拦它。
 *
 * Context: during __switch_to_asm..__switch_to+0x15c, rsp/rbp/cr3 already
 * belong to the INCOMING task but gs:current_task still names the OUTGOING
 * one — a sample taken in that window gets a call chain that is
 * real, tagged with the wrong process. The walker catches this before
 * committing a slot: after reading current_task it also reads task->stack
 * and checks task->stack + THREAD_SIZE − sizeof(struct pt_regs) against the
 * pt_regs address it independently recovered at the user/kernel boundary
 * crossing (register-frame CFA, or the top-of-stack shortcut) — those two
 * MUST agree when current_task names the task the walker is actually
 * standing on. A mismatch means the window was hit; the sample's frames stay
 * intact (nothing about the chain is wrong), only its identity is withheld
 * — this sentinel is stamped instead of a slot, and the sample does NOT open
 * a new (cr3, comm) entry in the ident table. Distinguished on purpose from
 * ident == 0 ("unknown" — armed differently, empty chain, all-kernel chain,
 * or a genuine unreadable comm) so downstream can bucket it apart rather than
 * fold it into [unresolved]. Crossings with NO pt_regs to check against (the
 * syscall entry/exit window — see the walker's third-crossing comment) are not
 * run through this check at all: they resolve normally and are counted
 * separately via kvm_sf_perf_harvest.ident_no_anchor.
 */
#define KVM_SF_IDENT_MISATTRIB 65535

/**
 * [`KvmSfWtab`] 的 ioctl nr。
 */
#define KVM_SF_NR_WTAB 240

/**
 * [`KvmSfUserWtab`] 的 ioctl nr。
 */
#define KVM_SF_NR_USER_WTAB 243

/**
 * [`KvmSfPerfArm`] 的 ioctl nr。
 */
#define KVM_SF_NR_PERF_ARM 245

#endif  /* _UAPI_LINUX_KVM_SF_H */
