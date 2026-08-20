/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef __LINUX_KVM_H
#define __LINUX_KVM_H

/*
 * Userspace interface for /dev/kvm - kernel based virtual machine
 *
 * Note: you must update KVM_API_VERSION if you change this interface.
 */

#include <linux/const.h>
#include <linux/types.h>

#include <linux/ioctl.h>
#include <asm/kvm.h>

#define KVM_API_VERSION 12

/*
 * Backwards-compatible definitions.
 */
#define __KVM_HAVE_GUEST_DEBUG

/* for KVM_SET_USER_MEMORY_REGION */
struct kvm_userspace_memory_region {
	__u32 slot;
	__u32 flags;
	__u64 guest_phys_addr;
	__u64 memory_size; /* bytes */
	__u64 userspace_addr; /* start of the userspace allocated memory */
};

/* for KVM_SET_USER_MEMORY_REGION2 */
struct kvm_userspace_memory_region2 {
	__u32 slot;
	__u32 flags;
	__u64 guest_phys_addr;
	__u64 memory_size;
	__u64 userspace_addr;
	__u64 guest_memfd_offset;
	__u32 guest_memfd;
	__u32 pad1;
	__u64 pad2[14];
};

/*
 * The bit 0 ~ bit 15 of kvm_userspace_memory_region::flags are visible for
 * userspace, other bits are reserved for kvm internal use which are defined
 * in include/linux/kvm_host.h.
 */
#define KVM_MEM_LOG_DIRTY_PAGES	(1UL << 0)
#define KVM_MEM_READONLY	(1UL << 1)
#define KVM_MEM_GUEST_MEMFD	(1UL << 2)

/* for KVM_IRQ_LINE */
struct kvm_irq_level {
	/*
	 * ACPI gsi notion of irq.
	 * For IA-64 (APIC model) IOAPIC0: irq 0-23; IOAPIC1: irq 24-47..
	 * For X86 (standard AT mode) PIC0/1: irq 0-15. IOAPIC0: 0-23..
	 * For ARM: See Documentation/virt/kvm/api.rst
	 */
	union {
		__u32 irq;
		__s32 status;
	};
	__u32 level;
};


struct kvm_irqchip {
	__u32 chip_id;
	__u32 pad;
        union {
		char dummy[512];  /* reserving space */
#ifdef __KVM_HAVE_PIT
		struct kvm_pic_state pic;
#endif
#ifdef __KVM_HAVE_IOAPIC
		struct kvm_ioapic_state ioapic;
#endif
	} chip;
};

/* for KVM_CREATE_PIT2 */
struct kvm_pit_config {
	__u32 flags;
	__u32 pad[15];
};

#define KVM_PIT_SPEAKER_DUMMY     1

struct kvm_hyperv_exit {
#define KVM_EXIT_HYPERV_SYNIC          1
#define KVM_EXIT_HYPERV_HCALL          2
#define KVM_EXIT_HYPERV_SYNDBG         3
	__u32 type;
	__u32 pad1;
	union {
		struct {
			__u32 msr;
			__u32 pad2;
			__u64 control;
			__u64 evt_page;
			__u64 msg_page;
		} synic;
		struct {
			__u64 input;
			__u64 result;
			__u64 params[2];
		} hcall;
		struct {
			__u32 msr;
			__u32 pad2;
			__u64 control;
			__u64 status;
			__u64 send_page;
			__u64 recv_page;
			__u64 pending_page;
		} syndbg;
	} u;
};

struct kvm_xen_exit {
#define KVM_EXIT_XEN_HCALL          1
	__u32 type;
	union {
		struct {
			__u32 longmode;
			__u32 cpl;
			__u64 input;
			__u64 result;
			__u64 params[6];
		} hcall;
	} u;
};

#define KVM_S390_GET_SKEYS_NONE   1
#define KVM_S390_SKEYS_MAX        1048576

#define KVM_EXIT_UNKNOWN          0
#define KVM_EXIT_EXCEPTION        1
#define KVM_EXIT_IO               2
#define KVM_EXIT_HYPERCALL        3
#define KVM_EXIT_DEBUG            4
#define KVM_EXIT_HLT              5
#define KVM_EXIT_MMIO             6
#define KVM_EXIT_IRQ_WINDOW_OPEN  7
#define KVM_EXIT_SHUTDOWN         8
#define KVM_EXIT_FAIL_ENTRY       9
#define KVM_EXIT_INTR             10
#define KVM_EXIT_SET_TPR          11
#define KVM_EXIT_TPR_ACCESS       12
#define KVM_EXIT_S390_SIEIC       13
#define KVM_EXIT_S390_RESET       14
#define KVM_EXIT_DCR              15 /* deprecated */
#define KVM_EXIT_NMI              16
#define KVM_EXIT_INTERNAL_ERROR   17
#define KVM_EXIT_OSI              18
#define KVM_EXIT_PAPR_HCALL	  19
#define KVM_EXIT_S390_UCONTROL	  20
#define KVM_EXIT_WATCHDOG         21
#define KVM_EXIT_S390_TSCH        22
#define KVM_EXIT_EPR              23
#define KVM_EXIT_SYSTEM_EVENT     24
#define KVM_EXIT_S390_STSI        25
#define KVM_EXIT_IOAPIC_EOI       26
#define KVM_EXIT_HYPERV           27
#define KVM_EXIT_ARM_NISV         28
#define KVM_EXIT_X86_RDMSR        29
#define KVM_EXIT_X86_WRMSR        30
#define KVM_EXIT_DIRTY_RING_FULL  31
#define KVM_EXIT_AP_RESET_HOLD    32
#define KVM_EXIT_X86_BUS_LOCK     33
#define KVM_EXIT_XEN              34
#define KVM_EXIT_RISCV_SBI        35
#define KVM_EXIT_RISCV_CSR        36
#define KVM_EXIT_NOTIFY           37
#define KVM_EXIT_LOONGARCH_IOCSR  38
#define KVM_EXIT_MEMORY_FAULT     39
#define KVM_EXIT_TDX              40
#define KVM_EXIT_ARM_SEA          41

/* For KVM_EXIT_INTERNAL_ERROR */
/* Emulate instruction failed. */
#define KVM_INTERNAL_ERROR_EMULATION	1
/* Encounter unexpected simultaneous exceptions. */
#define KVM_INTERNAL_ERROR_SIMUL_EX	2
/* Encounter unexpected vm-exit due to delivery event. */
#define KVM_INTERNAL_ERROR_DELIVERY_EV	3
/* Encounter unexpected vm-exit reason */
#define KVM_INTERNAL_ERROR_UNEXPECTED_EXIT_REASON	4

/* Flags that describe what fields in emulation_failure hold valid data. */
#define KVM_INTERNAL_ERROR_EMULATION_FLAG_INSTRUCTION_BYTES (1ULL << 0)

/*
 * struct kvm_run can be modified by userspace at any time, so KVM must be
 * careful to avoid TOCTOU bugs. In order to protect KVM, HINT_UNSAFE_IN_KVM()
 * renames fields in struct kvm_run from <symbol> to <symbol>__unsafe when
 * compiled into the kernel, ensuring that any use within KVM is obvious and
 * gets extra scrutiny.
 */
#define HINT_UNSAFE_IN_KVM(_symbol) _symbol

/* for KVM_RUN, returned by mmap(vcpu_fd, offset=0) */
struct kvm_run {
	/* in */
	__u8 request_interrupt_window;
	__u8 HINT_UNSAFE_IN_KVM(immediate_exit);
	__u8 padding1[6];

	/* out */
	__u32 exit_reason;
	__u8 ready_for_interrupt_injection;
	__u8 if_flag;
	__u16 flags;

	/* in (pre_kvm_run), out (post_kvm_run) */
	__u64 cr8;
	__u64 apic_base;

#ifdef __KVM_S390
	/* the processor status word for s390 */
	__u64 psw_mask; /* psw upper half */
	__u64 psw_addr; /* psw lower half */
#endif
	union {
		/* KVM_EXIT_UNKNOWN */
		struct {
			__u64 hardware_exit_reason;
		} hw;
		/* KVM_EXIT_FAIL_ENTRY */
		struct {
			__u64 hardware_entry_failure_reason;
			__u32 cpu;
		} fail_entry;
		/* KVM_EXIT_EXCEPTION */
		struct {
			__u32 exception;
			__u32 error_code;
		} ex;
		/* KVM_EXIT_IO */
		struct {
#define KVM_EXIT_IO_IN  0
#define KVM_EXIT_IO_OUT 1
			__u8 direction;
			__u8 size; /* bytes */
			__u16 port;
			__u32 count;
			__u64 data_offset; /* relative to kvm_run start */
		} io;
		/* KVM_EXIT_DEBUG */
		struct {
			struct kvm_debug_exit_arch arch;
		} debug;
		/* KVM_EXIT_MMIO */
		struct {
			__u64 phys_addr;
			__u8  data[8];
			__u32 len;
			__u8  is_write;
		} mmio;
		/* KVM_EXIT_LOONGARCH_IOCSR */
		struct {
			__u64 phys_addr;
			__u8  data[8];
			__u32 len;
			__u8  is_write;
		} iocsr_io;
		/* KVM_EXIT_HYPERCALL */
		struct {
			__u64 nr;
			__u64 args[6];
			__u64 ret;

			union {
				__u32 longmode;
				__u64 flags;
			};
		} hypercall;
		/* KVM_EXIT_TPR_ACCESS */
		struct {
			__u64 rip;
			__u32 is_write;
			__u32 pad;
		} tpr_access;
		/* KVM_EXIT_S390_SIEIC */
		struct {
			__u8 icptcode;
			__u16 ipa;
			__u32 ipb;
		} s390_sieic;
		/* KVM_EXIT_S390_RESET */
		__u64 s390_reset_flags;
		/* KVM_EXIT_S390_UCONTROL */
		struct {
			__u64 trans_exc_code;
			__u32 pgm_code;
		} s390_ucontrol;
		/* KVM_EXIT_DCR (deprecated) */
		struct {
			__u32 dcrn;
			__u32 data;
			__u8  is_write;
		} dcr;
		/* KVM_EXIT_INTERNAL_ERROR */
		struct {
			__u32 suberror;
			/* Available with KVM_CAP_INTERNAL_ERROR_DATA: */
			__u32 ndata;
			__u64 data[16];
		} internal;
		/*
		 * KVM_INTERNAL_ERROR_EMULATION
		 *
		 * "struct emulation_failure" is an overlay of "struct internal"
		 * that is used for the KVM_INTERNAL_ERROR_EMULATION sub-type of
		 * KVM_EXIT_INTERNAL_ERROR.  Note, unlike other internal error
		 * sub-types, this struct is ABI!  It also needs to be backwards
		 * compatible with "struct internal".  Take special care that
		 * "ndata" is correct, that new fields are enumerated in "flags",
		 * and that each flag enumerates fields that are 64-bit aligned
		 * and sized (so that ndata+internal.data[] is valid/accurate).
		 *
		 * Space beyond the defined fields may be used to store arbitrary
		 * debug information relating to the emulation failure. It is
		 * accounted for in "ndata" but the format is unspecified and is
		 * not represented in "flags". Any such information is *not* ABI!
		 */
		struct {
			__u32 suberror;
			__u32 ndata;
			__u64 flags;
			union {
				struct {
					__u8  insn_size;
					__u8  insn_bytes[15];
				};
			};
			/* Arbitrary debug data may follow. */
		} emulation_failure;
		/* KVM_EXIT_OSI */
		struct {
			__u64 gprs[32];
		} osi;
		/* KVM_EXIT_PAPR_HCALL */
		struct {
			__u64 nr;
			__u64 ret;
			__u64 args[9];
		} papr_hcall;
		/* KVM_EXIT_S390_TSCH */
		struct {
			__u16 subchannel_id;
			__u16 subchannel_nr;
			__u32 io_int_parm;
			__u32 io_int_word;
			__u32 ipb;
			__u8 dequeued;
		} s390_tsch;
		/* KVM_EXIT_EPR */
		struct {
			__u32 epr;
		} epr;
		/* KVM_EXIT_SYSTEM_EVENT */
		struct {
#define KVM_SYSTEM_EVENT_SHUTDOWN       1
#define KVM_SYSTEM_EVENT_RESET          2
#define KVM_SYSTEM_EVENT_CRASH          3
#define KVM_SYSTEM_EVENT_WAKEUP         4
#define KVM_SYSTEM_EVENT_SUSPEND        5
#define KVM_SYSTEM_EVENT_SEV_TERM       6
#define KVM_SYSTEM_EVENT_TDX_FATAL      7
			__u32 type;
			__u32 ndata;
			union {
				__u64 flags;
				__u64 data[16];
			};
		} system_event;
		/* KVM_EXIT_S390_STSI */
		struct {
			__u64 addr;
			__u8 ar;
			__u8 reserved;
			__u8 fc;
			__u8 sel1;
			__u16 sel2;
		} s390_stsi;
		/* KVM_EXIT_IOAPIC_EOI */
		struct {
			__u8 vector;
		} eoi;
		/* KVM_EXIT_HYPERV */
		struct kvm_hyperv_exit hyperv;
		/* KVM_EXIT_ARM_NISV */
		struct {
			__u64 esr_iss;
			__u64 fault_ipa;
		} arm_nisv;
		/* KVM_EXIT_X86_RDMSR / KVM_EXIT_X86_WRMSR */
		struct {
			__u8 error; /* user -> kernel */
			__u8 pad[7];
#define KVM_MSR_EXIT_REASON_INVAL	(1 << 0)
#define KVM_MSR_EXIT_REASON_UNKNOWN	(1 << 1)
#define KVM_MSR_EXIT_REASON_FILTER	(1 << 2)
#define KVM_MSR_EXIT_REASON_VALID_MASK	(KVM_MSR_EXIT_REASON_INVAL   |	\
					 KVM_MSR_EXIT_REASON_UNKNOWN |	\
					 KVM_MSR_EXIT_REASON_FILTER)
			__u32 reason; /* kernel -> user */
			__u32 index; /* kernel -> user */
			__u64 data; /* kernel <-> user */
		} msr;
		/* KVM_EXIT_XEN */
		struct kvm_xen_exit xen;
		/* KVM_EXIT_RISCV_SBI */
		struct {
			unsigned long extension_id;
			unsigned long function_id;
			unsigned long args[6];
			unsigned long ret[2];
		} riscv_sbi;
		/* KVM_EXIT_RISCV_CSR */
		struct {
			unsigned long csr_num;
			unsigned long new_value;
			unsigned long write_mask;
			unsigned long ret_value;
		} riscv_csr;
		/* KVM_EXIT_NOTIFY */
		struct {
#define KVM_NOTIFY_CONTEXT_INVALID	(1 << 0)
			__u32 flags;
		} notify;
		/* KVM_EXIT_MEMORY_FAULT */
		struct {
#define KVM_MEMORY_EXIT_FLAG_PRIVATE	(1ULL << 3)
			__u64 flags;
			__u64 gpa;
			__u64 size;
		} memory_fault;
		/* KVM_EXIT_TDX */
		struct {
			__u64 flags;
			__u64 nr;
			union {
				struct {
					__u64 ret;
					__u64 data[5];
				} unknown;
				struct {
					__u64 ret;
					__u64 gpa;
					__u64 size;
				} get_quote;
				struct {
					__u64 ret;
					__u64 leaf;
					__u64 r11, r12, r13, r14;
				} get_tdvmcall_info;
				struct {
					__u64 ret;
					__u64 vector;
				} setup_event_notify;
			};
		} tdx;
		/* KVM_EXIT_ARM_SEA */
		struct {
#define KVM_EXIT_ARM_SEA_FLAG_GPA_VALID	(1ULL << 0)
			__u64 flags;
			__u64 esr;
			__u64 gva;
			__u64 gpa;
		} arm_sea;
		/* Fix the size of the union. */
		char padding[256];
	};

	/* 2048 is the size of the char array used to bound/pad the size
	 * of the union that holds sync regs.
	 */
	#define SYNC_REGS_SIZE_BYTES 2048
	/*
	 * shared registers between kvm and userspace.
	 * kvm_valid_regs specifies the register classes set by the host
	 * kvm_dirty_regs specified the register classes dirtied by userspace
	 * struct kvm_sync_regs is architecture specific, as well as the
	 * bits for kvm_valid_regs and kvm_dirty_regs
	 */
	__u64 kvm_valid_regs;
	__u64 kvm_dirty_regs;
	union {
		struct kvm_sync_regs regs;
		char padding[SYNC_REGS_SIZE_BYTES];
	} s;
};

/* for KVM_REGISTER_COALESCED_MMIO / KVM_UNREGISTER_COALESCED_MMIO */

struct kvm_coalesced_mmio_zone {
	__u64 addr;
	__u32 size;
	union {
		__u32 pad;
		__u32 pio;
	};
};

struct kvm_coalesced_mmio {
	__u64 phys_addr;
	__u32 len;
	union {
		__u32 pad;
		__u32 pio;
	};
	__u8  data[8];
};

struct kvm_coalesced_mmio_ring {
	__u32 first, last;
	struct kvm_coalesced_mmio coalesced_mmio[];
};

#define KVM_COALESCED_MMIO_MAX \
	((PAGE_SIZE - sizeof(struct kvm_coalesced_mmio_ring)) / \
	 sizeof(struct kvm_coalesced_mmio))

/* for KVM_TRANSLATE */
struct kvm_translation {
	/* in */
	__u64 linear_address;

	/* out */
	__u64 physical_address;
	__u8  valid;
	__u8  writeable;
	__u8  usermode;
	__u8  pad[5];
};

/* for KVM_INTERRUPT */
struct kvm_interrupt {
	/* in */
	__u32 irq;
};

/* for KVM_GET_DIRTY_LOG */
struct kvm_dirty_log {
	__u32 slot;
	__u32 padding1;
	union {
		void *dirty_bitmap; /* one bit per page */
		__u64 padding2;
	};
};

/* for KVM_CLEAR_DIRTY_LOG */
struct kvm_clear_dirty_log {
	__u32 slot;
	__u32 num_pages;
	__u64 first_page;
	union {
		void *dirty_bitmap; /* one bit per page */
		__u64 padding2;
	};
};

/* for KVM_SF_HARVEST_DIRTY (sf NPT D-bit dirty tracking, plan 2026-07-14-03) */
struct kvm_sf_harvest {
	__u64 buf;	/* in: user __u64[cap] receiving dirty-page host addrs */
	__u32 cap;	/* in: capacity in entries */
	__u32 count;	/* out: entries written */
	__u32 flags;	/* out: bit0 = overflow (cap hit; call again) */
	__u32 pad;
};

/* for KVM_SF_ARENA_SETUP (sf variant B, plan 2026-07-14-03) */
struct kvm_sf_arena {
	__u64 uaddr;	/* in: user base, page-aligned */
	__u64 size;	/* in: byte length, multiple of page */
};

/* sf variant B arena layout v3 (plan 2026-07-17-01 SFA3): shared kernel/user
 * header at the arena base. The KERNEL owns the candidate set — append, aging,
 * compaction. v3: new pages are direct-appended by the kernel fault/host-write
 * hooks DURING the round (no memslot dirty bitmap, no dirty-logging arming);
 * the doorbell consumes them as the new segment. Parallel arrays [0,n_cand):
 *   va[]  (__u64) page-aligned host VA (kernel-owned).
 *   src[] (__u64) golden source ptr; userspace fills it for the new-page segment
 *         only, the kernel moves it as an opaque payload when it compacts.
 * out_idx[] (__u32) = POST-compaction indices of OLD candidates dirty this round.
 * This round's new pages are the segment [new_start, new_start+new_count) that
 * userspace fills src[] for + copies (not in out_idx). Kernel-private {sptep,age}
 * parallel va[] but never enter the arena. */
struct kvm_sf_arena_hdr {
	__u32 magic;		/* 'SFA4' = 0x53464134 */
	__u32 cap;		/* max va[]/src[] entries (= total guest pages) */
	__u32 out_cap;		/* max out_idx[] entries */
	__u32 evict_limit;	/* in: max pages evicted per round (0 = cap) */
	__u64 off_va;		/* byte offset of va[]  (__u64) */
	__u64 off_src;		/* byte offset of src[] (__u64) */
	__u64 off_out;		/* byte offset of out_idx[] (__u32) */
	__u64 n_cand;		/* in/out: persistent candidate count (kernel updates) */
	__u64 round;		/* in: current round number (aging clock) */
	__u64 aging;		/* in: evict a candidate clean for > aging rounds (0 = off) */
	__u64 new_start;	/* out: first index of this round's new-page segment */
	__u64 new_count;	/* out: number of new pages appended this round */
	__u64 out_n;		/* out: dirty-old-candidate count in out_idx[] */
	__u64 tail;		/* out: n_cand + new_count before compaction (debug) */
	__u64 spill;		/* out: kvm->sf_spill snapshot (diagnostic since SFA5:
				 * lost writes re-enter via the round-bitmap channel,
				 * no longer an abort trigger) */
	__u64 host_marks;	/* out: host-write sink first-seen walks this round (diag/teeth) */
	__u64 ignore_base;	/* in: [ignore_base, ignore_base + ignore_n) = gfn range
				 * excluded from tracking — the no_restore sf-param
				 * region (see uapi comment) */
	__u64 ignore_n;		/* in: pages in that range; 0 = none (the ONLY "none"
				 * encoding — there is no base sentinel) */
	__u32 flags;		/* out sticky: bit0 va[] full, bit1 out_idx[] full */
	__u32 pad;		/* in: diag bits (bit0 skip-flush, bit1 prewarm) */
};
#define KVM_SF_ARENA_MAGIC	0x53464136u	/* 'SFA6': ignore range (was single ignore_gfn) */
#define KVM_SF_ARENA_FLAG_ENTFULL 0x1u
#define KVM_SF_ARENA_FLAG_OUTFULL 0x2u

/* sf guest stack sampler (plan 2026-07-25-01). An hrtimer kicks the vCPU out of
 * guest mode; at the (preemptible, vCPU-thread) exit boundary KVM snapshots
 * RIP/RSP/RBP/CR3/R14 and walks the guest frame-pointer chain through the
 * software page-table walker, so host `perf kvm --guest` no longer stops at the
 * leaf RIP. Records are fixed-size, so userspace parses the file as a plain
 * struct kvm_sf_stack_sample array. */
#define KVM_SF_STACK_MAX_FRAMES 192

/* plan 2026-08-18-02: how many dereference chains one trigger can take. A chain
 * may be based on an earlier chain's result, so the chains that share a prefix
 * (the four readings off `g0 -> m -> curg`) collapse to one walk plus three
 * leaf reads. Stacks name their (pc, fp) by chain index, so each stack spends
 * two of these slots. */
#define KVM_SF_COLLECT_MAX 8

/* plan 2026-08-18-02: how many EXTRA stacks one trigger can ask for, on top of
 * stack 0 (the sample point itself), which every record always carries. */
#define KVM_SF_STACK_MAX 4

/* kvm_sf_stack_sample.stack_why[i] — why that stack came out the length it did. */
#define KVM_SF_STACK_OK		0	/* walked (a zero-length OK stack cannot happen:
					 * stack 0 always has at least the sampled rip,
					 * and an extra stack always gets its own pc) */
#define KVM_SF_STACK_NO_PARK	1	/* the saved frame pointer read back as 0 —
					 * nothing was parked there. A fact about the
					 * guest, not a failure. */
#define KVM_SF_STACK_UNREADABLE	2	/* the chain naming (pc, fp) failed; which one
					 * and why is in collect_bad */
#define KVM_SF_STACK_NO_ROOM	3	/* the frame pool ran out before this stack —
					 * raise max_frames, or the record is deeper
					 * than KVM_SF_STACK_MAX_FRAMES allows */

/* plan 2026-07-26-02: time-weighting. Every sample now also carries the raw host
 * TSC it was taken at (tsc_wall) and this vCPU's running guest-execution-cycle
 * total (cyc_guest), so an analyzer can turn "one sample = one unit" into "one
 * sample = however much time it represents": Δwall (real elapsed) and Δguest
 * (guest actually ran) between consecutive same-vCPU samples give Δhost = Δwall
 * − Δguest, i.e. how long the host spent handling the exit that produced this
 * sample. in_guest says whether the vCPU was still in guest mode at the tick
 * that triggered this sample (see the kernel-side hrtimer callback comment for
 * why it can be stale-but-correct during a long host stall). */
struct kvm_sf_stack_sample {
	/* plan 2026-08-18-02: this record's total byte length, ALWAYS the first
	 * field and always a multiple of 8. Records are variable-length, so a
	 * reader steps by this instead of by sizeof() — and it is read before
	 * anything else in the record, which is why it cannot live anywhere but
	 * the front. Equals sizeof(struct kvm_sf_stack_sample) + 8 * nframes. */
	__u32 len;
	__u32 nframes;	/* total frames across every stack in this record */
	__u64 ts_ns;	/* ktime_get_ns() (CLOCK_MONOTONIC) at sample time */
	__u64 cr3;	/* address-space id — separates same-base guest binaries */
	__u64 rip;
	__u64 rsp;
	__u64 rbp;
	__u64 r14;	/* Go 1.17+ amd64 internal ABI: current g (P3 uses it) */
	__u32 vcpu_id;
	__u32 pad0;
	__u64 tsc_wall;	/* raw rdtsc() at sample time — NOT kvm_read_l1_tsc()
			 * converted, so it stays comparable across samples without
			 * unwinding any guest-visible tsc_offset/tsc-freeze state */
	__u64 cyc_guest; /* this vCPU's accumulated guest-execution cycle as of
			  * this sample: Σ(exit_tsc − entry_tsc) over every guest
			  * -mode session completed since KVM_SF_PERF_ARM */
	__u8  in_guest;	/* 1 if IN_GUEST_MODE at the tick that produced this
			 * sample (latched on the first tick of a possibly-
			 * coalesced host-stall run — see sf_stack_timer_fn) */
	__u8  n_stacks;	/* plan 2026-08-18-02: stacks in this record, stack 0 (the
			 * sample point) included. 0 only for an empty marker. */
	__u16 ident;	/* plan 2026-07-29-02 T5: slot into the ident table this
			 * harvest returns (0 = unknown: sampler disarmed for
			 * idents, or the comm read failed its sanity check).
			 * The table maps slot -> (cr3, comm), i.e. WHICH GUEST
			 * PROCESS this sample belongs to — a user frame's real
			 * identity is (cr3, address range), and cr3 alone is a
			 * physical address that says nothing about who owns it.
			 * Slots are allocated monotonically and never reused, so
			 * an id stays valid across a cache flush (see
			 * KVM_SF_IDENT_FLUSH). Carved out of the old pad, so the
			 * record size is unchanged — but the file magic bumps,
			 * because an older capture's zero here would read back
			 * as "slot 0" rather than as "no data". */
	__u32 seq;	/* this vCPU's sampling-attempt sequence number: bumped on
			 * EVERY attempt since KVM_SF_PERF_ARM, including ones
			 * dropped for ring-full. cyc_guest's absolute-counter
			 * telescoping identity always closes across a drop (that
			 * is the point of it), so it cannot by itself tell "no
			 * drop happened" from "a drop happened and got silently
			 * absorbed into this sample's Δ" — a gap in seq between
			 * two consecutive RECORDED samples is what tells them
			 * apart, so the analyzer can discard that Δ interval
			 * instead of attributing it to whichever stack landed */
	/* plan 2026-08-09-01: trigger x collector. A perf event is (when to
	 * sample) x (what to read); these three bytes come out of the old
	 * pad2[2] and say WHICH trigger produced this record and what its
	 * collector read. */
	/* 保留 id:调用方打的标记(KVM_SF_PERF_MARK),不是任何触发器产的事件。
	 * 取最大值而不是往小的排,免得和 KVM_SF_TRIGGERS 分配的 id 撞上。 */
#define KVM_SF_TRIG_MARK 255
	/* 标记的 tag(collect[0])一般由调用方定义、装置只原样记下(见 KVM_SF_PERF_MARK)。
	 * **装置自己也会打的那一条**在这里定号:tag 空间共用一个 __u32,所以装置的从最大值往下
	 * 分配、调用方的从 1 往上(QEMU 的 SF_MARK_*),撞不上。
	 *
	 * GUEST_DR:sf 断点 armed 期间,guest 自己往 DR7 写了带使能位(L/G)的值,或 arm 的那一刻
	 * guest 的 DR7 已经带着使能位。stock 的 KVM_GUESTDBG_USE_HW_BP 机制会把 guest 的 DR
	 * 读写落进影子 vcpu->arch.db[],不进硬件 —— 也就是说 armed 期间 guest 自己的硬件断点
	 * **静默失效**。装置不改这个行为(注入 #GP 会真的改变 guest 行为,比静默吃掉更糟),而是
	 * 让它可见:每一次这样的写在事件流里留一条标记。
	 * 它同时是一条**读数**:一批跑完这个 tag 一条都没有,就实证了这批 guest 从没试过用硬件
	 * 断点 ⇒「armed 剥夺 guest 调试能力」这条代价对该批不成立。 */
#define KVM_SF_MARK_GUEST_DR 0xffffffffu
	__u8  trig_id;	/* 0 = the hrtimer trigger (the frequency sampler that
			 * KVM_SF_PERF_TIMER registers); otherwise the id
			 * KVM_SF_TRIGGERS gave the breakpoint trigger that
			 * fired. A tick that got coalesced with a breakpoint hit
			 * reads as the breakpoint: that is the event with a
			 * definite site, and the sample is standing on it. */
	__u8  n_collect; /* entries of collect[] this trigger's descriptor filled */
	__u8  collect_bad; /* bitmask of collect[] entries whose guest read
			 * faulted (value left 0). A zero here and a zero value
			 * are different facts — a goid really can be 0. */
	/* plan 2026-08-19-03「第四件」:本次取样时 vCPU **停在哪个断点站点**(rip 等于某个
	 * 已装触发器的 addr 就填它的 id,否则 0)。它和 trig_id 问的是两件事 —— trig_id 是
	 * 「谁置的 pending」,bp_site 是「停在哪儿」—— 一个 __u8 扛两个语义时,断点命中与
	 * 定频 tick 合并的那一条只能二选一,泄漏样本(站点上停着、pending 却是 tick 置的)
	 * 两个语义都丢。分开之后三类样本各自可辨:
	 *   断点命中   trig_id == bp_site != 0
	 *   泄漏       trig_id == 0 且 bp_site != 0
	 *   干净定频   两者皆 0
	 */
	__u8  bp_site;
	/* plan 2026-08-18-02: where each stack starts in frames[], and how long
	 * its kernel head is. Stack i owns frames[stack_off[i] .. stack_off[i+1]),
	 * with stack_off[n_stacks] == nframes as the closing bound — so a stack
	 * that could not be walked at all (its pc/fp chain failed, or the saved
	 * frame pointer was 0) is an empty range rather than a missing entry, and
	 * "nothing was parked here" stays distinct from "one stack short".
	 *
	 * stack_nkf[i] is that stack's own kernel-head length, the same turning
	 * point the single n_kframes used to carry for the one stack there was.
	 * It has to be per stack: each stack is walked separately and crosses
	 * privilege on its own, so slicing stack i with stack 0's count would
	 * hand back a kernel/user split that is legal-looking and wrong. 0 = a
	 * pure user chain; == that stack's length = never crossed.
	 *
	 * The analyzer needs the split because "address in the lower canonical
	 * half" does NOT mean "user frame": early boot runs the kernel at
	 * physical addresses that collide with a guest binary's text. */
	__u8  stack_off[KVM_SF_STACK_MAX + 2];
	__u8  stack_nkf[KVM_SF_STACK_MAX + 1];
	/* plan 2026-08-18-02: why stack i has the length it has. An empty stack has
	 * more than one cause and they do not mean the same thing — "the guest had
	 * nothing parked there" is a fact about the guest, "we could not read it"
	 * is a hole in the measurement — so the record answers it directly instead
	 * of making a reader reconstruct it from the trigger descriptor, which is
	 * not in the file at all. */
	__u8  stack_why[KVM_SF_STACK_MAX + 1];
	__u8  pad2[4];
	/* plan 2026-08-09-01: the rich collector's readings, in descriptor order.
	 * Fixed-size and ahead of frames[], so its offset is a constant even
	 * though the record is not. */
	__u64 collect[KVM_SF_COLLECT_MAX];
	/* Variable-length tail: nframes entries, sliced by stack_off[]. */
	__u64 frames[];
};

/* Process-identity resolution mode (kvm_sf_perf_arm.ident_mode, plan
 * 2026-07-29-02 T5). Reading it means walking per-cpu `current` ->
 * `task_struct->comm` in the guest, which needs the offsets below.
 *
 *   OFF    — do not resolve; every sample gets ident = 0.
 *   EXACT  — read current+comm on EVERY sample (~2 guest reads on top of the
 *            20-40 the stack walk already does). No cache, therefore no way to
 *            be wrong: the comm is read at the moment of the sample.
 *   CACHED — resolve only the first time a cr3 is seen; later samples on that
 *            cr3 cost zero reads. Deliberately trades one correctness property
 *            for that: a process can exit and its pgd page be recycled, so a
 *            NEW process can inherit a cr3 the cache still maps to the old one.
 *            KVM_SF_IDENT_FLUSH bounds that window (userspace flushes at every
 *            restore and at each maps re-dump); what remains is a spawn -> exit
 *            -> spawn inside one such window. Costs and when to revisit are in
 *            plan 2026-07-29-02 T5「身份怎么读」.
 */
#define KVM_SF_IDENT_OFF	0
#define KVM_SF_IDENT_CACHED	1
#define KVM_SF_IDENT_EXACT	2

/* plan 2026-08-09-01 S2c: this opens/closes a sampling SESSION — the ring, the
 * per-sample limits, the identity machinery, and the one time origin. It does
 * NOT start any trigger: the hrtimer trigger's rate moved to KVM_SF_PERF_TIMER
 * and breakpoint triggers to KVM_SF_TRIGGERS, so that adding or removing a
 * trigger mid-run cannot reset the origin (which is what makes "one .sfstk file
 * has exactly one time origin" structural rather than a convention). */
struct kvm_sf_perf_arm {
	__u32 on;		/* in: 1 = open the session, 0 = close it */
	__u32 max_frames;	/* in: frames per sample (0 = MAX_FRAMES) */
	__u32 ring_cap;		/* in: ring size in samples (0 = 16384) */
	__u32 ident_mode;	/* in: KVM_SF_IDENT_* */
	/* Guest-kernel struct offsets, from the build-time vmlinux (tools/sf/
	 * analysis/gen_kernel_offsets.py -> $(KDIR)/vmlinux.sfkoff). Required
	 * when ident_mode != OFF; the kernel only sanity-checks the comm it
	 * reads back (printable + NUL-terminated), because offsets that are
	 * merely wrong-but-plausible cannot be detected from in here. */
	__u32 koff_pcpu_hot;	 /* in: `pcpu_hot` offset within the per-cpu area */
	__u32 koff_current_task; /* in: `current_task` within struct pcpu_hot */
	__u32 koff_group_leader; /* in: `group_leader` within struct task_struct */
	__u32 koff_task_comm;	 /* in: `comm` within struct task_struct */
	__u32 koff_comm_len;	 /* in: sizeof(comm); must be <= KVM_SF_COMM_LEN */
	/* plan 2026-07-31-03: `stack` (the thread's kernel-stack base) within
	 * struct task_struct. Used to verify the task read via current_task is
	 * really the one the walker is standing on — see KVM_SF_IDENT_MISATTRIB
	 * below. Required when ident_mode != OFF, same as the fields above. */
	__u32 koff_task_stack;
	/* `tgid` within struct task_struct: the process id stored per ident
	 * slot (kvm_sf_ident.tgid). Read off the group leader together with
	 * comm, so it is covered by the same switch-window anchor check.
	 * Required when ident_mode != OFF, same as the fields above. */
	__u32 koff_task_tgid;
};

/* sf breakpoint triggers + rich collectors (plan 2026-08-09-01).
 *
 * A perf event here is (trigger) x (collector). KVM_SF_PERF_TIMER owns the
 * hrtimer trigger (id 0, the frequency sampler); this ioctl owns the OTHER
 * kind — a hardware code breakpoint (DR0-3, hence at most four) that fires an
 * event every time the guest executes one instruction address. Hardware
 * breakpoints and not INT3: INT3 means writing guest text, which pollutes both
 * snapshot content and dirty-page tracking. The price is the four-slot cap.
 *
 * The hit path is the timer's: the #DB VM-exit only sets the same pending flag,
 * and the sample is taken at the top of the next vcpu_enter_guest — same
 * context, same walk, same ring. Nothing about the guest's register state is
 * changed, so the sample's RIP is the breakpoint address and the registers are
 * the ones the guest was about to run that instruction with.
 *
 * Per-vCPU on purpose: debug registers are per-CPU hardware. Userspace issues
 * this on each vCPU it wants covered, from that vCPU's own thread, at a moment
 * the vCPU is out of KVM_RUN (the rig uses the CHECKPOINT boundary).
 *
 * The trigger set is DECLARATIVE — every call replaces the whole set, and n = 0
 * removes everything and puts the guest's own debug registers back.
 */
#define KVM_SF_TRIG_MAX 4	/* DR0-3 */

/* Offsets one collect item may carry. n_off - 1 of them are 8-byte pointer
 * dereferences and the last is the value read, so this is "at most 3 hops".
 * Three is what the deepest known target needs (Go's g -> m -> curg -> field);
 * the cap exists because every hop is a guest page-table walk inside the
 * sampling path. */
#define KVM_SF_DEREF_MAX 4

/* One reading, as a dereference CHAIN:
 *
 *     v = <register>
 *     for i in [0, n_off-1):   v = *(u64 *)(v + off[i])     // pointer hop
 *     value = *(u<width> *)(v + off[n_off-1])               // the read
 *
 * n_off == 1 is the flat case (value at register + off[0]) and is what most
 * items are. The chain exists because the interesting guest structures are
 * reached through pointers: Go's `runtime.goready` is routinely called on the
 * g0 stack, where R14 is g0 and the real waker is g0->m->curg — a flat
 * descriptor can only see g0 there, which is the same answer for every waker.
 *
 * The descriptor still says nothing but (register, offsets, width): which
 * register holds what, and where each field sits, stays the caller's
 * knowledge and this stays a dumb recorder.
 *
 * A hop that reads a NULL pointer, or any read that faults, marks the item in
 * collect_bad and leaves its value 0 — never a plausible-looking number. NULL
 * is itself a signal (a waker with no user goroutine behind it), so it has to
 * be distinguishable from a real 0. */
struct kvm_sf_collect {
	__u8  reg;	/* base register, a VCPU_REGS_* index (0 = RAX .. 15 = R15).
			 * Read only when src == 0. */
	__u8  width;	/* 1, 2, 4 or 8 bytes — the FINAL read's width */
	__u8  n_off;	/* offsets used in off[]: 1..KVM_SF_DEREF_MAX */
	__u8  src;	/* 0 = the base is `reg`. Otherwise the base is the value
			 * chain[src - 1] resolved to, and src - 1 must be LESS than
			 * this chain's own index — forward references only, so the
			 * order they are written in is the order they resolve in and
			 * a cycle cannot be expressed. A chain whose source failed is
			 * itself failed: it marks its own collect_bad bit and never
			 * reads off a zero base, because "could not follow it" must
			 * not come back as a plausible-looking number. */
	__s32 off[KVM_SF_DEREF_MAX];	/* signed byte offsets, applied in order */
};

/* plan 2026-08-18-02: one extra stack to walk, named by the chains that produced
 * its starting (pc, fp). Frame-pointer walks stop where the chain stops, and on
 * a runtime that parks one stack to run on another the interesting half is on
 * the OTHER side of that stop — but the parked context is a pair of words the
 * guest itself saved, so reading it is exactly what a chain does. Go is the case
 * this exists for (`g.sched.pc/.bp`), and KVM knows none of that: it walks from
 * two numbers the caller pointed it at.
 *
 * A stack whose pc or fp chain failed, or whose fp is 0, is recorded with zero
 * frames — "nothing was parked here" and "could not read it" stay distinct,
 * the latter through the source chain's collect_bad bit. */
struct kvm_sf_stackreq {
	__u8 pc;	/* chain index holding the saved instruction pointer */
	__u8 fp;	/* chain index holding the saved frame pointer */
	/* plan 2026-08-19-02 T6b: OPTIONAL third reading — the chain index holding
	 * the parked context's saved stack pointer, stored 1-BASED so that 0 keeps
	 * meaning "not given" (same encoding trick as kvm_sf_collect.src, and the
	 * reason a descriptor written before this field existed still means what it
	 * meant). Without an sp the walk is a plain frame-pointer chain and consults
	 * no table at all (every table kind states its CFA relative to sp); with one
	 * it gets window correction and CFA-class table steps, exactly like the
	 * sample point's own stack. */
	__u8 sp;
	__u8 pad;
};

struct kvm_sf_trigger {
	__u8  id;	/* 1..255, stamped into every event this trigger produces.
			 * 0 is reserved for the hrtimer trigger. */
	__u8  n_collect;	/* chains in collect[], resolved in order */
	__u8  n_stack;		/* EXTRA stacks in stack[]; stack 0 is the sample
				 * point and is always walked */
	__u8  pad;
	__u32 flags;	/* 0 */
	__u64 addr;	/* guest linear address of the instruction to break on */
	struct kvm_sf_collect collect[KVM_SF_COLLECT_MAX];
	struct kvm_sf_stackreq stack[KVM_SF_STACK_MAX];
};

struct kvm_sf_triggers {
	__u32 n;	/* in: breakpoint triggers in trig[]; 0 = remove all */
	__u32 pad;
	__u64 dr7;	/* out: the DR7 actually programmed. 0 means nothing is
			 * armed and the guest's own debug state is back — the
			 * machine-checkable "no residue" reading. */
	struct kvm_sf_trigger trig[KVM_SF_TRIG_MAX];
};

#define KVM_SF_COMM_LEN 16

/* Capacity of the kernel-side identity table, and of the userspace harvest
 * buffer sized to always fit it (a boot's worth of processes is ~100 even
 * counting churn). Both sides allocate off this one constant — bump it here,
 * then rebuild the kvm modules AND QEMU together. */
#define KVM_SF_IDENT_MAX 1024

/* One resolved process identity. Slot number = index in the array returned by
 * KVM_SF_PERF_HARVEST, which is what kvm_sf_stack_sample.ident carries. cr3 is
 * kept for diagnosis: two live slots with the same cr3 and different comms is
 * exactly the pgd recycling described above, made visible instead of guessed at. */
struct kvm_sf_ident {
	__u64 cr3;
	char  comm[KVM_SF_COMM_LEN];	/* the THREAD GROUP LEADER's comm, i.e. the
					 * process name — a maps dump is keyed by
					 * /proc/<tgid>/, so a thread's own comm
					 * (raftstore-1-0) would not match it */
	__u32 tgid;			/* the process id (task->tgid): cr3 only names
					 * an address space and pgd pages get recycled;
					 * tgid pins WHICH process, incl. same-comm
					 * instances (two tidb-server). In EXACT mode it
					 * is part of the slot match key, so a recycled
					 * pgd reused by a same-name process still opens
					 * a fresh slot instead of merging. */
	__u32 pad;
};

/* plan 2026-07-31-03: switch-window identity consistency check. Sentinel value
 * for kvm_sf_stack_sample.ident, guaranteed to never collide with a real slot
 * (slots are < KVM_SF_IDENT_MAX == 1024, this is the top of the u16 range).
 *
 * Context: during __switch_to_asm..__switch_to+0x15c, rsp/rbp/cr3 already
 * belong to the INCOMING task but gs:current_task still names the OUTGOING
 * one (research/archive/sf-arch/stack-sampler.md「切换窗身份修法」candidate A)
 * — a sample taken in that window gets a call chain that is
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
 * or a genuine unreadable comm; see stack-sampler.md's four-way ident==0
 * split) so downstream can bucket it apart rather than fold it into
 * [unresolved]. Crossings with NO pt_regs to check against (the syscall
 * entry/exit window — see the walker's third-crossing comment) are not
 * run through this check at all: they resolve normally and are counted
 * separately via kvm_sf_perf_harvest.ident_no_anchor. */
#define KVM_SF_IDENT_MISATTRIB	0xffffu

/*
 * plan 2026-08-19-02 T6a/T7: the walk keeps two histograms, and they answer two
 * different questions. Mixing them is how a walk hides its own decay — a chain
 * that quietly got shorter and one that genuinely ended look identical in the
 * sample stream.
 *
 * walk_src[]: WHERE EACH FRAME CAME FROM. Every frame the walk emits lands in
 * exactly one bucket, so the sum is the total frame count and no path can hide
 * inside another's number. In particular the bare-`ret` shortcut consults NO
 * table (one opcode settles it), so folding it into a table count would let an
 * arm that installed no table at all report frames "put back by the table" —
 * which it did, and which is why these are separate buckets rather than one
 * total with a subtrahend everybody has to remember.
 *
 * The FP buckets split by WHY that frame did not come from the table, because
 * those four say very different things: FP_CLEAR is the fast path working as
 * designed (the bitmap positively states the rbp chain applies here), while
 * FP_GRANULE is a lookup that was paid for and came back empty — the price of
 * a coarse bitmap, and the number to read when choosing the granule.
 */
enum {
	KVM_SF_WSRC_LEAF = 0,		/* the sample point itself (rip0) */
	KVM_SF_WSRC_TABLE,		/* a table entry's CFA step */
	KVM_SF_WSRC_TABLE_REGS,		/* full pt_regs the table pointed at */
	KVM_SF_WSRC_TABLE_IRET,		/* iret block the table pointed at (no GPRs) */
	KVM_SF_WSRC_TAG_REGS,		/* full pt_regs found via ENCODE_FRAME_POINTER */
	KVM_SF_WSRC_TAG_IRET,		/* iret block found the same way (no GPRs) */
	KVM_SF_WSRC_RECIPE,		/* a switch recipe's landing context */
	KVM_SF_WSRC_BARE_RET,		/* rip stood on a bare `ret`: [rsp] IS the
					 * return address, no table consulted */
	KVM_SF_WSRC_TOP_REGS,		/* user context spliced in from the thread
					 * stack top after a clean kernel bottom */
	KVM_SF_WSRC_FP_CLEAR,		/* bitmap says no entry here: rbp chain applies */
	KVM_SF_WSRC_FP_NO_TABLE,	/* no table covers this pc at all */
	KVM_SF_WSRC_FP_NO_SP,		/* an entry existed but there is no sp to
					 * anchor its CFA, so it was stepped as FP */
	KVM_SF_WSRC_FP_GRANULE,		/* the bitmap said yes and the lookup found
					 * no entry at this exact pc — the bitmap
					 * is granule-grained, so a set bit means
					 * "some pc in this granule has an entry".
					 * This bucket IS the false-positive rate
					 * that granule choice buys or costs. */
	KVM_SF_WSRC_MAX,
};

/*
 * walk_stop[]: WHY THE CHAIN ENDED, at most one per walk. Every bucket here is
 * a real termination; a frame that merely downgraded to an FP step is a
 * walk_src[] fact, not a stop.
 */
enum {
	KVM_SF_WSTOP_FP_ALIGN = 0,	/* rbp not 8-aligned */
	KVM_SF_WSTOP_FP_DELTA,		/* rbp - rsp outside [-8, max span] */
	KVM_SF_WSTOP_NO_RET,		/* the return-address slot read as zero */
	KVM_SF_WSTOP_FP_BACK,		/* the saved rbp did not strictly climb */
	KVM_SF_WSTOP_READ,		/* a guest read failed (unmapped/swapped) */
	KVM_SF_WSTOP_CFA_SPAN,		/* a table CFA landed outside the plausible span */
	KVM_SF_WSTOP_NO_CFA,		/* REALIGN off the leaf: no r10 to recover the CFA */
	KVM_SF_WSTOP_TOP,		/* STOP_TOP — the chain is COMPLETE, not lost */
	KVM_SF_WSTOP_OPAQUE,		/* STOP_OPAQUE — the table cannot express this pc */
	KVM_SF_WSTOP_REC_SRC,		/* a switch recipe's base register was unavailable */
	KVM_SF_WSTOP_REC_LAND,		/* a switch recipe's landing failed its self-check */
	KVM_SF_WSTOP_MAX,
};

struct kvm_sf_perf_harvest {
	__u64 buf;	/* in: user buffer of packed, variable-length records */
	__u32 cap;	/* in: max records to return this call */
	__u32 count;	/* out: samples written */
	__u64 dropped;	/* out: cumulative ring-full drops */
	__u64 taken;	/* out: cumulative samples taken */
	__u64 arm_tsc_wall;	/* out: raw rdtsc() at KVM_SF_PERF_ARM — every
				 * sample's tsc_wall baseline, host TSC being one
				 * clock domain shared by every vCPU */
	__u64 now_tsc_wall;	/* out: raw rdtsc() taken during THIS harvest call
				 * — ground truth wall time elapsed since arm,
				 * independent of whether trailing samples were
				 * ring-dropped */
	__u64 now_cyc_guest;	/* out: live read of accumulated guest cycle at THIS
				 * harvest call, SUMMED over every vCPU (today's
				 * device is single-vCPU, so this is that one vCPU's
				 * value, but the field is a sum on purpose — no
				 * "which vCPU" ambiguity to grow into later). Σ over
				 * the samples this call actually returned (via
				 * consecutive cyc_guest deltas) vs. this field is
				 * how much a ring-full drop hid — see the
				 * kernel-side comment on sf_perf_harvest() for why
				 * it is exact even across drops */
	__u32 tsc_khz;		/* out: host tsc_khz (the global kernel-measured
				 * one, not vcpu->arch.virtual_tsc_khz) — tsc_wall/
				 * cyc_guest are raw host rdtsc(), so this is the
				 * frequency that converts them to time, saving
				 * userspace from hardcoding a constant */
	__u32 bytes;	/* plan 2026-08-18-02: in — bytes of room at @buf; out —
			 * bytes actually written. Records are variable-length, so
			 * @cap alone no longer bounds the copy. 0 in is refused
			 * (-EINVAL): that is an old userspace that still thinks the
			 * buffer is a fixed-size array. */
	/* plan 2026-07-28-02, frame table (KVM_SF_FRAME_TABLE). Cumulative since
	 * the table was installed. seam_bad is the one that matters: it counts
	 * places where the table-recovered frame and the plain frame-pointer chain
	 * disagree about the frame ABOVE the recovered one, i.e. where the table
	 * and the running kernel are not the same build. Nonzero means the profile
	 * is wrong, not noisy — a counter nobody can read is a counter that does
	 * not exist, which is why these are out here and not just in dmesg.
	 *
	 * plan 2026-07-29-02 T1: all five are [0] = CPL 0 (kernel frame),
	 * [1] = CPL 3 (user frame). Only a kernel table exists today, so [1]
	 * stays zero — but once a user-mode table is installed a merged counter
	 * means "either table", and seam_bad then cannot say WHICH table
	 * disagrees with its binary. All five split together: a half-split set
	 * is the same trap one release later. Widening this struct changes
	 * _IOWR's size field, i.e. the ioctl number — userspace built against
	 * the old header gets -ENOTTY from the post-arm harvest and dies there
	 * instead of reading five garbage counters. */
	__u64 ftab_seam_bad[2];	/* out: seam self-check failures — MUST be 0 */
	/* ① top-of-stack pt_regs, the two ways it FAILS (the success is a frame,
	 * counted in walk_src[KVM_SF_WSRC_TOP_REGS]). Split from each other because
	 * one merged "no user context" number hides which way it is failing. */
	__u64 top_regs_no_read;	/* out: rsp not on a mapped thread stack (IRQ/IST) */
	__u64 top_regs_not_user;/* out: readable but not a user frame (kernel thread) */
	/* plan 2026-07-29-02 T5: the ident table (slot -> cr3 + comm). Slots are
	 * allocated monotonically and NEVER reused, so a slot number in an old
	 * sample keeps meaning what it meant — a flush only stops new samples
	 * from matching old slots, it does not renumber them. Userspace reads
	 * the whole table on each harvest (it is bounded and tiny) and keeps the
	 * union; ident_count is the total ever allocated, not a delta. */
	__u64 ident_buf;	/* in: user struct kvm_sf_ident[ident_cap]; 0 = skip */
	__u32 ident_cap;	/* in: capacity in entries */
	__u32 ident_count;	/* out: entries allocated so far (may exceed cap —
				 * then only the first ident_cap were copied and
				 * the rest are lost, which is a fail-loud case
				 * for userspace, not a truncation to paper over) */
	__u64 ident_miss;	/* out: samples whose identity could not be read
				 * (comm failed its sanity check, or the table was
				 * full). Nonzero with ident_mode != OFF means some
				 * user frames cannot be attributed to a process. */
	/* plan 2026-07-31-03: switch-window consistency check (KVM_SF_IDENT_MISATTRIB
	 * above). Split from ident_miss on purpose — a miss is "could not read a
	 * comm"; a misattrib is "read a perfectly good comm for the wrong task". */
	__u64 ident_misattrib;	/* out: task->stack vs. crossing pt_regs mismatched —
				 * identity withheld, sample stamped
				 * KVM_SF_IDENT_MISATTRIB rather than a slot */
	__u64 ident_no_anchor;	/* out: crossed into user mode with no pt_regs to
				 * check against (the syscall entry/exit window —
				 * see the walker's third-crossing comment); resolved
				 * normally (not counted in ident_misattrib), counted
				 * here so the check's blind spot stays visible */
	/* plan 2026-08-19-02 T6a: WHY each chain ended, bucketed. A short chain
	 * and a complete one look identical in the sample stream — the frames
	 * just stop — so without this the only readable outcome is "the profile
	 * got thinner", with no way to tell a table that says STOP_TOP (the chain
	 * is genuinely complete) from a guard that fired on memory the walk could
	 * not follow. Indexed by KVM_SF_WSTOP_*; aggregated per VM, cumulative
	 * since arm, not split per CPL (the bucket already names the mechanism,
	 * and seam_bad is the counter that has to name a table). */
	__u64 walk_stop[KVM_SF_WSTOP_MAX];
	/* plan 2026-08-19-02 T7: WHERE each frame came from, indexed by
	 * KVM_SF_WSRC_*. Per CPL ([0] kernel frame, [1] user frame) because the
	 * two are walked against two different tables, so "did the table do
	 * anything" has to be answerable per table. Σ over the buckets is the
	 * total frames emitted. */
	__u64 walk_src[KVM_SF_WSRC_MAX][2];
	/* plan 2026-08-19-02 T7: what the walking itself cost, in raw host TSC
	 * cycles (tsc_khz above converts), over walk_n walked samples. Host clock
	 * is the only one that can see it: the walk runs at an exit boundary,
	 * outside every entry→exit interval cyc_guest is made of. */
	__u64 walk_cyc;
	__u64 walk_n;
};

/* for KVM_SET_SIGNAL_MASK */
struct kvm_signal_mask {
	__u32 len;
	__u8  sigset[];
};

/* for KVM_TPR_ACCESS_REPORTING */
struct kvm_tpr_access_ctl {
	__u32 enabled;
	__u32 flags;
	__u32 reserved[8];
};

/* for KVM_SET_VAPIC_ADDR */
struct kvm_vapic_addr {
	__u64 vapic_addr;
};

/* for KVM_SET_MP_STATE */

/* not all states are valid on all architectures */
#define KVM_MP_STATE_RUNNABLE          0
#define KVM_MP_STATE_UNINITIALIZED     1
#define KVM_MP_STATE_INIT_RECEIVED     2
#define KVM_MP_STATE_HALTED            3
#define KVM_MP_STATE_SIPI_RECEIVED     4
#define KVM_MP_STATE_STOPPED           5
#define KVM_MP_STATE_CHECK_STOP        6
#define KVM_MP_STATE_OPERATING         7
#define KVM_MP_STATE_LOAD              8
#define KVM_MP_STATE_AP_RESET_HOLD     9
#define KVM_MP_STATE_SUSPENDED         10

struct kvm_mp_state {
	__u32 mp_state;
};

/* for KVM_SET_GUEST_DEBUG */

#define KVM_GUESTDBG_ENABLE		0x00000001
#define KVM_GUESTDBG_SINGLESTEP		0x00000002

struct kvm_guest_debug {
	__u32 control;
	__u32 pad;
	struct kvm_guest_debug_arch arch;
};

enum {
	kvm_ioeventfd_flag_nr_datamatch,
	kvm_ioeventfd_flag_nr_pio,
	kvm_ioeventfd_flag_nr_deassign,
	kvm_ioeventfd_flag_nr_virtio_ccw_notify,
	kvm_ioeventfd_flag_nr_fast_mmio,
	kvm_ioeventfd_flag_nr_max,
};

#define KVM_IOEVENTFD_FLAG_DATAMATCH (1 << kvm_ioeventfd_flag_nr_datamatch)
#define KVM_IOEVENTFD_FLAG_PIO       (1 << kvm_ioeventfd_flag_nr_pio)
#define KVM_IOEVENTFD_FLAG_DEASSIGN  (1 << kvm_ioeventfd_flag_nr_deassign)
#define KVM_IOEVENTFD_FLAG_VIRTIO_CCW_NOTIFY \
	(1 << kvm_ioeventfd_flag_nr_virtio_ccw_notify)

#define KVM_IOEVENTFD_VALID_FLAG_MASK  ((1 << kvm_ioeventfd_flag_nr_max) - 1)

struct kvm_ioeventfd {
	__u64 datamatch;
	__u64 addr;        /* legal pio/mmio address */
	__u32 len;         /* 1, 2, 4, or 8 bytes; or 0 to ignore length */
	__s32 fd;
	__u32 flags;
	__u8  pad[36];
};

#define KVM_X86_DISABLE_EXITS_MWAIT          (1 << 0)
#define KVM_X86_DISABLE_EXITS_HLT            (1 << 1)
#define KVM_X86_DISABLE_EXITS_PAUSE          (1 << 2)
#define KVM_X86_DISABLE_EXITS_CSTATE         (1 << 3)
#define KVM_X86_DISABLE_EXITS_APERFMPERF     (1 << 4)

/* for KVM_ENABLE_CAP */
struct kvm_enable_cap {
	/* in */
	__u32 cap;
	__u32 flags;
	__u64 args[4];
	__u8  pad[64];
};

#define KVMIO 0xAE

/* machine type bits, to be used as argument to KVM_CREATE_VM */
#define KVM_VM_S390_UCONTROL	1

/* on ppc, 0 indicate default, 1 should force HV and 2 PR */
#define KVM_VM_PPC_HV 1
#define KVM_VM_PPC_PR 2

/* on MIPS, 0 indicates auto, 1 forces VZ ASE, 2 forces trap & emulate */
#define KVM_VM_MIPS_AUTO	0
#define KVM_VM_MIPS_VZ		1
#define KVM_VM_MIPS_TE		2

#define KVM_S390_SIE_PAGE_OFFSET 1

/*
 * On arm64, machine type can be used to request the physical
 * address size for the VM. Bits[7-0] are reserved for the guest
 * PA size shift (i.e, log2(PA_Size)). For backward compatibility,
 * value 0 implies the default IPA size, 40bits.
 */
#define KVM_VM_TYPE_ARM_IPA_SIZE_MASK	0xffULL
#define KVM_VM_TYPE_ARM_IPA_SIZE(x)		\
	((x) & KVM_VM_TYPE_ARM_IPA_SIZE_MASK)
/*
 * ioctls for /dev/kvm fds:
 */
#define KVM_GET_API_VERSION       _IO(KVMIO,   0x00)
#define KVM_CREATE_VM             _IO(KVMIO,   0x01) /* returns a VM fd */
#define KVM_GET_MSR_INDEX_LIST    _IOWR(KVMIO, 0x02, struct kvm_msr_list)

#define KVM_S390_ENABLE_SIE       _IO(KVMIO,   0x06)
/*
 * Check if a kvm extension is available.  Argument is extension number,
 * return is 1 (yes) or 0 (no, sorry).
 */
#define KVM_CHECK_EXTENSION       _IO(KVMIO,   0x03)
/*
 * Get size for mmap(vcpu_fd)
 */
#define KVM_GET_VCPU_MMAP_SIZE    _IO(KVMIO,   0x04) /* in bytes */
#define KVM_GET_SUPPORTED_CPUID   _IOWR(KVMIO, 0x05, struct kvm_cpuid2)
#define KVM_GET_EMULATED_CPUID	  _IOWR(KVMIO, 0x09, struct kvm_cpuid2)
#define KVM_GET_MSR_FEATURE_INDEX_LIST    _IOWR(KVMIO, 0x0a, struct kvm_msr_list)

/*
 * Extension capability list.
 */
#define KVM_CAP_IRQCHIP	  0
#define KVM_CAP_HLT	  1
#define KVM_CAP_MMU_SHADOW_CACHE_CONTROL 2
#define KVM_CAP_USER_MEMORY 3
#define KVM_CAP_SET_TSS_ADDR 4
#define KVM_CAP_VAPIC 6
#define KVM_CAP_EXT_CPUID 7
#define KVM_CAP_CLOCKSOURCE 8
#define KVM_CAP_NR_VCPUS 9       /* returns recommended max vcpus per vm */
#define KVM_CAP_NR_MEMSLOTS 10   /* returns max memory slots per vm */
#define KVM_CAP_PIT 11
#define KVM_CAP_NOP_IO_DELAY 12
#define KVM_CAP_PV_MMU 13
#define KVM_CAP_MP_STATE 14
#define KVM_CAP_COALESCED_MMIO 15
#define KVM_CAP_SYNC_MMU 16  /* Changes to host mmap are reflected in guest */
#define KVM_CAP_IOMMU 18
/* Bug in KVM_SET_USER_MEMORY_REGION fixed: */
#define KVM_CAP_DESTROY_MEMORY_REGION_WORKS 21
#define KVM_CAP_USER_NMI 22
#define KVM_CAP_SET_GUEST_DEBUG 23
#ifdef __KVM_HAVE_PIT
#define KVM_CAP_REINJECT_CONTROL 24
#endif
#define KVM_CAP_IRQ_ROUTING 25
#define KVM_CAP_IRQ_INJECT_STATUS 26
#define KVM_CAP_ASSIGN_DEV_IRQ 29
/* Another bug in KVM_SET_USER_MEMORY_REGION fixed: */
#define KVM_CAP_JOIN_MEMORY_REGIONS_WORKS 30
#ifdef __KVM_HAVE_MCE
#define KVM_CAP_MCE 31
#endif
#define KVM_CAP_IRQFD 32
#ifdef __KVM_HAVE_PIT
#define KVM_CAP_PIT2 33
#endif
#define KVM_CAP_SET_BOOT_CPU_ID 34
#ifdef __KVM_HAVE_PIT_STATE2
#define KVM_CAP_PIT_STATE2 35
#endif
#define KVM_CAP_IOEVENTFD 36
#define KVM_CAP_SET_IDENTITY_MAP_ADDR 37
#ifdef __KVM_HAVE_XEN_HVM
#define KVM_CAP_XEN_HVM 38
#endif
#define KVM_CAP_ADJUST_CLOCK 39
#define KVM_CAP_INTERNAL_ERROR_DATA 40
#ifdef __KVM_HAVE_VCPU_EVENTS
#define KVM_CAP_VCPU_EVENTS 41
#endif
#define KVM_CAP_S390_PSW 42
#define KVM_CAP_PPC_SEGSTATE 43
#define KVM_CAP_HYPERV 44
#define KVM_CAP_HYPERV_VAPIC 45
#define KVM_CAP_HYPERV_SPIN 46
#define KVM_CAP_PCI_SEGMENT 47
#define KVM_CAP_PPC_PAIRED_SINGLES 48
#define KVM_CAP_INTR_SHADOW 49
#ifdef __KVM_HAVE_DEBUGREGS
#define KVM_CAP_DEBUGREGS 50
#endif
#define KVM_CAP_X86_ROBUST_SINGLESTEP 51
#define KVM_CAP_PPC_OSI 52
#define KVM_CAP_PPC_UNSET_IRQ 53
#define KVM_CAP_ENABLE_CAP 54
#ifdef __KVM_HAVE_XSAVE
#define KVM_CAP_XSAVE 55
#endif
#ifdef __KVM_HAVE_XCRS
#define KVM_CAP_XCRS 56
#endif
#define KVM_CAP_PPC_GET_PVINFO 57
#define KVM_CAP_PPC_IRQ_LEVEL 58
#define KVM_CAP_ASYNC_PF 59
#define KVM_CAP_TSC_CONTROL 60
#define KVM_CAP_GET_TSC_KHZ 61
#define KVM_CAP_PPC_BOOKE_SREGS 62
#define KVM_CAP_SPAPR_TCE 63
#define KVM_CAP_PPC_SMT 64
#define KVM_CAP_PPC_RMA	65
#define KVM_CAP_MAX_VCPUS 66       /* returns max vcpus per vm */
#define KVM_CAP_PPC_HIOR 67
#define KVM_CAP_PPC_PAPR 68
#define KVM_CAP_SW_TLB 69
#define KVM_CAP_ONE_REG 70
#define KVM_CAP_S390_GMAP 71
#define KVM_CAP_TSC_DEADLINE_TIMER 72
#define KVM_CAP_S390_UCONTROL 73
#define KVM_CAP_SYNC_REGS 74
#define KVM_CAP_PCI_2_3 75
#define KVM_CAP_KVMCLOCK_CTRL 76
#define KVM_CAP_SIGNAL_MSI 77
#define KVM_CAP_PPC_GET_SMMU_INFO 78
#define KVM_CAP_S390_COW 79
#define KVM_CAP_PPC_ALLOC_HTAB 80
#define KVM_CAP_READONLY_MEM 81
#define KVM_CAP_IRQFD_RESAMPLE 82
#define KVM_CAP_PPC_BOOKE_WATCHDOG 83
#define KVM_CAP_PPC_HTAB_FD 84
#define KVM_CAP_S390_CSS_SUPPORT 85
#define KVM_CAP_PPC_EPR 86
#define KVM_CAP_ARM_PSCI 87
#define KVM_CAP_ARM_SET_DEVICE_ADDR 88
#define KVM_CAP_DEVICE_CTRL 89
#define KVM_CAP_IRQ_MPIC 90
#define KVM_CAP_PPC_RTAS 91
#define KVM_CAP_IRQ_XICS 92
#define KVM_CAP_ARM_EL1_32BIT 93
#define KVM_CAP_SPAPR_MULTITCE 94
#define KVM_CAP_EXT_EMUL_CPUID 95
#define KVM_CAP_HYPERV_TIME 96
#define KVM_CAP_IOAPIC_POLARITY_IGNORED 97
#define KVM_CAP_ENABLE_CAP_VM 98
#define KVM_CAP_S390_IRQCHIP 99
#define KVM_CAP_IOEVENTFD_NO_LENGTH 100
#define KVM_CAP_VM_ATTRIBUTES 101
#define KVM_CAP_ARM_PSCI_0_2 102
#define KVM_CAP_PPC_FIXUP_HCALL 103
#define KVM_CAP_PPC_ENABLE_HCALL 104
#define KVM_CAP_CHECK_EXTENSION_VM 105
#define KVM_CAP_S390_USER_SIGP 106
#define KVM_CAP_S390_VECTOR_REGISTERS 107
#define KVM_CAP_S390_MEM_OP 108
#define KVM_CAP_S390_USER_STSI 109
#define KVM_CAP_S390_SKEYS 110
#define KVM_CAP_MIPS_FPU 111
#define KVM_CAP_MIPS_MSA 112
#define KVM_CAP_S390_INJECT_IRQ 113
#define KVM_CAP_S390_IRQ_STATE 114
#define KVM_CAP_PPC_HWRNG 115
#define KVM_CAP_DISABLE_QUIRKS 116
#define KVM_CAP_X86_SMM 117
#define KVM_CAP_MULTI_ADDRESS_SPACE 118
#define KVM_CAP_GUEST_DEBUG_HW_BPS 119
#define KVM_CAP_GUEST_DEBUG_HW_WPS 120
#define KVM_CAP_SPLIT_IRQCHIP 121
#define KVM_CAP_IOEVENTFD_ANY_LENGTH 122
#define KVM_CAP_HYPERV_SYNIC 123
#define KVM_CAP_S390_RI 124
#define KVM_CAP_SPAPR_TCE_64 125
#define KVM_CAP_ARM_PMU_V3 126
#define KVM_CAP_VCPU_ATTRIBUTES 127
#define KVM_CAP_MAX_VCPU_ID 128
#define KVM_CAP_X2APIC_API 129
#define KVM_CAP_S390_USER_INSTR0 130
#define KVM_CAP_MSI_DEVID 131
#define KVM_CAP_PPC_HTM 132
#define KVM_CAP_SPAPR_RESIZE_HPT 133
#define KVM_CAP_PPC_MMU_RADIX 134
#define KVM_CAP_PPC_MMU_HASH_V3 135
#define KVM_CAP_IMMEDIATE_EXIT 136
#define KVM_CAP_MIPS_VZ 137
#define KVM_CAP_MIPS_TE 138
#define KVM_CAP_MIPS_64BIT 139
#define KVM_CAP_S390_GS 140
#define KVM_CAP_S390_AIS 141
#define KVM_CAP_SPAPR_TCE_VFIO 142
#define KVM_CAP_X86_DISABLE_EXITS 143
#define KVM_CAP_ARM_USER_IRQ 144
#define KVM_CAP_S390_CMMA_MIGRATION 145
#define KVM_CAP_PPC_FWNMI 146
#define KVM_CAP_PPC_SMT_POSSIBLE 147
#define KVM_CAP_HYPERV_SYNIC2 148
#define KVM_CAP_HYPERV_VP_INDEX 149
#define KVM_CAP_S390_AIS_MIGRATION 150
#define KVM_CAP_PPC_GET_CPU_CHAR 151
#define KVM_CAP_S390_BPB 152
#define KVM_CAP_GET_MSR_FEATURES 153
#define KVM_CAP_HYPERV_EVENTFD 154
#define KVM_CAP_HYPERV_TLBFLUSH 155
#define KVM_CAP_S390_HPAGE_1M 156
#define KVM_CAP_NESTED_STATE 157
#define KVM_CAP_ARM_INJECT_SERROR_ESR 158
#define KVM_CAP_MSR_PLATFORM_INFO 159
#define KVM_CAP_PPC_NESTED_HV 160
#define KVM_CAP_HYPERV_SEND_IPI 161
#define KVM_CAP_COALESCED_PIO 162
#define KVM_CAP_HYPERV_ENLIGHTENED_VMCS 163
#define KVM_CAP_EXCEPTION_PAYLOAD 164
#define KVM_CAP_ARM_VM_IPA_SIZE 165
#define KVM_CAP_MANUAL_DIRTY_LOG_PROTECT 166 /* Obsolete */
#define KVM_CAP_HYPERV_CPUID 167
#define KVM_CAP_MANUAL_DIRTY_LOG_PROTECT2 168
#define KVM_CAP_PPC_IRQ_XIVE 169
#define KVM_CAP_ARM_SVE 170
#define KVM_CAP_ARM_PTRAUTH_ADDRESS 171
#define KVM_CAP_ARM_PTRAUTH_GENERIC 172
#define KVM_CAP_PMU_EVENT_FILTER 173
#define KVM_CAP_ARM_IRQ_LINE_LAYOUT_2 174
#define KVM_CAP_HYPERV_DIRECT_TLBFLUSH 175
#define KVM_CAP_PPC_GUEST_DEBUG_SSTEP 176
#define KVM_CAP_ARM_NISV_TO_USER 177
#define KVM_CAP_ARM_INJECT_EXT_DABT 178
#define KVM_CAP_S390_VCPU_RESETS 179
#define KVM_CAP_S390_PROTECTED 180
#define KVM_CAP_PPC_SECURE_GUEST 181
#define KVM_CAP_HALT_POLL 182
#define KVM_CAP_ASYNC_PF_INT 183
#define KVM_CAP_LAST_CPU 184
#define KVM_CAP_SMALLER_MAXPHYADDR 185
#define KVM_CAP_S390_DIAG318 186
#define KVM_CAP_STEAL_TIME 187
#define KVM_CAP_X86_USER_SPACE_MSR 188
#define KVM_CAP_X86_MSR_FILTER 189
#define KVM_CAP_ENFORCE_PV_FEATURE_CPUID 190
#define KVM_CAP_SYS_HYPERV_CPUID 191
#define KVM_CAP_DIRTY_LOG_RING 192
#define KVM_CAP_X86_BUS_LOCK_EXIT 193
#define KVM_CAP_PPC_DAWR1 194
#define KVM_CAP_SET_GUEST_DEBUG2 195
#define KVM_CAP_SGX_ATTRIBUTE 196
#define KVM_CAP_VM_COPY_ENC_CONTEXT_FROM 197
#define KVM_CAP_PTP_KVM 198
#define KVM_CAP_HYPERV_ENFORCE_CPUID 199
#define KVM_CAP_SREGS2 200
#define KVM_CAP_EXIT_HYPERCALL 201
#define KVM_CAP_PPC_RPT_INVALIDATE 202
#define KVM_CAP_BINARY_STATS_FD 203
#define KVM_CAP_EXIT_ON_EMULATION_FAILURE 204
#define KVM_CAP_ARM_MTE 205
#define KVM_CAP_VM_MOVE_ENC_CONTEXT_FROM 206
#define KVM_CAP_VM_GPA_BITS 207
#define KVM_CAP_XSAVE2 208
#define KVM_CAP_SYS_ATTRIBUTES 209
#define KVM_CAP_PPC_AIL_MODE_3 210
#define KVM_CAP_S390_MEM_OP_EXTENSION 211
#define KVM_CAP_PMU_CAPABILITY 212
#define KVM_CAP_DISABLE_QUIRKS2 213
#define KVM_CAP_VM_TSC_CONTROL 214
#define KVM_CAP_SYSTEM_EVENT_DATA 215
#define KVM_CAP_ARM_SYSTEM_SUSPEND 216
#define KVM_CAP_S390_PROTECTED_DUMP 217
#define KVM_CAP_X86_TRIPLE_FAULT_EVENT 218
#define KVM_CAP_X86_NOTIFY_VMEXIT 219
#define KVM_CAP_VM_DISABLE_NX_HUGE_PAGES 220
#define KVM_CAP_S390_ZPCI_OP 221
#define KVM_CAP_S390_CPU_TOPOLOGY 222
#define KVM_CAP_DIRTY_LOG_RING_ACQ_REL 223
#define KVM_CAP_S390_PROTECTED_ASYNC_DISABLE 224
#define KVM_CAP_DIRTY_LOG_RING_WITH_BITMAP 225
#define KVM_CAP_PMU_EVENT_MASKED_EVENTS 226
#define KVM_CAP_COUNTER_OFFSET 227
#define KVM_CAP_ARM_EAGER_SPLIT_CHUNK_SIZE 228
#define KVM_CAP_ARM_SUPPORTED_BLOCK_SIZES 229
#define KVM_CAP_ARM_SUPPORTED_REG_MASK_RANGES 230
#define KVM_CAP_USER_MEMORY2 231
#define KVM_CAP_MEMORY_FAULT_INFO 232
#define KVM_CAP_MEMORY_ATTRIBUTES 233
#define KVM_CAP_GUEST_MEMFD 234
#define KVM_CAP_VM_TYPES 235
#define KVM_CAP_PRE_FAULT_MEMORY 236
#define KVM_CAP_X86_APIC_BUS_CYCLES_NS 237
#define KVM_CAP_X86_GUEST_MODE 238
#define KVM_CAP_ARM_WRITABLE_IMP_ID_REGS 239

/* sf wp-cold prerequisites (plan 2026-07-23). Bitmask from
 * KVM_CHECK_EXTENSION(KVM_CAP_SF_NPT_DBIT) on /dev/kvm; 0 = stock KVM.
 * Mirrors vendor/linux/sf-kvm-npt-dbit/sf-kvm.patch — keep in sync. */
#define KVM_CAP_SF_NPT_DBIT 0x5f00
#define KVM_SF_CAP_PRESENT	(1u << 0)	/* sf patch loaded */
#define KVM_SF_CAP_TDP_MMU	(1u << 1)	/* tdp_mmu_enabled */
#define KVM_SF_CAP_AD_BITS	(1u << 2)	/* hw A/D bits + AMD NPT */
#define KVM_SF_CAP_STACK	(1u << 3)	/* guest stack sampler, plan 2026-07-25-01 */
#define KVM_CAP_ARM_EL2 240
#define KVM_CAP_ARM_EL2_E2H0 241
#define KVM_CAP_RISCV_MP_STATE_RESET 242
#define KVM_CAP_ARM_CACHEABLE_PFNMAP_SUPPORTED 243
#define KVM_CAP_GUEST_MEMFD_FLAGS 244
#define KVM_CAP_ARM_SEA_TO_USER 245
#define KVM_CAP_S390_USER_OPEREXEC 246

struct kvm_irq_routing_irqchip {
	__u32 irqchip;
	__u32 pin;
};

struct kvm_irq_routing_msi {
	__u32 address_lo;
	__u32 address_hi;
	__u32 data;
	union {
		__u32 pad;
		__u32 devid;
	};
};

struct kvm_irq_routing_s390_adapter {
	__u64 ind_addr;
	__u64 summary_addr;
	__u64 ind_offset;
	__u32 summary_offset;
	__u32 adapter_id;
};

struct kvm_irq_routing_hv_sint {
	__u32 vcpu;
	__u32 sint;
};

struct kvm_irq_routing_xen_evtchn {
	__u32 port;
	__u32 vcpu;
	__u32 priority;
};

#define KVM_IRQ_ROUTING_XEN_EVTCHN_PRIO_2LEVEL ((__u32)(-1))

/* gsi routing entry types */
#define KVM_IRQ_ROUTING_IRQCHIP 1
#define KVM_IRQ_ROUTING_MSI 2
#define KVM_IRQ_ROUTING_S390_ADAPTER 3
#define KVM_IRQ_ROUTING_HV_SINT 4
#define KVM_IRQ_ROUTING_XEN_EVTCHN 5

struct kvm_irq_routing_entry {
	__u32 gsi;
	__u32 type;
	__u32 flags;
	__u32 pad;
	union {
		struct kvm_irq_routing_irqchip irqchip;
		struct kvm_irq_routing_msi msi;
		struct kvm_irq_routing_s390_adapter adapter;
		struct kvm_irq_routing_hv_sint hv_sint;
		struct kvm_irq_routing_xen_evtchn xen_evtchn;
		__u32 pad[8];
	} u;
};

struct kvm_irq_routing {
	__u32 nr;
	__u32 flags;
	struct kvm_irq_routing_entry entries[];
};

#define KVM_IRQFD_FLAG_DEASSIGN (1 << 0)
/*
 * Available with KVM_CAP_IRQFD_RESAMPLE
 *
 * KVM_IRQFD_FLAG_RESAMPLE indicates resamplefd is valid and specifies
 * the irqfd to operate in resampling mode for level triggered interrupt
 * emulation.  See Documentation/virt/kvm/api.rst.
 */
#define KVM_IRQFD_FLAG_RESAMPLE (1 << 1)

struct kvm_irqfd {
	__u32 fd;
	__u32 gsi;
	__u32 flags;
	__u32 resamplefd;
	__u8  pad[16];
};

/* For KVM_CAP_ADJUST_CLOCK */

/* Do not use 1, KVM_CHECK_EXTENSION returned it before we had flags.  */
#define KVM_CLOCK_TSC_STABLE		2
#define KVM_CLOCK_REALTIME		(1 << 2)
#define KVM_CLOCK_HOST_TSC		(1 << 3)

struct kvm_clock_data {
	__u64 clock;
	__u32 flags;
	__u32 pad0;
	__u64 realtime;
	__u64 host_tsc;
	__u32 pad[4];
};

/* For KVM_CAP_SW_TLB */

#define KVM_MMU_FSL_BOOKE_NOHV		0
#define KVM_MMU_FSL_BOOKE_HV		1

struct kvm_config_tlb {
	__u64 params;
	__u64 array;
	__u32 mmu_type;
	__u32 array_len;
};

struct kvm_dirty_tlb {
	__u64 bitmap;
	__u32 num_dirty;
};

/* Available with KVM_CAP_ONE_REG */

#define KVM_REG_ARCH_MASK	0xff00000000000000ULL
#define KVM_REG_GENERIC		0x0000000000000000ULL

/*
 * Architecture specific registers are to be defined in arch headers and
 * ORed with the arch identifier.
 */
#define KVM_REG_PPC		0x1000000000000000ULL
#define KVM_REG_X86		0x2000000000000000ULL
#define KVM_REG_IA64		0x3000000000000000ULL
#define KVM_REG_ARM		0x4000000000000000ULL
#define KVM_REG_S390		0x5000000000000000ULL
#define KVM_REG_ARM64		0x6000000000000000ULL
#define KVM_REG_MIPS		0x7000000000000000ULL
#define KVM_REG_RISCV		0x8000000000000000ULL
#define KVM_REG_LOONGARCH	0x9000000000000000ULL

#define KVM_REG_SIZE_SHIFT	52
#define KVM_REG_SIZE_MASK	0x00f0000000000000ULL

#define KVM_REG_SIZE(id)		\
	(1U << (((id) & KVM_REG_SIZE_MASK) >> KVM_REG_SIZE_SHIFT))

#define KVM_REG_SIZE_U8		0x0000000000000000ULL
#define KVM_REG_SIZE_U16	0x0010000000000000ULL
#define KVM_REG_SIZE_U32	0x0020000000000000ULL
#define KVM_REG_SIZE_U64	0x0030000000000000ULL
#define KVM_REG_SIZE_U128	0x0040000000000000ULL
#define KVM_REG_SIZE_U256	0x0050000000000000ULL
#define KVM_REG_SIZE_U512	0x0060000000000000ULL
#define KVM_REG_SIZE_U1024	0x0070000000000000ULL
#define KVM_REG_SIZE_U2048	0x0080000000000000ULL

struct kvm_reg_list {
	__u64 n; /* number of regs */
	__u64 reg[];
};

struct kvm_one_reg {
	__u64 id;
	__u64 addr;
};

#define KVM_MSI_VALID_DEVID	(1U << 0)
struct kvm_msi {
	__u32 address_lo;
	__u32 address_hi;
	__u32 data;
	__u32 flags;
	__u32 devid;
	__u8  pad[12];
};

struct kvm_arm_device_addr {
	__u64 id;
	__u64 addr;
};

/*
 * Device control API, available with KVM_CAP_DEVICE_CTRL
 */
#define KVM_CREATE_DEVICE_TEST		1

struct kvm_create_device {
	__u32	type;	/* in: KVM_DEV_TYPE_xxx */
	__u32	fd;	/* out: device handle */
	__u32	flags;	/* in: KVM_CREATE_DEVICE_xxx */
};

struct kvm_device_attr {
	__u32	flags;		/* no flags currently defined */
	__u32	group;		/* device-defined */
	__u64	attr;		/* group-defined */
	__u64	addr;		/* userspace address of attr data */
};

#define  KVM_DEV_VFIO_FILE			1

#define   KVM_DEV_VFIO_FILE_ADD			1
#define   KVM_DEV_VFIO_FILE_DEL			2

/* KVM_DEV_VFIO_GROUP aliases are for compile time uapi compatibility */
#define  KVM_DEV_VFIO_GROUP	KVM_DEV_VFIO_FILE

#define   KVM_DEV_VFIO_GROUP_ADD	KVM_DEV_VFIO_FILE_ADD
#define   KVM_DEV_VFIO_GROUP_DEL	KVM_DEV_VFIO_FILE_DEL
#define   KVM_DEV_VFIO_GROUP_SET_SPAPR_TCE		3

enum kvm_device_type {
	KVM_DEV_TYPE_FSL_MPIC_20	= 1,
#define KVM_DEV_TYPE_FSL_MPIC_20	KVM_DEV_TYPE_FSL_MPIC_20
	KVM_DEV_TYPE_FSL_MPIC_42,
#define KVM_DEV_TYPE_FSL_MPIC_42	KVM_DEV_TYPE_FSL_MPIC_42
	KVM_DEV_TYPE_XICS,
#define KVM_DEV_TYPE_XICS		KVM_DEV_TYPE_XICS
	KVM_DEV_TYPE_VFIO,
#define KVM_DEV_TYPE_VFIO		KVM_DEV_TYPE_VFIO
	KVM_DEV_TYPE_ARM_VGIC_V2,
#define KVM_DEV_TYPE_ARM_VGIC_V2	KVM_DEV_TYPE_ARM_VGIC_V2
	KVM_DEV_TYPE_FLIC,
#define KVM_DEV_TYPE_FLIC		KVM_DEV_TYPE_FLIC
	KVM_DEV_TYPE_ARM_VGIC_V3,
#define KVM_DEV_TYPE_ARM_VGIC_V3	KVM_DEV_TYPE_ARM_VGIC_V3
	KVM_DEV_TYPE_ARM_VGIC_ITS,
#define KVM_DEV_TYPE_ARM_VGIC_ITS	KVM_DEV_TYPE_ARM_VGIC_ITS
	KVM_DEV_TYPE_XIVE,
#define KVM_DEV_TYPE_XIVE		KVM_DEV_TYPE_XIVE
	KVM_DEV_TYPE_ARM_PV_TIME,
#define KVM_DEV_TYPE_ARM_PV_TIME	KVM_DEV_TYPE_ARM_PV_TIME
	KVM_DEV_TYPE_RISCV_AIA,
#define KVM_DEV_TYPE_RISCV_AIA		KVM_DEV_TYPE_RISCV_AIA
	KVM_DEV_TYPE_LOONGARCH_IPI,
#define KVM_DEV_TYPE_LOONGARCH_IPI	KVM_DEV_TYPE_LOONGARCH_IPI
	KVM_DEV_TYPE_LOONGARCH_EIOINTC,
#define KVM_DEV_TYPE_LOONGARCH_EIOINTC	KVM_DEV_TYPE_LOONGARCH_EIOINTC
	KVM_DEV_TYPE_LOONGARCH_PCHPIC,
#define KVM_DEV_TYPE_LOONGARCH_PCHPIC	KVM_DEV_TYPE_LOONGARCH_PCHPIC

	KVM_DEV_TYPE_MAX,

};

struct kvm_vfio_spapr_tce {
	__s32	groupfd;
	__s32	tablefd;
};

/*
 * KVM_CREATE_VCPU receives as a parameter the vcpu slot, and returns
 * a vcpu fd.
 */
#define KVM_CREATE_VCPU           _IO(KVMIO,   0x41)
#define KVM_GET_DIRTY_LOG         _IOW(KVMIO,  0x42, struct kvm_dirty_log)
#define KVM_SET_NR_MMU_PAGES      _IO(KVMIO,   0x44)
#define KVM_GET_NR_MMU_PAGES      _IO(KVMIO,   0x45)  /* deprecated */
#define KVM_SET_USER_MEMORY_REGION _IOW(KVMIO, 0x46, \
					struct kvm_userspace_memory_region)
#define KVM_SET_TSS_ADDR          _IO(KVMIO,   0x47)
#define KVM_SET_IDENTITY_MAP_ADDR _IOW(KVMIO,  0x48, __u64)
#define KVM_SET_USER_MEMORY_REGION2 _IOW(KVMIO, 0x49, \
					 struct kvm_userspace_memory_region2)

/* enable ucontrol for s390 */
#define KVM_S390_UCAS_MAP        _IOW(KVMIO, 0x50, struct kvm_s390_ucas_mapping)
#define KVM_S390_UCAS_UNMAP      _IOW(KVMIO, 0x51, struct kvm_s390_ucas_mapping)
#define KVM_S390_VCPU_FAULT	 _IOW(KVMIO, 0x52, unsigned long)

/* Device model IOC */
#define KVM_CREATE_IRQCHIP        _IO(KVMIO,   0x60)
#define KVM_IRQ_LINE              _IOW(KVMIO,  0x61, struct kvm_irq_level)
#define KVM_GET_IRQCHIP           _IOWR(KVMIO, 0x62, struct kvm_irqchip)
#define KVM_SET_IRQCHIP           _IOR(KVMIO,  0x63, struct kvm_irqchip)
#define KVM_CREATE_PIT            _IO(KVMIO,   0x64)
#define KVM_GET_PIT               _IOWR(KVMIO, 0x65, struct kvm_pit_state)
#define KVM_SET_PIT               _IOR(KVMIO,  0x66, struct kvm_pit_state)
#define KVM_IRQ_LINE_STATUS       _IOWR(KVMIO, 0x67, struct kvm_irq_level)
#define KVM_REGISTER_COALESCED_MMIO \
			_IOW(KVMIO,  0x67, struct kvm_coalesced_mmio_zone)
#define KVM_UNREGISTER_COALESCED_MMIO \
			_IOW(KVMIO,  0x68, struct kvm_coalesced_mmio_zone)
#define KVM_SET_GSI_ROUTING       _IOW(KVMIO,  0x6a, struct kvm_irq_routing)
#define KVM_REINJECT_CONTROL      _IO(KVMIO,   0x71)
#define KVM_IRQFD                 _IOW(KVMIO,  0x76, struct kvm_irqfd)
#define KVM_CREATE_PIT2		  _IOW(KVMIO,  0x77, struct kvm_pit_config)
#define KVM_SET_BOOT_CPU_ID       _IO(KVMIO,   0x78)
#define KVM_IOEVENTFD             _IOW(KVMIO,  0x79, struct kvm_ioeventfd)
#define KVM_XEN_HVM_CONFIG        _IOW(KVMIO,  0x7a, struct kvm_xen_hvm_config)
#define KVM_SET_CLOCK             _IOW(KVMIO,  0x7b, struct kvm_clock_data)
#define KVM_GET_CLOCK             _IOR(KVMIO,  0x7c, struct kvm_clock_data)
/* Available with KVM_CAP_PIT_STATE2 */
#define KVM_GET_PIT2              _IOR(KVMIO,  0x9f, struct kvm_pit_state2)
#define KVM_SET_PIT2              _IOW(KVMIO,  0xa0, struct kvm_pit_state2)
/* Available with KVM_CAP_PPC_GET_PVINFO */
#define KVM_PPC_GET_PVINFO	  _IOW(KVMIO,  0xa1, struct kvm_ppc_pvinfo)
/* Available with KVM_CAP_TSC_CONTROL for a vCPU, or with
*  KVM_CAP_VM_TSC_CONTROL to set defaults for a VM */
#define KVM_SET_TSC_KHZ           _IO(KVMIO,  0xa2)
#define KVM_GET_TSC_KHZ           _IO(KVMIO,  0xa3)
/* Available with KVM_CAP_SIGNAL_MSI */
#define KVM_SIGNAL_MSI            _IOW(KVMIO,  0xa5, struct kvm_msi)
/* Available with KVM_CAP_PPC_GET_SMMU_INFO */
#define KVM_PPC_GET_SMMU_INFO	  _IOR(KVMIO,  0xa6, struct kvm_ppc_smmu_info)
/* Available with KVM_CAP_PPC_ALLOC_HTAB */
#define KVM_PPC_ALLOCATE_HTAB	  _IOWR(KVMIO, 0xa7, __u32)
#define KVM_CREATE_SPAPR_TCE	  _IOW(KVMIO,  0xa8, struct kvm_create_spapr_tce)
#define KVM_CREATE_SPAPR_TCE_64	  _IOW(KVMIO,  0xa8, \
				       struct kvm_create_spapr_tce_64)
/* Available with KVM_CAP_RMA */
#define KVM_ALLOCATE_RMA	  _IOR(KVMIO,  0xa9, struct kvm_allocate_rma)
/* Available with KVM_CAP_PPC_HTAB_FD */
#define KVM_PPC_GET_HTAB_FD	  _IOW(KVMIO,  0xaa, struct kvm_get_htab_fd)
/* Available with KVM_CAP_ARM_SET_DEVICE_ADDR */
#define KVM_ARM_SET_DEVICE_ADDR	  _IOW(KVMIO,  0xab, struct kvm_arm_device_addr)
/* Available with KVM_CAP_PPC_RTAS */
#define KVM_PPC_RTAS_DEFINE_TOKEN _IOW(KVMIO,  0xac, struct kvm_rtas_token_args)
/* Available with KVM_CAP_SPAPR_RESIZE_HPT */
#define KVM_PPC_RESIZE_HPT_PREPARE _IOR(KVMIO, 0xad, struct kvm_ppc_resize_hpt)
#define KVM_PPC_RESIZE_HPT_COMMIT  _IOR(KVMIO, 0xae, struct kvm_ppc_resize_hpt)
/* Available with KVM_CAP_PPC_MMU_RADIX or KVM_CAP_PPC_MMU_HASH_V3 */
#define KVM_PPC_CONFIGURE_V3_MMU  _IOW(KVMIO,  0xaf, struct kvm_ppc_mmuv3_cfg)
/* Available with KVM_CAP_PPC_MMU_RADIX */
#define KVM_PPC_GET_RMMU_INFO	  _IOW(KVMIO,  0xb0, struct kvm_ppc_rmmu_info)
/* Available with KVM_CAP_PPC_GET_CPU_CHAR */
#define KVM_PPC_GET_CPU_CHAR	  _IOR(KVMIO,  0xb1, struct kvm_ppc_cpu_char)
/* Available with KVM_CAP_PMU_EVENT_FILTER */
#define KVM_SET_PMU_EVENT_FILTER  _IOW(KVMIO,  0xb2, struct kvm_pmu_event_filter)
#define KVM_PPC_SVM_OFF		  _IO(KVMIO,  0xb3)
#define KVM_ARM_MTE_COPY_TAGS	  _IOR(KVMIO,  0xb4, struct kvm_arm_copy_mte_tags)
/* Available with KVM_CAP_COUNTER_OFFSET */
#define KVM_ARM_SET_COUNTER_OFFSET _IOW(KVMIO,  0xb5, struct kvm_arm_counter_offset)
#define KVM_ARM_GET_REG_WRITABLE_MASKS _IOR(KVMIO,  0xb6, struct reg_mask_range)

/* ioctl for vm fd */
#define KVM_CREATE_DEVICE	  _IOWR(KVMIO,  0xe0, struct kvm_create_device)

/* ioctls for fds returned by KVM_CREATE_DEVICE */
#define KVM_SET_DEVICE_ATTR	  _IOW(KVMIO,  0xe1, struct kvm_device_attr)
#define KVM_GET_DEVICE_ATTR	  _IOW(KVMIO,  0xe2, struct kvm_device_attr)
#define KVM_HAS_DEVICE_ATTR	  _IOW(KVMIO,  0xe3, struct kvm_device_attr)

/*
 * ioctls for vcpu fds
 */
#define KVM_RUN                   _IO(KVMIO,   0x80)
#define KVM_GET_REGS              _IOR(KVMIO,  0x81, struct kvm_regs)
#define KVM_SET_REGS              _IOW(KVMIO,  0x82, struct kvm_regs)
#define KVM_GET_SREGS             _IOR(KVMIO,  0x83, struct kvm_sregs)
#define KVM_SET_SREGS             _IOW(KVMIO,  0x84, struct kvm_sregs)
#define KVM_TRANSLATE             _IOWR(KVMIO, 0x85, struct kvm_translation)
#define KVM_INTERRUPT             _IOW(KVMIO,  0x86, struct kvm_interrupt)
#define KVM_GET_MSRS              _IOWR(KVMIO, 0x88, struct kvm_msrs)
#define KVM_SET_MSRS              _IOW(KVMIO,  0x89, struct kvm_msrs)
#define KVM_SET_CPUID             _IOW(KVMIO,  0x8a, struct kvm_cpuid)
#define KVM_SET_SIGNAL_MASK       _IOW(KVMIO,  0x8b, struct kvm_signal_mask)
#define KVM_GET_FPU               _IOR(KVMIO,  0x8c, struct kvm_fpu)
#define KVM_SET_FPU               _IOW(KVMIO,  0x8d, struct kvm_fpu)
#define KVM_GET_LAPIC             _IOR(KVMIO,  0x8e, struct kvm_lapic_state)
#define KVM_SET_LAPIC             _IOW(KVMIO,  0x8f, struct kvm_lapic_state)
#define KVM_SET_CPUID2            _IOW(KVMIO,  0x90, struct kvm_cpuid2)
#define KVM_GET_CPUID2            _IOWR(KVMIO, 0x91, struct kvm_cpuid2)
/* Available with KVM_CAP_VAPIC */
#define KVM_TPR_ACCESS_REPORTING  _IOWR(KVMIO, 0x92, struct kvm_tpr_access_ctl)
/* Available with KVM_CAP_VAPIC */
#define KVM_SET_VAPIC_ADDR        _IOW(KVMIO,  0x93, struct kvm_vapic_addr)
/* valid for virtual machine (for floating interrupt)_and_ vcpu */
#define KVM_S390_INTERRUPT        _IOW(KVMIO,  0x94, struct kvm_s390_interrupt)
/* store status for s390 */
#define KVM_S390_STORE_STATUS_NOADDR    (-1ul)
#define KVM_S390_STORE_STATUS_PREFIXED  (-2ul)
#define KVM_S390_STORE_STATUS	  _IOW(KVMIO,  0x95, unsigned long)
/* initial ipl psw for s390 */
#define KVM_S390_SET_INITIAL_PSW  _IOW(KVMIO,  0x96, struct kvm_s390_psw)
/* initial reset for s390 */
#define KVM_S390_INITIAL_RESET    _IO(KVMIO,   0x97)
#define KVM_GET_MP_STATE          _IOR(KVMIO,  0x98, struct kvm_mp_state)
#define KVM_SET_MP_STATE          _IOW(KVMIO,  0x99, struct kvm_mp_state)
/* Available with KVM_CAP_USER_NMI */
#define KVM_NMI                   _IO(KVMIO,   0x9a)
/* Available with KVM_CAP_SET_GUEST_DEBUG */
#define KVM_SET_GUEST_DEBUG       _IOW(KVMIO,  0x9b, struct kvm_guest_debug)
/* MCE for x86 */
#define KVM_X86_SETUP_MCE         _IOW(KVMIO,  0x9c, __u64)
#define KVM_X86_GET_MCE_CAP_SUPPORTED _IOR(KVMIO,  0x9d, __u64)
#define KVM_X86_SET_MCE           _IOW(KVMIO,  0x9e, struct kvm_x86_mce)
/* Available with KVM_CAP_VCPU_EVENTS */
#define KVM_GET_VCPU_EVENTS       _IOR(KVMIO,  0x9f, struct kvm_vcpu_events)
#define KVM_SET_VCPU_EVENTS       _IOW(KVMIO,  0xa0, struct kvm_vcpu_events)
/* Available with KVM_CAP_DEBUGREGS */
#define KVM_GET_DEBUGREGS         _IOR(KVMIO,  0xa1, struct kvm_debugregs)
#define KVM_SET_DEBUGREGS         _IOW(KVMIO,  0xa2, struct kvm_debugregs)
/*
 * vcpu version available with KVM_CAP_ENABLE_CAP
 * vm version available with KVM_CAP_ENABLE_CAP_VM
 */
#define KVM_ENABLE_CAP            _IOW(KVMIO,  0xa3, struct kvm_enable_cap)
/* Available with KVM_CAP_XSAVE */
#define KVM_GET_XSAVE		  _IOR(KVMIO,  0xa4, struct kvm_xsave)
#define KVM_SET_XSAVE		  _IOW(KVMIO,  0xa5, struct kvm_xsave)
/* Available with KVM_CAP_XCRS */
#define KVM_GET_XCRS		  _IOR(KVMIO,  0xa6, struct kvm_xcrs)
#define KVM_SET_XCRS		  _IOW(KVMIO,  0xa7, struct kvm_xcrs)
/* Available with KVM_CAP_SW_TLB */
#define KVM_DIRTY_TLB		  _IOW(KVMIO,  0xaa, struct kvm_dirty_tlb)
/* Available with KVM_CAP_ONE_REG */
#define KVM_GET_ONE_REG		  _IOW(KVMIO,  0xab, struct kvm_one_reg)
#define KVM_SET_ONE_REG		  _IOW(KVMIO,  0xac, struct kvm_one_reg)
/* VM is being stopped by host */
#define KVM_KVMCLOCK_CTRL	  _IO(KVMIO,   0xad)
#define KVM_ARM_VCPU_INIT	  _IOW(KVMIO,  0xae, struct kvm_vcpu_init)
#define KVM_ARM_PREFERRED_TARGET  _IOR(KVMIO,  0xaf, struct kvm_vcpu_init)
#define KVM_GET_REG_LIST	  _IOWR(KVMIO, 0xb0, struct kvm_reg_list)
/* Available with KVM_CAP_S390_MEM_OP */
#define KVM_S390_MEM_OP		  _IOW(KVMIO,  0xb1, struct kvm_s390_mem_op)
/* Available with KVM_CAP_S390_SKEYS */
#define KVM_S390_GET_SKEYS      _IOW(KVMIO, 0xb2, struct kvm_s390_skeys)
#define KVM_S390_SET_SKEYS      _IOW(KVMIO, 0xb3, struct kvm_s390_skeys)
/* Available with KVM_CAP_S390_INJECT_IRQ */
#define KVM_S390_IRQ              _IOW(KVMIO,  0xb4, struct kvm_s390_irq)
/* Available with KVM_CAP_S390_IRQ_STATE */
#define KVM_S390_SET_IRQ_STATE	  _IOW(KVMIO, 0xb5, struct kvm_s390_irq_state)
#define KVM_S390_GET_IRQ_STATE	  _IOW(KVMIO, 0xb6, struct kvm_s390_irq_state)
/* Available with KVM_CAP_X86_SMM */
#define KVM_SMI                   _IO(KVMIO,   0xb7)
/* Available with KVM_CAP_S390_CMMA_MIGRATION */
#define KVM_S390_GET_CMMA_BITS      _IOWR(KVMIO, 0xb8, struct kvm_s390_cmma_log)
#define KVM_S390_SET_CMMA_BITS      _IOW(KVMIO, 0xb9, struct kvm_s390_cmma_log)
/* Memory Encryption Commands */
#define KVM_MEMORY_ENCRYPT_OP      _IOWR(KVMIO, 0xba, unsigned long)

struct kvm_enc_region {
	__u64 addr;
	__u64 size;
};

#define KVM_MEMORY_ENCRYPT_REG_REGION    _IOR(KVMIO, 0xbb, struct kvm_enc_region)
#define KVM_MEMORY_ENCRYPT_UNREG_REGION  _IOR(KVMIO, 0xbc, struct kvm_enc_region)

/* Available with KVM_CAP_HYPERV_EVENTFD */
#define KVM_HYPERV_EVENTFD        _IOW(KVMIO,  0xbd, struct kvm_hyperv_eventfd)

/* Available with KVM_CAP_NESTED_STATE */
#define KVM_GET_NESTED_STATE         _IOWR(KVMIO, 0xbe, struct kvm_nested_state)
#define KVM_SET_NESTED_STATE         _IOW(KVMIO,  0xbf, struct kvm_nested_state)

/* Available with KVM_CAP_MANUAL_DIRTY_LOG_PROTECT_2 */
#define KVM_CLEAR_DIRTY_LOG          _IOWR(KVMIO, 0xc0, struct kvm_clear_dirty_log)

/* sf NPT D-bit dirty harvest (plan 2026-07-14-03); vendor ioctl, 0xe8 free on x86 */
#define KVM_SF_HARVEST_DIRTY         _IOWR(KVMIO, 0xe8, struct kvm_sf_harvest)
/* sf variant B (plan 2026-07-14-03): arena register + per-round doorbell */
#define KVM_SF_ARENA_SETUP           _IOW(KVMIO, 0xea, struct kvm_sf_arena)
#define KVM_SF_ARENA_TEARDOWN        _IO(KVMIO, 0xeb)
#define KVM_SF_HARVEST_LIST          _IO(KVMIO, 0xe9)
#define KVM_SF_REPROTECT_ALL         _IO(KVMIO, 0xec)
/* sf guest TSC freeze (plan 2026-07-03-03) */
#define KVM_SF_TSC_FREEZE            _IO(KVMIO, 0xed)
/* sf guest stack sampler (plan 2026-07-25-01): arm/disarm + harvest the ring. */
/* sf frame table (plan 2026-07-28-02): the "frame not established yet" interval
 * table, generated offline from the guest vmlinux ORC tables by
 * tools/sf/analysis/gen_frame_table.py. Must match the running guest kernel — a
 * stale table silently attributes wrong callers. */
struct kvm_sf_frame_table {
	__u64 blob;	/* in: user pointer to the SFWTAB5 image; 0 = drop the table */
	__u32 len;	/* in: image bytes */
	__u32 pad;
};
#define KVM_SF_FRAME_TABLE           _IOW(KVMIO, 0xf0, struct kvm_sf_frame_table)
/* ARM took a NEW ioctl number in S2c: its first word changed meaning (hz -> on)
 * while the struct size — all _IOW encodes — did not, so an old QEMU would have
 * armed a session and then sampled nothing, which is a thin profile that looks
 * real. Both directions now get -ENOTTY instead. 0xee stays retired. */
#define KVM_SF_PERF_ARM             _IOW(KVMIO, 0xf5, struct kvm_sf_perf_arm)
#define KVM_SF_PERF_HARVEST         _IOWR(KVMIO, 0xef, struct kvm_sf_perf_harvest)
/* plan 2026-08-09-01 S2c: the hrtimer trigger's rate, split out of ARM so the
 * frequency sampler is a trigger like any other. Arg __u32 hz; 0 removes it.
 * VM-scope because an hrtimer is software — which is what lets QEMU register a
 * boot-time `timer:` trigger before any vCPU exists. */
#define KVM_SF_PERF_TIMER           _IOW(KVMIO, 0xf6, __u32)
/* plan 2026-08-09-01:往事件流里打一条**标记**。arg __u32 = 调用方自己定义的 tag,装置只是
 * 原样记下来 —— 它不知道也不该知道那代表什么。记录形态:nframes=0、
 * trig_id=KVM_SF_TRIG_MARK、collect[0]=tag,与取样记录同流同序。 */
#define KVM_SF_PERF_MARK            _IOW(KVMIO, 0xf7, __u32)
/* sf dump-window (plan 2026-07-29-01 T3): while a dump detour runs, sample without
 * walking — the tick lands as an nframes=0 empty marker. Arg __u32: 1 = open,
 * 0 = closed. Distinct from hz=0 on purpose: disarm+re-arm would reset the sampler's
 * time origin (seq / cyc_guest / arm_tsc_wall) mid-file. */
#define KVM_SF_STACK_DUMP_WINDOW     _IOW(KVMIO, 0xf1, __u32)
/* plan 2026-07-29-02 T5: drop the cr3 -> identity cache. Slot numbers already
 * handed out stay valid (they are never reused); this only stops NEW samples
 * from matching the entries recorded before it. Userspace issues it wherever the
 * cr3 -> process mapping can have changed underneath: after every restore (the
 * page tables roll back with guest RAM) and whenever the maps dump is re-taken.
 * No-op under KVM_SF_IDENT_EXACT, which never consults the cache. */
#define KVM_SF_IDENT_FLUSH           _IO(KVMIO, 0xf2)

/* sf user-space frame tables (plan 2026-07-29-02 T8.2): one SFUTAB3 union blob
 * (per-comm directory + routes + per-binary interval tables) uploaded once by
 * QEMU before arming. Route key is comm (resolved online via the ident
 * mechanism); cr3 is only the entry point. See
 * research/archive/sf-arch/stack-sampler.md「用户态帧表与多表路由」. */
struct kvm_sf_user_frame_table {
	__u64 blob;	/* in: user pointer to the SFUTAB3 image; 0 = drop */
	__u32 len;	/* in: image bytes (0 with blob=0 to drop) */
	__u32 pad;
};
#define KVM_SF_USER_FRAME_TABLE      _IOW(KVMIO, 0xf3, struct kvm_sf_user_frame_table)
/* sf breakpoint triggers (plan 2026-08-09-01). VCPU ioctl, declarative: replaces
 * the whole set and reports the DR7 it programmed. See struct kvm_sf_triggers.
 * Being a NEW ioctl number is also the version handshake for the record layout
 * this patch grew (trig_id + collect[]): a stale kvm module answers -ENOTTY, so
 * QEMU probes it once at arm time instead of writing files whose records the
 * module and the reader disagree about the size of.
 *
 * That handshake re-versions itself for free whenever this input side changes:
 * _IOWR encodes sizeof(struct kvm_sf_triggers), so growing kvm_sf_collect into
 * a chain (2026-08-09 S2b) already produced a different ioctl number and a
 * module built before it answers -ENOTTY at the same probe. Nothing extra to
 * bump — but note this only protects the INPUT struct; the on-disk record still
 * needs the file magic, which is why the two versioning schemes coexist. */
#define KVM_SF_TRIGGERS              _IOWR(KVMIO, 0xf4, struct kvm_sf_triggers)

/* Available with KVM_CAP_HYPERV_CPUID (vcpu) / KVM_CAP_SYS_HYPERV_CPUID (system) */
#define KVM_GET_SUPPORTED_HV_CPUID _IOWR(KVMIO, 0xc1, struct kvm_cpuid2)

/* Available with KVM_CAP_ARM_SVE */
#define KVM_ARM_VCPU_FINALIZE	  _IOW(KVMIO,  0xc2, int)

/* Available with  KVM_CAP_S390_VCPU_RESETS */
#define KVM_S390_NORMAL_RESET	_IO(KVMIO,   0xc3)
#define KVM_S390_CLEAR_RESET	_IO(KVMIO,   0xc4)

/* Available with KVM_CAP_S390_PROTECTED */
#define KVM_S390_PV_COMMAND		_IOWR(KVMIO, 0xc5, struct kvm_pv_cmd)

/* Available with KVM_CAP_X86_MSR_FILTER */
#define KVM_X86_SET_MSR_FILTER	_IOW(KVMIO,  0xc6, struct kvm_msr_filter)

/* Available with KVM_CAP_DIRTY_LOG_RING */
#define KVM_RESET_DIRTY_RINGS		_IO(KVMIO, 0xc7)

/* Per-VM Xen attributes */
#define KVM_XEN_HVM_GET_ATTR	_IOWR(KVMIO, 0xc8, struct kvm_xen_hvm_attr)
#define KVM_XEN_HVM_SET_ATTR	_IOW(KVMIO,  0xc9, struct kvm_xen_hvm_attr)

/* Per-vCPU Xen attributes */
#define KVM_XEN_VCPU_GET_ATTR	_IOWR(KVMIO, 0xca, struct kvm_xen_vcpu_attr)
#define KVM_XEN_VCPU_SET_ATTR	_IOW(KVMIO,  0xcb, struct kvm_xen_vcpu_attr)

/* Available with KVM_CAP_XEN_HVM / KVM_XEN_HVM_CONFIG_EVTCHN_SEND */
#define KVM_XEN_HVM_EVTCHN_SEND	_IOW(KVMIO,  0xd0, struct kvm_irq_routing_xen_evtchn)

#define KVM_GET_SREGS2             _IOR(KVMIO,  0xcc, struct kvm_sregs2)
#define KVM_SET_SREGS2             _IOW(KVMIO,  0xcd, struct kvm_sregs2)

#define KVM_DIRTY_LOG_MANUAL_PROTECT_ENABLE    (1 << 0)
#define KVM_DIRTY_LOG_INITIALLY_SET            (1 << 1)

/*
 * Arch needs to define the macro after implementing the dirty ring
 * feature.  KVM_DIRTY_LOG_PAGE_OFFSET should be defined as the
 * starting page offset of the dirty ring structures.
 */
#ifndef KVM_DIRTY_LOG_PAGE_OFFSET
#define KVM_DIRTY_LOG_PAGE_OFFSET 0
#endif

/*
 * KVM dirty GFN flags, defined as:
 *
 * |---------------+---------------+--------------|
 * | bit 1 (reset) | bit 0 (dirty) | Status       |
 * |---------------+---------------+--------------|
 * |             0 |             0 | Invalid GFN  |
 * |             0 |             1 | Dirty GFN    |
 * |             1 |             X | GFN to reset |
 * |---------------+---------------+--------------|
 *
 * Lifecycle of a dirty GFN goes like:
 *
 *      dirtied         harvested        reset
 * 00 -----------> 01 -------------> 1X -------+
 *  ^                                          |
 *  |                                          |
 *  +------------------------------------------+
 *
 * The userspace program is only responsible for the 01->1X state
 * conversion after harvesting an entry.  Also, it must not skip any
 * dirty bits, so that dirty bits are always harvested in sequence.
 */
#define KVM_DIRTY_GFN_F_DIRTY           _BITUL(0)
#define KVM_DIRTY_GFN_F_RESET           _BITUL(1)
#define KVM_DIRTY_GFN_F_MASK            0x3

/*
 * KVM dirty rings should be mapped at KVM_DIRTY_LOG_PAGE_OFFSET of
 * per-vcpu mmaped regions as an array of struct kvm_dirty_gfn.  The
 * size of the gfn buffer is decided by the first argument when
 * enabling KVM_CAP_DIRTY_LOG_RING.
 */
struct kvm_dirty_gfn {
	__u32 flags;
	__u32 slot;
	__u64 offset;
};

#define KVM_BUS_LOCK_DETECTION_OFF             (1 << 0)
#define KVM_BUS_LOCK_DETECTION_EXIT            (1 << 1)

#define KVM_PMU_CAP_DISABLE                    (1 << 0)

/**
 * struct kvm_stats_header - Header of per vm/vcpu binary statistics data.
 * @flags: Some extra information for header, always 0 for now.
 * @name_size: The size in bytes of the memory which contains statistics
 *             name string including trailing '\0'. The memory is allocated
 *             at the send of statistics descriptor.
 * @num_desc: The number of statistics the vm or vcpu has.
 * @id_offset: The offset of the vm/vcpu stats' id string in the file pointed
 *             by vm/vcpu stats fd.
 * @desc_offset: The offset of the vm/vcpu stats' descriptor block in the file
 *               pointd by vm/vcpu stats fd.
 * @data_offset: The offset of the vm/vcpu stats' data block in the file
 *               pointed by vm/vcpu stats fd.
 *
 * This is the header userspace needs to read from stats fd before any other
 * readings. It is used by userspace to discover all the information about the
 * vm/vcpu's binary statistics.
 * Userspace reads this header from the start of the vm/vcpu's stats fd.
 */
struct kvm_stats_header {
	__u32 flags;
	__u32 name_size;
	__u32 num_desc;
	__u32 id_offset;
	__u32 desc_offset;
	__u32 data_offset;
};

#define KVM_STATS_TYPE_SHIFT		0
#define KVM_STATS_TYPE_MASK		(0xF << KVM_STATS_TYPE_SHIFT)
#define KVM_STATS_TYPE_CUMULATIVE	(0x0 << KVM_STATS_TYPE_SHIFT)
#define KVM_STATS_TYPE_INSTANT		(0x1 << KVM_STATS_TYPE_SHIFT)
#define KVM_STATS_TYPE_PEAK		(0x2 << KVM_STATS_TYPE_SHIFT)
#define KVM_STATS_TYPE_LINEAR_HIST	(0x3 << KVM_STATS_TYPE_SHIFT)
#define KVM_STATS_TYPE_LOG_HIST		(0x4 << KVM_STATS_TYPE_SHIFT)
#define KVM_STATS_TYPE_MAX		KVM_STATS_TYPE_LOG_HIST

#define KVM_STATS_UNIT_SHIFT		4
#define KVM_STATS_UNIT_MASK		(0xF << KVM_STATS_UNIT_SHIFT)
#define KVM_STATS_UNIT_NONE		(0x0 << KVM_STATS_UNIT_SHIFT)
#define KVM_STATS_UNIT_BYTES		(0x1 << KVM_STATS_UNIT_SHIFT)
#define KVM_STATS_UNIT_SECONDS		(0x2 << KVM_STATS_UNIT_SHIFT)
#define KVM_STATS_UNIT_CYCLES		(0x3 << KVM_STATS_UNIT_SHIFT)
#define KVM_STATS_UNIT_BOOLEAN		(0x4 << KVM_STATS_UNIT_SHIFT)
#define KVM_STATS_UNIT_MAX		KVM_STATS_UNIT_BOOLEAN

#define KVM_STATS_BASE_SHIFT		8
#define KVM_STATS_BASE_MASK		(0xF << KVM_STATS_BASE_SHIFT)
#define KVM_STATS_BASE_POW10		(0x0 << KVM_STATS_BASE_SHIFT)
#define KVM_STATS_BASE_POW2		(0x1 << KVM_STATS_BASE_SHIFT)
#define KVM_STATS_BASE_MAX		KVM_STATS_BASE_POW2

/**
 * struct kvm_stats_desc - Descriptor of a KVM statistics.
 * @flags: Annotations of the stats, like type, unit, etc.
 * @exponent: Used together with @flags to determine the unit.
 * @size: The number of data items for this stats.
 *        Every data item is of type __u64.
 * @offset: The offset of the stats to the start of stat structure in
 *          structure kvm or kvm_vcpu.
 * @bucket_size: A parameter value used for histogram stats. It is only used
 *		for linear histogram stats, specifying the size of the bucket;
 * @name: The name string for the stats. Its size is indicated by the
 *        &kvm_stats_header->name_size.
 */
struct kvm_stats_desc {
	__u32 flags;
	__s16 exponent;
	__u16 size;
	__u32 offset;
	__u32 bucket_size;
	char name[];
};

#define KVM_GET_STATS_FD  _IO(KVMIO,  0xce)

/* Available with KVM_CAP_XSAVE2 */
#define KVM_GET_XSAVE2		  _IOR(KVMIO,  0xcf, struct kvm_xsave)

/* Available with KVM_CAP_S390_PROTECTED_DUMP */
#define KVM_S390_PV_CPU_COMMAND	_IOWR(KVMIO, 0xd0, struct kvm_pv_cmd)

/* Available with KVM_CAP_X86_NOTIFY_VMEXIT */
#define KVM_X86_NOTIFY_VMEXIT_ENABLED		(1ULL << 0)
#define KVM_X86_NOTIFY_VMEXIT_USER		(1ULL << 1)

/* Available with KVM_CAP_S390_ZPCI_OP */
#define KVM_S390_ZPCI_OP         _IOW(KVMIO,  0xd1, struct kvm_s390_zpci_op)

/* Available with KVM_CAP_MEMORY_ATTRIBUTES */
#define KVM_SET_MEMORY_ATTRIBUTES              _IOW(KVMIO,  0xd2, struct kvm_memory_attributes)

struct kvm_memory_attributes {
	__u64 address;
	__u64 size;
	__u64 attributes;
	__u64 flags;
};

#define KVM_MEMORY_ATTRIBUTE_PRIVATE           (1ULL << 3)

#define KVM_CREATE_GUEST_MEMFD	_IOWR(KVMIO,  0xd4, struct kvm_create_guest_memfd)
#define GUEST_MEMFD_FLAG_MMAP		(1ULL << 0)
#define GUEST_MEMFD_FLAG_INIT_SHARED	(1ULL << 1)

struct kvm_create_guest_memfd {
	__u64 size;
	__u64 flags;
	__u64 reserved[6];
};

#define KVM_PRE_FAULT_MEMORY	_IOWR(KVMIO, 0xd5, struct kvm_pre_fault_memory)

struct kvm_pre_fault_memory {
	__u64 gpa;
	__u64 size;
	__u64 flags;
	__u64 padding[5];
};

#endif /* __LINUX_KVM_H */
