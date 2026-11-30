/*
 * sf/control/config — the sf configuration table. See config.h for the entry
 * points and tools/sf/doc/usage/config.md for why they look like this.
 * Clean-room: no QEMU-Nyx code.
 */
#include "qemu/osdep.h"
#include "qemu/cutils.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "sf/control/config.h"
#include "sf/snap/node.h"      /* SF_ID_MAX_WORKER: vm.worker_id's upper bound */
#include "sf/track/tracker.h"  /* SfTrackMode: the track.mode row's .vals order */

static SfConfig sf_cfg;
static bool sf_cfg_loaded;
#ifdef CONFIG_LINUX
static __thread cpu_set_t sf_vcpu_affinity;
static __thread bool sf_vcpu_affinity_set;
#endif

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
    int64_t     min;        /* SF_T_I64 lower bound; 0 unless the row says otherwise */
    uint64_t    max;        /* SF_T_U32/U64 upper bound; 0 = the type's own limit */
    const char *help;
    char       *cur;        /* value in effect, as written (for `sf_config`) */
    char       *src;        /* where that value came from (see item_set) */
} SfCfgItem;

/* SF_CONF_OVERRIDE is the ONE environment variable this process reads: `k = v`
 * lines, same syntax as -sf-conf, applied LAST — on top of the conf files AND
 * the command line (see sf_config_load).
 * Everything else named SF_* is a launcher's leak (sf_config_assert_no_sf_env).
 * The name is spelled out at every use on purpose — `verify.py` #17 greps the
 * whole QEMU tree for env reads of SF_* names and whitelists exactly one line
 * (the getenv below); a macro would hide that line from the grep enforcing it.
 */

/* THE table. A knob that is not here does not exist: unclaimed keys are fatal.
 * One group per module prefix, in this order (why the table looks like this:
 * tools/sf/doc/usage/config.md):
 *   ctl.*    control-plane behaviour at a guest boundary
 *   vm.*     how the process/machine is built: time base, identity, pinning
 *   track.*  dirty tracking + the restore apply memcpy
 *   snap.*   snapshot / restore / cold-start
 *   perf.*   restore timing + PMC
 *   shm.*    the sf-shm window (persistent + temporary segments)
 *   offer.*  the OFFER sink, i.e. bulk output from guest to host
 *   init.*   the batch of monitor commands run just before the guest starts
 */
static SfCfgItem sf_cfg_table[] = {
    /* ---- ctl.*: control-plane behaviour at a guest boundary. The whole group
     * is inert without `-chardev id=sfctl`: with no host attached every
     * boundary self-executes and gate / park / watchdog never run. ---- */
    { .key = "ctl.gate_mask", .type = SF_T_U32, .def = "4294967295", .runtime = true,
      .dst = &sf_cfg.gate_mask,
      .help = "who drives a GUEST-initiated boundary (host commands never pass here), one bit per boundary: bit i = a boundary carrying semantic id i is let through — the guest self-executes snapshot/restore/exit there, plus OFFER once offer.dir is set, so attaching a host changes nothing; bit 0 = the boundary that carries no semantic id. A clear bit parks that boundary and hands it to the host. Default all ones because 'attached but guest-driven' is the common shape; the pipe verb `g` is the same edit without a monitor round trip, and an init script line is how a run sets the starting value before the guest's first instruction" },
    { .key = "ctl.pause_on_exit", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.pause_on_exit,
      .help = "SF_CP_EXIT parks as PARKED_EXIT ('q' + the guest's rc, a full u32 the process exit code would truncate to 8 bits) instead of ending the process; the host then decides (snapshot/persist/restore back, or `c` = agree and exit with that rc). Only changes the allow mode — disable/strict already park an exit" },
    { .key = "ctl.flight_timeout_ms", .type = SF_T_I64, .def = "0", .runtime = true,
      .dst = &sf_cfg.flight_timeout_ms,
      .help = "watchdog on the FLIGHT, not on the park: armed when a boundary resumes, disarmed at the next one, and if the guest fails to reach one within this many ms (of the clock ctl.flight_timeout_clock names) the VM stops and the host gets 't'. A parked boundary always waits for the host forever. 0 = no watchdog; a new value takes effect at the next resume" },
    { .key = "ctl.flight_timeout_clock", .type = SF_T_ENUM, .def = "host", .runtime = true,
      .dst = &sf_cfg.flight_timeout_clock, .vals = "host|guest",
      .help = "which clock ctl.flight_timeout_ms counts in. host (default) = wall time, the watchdog's own job — it answers 'has this run wedged', and it must keep counting through work the host itself is doing. guest = the VM's virtual clock, which stops with the VM and which the engine freezes and rewinds at every snapshot/restore: on a self-driving snapshot loop a guest-clock deadline can sit unreached for unbounded wall time, which is a deliberate semantic, not a miss. Pick guest only when the deadline really is about guest-visible time" },
    { .key = "ctl.restore_fail_policy", .type = SF_T_ENUM, .def = "panic", .runtime = true,
      .dst = &sf_cfg.restore_fail_policy, .vals = "panic|notify|pause",
      .help = "a failed restore is fatal to the run and never a guest-visible sentinel, so this only picks HOW it dies: panic = report + abort (see ctl.restore_fatal_exit_code), notify = reply SF_ST_ERROR and stay parked so the host can act, falling back to panic when no sfctl chardev is attached, pause = deferred vm_stop for HMP/gdb triage, after which the guest leaves the park and the control pipe is effectively dead" },
    { .key = "ctl.restore_fatal_exit_code", .type = SF_T_U32, .def = "0", .runtime = true,
      .dst = &sf_cfg.restore_fatal_exit_code, .max = 255,
      .help = "caller declares THIS run's restore failure is expected: end with exit(<code>) instead of abort(), so no core is written and the code doubles as the gate's verdict (0 = off, abort as usual, which is what an UNDECLARED fatal wants). Reaches only the restore-failure path, and only under the panic policy. 1..255: exit() keeps the low 8 bits, so 256 would end the process with 0 — a fatal reported as success — and is refused here" },

    /* ---- vm.*: how the process/machine is built. The two time-base rows are
     * recorded into the sf-shm HEADER for the experiment side; what actually
     * tells the guest a rate is the launcher's -cpu tsc-frequency. ---- */
    { .key = "vm.tsc_khz", .type = SF_T_U64, .def = "2449999", .runtime = false,
      .dst = &sf_cfg.tsc_khz,
      .help = "the nominal TSC kHz of this setup, stamped into the sf-shm HEADER. QEMU does not program it — the launcher must pass a matching -cpu tsc-frequency. The default is the development host's measured rate; override it per host" },
    { .key = "vm.tsc_scale", .type = SF_T_SCALE, .def = "1", .runtime = false,
      .dst = &sf_cfg.scale_ppm,
      .help = "perceived-time scale (1 = matched), stamped into the HEADER both as ppm and as the raw string. QEMU only records it; the launcher is what multiplies it into -cpu tsc-frequency and what bounds how far it may go" },
    { .key = "vm.vcpu_cpus", .type = SF_T_STR, .def = "", .runtime = false,
      .dst = &sf_cfg.vcpu_cpus, .cap = sizeof(sf_cfg.vcpu_cpus),
      .help = "launcher-selected CPU list for a single KVM vCPU, as CPU indices or ranges; command line only" },
    { .key = "vm.worker_id", .type = SF_T_U32, .def = "0", .runtime = false,
      .dst = &sf_cfg.worker_id, .max = SF_ID_MAX_WORKER,
      .help = "this process' worker identity 0..255 — the high field of every node id it mints. Worker 0 additionally starts its local id counter at 1, because the root node occupies local 0; every other worker starts at 0, its root being somebody else's node. Out of range refuses to start, whether or not this run ever touches the snapshot tree" },
    { .key = "vm.mlock", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.mlock,
      .help = "declare that the launcher pinned guest RAM (-overcommit mem-lock). Nothing here verifies the claim; track.fault_inject_spill_at_round is what turns it into an assertion, probing that a madvise-class zap really is refused (one succeeding means the pinning is absent, and aborts)" },
    { .key = "vm.time_freeze", .type = SF_T_BOOL, .def = "1", .runtime = false,
      .dst = &sf_cfg.time_freeze,
      .help = "arm KVM_SF_TSC_FREEZE once the first vCPU exists: guest TSC advances only in guest mode (fatal if the sf-kvm patch is missing). Default on — one clock semantics for every run, capture or not: host time (exits, descheduling) never enters the guest clock. Set 0 only to deliberately measure unfrozen behavior (the time-freeze smoke's disarmed arm does)" },
    { .key = "vm.tsc_freq_allow_mismatch", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.tsc_freq_allow_mismatch,
      .help = "a migrated tsc_khz differing from -cpu tsc-frequency keeps the cmdline rate instead of aborting the load (vm.tsc_scale matrix)" },
    { .key = "vm.ram_thp", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.ram_thp,
      .help = "every RAMBlock gets MADV_HUGEPAGE at creation (stock QEMU behaviour). Off by default: across eight arms on the production shape the on/off pair difference sits entirely inside the noise floor on both tidb1 and mysql1 (plan 2026-09-01-01 T15), so the engine drops the madvise and leaves one less source of THP pressure on the host. 1 restores stock behaviour, and is also how the cost profile takes its THP-on arm. Boot-only: RAMBlocks are built once. This madvise is NOT a no-op here: guest RAM is an anonymous mapping (the launcher passes plain -m, no memory-backend/mem-path, for worker and builder alike), so the host shmem_enabled policy does not reach it and smaps moves between AnonHugePages 4096 kB / THPeligible 1 and 0 / 0 with this key; the root.ram file mapping is a different mapping, the restore SOURCE (snap/backing.c sf_slots_map_root), and this key never touches it" },

    /* ---- track.*: dirty tracking + the restore apply memcpy. Every row below
     * track.mode belongs to ONE backend and is silently ignored under the
     * others. A "round" here is one drain doorbell — a save rings it too, and
     * the count restarts whenever the tracker is re-armed. ---- */
    { .key = "track.mode", .type = SF_T_ENUM, .def = "wp-cold", .runtime = false,
      .dst = &sf_cfg.track_mode, .vals = "wp-all|wp-all-every-n|npt-scan|wp-cold",
      .help = "dirty-tracking backend: wp-all = stock KVM dirty ring, reprotect every round; wp-all-every-n = same ring, reprotect only every track.reset_every_n restores, so the plan grows into a UNION; npt-scan = patched-KVM full D-bit sweep per round; wp-cold (default) = patched-KVM candidate arena keeping only cold pages write-protected, the one path with an exact per-round dirty set and no steady-state reprotect. The two ring modes also need -accel kvm,dirty-ring-size=N, which is not checked until the first snapshot" },
    { .key = "track.reset_every_n", .type = SF_T_I64, .def = "-1", .runtime = false,
      .dst = &sf_cfg.reset_every_n, .min = -1,
      .help = "wp-all-every-n only, and mandatory there: reprotect every N in-place restores (1 = same as wp-all, 0 = pure blind, never rebuilding the baseline, -1 = not chosen and a startup error in that mode). A blind union drifts, which is why there is no usable default to fall back on" },
    { .key = "track.warmup_reset", .type = SF_T_U32, .def = "0", .runtime = false,
      .dst = &sf_cfg.warmup_reset,
      .help = "wp-all-every-n only: one-shot reset after the Kth in-place restore, rebuilding the blind baseline once the cold-start burst is behind it and holding off track.reset_every_n until then (0 = off; re-arming the tracker re-arms this too)" },
    { .key = "track.evict_after", .type = SF_T_U32, .def = "64", .runtime = true,
      .dst = &sf_cfg.evict_after, .max = 254,
      .help = "wp-cold: write-protect a candidate again once it has stayed clean for MORE than this many rounds, dropping it from the arena so the next write re-faults it in (0 = never evict). Set below the workload's burst cadence it turns into an evict storm; the default sits well above the cadences seen so far. The ceiling is 254 because the kernel counts the clean rounds in one byte per candidate that saturates at 255; the kernel refuses a larger horizon too, so this cap is not the only tooth" },
    { .key = "track.fault_inject_spill_at_round", .type = SF_T_I64, .def = "0", .runtime = true,
      .dst = &sf_cfg.fault_inject_spill_at_round,
      .help = "tooth, wp-cold only: at the Nth doorbell, mprotect-zap every candidate's NPT leaf to force a spill (doorbells count from 1, so 0 = off; an empty candidate set means it silently does not bite). Under vm.mlock it first probes that a madvise-class zap really is refused" },
    { .key = "track.ring_debug", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.ring_debug,
      .help = "diagnostic, ring modes only: an sf-ring: line per vCPU per collect and per non-empty mark, plus a warning whenever KVM's reset count disagrees with sf's either way" },
    { .key = "track.harvest_noflush", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.harvest_noflush,
      .help = "diagnostic, wp-cold only, INCORRECT for real runs: kernel skips the post-D-clear TLB flush" },
    { .key = "track.harvest_prewarm", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.harvest_prewarm,
      .help = "diagnostic, wp-cold only: kernel read-sweeps every leaf SPTE before harvesting" },
    { .key = "track.hybrid_dbg", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.hybrid_dbg,
      .help = "diagnostic, wp-cold only: one sf-hybrid: line per round with round number, candidates, how many of them came back dirty, the new-page range, tail, spill, host marks and flags, plus the kernel doorbell's own phase clock — track.probe_order, track.probe_prefetch and the scan_anomaly, then cyc_prep / cyc_sort / cyc_judge / cyc_newseg / cyc_compact / cyc_flush / cyc_total in TSC cycles, whose unattributed remainder is cyc_total minus the other six; with probe_order 0 the old-candidate compaction runs inside the verdict pass (counted in cyc_judge) and cyc_compact is only the new-segment slide" },
    { .key = "track.probe_order", .type = SF_T_U32, .def = "0", .runtime = true,
      .dst = &sf_cfg.probe_order, .max = 2,
      .help = "diagnostic, wp-cold only, does NOT change the verdict: the order the kernel harvest walks the old candidates in. 0 (default) = the candidate array's own order; 1 = ascending guest frame number, so consecutive probes land in the same NPT leaf page table; 2 = read all 512 entries of every leaf page table the candidates touch, in address order, judging the candidates among them in lockstep and counting any non-candidate leaf found writable with its dirty bit set into the sf-hybrid: line's scan_anomaly (that would be a broken membership invariant, i.e. a write the harvest cannot see). All three report the same n_cand / out_idx / new segment; only the cost differs, which is what the per-phase cycle columns of the sf-hybrid: line measure. 1 and 2 ride the kernel's leaf-sptep cache and silently fall back to 0 without it" },
    { .key = "track.probe_prefetch", .type = SF_T_U32, .def = "32", .runtime = true,
      .dst = &sf_cfg.probe_prefetch,
      .help = "wp-cold only, does NOT change the verdict: software-prefetch distance in the kernel harvest's judgement loop. Before probing candidate i the kernel issues a prefetchw for candidate i+N's leaf page-table entry. Default 32 (measured on tidb1: judgement loop -8% per candidate, dirty-page term -14%; distance 8 buys nothing). 0 = no prefetch. Only track.probe_order 0 prefetches; the ordered probes are a different measurement" },
    { .key = "track.dbit1_log", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.dbit1_log,
      .help = "diagnostic, npt-scan only: also arm memslot dirty logging under the full D-bit scan, which never consumes it — it isolates what the logging alone costs" },
    { .key = "track.overlap_trace", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.overlap_trace,
      .help = "diagnostic, needs a flat store, so it does NOTHING under the default wp-cold: three extra bitmaps behind an sf-overlap-trace: line per in-place restore, carrying the per-round common/union overlap plus the run-length clustering that says whether track.apply_merge can pay off" },
    { .key = "track.dirty_trace", .type = SF_T_STR, .def = "", .runtime = false,
      .dst = sf_cfg.dirty_trace, .cap = sizeof(sf_cfg.dirty_trace),
      .help = "diagnostic, wp-cold only: an existing DIRECTORY to write this VM's per-round dirty trace into, one record per drain (boundary kind + the baseline node ids + the kernel's candidate counters + this round's dirty pages as dense page numbers, 4 B each). A directory rather than a file name because every QEMU of a run inherits the launcher's cwd: the file is round-trace.<pid>.bin, and an existing name stops the run instead of overwriting it. Read it with tools/sf/dirtytrace. It is policy-free — what a candidate-set policy would have done is replayed offline from it, not measured here" },
    { .key = "track.apply_merge_trace", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.apply_merge_trace,
      .help = "diagnostic (needs track.apply_merge): one sf-apply-merge: line per apply with the achieved extent count" },
    { .key = "track.apply_nt", .type = SF_T_BOOL, .def = "1", .runtime = true,
      .dst = &sf_cfg.apply_nt,
      .help = "restore memcpy uses non-temporal stores, skipping the destination RFO — x86_64 only, and a clear win once several workers share the memory system (0 for low-C diagnostic runs, where the guest pays to pull the lines back in)" },
    { .key = "track.apply_merge", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.apply_merge,
      .help = "coalesce dst+src-contiguous pages into one larger copy (dst-address-sorts a scratch plan first; a page with no source breaks the run). Worth it only on a clustered dirty set — track.overlap_trace is what measures that" },
    { .key = "track.apply_prefetch", .type = SF_T_U32, .def = "0", .runtime = true, .max = 64,
      .dst = &sf_cfg.apply_prefetch,
      .help = "restore copy loop software-prefetches this many 64 B lines at the head of the NEXT page before copying the current one, x86_64 only; 0 = off. The source lines come in with prefetcht0; the destination lines with prefetchw, except under track.apply_nt where the streaming stores want no destination line in cache. Page order is essentially random, so the hardware prefetcher never sees the next page coming and every page starts with a full miss. Microbench (restore-subpage-microbench.c --sweep, 1 GiB working set): 2 lines one page ahead is the optimum — memcpy 560 -> 484 ns/page, NT 449 -> 346; 4 or 8 lines give back half of it and a whole page is far worse than no prefetch at all (the miss buffers fill with lines the copy has not reached). With both sides in L3 there is nothing to hide and the sweep is flat" },
    { .key = "track.apply_threads", .type = SF_T_ENUM, .def = "auto", .runtime = true,
      .dst = &sf_cfg.apply_threads, .vals = "auto|1|2",
      .help = "apply memcpy threads; auto = 2 when the calling thread's affinity mask spans >=2 CPUs, re-checked at every apply, else 1 (a worker pinned to one CPU gains nothing from a second thread). Below ~2048 pages the copy stays single-threaded whatever this says" },
    { .key = "track.apply_sibling", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.apply_sibling,
      .help = "pin the background apply thread to the SMT sibling of whichever CPU it starts on — read once, when that thread starts, so it only ever applies when track.apply_threads really resolved to 2" },

    /* ---- snap.*: snapshot / restore / cold-start. ---- */
    { .key = "snap.ro_dirs", .type = SF_T_STR, .def = "", .runtime = true,
      .dst = sf_cfg.ro_dirs, .cap = sizeof(sf_cfg.ro_dirs),
      .help = "the ARCHIVED snapshot trees this run stands on, ':'-separated and BOTTOM FIRST (so a directory path may not contain ':'). The bottom one holds root.ram; each further one is an overlay grafted on the ones below it, e.g. a finished experiment's tree. All of them are read zero times over — a tree listed here is done being written, and everything this run mints goes to snap.dir. snap.dir may not be listed here: the write dir is not an archived tree, and a run that names it in both is refused before the machine starts; single-dir mode (the tree that built itself) = give snap.dir only. Empty = none given here, and a cold-start then follows the chain snap.dir's own manifest records" },
    { .key = "snap.dir", .type = SF_T_STR, .def = "", .runtime = true,
      .dst = sf_cfg.snap_dir, .cap = sizeof(sf_cfg.snap_dir),
      .help = "Writable tree for persist, promote, root.ram and shm.save. QEMUs sharing this directory serialize nodes.log appends and must use different vm.worker_id values to mint distinct node ids" },
    { .key = "snap.disk_base", .type = SF_T_STR, .def = "", .runtime = false,
      .dst = sf_cfg.disk_base, .cap = sizeof(sf_cfg.disk_base),
      .help = "Local standalone qcow2 base for the SF data disk. The base is read-only and each worker creates a private writable overlay under snap.dir/disk" },
    { .key = "snap.disk_memory", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.disk_memory,
      .help = "Use sparse in-memory TEMP disk versions and write qcow2 on explicit persistence" },
    { .key = "snap.disk_memory_mb", .type = SF_T_U32, .def = "512", .runtime = false,
      .dst = &sf_cfg.disk_memory_mb,
      .help = "MiB of changed blocks and version indexes per memory-disk worker; zero uses the host allocator limit" },
    { .key = "snap.fault_inject_disk_hold_sector", .type = SF_T_U32, .def = "0", .runtime = false,
      .dst = &sf_cfg.fault_inject_disk_hold_sector,
      .help = "test only: hold the first write descriptor at this 512-byte sector until SF freezes the queue, and log matching 4 KiB read completions. Zero disables the probe" },
    { .key = "snap.fault_inject_disk_stage", .type = SF_T_ENUM, .def = "off", .runtime = true,
      .dst = &sf_cfg.fault_inject_disk_stage,
      .vals = "off|drain|flush|pivot|before-publish|after-sync",
      .help = "managed disk test only: fail flush or seal after pivot, or SIGSTOP the worker at drain, before the node record append, or after log fsync before reply" },
    { .key = "snap.cold_start_on_boot", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.cold_start_on_boot,
      .help = "1 = restore snap.initial_node instead of booting fresh, from a one-shot BH just after the machine starts (a few -kernel instructions run first and are then thrown away with the RAM). It also suppresses the fresh sf-shm setup: a worker's region comes back out of the store instead" },
    { .key = "snap.initial_node", .type = SF_T_U32, .def = "0", .runtime = false,
      .dst = &sf_cfg.initial_node,
      .help = "node id the boot cold-start restores, and the fallback target of a host-driven `C` that carries no id (0 = the root a single-dir tree starts from)" },
    { .key = "snap.root_backing", .type = SF_T_ENUM, .def = "file", .runtime = false,
      .dst = &sf_cfg.root_backing, .vals = "file|anon",
      .help = "root RAM shadow: file = <snap.dir>/root.ram, which makes that dir mandatory — a missing one is fatal at the FIRST snapshot, not at startup; anon = anonymous (debug: nothing to cold-start from, and persist then costs a full-RAM write)" },
    { .key = "snap.store_verify", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.store_verify,
      .help = "crc32c a diff store's payload when opening it (default 0 = magic/version/size only). Reading the payload to check it defeats the lazy mmap every open leans on — the anchor layer opens a store to name a handful of copies in it, and a full read makes that cost the whole file — so the default is off and a bit-level corruption of the data area shows up as wrong guest state instead of at open time (magic/version/size and truncation are still caught). Turn it on to rule out file corruption behind an unattributable restore, and on untrusted storage (a network volume, an archive tree copied between machines)" },
    { .key = "snap.prefault", .type = SF_T_ENUM, .def = "off", .runtime = true,
      .dst = &sf_cfg.prefault, .vals = "off|diff|store|live",
      .help = "warm the restore SOURCES after a cold-start: diff = the target's own store and its ancestors' (nothing at all when the target IS the root), store = + root.ram, live = + the live range. store and live both measured harmful, which is why off is the default" },
    { .key = "snap.cold_allow_any_rip", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.cold_allow_any_rip,
      .help = "resume a cold-start at whatever RIP the snapshot holds and re-execute the instruction there, instead of requiring an `out %eax,(%dx)` opcode to step over. A snapshot not taken at a checkpoint outl is a suspect snapshot, so the default refuses it" },
    { .key = "snap.fault_inject_replay_skip", .type = SF_T_STR, .def = "", .runtime = true,
      .dst = sf_cfg.fault_inject_replay_skip, .cap = sizeof(sf_cfg.fault_inject_replay_skip),
      .help = "tooth, GUEST-driven restores only: exactly ONE device-replay skip token, skip-mblock=N / skip-get=N / skip-pre=N / skip-post=N with decimal N; empty = replay everything. Any restore that cannot carry the skip (a host `r`, a cold-start, an unparsable token, a node with no captured device tables) is fatal rather than a quiet full replay — a tooth that does not bite would turn the gate green for the wrong reason" },
    { .key = "snap.fault_inject_cp_skip_tsc", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.fault_inject_cp_skip_tsc,
      .help = "tooth: skip the TSC refreeze at the end of restore AND of snapshot (proves the T-TSC gate bites)" },
    { .key = "snap.fault_inject_cp_skip_kvmclock", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.fault_inject_cp_skip_kvmclock,
      .help = "tooth: skip the kvmclock re-anchor at the end of restore (proves the T-CLK gate bites)" },
    { .key = "snap.slot_pool_mb", .type = SF_T_U32, .def = "3072", .runtime = false,
      .dst = &sf_cfg.slot_pool_mb,
      .help = "MB of slot space to fault in once at arm time and then keep inside the process: layers carve their page copies out of it and give them back on delete, so a copy costs the memcpy and not the kernel's fault-and-clear of a fresh mapping (~305 ns of the ~710 ns a saved page costs). Its pages come from the host's hugetlb pool (vm.nr_hugepages, which scripts/setup-env.sh reserves for 16 workers): ranges given back stay with the process until it exits. Too small a reservation fails the mapping at arm time, and the pool falls back to THP with a warning — the THP pool compacts memory at arm time, and its ranges given back are MADV_FREE'd. The default covers one test case's tree peak on the production workload (~2.1 GB of live page copies), paid once at arm time. 0 = no pool, every layer maps fresh" },
    { .key = "snap.hugepage_wait_s", .type = SF_T_U32, .def = "600", .runtime = false,
      .dst = &sf_cfg.hugepage_wait_s,
      .help = "host launcher hugepage claim wait limit in seconds, before QEMU is spawned and before startup deadlines; capacity follows HugePages_Total, demand follows slot_pool_mb rounded up to 2 MiB. Waits report current claim owners. Expiry falls back to THP. Per-QEMU result lives in hugepage-claim.txt; 0 means try once without waiting" },
    { .key = "snap.slot_pool_wait_expired", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.slot_pool_wait_expired,
      .help = "launcher admission result: hugepage wait expired; take the THP pool path without consuming pages reserved by other QEMUs" },
    { .key = "snap.save_nt", .type = SF_T_BOOL, .def = "1", .runtime = true,
      .dst = &sf_cfg.save_nt,
      .help = "the save's page copies use non-temporal stores (same primitive as track.apply_nt on the restore side), skipping the destination RFO. Which value wins is a function of the bandwidth state, not of the workload, and the two states answer opposite ways: ONE VM owning the machine — NT off wins, because the save never reads its copies back but the next in-place restore reads them as its SOURCE and pulling them from DRAM costs more than the RFO saved (restore cpu -34%, save -12%, plan 2026-09-01-01 T5a/T5c, w4096). EIGHT workers on one socket, the real production shape — NT on wins on both sides (tidb1, per case: engine -22.9k us, guest CPU -56.3k, the two together -81.6k; mysql1 same direction, plan 2026-09-01-01 t15). Default 1 = the production shape; a run that owns the machine says 0" },
    { .key = "snap.diff_memcmp", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.diff_memcmp,
      .help = "building a diff, compare every dirty page against the parent and drop the write-same ones (≈25% on tidb, ≈270 ns/page early-exit). Off by default: a save-heavy workload (many snapshots per restore) pays the filter on every save and never buys it back, so it stores the whole dirty set. A workload that builds a snapshot once and restores it thousands of times sets 1: the filter is paid once and every restore copies fewer write-same pages. Correctness is unaffected either way: a dropped page is one that already equals the parent" },
    { .key = "snap.diff_stat", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.diff_stat,
      .help = "diagnostic: one sf-diff-stat: line per save — write-same hit rates plus the chg1/chg2_4/chg5_16/chg17_64 histogram of how many 64 B lines a differing page changed. Timed outside the four save buckets, and run after the select loop, so its memcmp_all_us reads already-hot pages" },
    { .key = "snap.restore_delay_us", .type = SF_T_U32, .def = "0", .runtime = true,
      .dst = &sf_cfg.restore_delay_us,
      .help = "diagnostic: idle-sleep this many us at the end of every restore, to equalise guest duty cycle across modes. The sleep sits INSIDE the timed window, so perf.restore_time's wall figures carry it (the cpu figures do not)" },
    { .key = "snap.mmu_stats", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.mmu_stats,
      .help = "diagnostic (needs perf.restore_time, and produces nothing at all without it): dump KVM's hugepage-vs-4K pagestats each timed restore" },
    { .key = "snap.tripwire", .type = SF_T_ENUM, .def = "abort", .runtime = true,
      .dst = &sf_cfg.tripwire_abort, .vals = "count|abort",
      .help = "a host write reaching snapshot RAM once the tripwire is armed, i.e. once a tree exists: abort, or just count + log. Such a write bypasses dirty tracking and silently loses the page from the next snapshot, hence abort by default" },
    { .key = "snap.fault_inject_tripwire_at_drain", .type = SF_T_I64, .def = "0", .runtime = true,
      .dst = &sf_cfg.fault_inject_tripwire_at_drain,
      .help = "tooth: at the Nth drain — a process-wide counter that saves, restores and dirty-ring-full exits all advance, so N is not a restore number — host-write gpa 0x100000 through the memory API, which must trip the tripwire (drains count from 1, so 0 = off)" },

    /* ---- perf.*: restore timing + PMC. The stack SAMPLER has no keys here: arming
     * it, uploading frame tables and registering triggers are all things a command
     * can do at run time, so a boot-only key would just be a shortcut for "do this
     * before the guest starts" — which is what init.script is (plan 2026-08-24-01
     * T3/T7). These three hang off the restore timing path, not off the sampler. ---- */
    { .key = "perf.guest_pmc", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.guest_pmc,
      .help = "needs perf.restore_time: Intel family 6 model 0xba adds separate guest load/store DTLB-walk counts alongside instructions and cycles; legacy Zen3 places its original D-side walk event in the instructions slot" },
    { .key = "perf.stall_pmc", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.stall_pmc,
      .help = "needs perf.restore_time: Intel family 6 model 0xba measures store-buffer stall cycles on P and separate store/load-buffer-full cycles on E, on the restore vCPU; legacy Zen3 uses its queue-stall profile" },
    { .key = "perf.restore_time", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.restore_time,
      .help = "the sf-time: line per restore/save plus its sub-buckets; also the one switch that opens the PMC groups, and only on the first timed restore that runs on a vCPU thread (a cold-start's boot restore is deliberately too early)" },
    { .key = "perf.rusage", .type = SF_T_BOOL, .def = "0", .runtime = true,
      .dst = &sf_cfg.rusage,
      .help = "needs perf.restore_time: append minflt= (minor faults taken) and rss_kb= (net resident-set change; hugetlb pages are not in it, so a save carved out of the hugetlb slot pool shows none) to every save/restore sf-time line. The engine reads getrusage + /proc/self/statm on both sides of the operation, outside its timing brackets, so the sampling lands in no bucket. Off = neither read happens and neither field is printed" },
    { .key = "perf.mark", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.mark,
      .help = "the guest mark primitive (sf_guest::core::mark): written once into the sf-shm temporary segment at stamp time; on, each call traps and the vCPU thread prints one cumulative `sf-mark: site= wall_ns= vcpu_cpu_ns= exit_all= exit_npf= pf_taken= halt_ns= gclock_ns=` line (exit_all/exit_npf are the *_cyc vcpu stats, halt_ns = halt_wait_ns; subtract offline) and resumes the guest without a boundary; off, the guest never traps" },

    /* ---- shm.*: the sf-shm window — persistent segment (layout descriptor,
     * guest self-description, persistent experiment zone) + temporary segment
     * (run parameters, engine traffic zone, temporary experiment zone). Both
     * sizes are compile-time constants; there is no size knob. ---- */
    { .key = "shm.fault_inject_no_remap", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.shm_fault_inject_no_remap,
      .help = "tooth: seed BOTH memfds but skip the MAP_FIXED remap on both segments, so host writes cannot reach either guest page" },
    { .key = "shm.save", .type = SF_T_BOOL, .def = "0", .runtime = false,
      .dst = &sf_cfg.shm_save,
      .help = "on the way out, write the temporary experiment zone (only that — the layout descriptor, the run parameters and the traffic zone must not cross time; the persistent segment rides the tree instead) back to <snap.dir>/shm.buf. With no snap.dir it merely reports that it did not: an exit hook must not abort" },

    /* ---- offer.*: the OFFER sink — bulk output handed from guest to host. ---- */
    { .key = "offer.dir", .type = SF_T_STR, .def = "", .runtime = true,
      .dst = sf_cfg.offer_dir, .cap = sizeof(sf_cfg.offer_dir),
      .help = "OFFER self-execute sink, taken only at a boundary the gate mask lets through (empty, or a boundary the mask parks = hand the memfd to the host instead)" },
    { .key = "offer.max_bytes", .type = SF_T_U32, .def = "67108864", .runtime = true,
      .dst = &sf_cfg.offer_max_bytes,
      .help = "trust boundary: the guest declares the OFFER length, so a length outside (0, this] stops the run instead of being clamped. Raising it is the wrong answer to a big payload — segment the payload instead" },

    /* ---- init.*: the batch of settings executed just before the guest runs. ---- */
    { .key = "init.script", .type = SF_T_STR, .def = "", .runtime = false,
      .dst = sf_cfg.init_script, .cap = sizeof(sf_cfg.init_script),
      .help = "path to a file of monitor command lines (`#` comments, blank lines skipped) run at machine_done — devices built, no vCPU has run yet. It is how a run configures anything a command can do at run time (uploading frame tables, arming the sampler, registering triggers, enabling the maps detour) without that thing also needing a boot-only config key. Any line failing ends the run, and every line executed is printed with the config table" },
};

/* QEMU takes no configuration from the environment except SF_CONF_OVERRIDE, and
 * every launcher wipes the whole SF_* family before exec'ing it. So a surviving
 * SF_* name is not a knob to translate — it is proof that some launcher on this
 * path did not wipe, and whatever it was meant to do is already not happening.
 * Fail here rather than run the batch with that knob silently on its default.
 * (Wiping the family instead of unsetting names one by one is the point: a
 * hand-kept unset list goes silent the first time someone forgets an entry.) */
static void sf_config_assert_no_sf_env(void)
{
    g_auto(GStrv) names = g_listenv();

    for (char **n = names; *n; n++) {
        if (strncmp(*n, "SF_", 3) || !strcmp(*n, "SF_CONF_OVERRIDE")) {
            continue;
        }
        error_report("sf-config: %s is set in QEMU's environment. QEMU reads no "
                     "configuration from env except SF_CONF_OVERRIDE, and "
                     "every launcher clears SF_* before exec — so this name means "
                     "a launcher on this path did not clear it, and whatever it "
                     "was supposed to configure is running on the default. Set "
                     "knobs with `-sf <key>=<value>`, a `k = v` line in -sf-conf, "
                     "or SF_CONF_OVERRIDE; the whole table is printed at "
                     "startup and by HMP `sf_config`.", *n);
        exit(1);
    }
}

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

/* @src is the provenance label carried into the startup dump: "default",
 * "conf:<file>:<line>", "env SF_CONF_OVERRIDE", "cmdline -sf" or
 * "monitor sf_config". Set together with the value so the two cannot drift. */
static int item_set(SfCfgItem *it, const char *val, const char *src, Error **errp)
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
        if (it->max && u > it->max) {
            error_setg(errp, "%s=%s out of range (want <= %" PRIu64 ")",
                       it->key, val, it->max);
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
        /* Durations clamp at 0 (a negative used to be clamped silently, which hid
         * the typo that produced it); the rows whose "off"/"unset" state IS a
         * negative say so with .min. */
        int64_t v = g_ascii_strtoll(val, &end, 0);
        if (!val[0] || *end || v < it->min) {
            error_setg(errp, "%s=%s invalid (want an integer >= %" PRId64 ")",
                       it->key, val, it->min);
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
    g_free(it->src);
    it->src = g_strdup(src);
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
    if (it->dst == &sf_cfg.vcpu_cpus && strcmp(origin, "cmdline -sf")) {
        error_report("sf-config: %s: vm.vcpu_cpus must come from the launcher command line", origin);
        exit(1);
    }
    if (item_set(it, val, origin, &err) < 0) {
        error_report("sf-config: %s: %s", origin, error_get_pretty(err));
        exit(1);
    }
}

/* One `k = v` line, `#` starts a comment, blank lines ignored. @line is edited
 * in place. Shared by -sf-conf and $SF_CONF_OVERRIDE so the file format and the
 * environment format cannot drift apart. Deliberately not QEMU's -readconfig:
 * that one needs a [group] header and quoted values. */
static void apply_line_or_die(char *line, const char *origin)
{
    char *hash = strchr(line, '#');
    char *eq, *key, *val;

    if (hash) {
        *hash = '\0';
    }
    g_strstrip(line);
    if (!line[0]) {
        return;
    }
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
        g_autofree char *origin = g_strdup_printf("conf:%s:%d", path, ++lno);

        apply_line_or_die(line, origin);
    }
    if (ferror(f)) {
        error_report("sf-config: read error on %s: %s", path, strerror(errno));
        exit(1);
    }
    fclose(f);
}

/* $SF_CONF_OVERRIDE: the same `k = v` lines, newline-separated. Newline rather
 * than spaces or ';' because a knob value can contain both, and a separator that
 * can appear inside a value is a silent truncation waiting to happen. */
static void load_env_override(void)
{
    const char *env = getenv("SF_CONF_OVERRIDE");
    g_auto(GStrv) lines = NULL;

    if (!env) {
        return;
    }
    lines = g_strsplit(env, "\n", 0);
    for (char **l = lines; *l; l++) {
        apply_line_or_die(*l, "env SF_CONF_OVERRIDE");
    }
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
    QEMU_BUILD_BUG_ON(sizeof(SfRestoreFailPolicy) != sizeof(unsigned));
    QEMU_BUILD_BUG_ON(sizeof(SfRootBacking) != sizeof(unsigned));
    QEMU_BUILD_BUG_ON(sizeof(SfPrefault) != sizeof(unsigned));
    QEMU_BUILD_BUG_ON(sizeof(SfIdentMode) != sizeof(unsigned));
    QEMU_BUILD_BUG_ON(sizeof(SfTrackMode) != sizeof(unsigned));

    /* And the ORDER. A row's stored value IS the token's position in its .vals
     * string, so inserting a member into the C enum re-points every token below
     * it — silently, since the width asserts above cannot see order. One assert
     * per enum, pinning each constant to the position it occupies in the table:
     * counting the '|'-separated tokens of the row named in the comment is the
     * whole review. (track.apply_threads "auto|1|2" and snap.tripwire
     * "count|abort" have no C enum to drift against — their consumers read the
     * position itself, tracker.c sf_apply_threads / tripwire.c.) */
    QEMU_BUILD_BUG_ON(SF_FLIGHT_CLOCK_HOST != 0 ||
                      SF_FLIGHT_CLOCK_GUEST != 1);        /* ctl.flight_timeout_clock */
    QEMU_BUILD_BUG_ON(SF_RFP_PANIC != 0 || SF_RFP_NOTIFY != 1 ||
                      SF_RFP_PAUSE != 2);                  /* ctl.restore_fail_policy */
    QEMU_BUILD_BUG_ON(SF_WP_ALL != 0 || SF_WP_ALL_EVERY_N != 1 ||
                      SF_NPT_SCAN != 2 || SF_WP_COLD != 3);           /* track.mode */
    QEMU_BUILD_BUG_ON(SF_ROOT_BACKING_FILE != 0 ||
                      SF_ROOT_BACKING_ANON != 1);               /* snap.root_backing */
    QEMU_BUILD_BUG_ON(SF_DISK_FAULT_OFF != 0 || SF_DISK_FAULT_DRAIN != 1 ||
                      SF_DISK_FAULT_FLUSH != 2 || SF_DISK_FAULT_PIVOT != 3 ||
                      SF_DISK_FAULT_BEFORE_PUBLISH != 4 || SF_DISK_FAULT_AFTER_SYNC != 5);
    QEMU_BUILD_BUG_ON(SF_PREFAULT_OFF != 0 || SF_PREFAULT_DIFF != 1 ||
                      SF_PREFAULT_STORE != 2 || SF_PREFAULT_LIVE != 3); /* snap.prefault */
    sf_config_assert_no_sf_env();
    for (size_t i = 0; i < ARRAY_SIZE(sf_cfg_table); i++) {
        /* The table's own defaults must parse — a typo there is a build bug. */
        item_set(&sf_cfg_table[i], sf_cfg_table[i].def, "default", &error_abort);
    }
    for (guint i = 0; sf_cfg_files && i < sf_cfg_files->len; i++) {
        load_file(g_ptr_array_index(sf_cfg_files, i));
    }
    for (guint i = 0; sf_cfg_args && i < sf_cfg_args->len; i++) {
        g_autofree char *kv = g_strdup(g_ptr_array_index(sf_cfg_args, i));
        char *eq = strchr(kv, '=');

        if (!eq) {
            error_report("sf-config: cmdline -sf %s: want <key>=<value>", kv);
            exit(1);
        }
        *eq = '\0';
        apply_or_die(kv, eq + 1, "cmdline -sf");
    }
    /* LAST, on top of the command line (human 2026-08-10): an override that
     * cannot outrank anything has no reason to exist — the real use is a recipe
     * that hardcoded a value in its conf or its `-sf`, and a human one shell out
     * wanting to try another setting without editing the script. The cost of env
     * (it is inherited, silently) is paid off by the startup dump: the row shows
     * `src=env SF_CONF_OVERRIDE` on every single run. */
    load_env_override();
    sf_cfg_loaded = true;

    /* Print the WHOLE table, every row with where its value came from. All of it,
     * not just the non-defaults: "why was it this value this run" is answered by
     * grepping one qemu.err, without also having to go read the default out of
     * this file (human 2026-08-10). */
    g_autofree char *dump = sf_config_dump();
    fprintf(stderr, "sf-config: %zu keys in effect (src = which entry point set it):\n%s",
            ARRAY_SIZE(sf_cfg_table), dump);
}

const SfConfig *sf_config(void)
{
    return &sf_cfg;
}

#ifdef CONFIG_LINUX
bool sf_parse_cpu_mask(const char *p, cpu_set_t *mask)
{
    CPU_ZERO(mask);
    for (;;) {
        const char *end;
        unsigned long first, last;

        if (!g_ascii_isdigit(*p) || qemu_strtoul(p, &end, 10, &first)) {
            return false;
        }
        last = first;
        if (*end == '-') {
            p = end + 1;
            if (!g_ascii_isdigit(*p) || qemu_strtoul(p, &end, 10, &last)) {
                return false;
            }
        }
        if (first > last || last >= CPU_SETSIZE || (*end != ',' && *end)) {
            return false;
        }
        for (unsigned long cpu = first; cpu <= last; cpu++) {
            CPU_SET(cpu, mask);
        }
        if (!*end) {
            return true;
        }
        p = end + 1;
    }
}
#endif

void sf_apply_vcpu_affinity(int cpu_index)
{
    const char *list = sf_cfg.vcpu_cpus;

    if (!*list) {
        return;
    }
#ifdef CONFIG_LINUX
    cpu_set_t inherited, requested;

    if (cpu_index != 0) {
        error_report("sf-placement: vm.vcpu_cpus requires a single vCPU");
        exit(1);
    }
    if (sched_getaffinity(0, sizeof(inherited), &inherited) < 0) {
        error_report("sf-placement: read inherited vCPU affinity: %s", strerror(errno));
        exit(1);
    }
    if (!sf_parse_cpu_mask(list, &requested)) {
        error_report("sf-placement: invalid CPU list in vm.vcpu_cpus=%s", list);
        exit(1);
    }
    for (size_t cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        if (CPU_ISSET(cpu, &requested) && !CPU_ISSET(cpu, &inherited)) {
            error_report("sf-placement: CPU %zu is outside inherited vCPU affinity", cpu);
            exit(1);
        }
    }
    if (sched_setaffinity(0, sizeof(requested), &requested) < 0) {
        error_report("sf-placement: apply vCPU affinity %s: %s",
                     sf_cfg.vcpu_cpus, strerror(errno));
        exit(1);
    }
    sf_vcpu_affinity = requested;
    sf_vcpu_affinity_set = true;
    sf_check_vcpu_affinity();
    fprintf(stderr, "sf-placement: vCPU %d pinned before KVM initialization cpus=%s\n",
            cpu_index, sf_cfg.vcpu_cpus);
#else
    error_report("sf-placement: vm.vcpu_cpus requires Linux affinity support");
    exit(1);
#endif
}

void sf_check_vcpu_affinity(void)
{
#ifdef CONFIG_LINUX
    cpu_set_t effective;

    if (!sf_cfg.vcpu_cpus[0]) {
        return;
    }
    if (!sf_vcpu_affinity_set) {
        error_report("sf-placement: the calling thread has no verified vCPU affinity");
        exit(1);
    }
    if (sched_getaffinity(0, sizeof(effective), &effective) < 0) {
        error_report("sf-placement: read effective vCPU affinity: %s", strerror(errno));
        exit(1);
    }
    if (!CPU_EQUAL(&effective, &sf_vcpu_affinity)) {
        error_report("sf-placement: effective vCPU affinity no longer matches %s", sf_cfg.vcpu_cpus);
        exit(1);
    }
#endif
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
    if (sf_cfg.disk_base[0] &&
        (!strcmp(key, "snap.dir") || !strcmp(key, "snap.ro_dirs"))) {
        error_setg(errp, "sf-disk: %s is fixed for the worker's lifetime", key);
        return -1;
    }
    return item_set(it, val, "monitor sf_config", errp);
}


char *sf_config_dump(void)
{
    GString *s = g_string_new(NULL);

    for (size_t i = 0; i < ARRAY_SIZE(sf_cfg_table); i++) {
        const SfCfgItem *it = &sf_cfg_table[i];
        g_string_append_printf(s, "  %-26s = %-14s src=%-24s [%s,%s] %s\n", it->key,
                               (it->cur && it->cur[0]) ? it->cur : "(none)",
                               it->src ? it->src : "(unset)",
                               sf_type_name[it->type],
                               it->runtime ? "runtime" : "boot", it->help);
    }
    return g_string_free(s, false);
}
