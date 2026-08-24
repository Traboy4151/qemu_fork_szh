/*
 * sf/dump — the dump detour: a framework-owned round trip that gets ONE piece of
 * state only the guest can produce, without letting that work into the measured
 * run. Design (authoritative): research/archive/sf-arch/control-channel.md「dump 绕行:
 * SNAPSHOT 上的 hint + 应答 OFFER + restore 回原点」; the consumer side of the data
 * (maps identity for user frames) is research/archive/sf-arch/stack-sampler.md「maps 身份」.
 *
 *   SNAPSHOT boundary (guest hint / host `D`) -> write the control word + open the
 *   dump-window -> continue -> guest consume-and-clears, walks /proc/<pid>/maps,
 *   builds the wire format in its own memory and stages (VA,len) as an OFFER
 *   (sf/offer.h; the descriptor rides the sf-shm tail) -> QEMU consumes it on the
 *   vcpu thread (checkpoint.c routes an OFFER to sf_dump_consume_offer while the
 *   window is open), merges/dedups it into a routing table, lands it as a
 *   base-level artifact, closes the window -> RESTORE back to that node.
 *
 * Mechanically it IS a continue: one control word before, one answering OFFER
 * after. The buffer lives in ordinary guest RAM — the bytes are copied out
 * synchronously inside the OFFER's outl, before the closing restore can wipe them;
 * the sampler must not walk during the window (that guest work belongs to no
 * measured run); and the detour adds no snapshot node.
 *
 * ENABLING is the boolean dump.maps (off = disabled, and then a
 * guest hint is simply ignored — "没有 perf 的时候可以忽略 dump"; any other value
 * turns it on, same convention as shm.save). Maps are byte-for-byte stable across
 * boots (plan 07-29-02 T5「定案的形状」), so the artifact lands beside the perf
 * sampler's output (perf.out's prefix, sf/perf/stacks.h) and is reused across
 * boots via a fingerprint (dump.maps_fp — rootfs cpio hash + topology + binary set,
 * computed by the caller; this file treats it as an opaque string): a cache hit
 * makes the guest's automatic hint (the SITE-CLEAN checkpoint site) a no-op — the
 * detour never runs; a mismatch is fail-loud, never a silent re-dump or silent
 * reuse. Host-driven `D` (gate.c) always performs a live dump regardless of the
 * cache, and overwrites it on success — an explicit ask for current state, not the
 * automatic per-boot path the cache exists to skip.
 *
 * Include qemu/osdep.h before this header. Clean-room: no QEMU-Nyx code.
 */
#ifndef SF_DUMP_H
#define SF_DUMP_H

/* Read dump.maps (the enable knob). Call once at machine_init_done, after
 * sf_stacks_init (a dump-window has to be able to reach the sampler) — sf/checkpoint.c. */
void sf_dump_init(void);

/* `sf_dump maps <fingerprint>` — the same enable as a command, for an init script
 * line (sf/control/init_script.h) or a human at the monitor. False = rejected
 * (the reason is already reported); the caller decides whether that is fatal. */
bool sf_dump_cmd(const char *args);

/* Is dumping configured (dump.maps)? A guest hint on a run with dumping off is a
 * no-op, and a host `D` on such a run is an error, not a silent success. */
bool sf_dump_enabled(void);

/* The guest hinted "this boundary is a good place to dump" (SNAPSHOT's ebx). No-op
 * unless enabled, and no-op if a cached maps artifact already matches dump.maps_fp (see
 * the file header) — the automatic hint exists to take the one dump a fresh cache
 * needs, not to redo it every boot. @node_id is where the closing restore goes; the
 * caller must only call this where such a node exists — i.e. right after a snapshot.
 * Called from the shared snapshot executor (sf/checkpoint.c), so it covers both the
 * standalone guest-driven path and gate=ALLOW. Host-driven boundaries do not come
 * through there: the host asks for a dump with `D` instead. */
void sf_dump_offer_hint(uint32_t node_id);

/* Put the task in the control segment + open the dump-window; @node_id is where the
 * closing restore goes, so the caller must be AT that node. THE handoff, shared by
 * both drivers: gate.c's `D` calls it directly (it owns the state check — only
 * SF_CS_PARKED_SNAPSHOT means "the guest is stopped at a node we can restore it back
 * to" — and checks sf_dump_enabled() itself so it can answer 'e dump-not-enabled'), the
 * guest-hint path goes through sf_dump_offer_hint above. */
void sf_dump_request(uint32_t node_id);

/* Is a detour in flight? checkpoint.c's pre-gate dispatch uses this to route an
 * OFFER: window open = the detour's answer (below), window closed = the fifth
 * guest intent (sf/control/gate.c). */
bool sf_dump_window_open(void);

/* The guest answered: consume its staged OFFER (copy the range out of guest RAM),
 * land the artifact, close the window and restore back to the node the detour
 * started from. Called from the vcpu-thread port write on SF_CP_OFFER while the
 * window is open (sf/checkpoint.c), BEFORE the gate — this is the framework
 * answering itself, not a guest boundary the gate gets a say in. Does not return
 * to the guest's offer site: the restore replaces the vcpu state. */
void sf_dump_consume_offer(void);

#endif /* SF_DUMP_H */
