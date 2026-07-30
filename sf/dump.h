/*
 * sf/dump — the dump detour: a framework-owned round trip that gets ONE piece of
 * state only the guest can produce, without letting that work into the measured
 * run. Design (authoritative): arch/control-channel.md「dump 绕行:SNAPSHOT 上的
 * hint + DUMP_ACK + restore 回原点」; the consumer side of the data (maps identity
 * for user frames) is arch/stack-sampler.md「maps 身份」.
 *
 *   SNAPSHOT boundary (guest hint / host `D`) -> write the control word + open the
 *   dump-window -> continue -> guest consume-and-clears, walks /proc/<pid>/maps,
 *   writes the framework control segment -> DUMP_ACK (SF_CP_DUMP_ACK on the single-
 *   site outl, sf/checkpoint.h) -> host reads it out of the memfd, lands it as a
 *   base-level artifact, closes the window -> RESTORE back to that node.
 *
 * Mechanically it IS a continue: one control word before, one ACK after. The shape
 * explains three things at once — the payload must live in the no_restore framework
 * segment (the closing restore would wipe ordinary RAM), the sampler must not walk
 * during the window (that guest work belongs to no measured run), and the detour
 * adds no snapshot node.
 *
 * ARMING is a single env knob, SF_MAPS_DUMP=<path> (unset = disarmed, and then a
 * guest hint is simply ignored — "没有 perf 的时候可以忽略 dump"). @path is where the
 * payload lands; it is rewritten each dump (same base ⇒ same maps).
 *
 * Include qemu/osdep.h before this header. Clean-room: no QEMU-Nyx code.
 */
#ifndef SF_DUMP_H
#define SF_DUMP_H

/* Read SF_MAPS_DUMP (the arming knob). Call once at machine_init_done, after
 * sf_stacks_init (a dump-window has to be able to reach the sampler) — sf/checkpoint.c. */
void sf_dump_init(void);

/* Is dumping configured (SF_MAPS_DUMP)? A guest hint on an unarmed run is a no-op,
 * and a host `D` on an unarmed run is an error, not a silent success. */
bool sf_dump_armed(void);

/* The guest hinted "this boundary is a good place to dump" (SNAPSHOT's ebx). No-op
 * unless armed. @node_id is where the closing restore goes; the caller must only
 * call this where such a node exists — i.e. right after a snapshot.
 * Called from the shared snapshot executor (sf/checkpoint.c), so it covers both the
 * standalone guest-driven path and gate=ALLOW. Host-driven boundaries do not come
 * through there: the host asks for a dump with `D` instead. */
void sf_dump_offer_hint(uint32_t node_id);

/* Put the task in the control segment + open the dump-window; @node_id is where the
 * closing restore goes, so the caller must be AT that node. THE handoff, shared by
 * both drivers: gate.c's `D` calls it directly (it owns the state check — only
 * SF_CS_PARKED_SNAPSHOT means "the guest is stopped at a node we can restore it back
 * to" — and checks sf_dump_armed() itself so it can answer 'e dump-not-armed'), the
 * guest-hint path goes through sf_dump_offer_hint above. */
void sf_dump_request(uint32_t node_id);

/* The guest answered: read the payload out of the region, land it, close the window
 * and restore back to the node the detour started from. Called from the vcpu-thread
 * port write on SF_CP_DUMP_ACK (sf/checkpoint.c), BEFORE the gate — this is the
 * framework answering itself, not a guest boundary the gate gets a say in.
 * Does not return to the guest's ACK site: the restore replaces the vcpu state. */
void sf_dump_ack(void);

#endif /* SF_DUMP_H */
