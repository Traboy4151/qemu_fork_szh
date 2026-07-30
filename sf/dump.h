/*
 * sf/dump — the dump detour: a framework-owned round trip that gets ONE piece of
 * state only the guest can produce, without letting that work into the measured
 * run. Design (authoritative): arch/control-channel.md「dump 绕行:SNAPSHOT 上的
 * hint + DUMP_ACK + restore 回原点」; the consumer side of the data (maps identity
 * for user frames) is arch/stack-sampler.md「maps 身份」.
 *
 *   SNAPSHOT boundary (guest hint / host `D`) -> write the control word + open the
 *   dump-window -> continue -> guest consume-and-clears, walks /proc/<pid>/maps,
 *   writes the framework control segment -> DUMP_ACK -> host reads it out of the
 *   memfd, lands it as a base-level artifact, closes the window -> RESTORE back to
 *   that node.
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

/* Framework signal port: the guest's "I put the dump there, come get it". Right
 * after SF_CP_PORT's 4 bytes, and deliberately NOT on it — the framework's own
 * signals are not a kind of checkpoint (arch/control-channel.md「框架命令与
 * checkpoint 那几个命令码完全分开」), and DUMP_ACK has no returns_twice semantics,
 * so sharing sf_cp's single site would only inherit the longjmp constraints. */
#define SF_FW_PORT       0x524
#define SF_FW_PORT_SIZE  4
#define SF_FW_DUMP_ACK   1u

/* Register the framework port. Call once at machine_init_done, after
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

#endif /* SF_DUMP_H */
