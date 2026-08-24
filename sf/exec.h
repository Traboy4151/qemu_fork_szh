/*
 * sf/exec — the exec detour: run one host-supplied command inside the guest at a
 * frozen node, take its stdout out through the ordinary OFFER sinks, and put the
 * guest back where it started. Design (authoritative):
 * arch/control-channel.md「exec 绕行:host 派命令 + guest 跑 + OFFER 出境 + 收尾回原点」.
 *
 *   host stages cmd_len+cmd in the sf-shm control segment and sends `X` at a parked
 *   snapshot node -> QEMU writes the control word and marks a detour in flight ->
 *   continue -> the guest's framework service (sf_guest::core) runs the command with
 *   its stdout on a memfd, mmaps it and stages (VA,len) -> OFFER -> the gate routes
 *   it to whichever sink is configured (memfd hand-off, or offer.dir self-exec)
 *   -> sf_exec_park_back: RESTORE back to the node, then park there.
 *
 * Three axes, and this file only owns the third:
 *   who asks   — the host, by name and on the spot (the dump detour's other driver
 *                is the tag, which fires wherever a node happens to carry it);
 *   where the data goes — unchanged, the existing OFFER sinks (sf/offer.h);
 *   how it closes — restore back + PARK (unlike the dump detour's restore + resume,
 *                   and unlike a plain OFFER's park-without-restore).
 * Splitting the third axis out of the dump-window is the whole point: the window
 * there doubles as the sink router, so it cannot express "another sink, same close".
 * Hence the in-flight flag here carries the close axis ONLY, and is deliberately
 * not called a window.
 *
 * This detour and the dump-window are mutually exclusive for free: there is ONE
 * control word in the segment, so at most one framework request is ever in flight.
 *
 * Include qemu/osdep.h before this header. Clean-room: no QEMU-Nyx code.
 */
#ifndef SF_EXEC_H
#define SF_EXEC_H

/* Register the exit check (a detour still in flight at exit is a fail-loud).
 * Call once at machine_init_done — sf/checkpoint.c. */
void sf_exec_init(void);

/* Stage the request: control word + in-flight flag; @node_id is where the closing
 * restore goes, so the caller must be AT that node (gate.c's `X` owns that check —
 * only SF_CS_PARKED_SNAPSHOT means "stopped at a node we can restore back to").
 * The COMMAND itself is not passed here: the host writes it straight into the
 * control segment (a fixed-size pipe frame cannot carry it, and the host already
 * has the write path). Fails loud if there is no region, if a request is already in
 * flight, or if the host left cmd_len empty/oversized — a silently dropped command
 * would leave the host waiting for a reply that never comes. */
void sf_exec_request(uint32_t node_id);

/* Is an exec detour in flight? The OFFER path asks this to decide how to CLOSE
 * (not where the data goes — the sink is picked as usual). */
bool sf_exec_in_flight(void);

/* The guest answered and its OFFER has already been handed to a sink: put the guest
 * back by restoring to the node the request started from. Does not return to the
 * guest's offer site — the restore replaces the vcpu state — and unlike the dump
 * detour it does NOT resume: the caller parks at the restored node so the host can
 * issue the next command (several exec calls in a row is the normal case, e.g. a
 * chunked read of a large file).
 *
 * Returns true when the guest is back at the node, and the caller then owes the host
 * that park's boundary frame ('c'): a restore is not a boundary event, so nothing
 * emits one on its own (cold start hand-sends its own for the same reason). False =
 * the restore failed and sf_restore_fail has already spoken for this stop. */
bool sf_exec_park_back(void);

#endif /* SF_EXEC_H */
