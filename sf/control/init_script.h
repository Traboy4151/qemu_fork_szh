/*
 * sf/control/init_script — `init.script`: a batch of monitor command lines run
 * at machine_done, i.e. the last moment before the guest's first instruction.
 *
 * Why it exists (plan 2026-08-24-01 T3): whatever a command can do at run time
 * should not ALSO need a boot-only config key — a key like that is just "do this
 * before the guest starts" spelled a second way, with its own parser, its own
 * precondition checks and its own way of drifting from the command. So the
 * config table keeps the knobs that change the MACHINE (time base, memory
 * layout, tracking mode) and everything else is a line in here.
 *
 * Four properties, all deliberate:
 *   - TIMING. machine_done: devices are built, kvm_state is up, the vCPU fd
 *     exists and has never entered KVM_RUN. Every per-vCPU ioctl whose one
 *     precondition is "no vCPU is running" therefore lands immediately — a
 *     breakpoint trigger registered here arms before the guest's first
 *     instruction rather than waiting for a checkpoint boundary that a
 *     boot-only run never reaches.
 *   - SYNTAX. Monitor command lines, verbatim. One syntax, one parser, one set
 *     of error messages, whether the line is typed by a human at `-monitor` or
 *     read from a file at boot.
 *   - FAIL-STOP. A line that fails ends the process. A setting that did not land
 *     is the failure this whole configuration面 is built to make loud: the run
 *     otherwise goes on looking configured and produces nothing, or worse,
 *     produces plausible numbers measured under settings nobody chose.
 *   - PROVENANCE. Every line is printed with the startup config dump, before it
 *     runs. "What did this run actually set" has to be answerable by grepping
 *     one qemu.err; a setting that reaches the machine without appearing there
 *     is invisible afterwards, which is precisely how keys pushed by a launcher
 *     used to disappear from the record.
 *
 * Include qemu/osdep.h before this header. Clean-room: no QEMU-Nyx code.
 */
#ifndef SF_CONTROL_INIT_SCRIPT_H
#define SF_CONTROL_INIT_SCRIPT_H

/* Run init.script, then push the trigger registry to the hardware (the script's
 * `sf_trig` lines edit the registry; this is the boundary that installs it —
 * see sf_stacks_triggers_apply). No-op when the key is unset. Call at the end of
 * machine_done, once the devices and the control plane are up: the lines address
 * a built machine (upload into KVM, arm a session, register triggers). */
void sf_init_script_run(void);

#endif /* SF_CONTROL_INIT_SCRIPT_H */
