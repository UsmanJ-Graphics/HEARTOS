# ValveManager policy and confirmation gate

`valve_manager.hpp` defines a small decision API for proposed operating-system
actions. It returns `Safe`, `Confirm`, or `Block` based on the action and the
current state (`Normal`, `Alert`, `Protect`, or `Recovery`) from the Heart
state machine. Read-only
telemetry and file access are allowed. Program launch and test-disk mutation
require explicit confirmation in normal/alert states; protected and recovery
states block those operations. Raw hardware access, kernel modification, and
invalid actions are always blocked.

The syscall layer now asks ValveManager before launching a user program or
performing guarded FAT32 create, overwrite, rename, copy, or delete operations.
The process table assigns capability bits in kernel-owned metadata: the
interactive shell receives launch and test-disk mutation capabilities, while
ELF-launched applications receive neither. ValveManager checks capabilities
before the Heart state and confirmation flow, so keyboard approval cannot grant
a missing capability. Read-only telemetry and file access remain available.
The `GET_CAPABILITIES` syscall exposes only the calling process's bitmask, and
the shell's `Hcaps` command displays it. This reports assigned permissions;
ValveManager can still require confirmation or block an action based on the
current Heart state. `Hconfig user` only changes the displayed session name.
For `Confirm`, the kernel prints the action and reads Y/N directly from the
keyboard queue; approval is for that one action only. `Block` is denied. The
state machine starts in NORMAL and its current state is checked again after a
confirmation prompt. Kernel subsystems can submit high-load,
severe-memory-pressure, security-breach, critical-failure, and recovery signals;
user processes cannot set the state. A narrow trusted monitor in syscall
dispatch treats eight unsupported syscall numbers within one PIT second as a
security probe, records one `SecurityBreach`, and enters PROTECT. The disposable
QEMU disk includes `PROBE.ELF` to exercise that path. This heuristic is limited
to repeated unknown syscall numbers; it is not a general malware detector.

The boot self-test and `make test-valve-manager` cover all three decisions,
protected-state restrictions, missing capabilities even after confirmation,
and invalid inputs. Those test the pure policy function only.

`make test-valve-authorization` additionally calls the actual
`ValveManager::authorize` in `authorization.cpp`, linked with the real
`valve_manager.cpp` and `heart/state_machine.cpp`. The test stubs only the
keyboard, console (VGA/serial), scheduler and process-capability boundaries;
no policy or authorization logic is modelled, and no production test hook was
added. It checks that: a Y authorizes exactly one eligible action in NORMAL or
ALERT; N, lowercase n and Escape cancel; a missing capability, or a PROTECT or
RECOVERY state, denies before any prompt is printed or any key is read (queued
Y keys stay unread); if Heart moves to PROTECT or RECOVERY after the Y has been
read (checked both inside the key read and at the "approved" line, which is
printed after the key is accepted and before the final evaluation), the action
is denied despite the accepted key, and the operator is told (`[VALVE] Approval
withdrawn: Heart state changed while confirmation was pending.`) instead of
seeing a bare "approved", while a change to a still-eligible state (ALERT) does
not deny; keys that were already queued when the prompt appeared (type-ahead)
are discarded after the prompt is printed and never count as the answer; and
approval is not persistent: a second action, a repeat of the same action, or a
request after recovery each needs a fresh Y/N.
The fake keyboard delivers a key synchronously on every read, and the scheduler
stub terminates the process if the blocking path were ever entered, so the
privileged `sti; hlt; cli` in `authorization.cpp` (compiled in, never reached)
does not run on the host.

This is host coverage of the authorization sequence only. It does not exercise
PS/2 hardware or keyboard-queue timing, scheduler blocking and wakeup, console
rendering, or the syscall callers, and it is not evidence about system security
as a whole; only a QEMU boot exercises those. The stale-key discard and the
withdrawal message were added to `authorization.cpp` after the first version of
this test and have host coverage only; they have not yet been observed in QEMU.
Because the queue is cleared once the prompt is on screen, a Y/N sent before the
prompt is visible is dropped and the operator must answer again. Known limit
deliberately not changed: the process capability mask is read once, before the
prompt, and reused for the second evaluation (nothing revokes capabilities
today). Process and shell startup checks verify that the ELF
application profile has no elevated capabilities and the shell has the expected
profile.

This is a limited capability gate, not an authenticated account system. The
current process profile is chosen by the kernel's launch path; there are no
user credentials, capability delegation, persisted consent, or capabilities for
individual files. The gate does not protect against physical keyboard
injection or kernel bugs. The disposable launcher disk includes `CAPTEST.ELF`.
It first calls `GET_CAPABILITIES` (25) and requires the full 64-bit mask to be
zero (otherwise it prints an error and exits with code 2), then attempts guarded
file creation (16) and requires `-EACCES` before any confirmation prompt
(otherwise it exits with code 1). It exits 0 only if both checks hold.
`make test-capability-probe` checks the generated ELF bytes with a small
emulator of only the instructions the generator emits and fake syscall results;
it does not run ring-3 code or the kernel. Booting in QEMU (`hrun CAPTEST.ELF`,
expecting exit code 0 and no mutation prompt) is still required to validate the
real ring-3 path. AI recommendations are not connected to privileged actions.
