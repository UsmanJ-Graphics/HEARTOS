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
protected-state restrictions, and invalid inputs.

This is an early local confirmation gate, not an account or capability system.
Consent is not persisted, the caller has no authenticated user identity, and
the gate does not protect against physical keyboard injection or kernel bugs.
AI recommendations are not connected to privileged actions.
