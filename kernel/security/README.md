# ValveManager policy and confirmation gate

`valve_manager.hpp` defines a small decision API for proposed operating-system
actions. It returns `Safe`, `Confirm`, or `Block` based on the action and the
current system state (`Normal`, `Alert`, `Protect`, or `Recovery`). Read-only
telemetry and file access are allowed. Program launch and test-disk mutation
require explicit confirmation in normal/alert states; protected and recovery
states block those operations. Raw hardware access, kernel modification, and
invalid actions are always blocked.

The syscall layer now asks ValveManager before launching a user program or
performing guarded FAT32 create, overwrite, rename, copy, or delete operations.
For `Confirm`, the kernel prints the action and reads Y/N directly from the
keyboard queue; approval is for that one action only. `Block` is denied. The
current live system state is NORMAL until the telemetry/state-machine work
provides a dynamic state.

The boot self-test and `make test-valve-manager` cover all three decisions,
protected-state restrictions, and invalid inputs.

This is an early local confirmation gate, not an account or capability system.
Consent is not persisted, the caller has no authenticated user identity, and
the gate does not protect against physical keyboard injection or kernel bugs.
AI recommendations are not connected to privileged actions.
