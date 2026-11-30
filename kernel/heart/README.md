# Heart protection state machine

HeartOS uses the Heart metaphor for a fast sensing and protection layer. A
trusted `SecurityBreach` signal moves NORMAL or ALERT directly to PROTECT; a
critical failure moves any state to RECOVERY. ValveManager consults the live
state and blocks program launches and guarded disk changes while protected.

The intended containment behavior is to stop or isolate nonessential and
untrusted activity while keeping kernel control, trusted input/output,
diagnostics, and recovery available. The current response blocks new user
program launches and guarded disk mutations; it does not suspend or quarantine
already-running processes. A kernel monitor detects repeated unsupported
syscall probes as one limited source of trusted breach signals. HeartAI
recommendations alone must not declare a breach or perform privileged actions.

The state machine keeps the most recent 32 accepted signals in a volatile ring
history. Kernel code can read records by sequence number; the read-only ring-3
syscall and `Hrecords` command expose the latest entries in chronological order.
Entries older than the retained window are overwritten, and records reset at
boot rather than being saved across reboot.
