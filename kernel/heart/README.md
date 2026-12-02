# Heart protection state machine

HeartOS uses the Heart metaphor for a fast sensing and protection layer. A
trusted `SecurityBreach` signal moves NORMAL or ALERT directly to PROTECT; a
critical failure moves any state to RECOVERY. ValveManager consults the live
state and blocks program launches and guarded disk changes while protected.

The intended containment behavior is to stop or isolate nonessential and
untrusted activity while keeping kernel control, trusted input/output,
diagnostics, and recovery available. The current response blocks new user
program launches and guarded disk mutations. ELF applications are marked as
untrusted; while the state is PROTECT or RECOVERY, the PIT interrupt terminates
one when it is scheduled, then the parent reclaims it through the normal wait
path. The interactive shell remains available. Trusted sources include the
runtime syscall-probe detector, a once-per-second low-free-memory monitor
with a 128-page trigger and 256-page hysteresis, and a run-queue pressure
monitor that moves the system to ALERT at eight ready threads. HeartAI
recommendations alone must not declare a breach or perform privileged actions.

The state machine keeps the most recent 32 accepted signals in a volatile ring
history. Kernel code can read records by sequence number; the read-only ring-3
syscall and `Hrecords` command expose the latest entries in chronological order.
Entries older than the retained window are overwritten, and records reset at
boot rather than being saved across reboot.
