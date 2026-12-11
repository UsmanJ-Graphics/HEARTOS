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

PROTECT is latched. The state machine leaves it only on an explicit
`RecoveryStarted` signal (then `RecoveryComplete` returns to NORMAL), and no
current monitor reports either, so clearing the memory or run-queue condition
does not lift a breach- or memory-driven PROTECT; a reboot does. The run-queue
monitor's ALERT, RECOVERY, NORMAL episode is the only automatic return to
NORMAL. Unsupported syscalls from any ring-3 process, including the shell,
count toward the breach detector; this is a narrow probe heuristic, not general
malware detection. Single-CPU operation and the volatile history are unchanged
limits.

The state machine keeps the most recent 32 accepted signals in a volatile ring
history. Kernel code can read records by sequence number; the read-only ring-3
syscall and `Hrecords` command expose the latest entries in chronological order.
Entries older than the retained window are overwritten, and records reset at
boot rather than being saved across reboot.

`kernel/heart/self_test_history.hpp` holds a kernel-only boot-test helper,
`Heart::ScopedSelfTestHistory`. The ring-3 syscall self-test uses it to make
history nonempty so `GET_HEART_RECORDS` reaches its output-pointer check. From a
clean baseline it adds one `AlertCleared` record (NORMAL stays NORMAL, so Heart
never enters ALERT, PROTECT, or RECOVERY) and afterwards calls `initialize()` to
return to the clean baseline; from a non-clean baseline it changes nothing and
verifies nothing moved. It refuses to erase any record it did not create. It is
for single-threaded early boot only and is not exposed to user mode.
