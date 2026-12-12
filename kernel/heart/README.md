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

### Unsupported-syscall window semantics

These rules are covered by deterministic host tests in
`tests/heart_instincts_host_test.cpp` (`make test-heart-instincts`). The window
is defined in PIT ticks (`Interrupts::timer_ticks()`), 100 of them, which is one
second only while the PIT runs at 100 Hz.

- A window starts at its first event and covers ticks `[start, start + 99]`. An
  event at `start + 100` or later begins a fresh window at that tick and counts
  from one, so seven old events plus one new event never add up to a breach.
- The eighth event in a window emits exactly one `SecurityBreach` observation.
  Later events in the same window, including any number at the same tick, emit
  nothing and add no record. A fresh window can emit one more.
- Elapsed time uses unsigned subtraction, so a tick counter that wraps past
  `UINT64_MAX` continues the same window across the wrap.
- A counter that moves backward or resets (the PIT counter is reset only when
  the timer is started) looks like a very large elapsed time. It starts a fresh
  window and discards the earlier count, so it cannot complete a window by
  itself; a reset after a breach allows one further breach for eight new events.
- Windows are fixed and anchored at their first event, not sliding. A burst of
  eight that straddles a boundary can be split across two windows and go
  unreported. The tests record this as a known limitation, not a requirement.

This remains a narrow probe heuristic on one signal (rejected syscall numbers,
from any process). It is not general malware detection or whole-system security.

The state machine keeps the most recent 32 accepted signals in a volatile ring
history. Kernel code can read records by sequence number; the read-only ring-3
syscall and `Hrecords` command expose the latest entries in chronological order.
Entries older than the retained window are overwritten, and records reset at
boot rather than being saved across reboot. Sequence numbers start at 1 after
boot, and `record_count()` is the number of signals accepted since boot, not the
number retained. A record is readable only while it is among the newest 32: at
32 events nothing has been overwritten, and at 33 sequence 1 is gone. A read of
an overwritten, not-yet-published, or zero sequence fails and leaves the
caller's record untouched. Host tests (`make test-heart-state-machine`) check
every history length from empty through more than six wraps. The history is
volatile, memory-only, and never written to storage; persistent records await a
safe writable storage design.

`kernel/heart/self_test_history.hpp` holds a kernel-only boot-test helper,
`Heart::ScopedSelfTestHistory`. The ring-3 syscall self-test uses it to make
history nonempty so `GET_HEART_RECORDS` reaches its output-pointer check. From a
clean baseline it adds one `AlertCleared` record (NORMAL stays NORMAL, so Heart
never enters ALERT, PROTECT, or RECOVERY) and afterwards calls `initialize()` to
return to the clean baseline; from a non-clean baseline it changes nothing and
verifies nothing moved. It refuses to erase any record it did not create. It is
for single-threaded early boot only and is not exposed to user mode.
