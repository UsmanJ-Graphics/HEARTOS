# Heart Instinct Engine

The kernel-only Instinct Engine turns typed observations from trusted kernel
monitors into Heart state transitions. It routes high load to ALERT, severe
memory pressure and security breaches to PROTECT, critical failures to
RECOVERY, and supports explicit alert/recovery transitions.

Trusted event sources currently include repeated unsupported syscall probes,
free-memory pressure, and run-queue pressure. Eight unsupported syscall
numbers within one PIT second produce a security-breach observation; a
once-per-second sample of 128 or fewer free physical pages produces a
severe-memory-pressure observation. The memory trigger is latched until free
pages recover to at least 256. Eight or more ready threads enter ALERT; the
signal clears at three or fewer and returns through RECOVERY. This is a
run-queue proxy, not CPU utilization. The disposable QEMU disk's `PROBE.ELF`
exercises the syscall rule. In PROTECT,
ValveManager blocks user-program launches and guarded disk changes while
keeping telemetry and file reads available. A running ELF application is
terminated on its next PIT scheduling tick while in PROTECT or RECOVERY;
`Hrun` reports the protection exit, and the interactive shell remains
available. HeartAI is not an authority for these observations or actions.

These are narrow signals, not broad attack detection. HeartOS terminates
marked ELF applications under PROTECT/RECOVERY but has no general suspension
or service quarantine controls yet.
