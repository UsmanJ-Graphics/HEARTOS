# Heart Instinct Engine

The kernel-only Instinct Engine turns typed observations from trusted kernel
monitors into Heart state transitions. It routes high load to ALERT, severe
memory pressure and security breaches to PROTECT, critical failures to
RECOVERY, and supports explicit alert/recovery transitions.

The first event source counts unsupported user syscall numbers. Eight within
one PIT second produce a security-breach observation and enter PROTECT. The
disposable QEMU disk's `PROBE.ELF` triggers the rule for manual verification.
In PROTECT, ValveManager blocks user-program launches and guarded disk changes
while keeping telemetry and file reads available. HeartAI is not an authority
for these observations or actions.

This is a narrow probe detector, not broad attack detection. HeartOS does not
yet suspend or quarantine already-running processes; that requires
service/process containment controls.
