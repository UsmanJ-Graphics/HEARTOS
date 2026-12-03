# HeartTelemetry

HeartTelemetry v4 exposes one read-only, versioned snapshot to ring 3 through
syscall `GET_TELEMETRY` (23). The snapshot contains PIT ticks, an uptime
estimate based on the configured 100 Hz timer, idle/kernel/process-attributed
PIT tick counts, the requesting process's own accumulated scheduler ticks,
free physical pages below 4 GiB (4 KiB per page), the number of live
process-table entries, and the current Heart state (`NORMAL`, `ALERT`,
`PROTECT`, or `RECOVERY`).

The HeartOS shell's `status` command displays these values. This is an initial
telemetry interface, not a complete monitoring service. Tick counts are coarse
100 Hz scheduler-context samples, not precise CPU utilization. `process` means
a live process was current when the tick arrived; it includes kernel syscall
handling for that process. The per-process counter belongs to the requesting
process only and includes its syscall handling; other processes' counters are
not exposed yet. Per-process memory usage, device/storage health, and tracing
are not available yet. The Heart state machine keeps a separate 32-entry volatile
signal history that ring 3 can inspect through the read-only
`GET_HEART_RECORDS` syscall. The state machine starts in `NORMAL` and is
connected to ValveManager. Runtime trusted observations include repeated
unsupported syscall probes, critically low free physical memory, and run-queue
pressure. Device-health sensors are not wired yet.
