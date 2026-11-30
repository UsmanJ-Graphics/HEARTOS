# HeartTelemetry

HeartTelemetry v1 exposes one read-only, versioned snapshot to ring 3 through
syscall `GET_TELEMETRY` (23). The snapshot contains PIT ticks, an uptime
estimate based on the configured 100 Hz timer, free physical pages below 4 GiB
(4 KiB per page), and the number of live process-table entries.

The HeartOS shell's `status` command displays these values. This is an initial
telemetry interface, not a complete monitoring service. CPU utilization,
per-process memory usage, device/storage health, event history, and tracing are
not available yet. The kernel does not account for idle CPU time, so it must
not report a fabricated utilization percentage.
