# HeartTelemetry

HeartTelemetry v5 exposes one read-only, versioned snapshot to ring 3 through
syscall `GET_TELEMETRY` (23). The snapshot contains PIT ticks, an uptime
estimate based on the configured 100 Hz timer, idle/kernel/process-attributed
PIT tick counts, the requesting process's own accumulated scheduler ticks,
free physical pages below 4 GiB (4 KiB per page), the number of live
process-table entries, and the current Heart state (`NORMAL`, `ALERT`,
`PROTECT`, or `RECOVERY`).

The HeartOS shell's `status` command displays these values. This is an initial
telemetry interface, not a complete monitoring service. Tick counts are coarse
100 Hz scheduler-context samples, not precise CPU utilization. The shell's `status`
command validates a snapshot (exact version and size, known Heart state,
`free_pages <= total_pages`, page counts small enough that `pages * 4096` cannot
overflow) before using it; an invalid snapshot is not displayed and does not
replace the previous baseline. It then compares two valid snapshots using exact
64-bit-safe arithmetic (`user/shell/cpu_sample.h`) and prints idle/kernel/process
percentages of the context ticks sampled between them, each rounded down, so
they total 98-100%. It reports "baseline captured", "no new PIT samples" (zero
PIT or zero context delta), or "counters reset" (any counter went backwards;
the new snapshot becomes the baseline) instead of percentages when appropriate.
These are estimates from coarse samples. No relation between the PIT delta and
the context deltas is assumed or enforced. `process` means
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
