# HeartAI

`classifier.cpp` is a small, deterministic, fixed-point feed-forward inference
prototype. It accepts six caller-normalized features (CPU load, memory
pressure, process load, I/O load, temperature pressure, and security threat;
each 0..1000) and
returns one advisory label: NORMAL, HIGH_LOAD, MEMORY_PRESSURE, ANOMALY, or
CRITICAL.

The checked-in starter weights are hand-authored, not trained weights. In the
starter model, ANOMALY is driven by the security-threat input. That input must
eventually come from trusted kernel security signals; user-provided or
model-generated values cannot authorize actions. The returned score is a raw
model score, not a probability or calibrated confidence. This library is not
linked into the kernel and must not authorize actions. No live sensor pipeline
currently supplies these features.

## Offline training and export

`tools/train_heart_ai.py` uses only Python's standard library. It requires a
labeled CSV with this exact header:

```text
cpu_load,memory_pressure,process_load,io_load,temperature_pressure,security_threat,label
```

Each feature is an integer from 0 to 1000. Labels are `NORMAL`, `HIGH_LOAD`,
`MEMORY_PRESSURE`, `ANOMALY`, and `CRITICAL`; provide at least two rows for
each label so each one appears in both the training and validation splits. The
tool does not generate or infer labels. Its deterministic stratified split
reserves 20% for validation by default, trains the same 6-input/5-hidden/5-class
network, prints validation accuracy and a confusion matrix, then quantizes and
exports a C++ header.

In Ubuntu, train and export with:

```bash
make HEARTAI_DATA=path/to/labeled.csv train-heart-ai
```

The output is `heart/HeartAI/trained_model.hpp`; the C++ classifier uses it
when present, otherwise it falls back to the hand-authored starter weights.
For an explicit validation gate, run the script directly with
`--min-validation-accuracy 0.80`. Inspect the dataset and validation results
before using or committing generated weights. This model classifies OS health
and security features; it is not a model of human cardiac physiology. Trusted
security-event sources, real hardware signals, suitable labels, and connecting
a user-space service remain future work.

Run `make test-heart-ai` for deterministic host inference scenarios and
`make test-heart-ai-training` for CSV validation, training, validation-split,
and export checks.

## Phase 9 status and the read-only telemetry bridge

`bridge.hpp`/`bridge.cpp` add a pure, allocation-free, syscall-free adapter from
two `GET_TELEMETRY` v5 snapshots to HeartAI features. It is not linked into the
kernel. A user-space caller reads the snapshots and passes them in; the HeartShell
`hai` command (below) is the first such caller. It is advisory only and cannot
change Heart state, capabilities, launches, files, or ValveManager decisions.

Derived from live telemetry (each carries its own validity bit):

| Feature | Source | Notes |
| --- | --- | --- |
| `cpu_load` | non-idle share of scheduler ticks between two snapshots | PIT-sample estimate; unavailable without a baseline, after a counter reset, or with no new samples |
| `memory_pressure` | used share of allocator pages below 4 GiB | not the kernel's 128-page low-memory trigger |
| `process_load` | active process count against a reference of 8 | policy constant, uncalibrated |

Not available, never defaulted or zero-filled: `io_load`, `temperature_pressure`,
`security_threat`. The classifier needs all six, so live telemetry alone reports
`classification: unavailable` and names what is missing. Heart state is shown as
context only and is not mapped to `security_threat`, because ALERT/PROTECT can
come from memory or run-queue monitors as well as security events. Any
classification the bridge would emit is labeled raw/uncalibrated and the model
is reported as not validated; the starter weights are hand-authored and no
validation record exists for any model in this tree.

Run `make test-heart-ai-bridge` for host tests and
`make heart-ai-bridge-freestanding` for a compile-only check with the kernel's
freestanding flags.

### HeartShell `hai` command

`bridge_shell.h`/`bridge_shell.cpp` expose one C-callable function,
`heartai_shell_report`, which runs the bridge's own `derive_from_telemetry`,
`advise`, and `render_report` on snapshots the shell already read. It makes no
syscalls and has no write path. The shell command (`user/shell/main.c`) reads
one snapshot with the existing `GET_TELEMETRY` syscall; no syscall was added.
`hai` works in the shell and the desktop Terminal, takes no arguments, and
prints the advisory report: three derived features, three named-unavailable
features, `classification: unavailable`, and a footer stating that no state,
capability, launch, file, or ValveManager action is taken.

Limits to keep in mind:

- `hai` keeps its own CPU baseline, separate from `status`, so neither command
  disturbs the other's sampling. The first `hai` after boot reports
  `cpu_load: unavailable (no baseline ...)`; run it again for a CPU sample. The
  window is the time since the previous `hai`, and the shell's own work counts
  as non-idle, so very short windows are noisy.
- A snapshot that fails validation, or a failed `GET_TELEMETRY` call, prints an
  "unavailable" message and no feature values; a rejected snapshot does not
  replace the baseline.
- Live telemetry cannot supply I/O load, temperature pressure, or security
  threat, so `hai` never prints a classification. If a classification path is
  ever enabled, scores are raw and uncalibrated, not probabilities.
- Heart state is shown as context only and is not an input.
- The desktop Terminal's output buffer is bounded; the report is about 650 to
  700 bytes and is truncated safely if the buffer is smaller.

Run `make test-shell-hai` for the shell integration test (host-only telemetry
seam, enabled by `HEARTOS_SHELL_HOST_TEST`), and `make check-shell-hai-production`
to confirm the freestanding shell contains no test seam and the HeartAI user
objects need no libc or C++ runtime symbols.

Phase 9 is **not complete**. Remaining: sensors for I/O, temperature, and a
trusted security signal; a labeled dataset and model validation; any use of
classifications beyond this advisory display; voice integration; BrainAI
orchestration.
