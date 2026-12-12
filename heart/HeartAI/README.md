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

### Inference contract

`HeartAI::classify` returns false and leaves the caller's result untouched when
either pointer is null or any feature exceeds 1000; it never writes a partial
result. Otherwise the arithmetic is integer-only and deterministic. A hidden
activation is `(bias*1000 + sum(feature*weight)) / 1000`, truncated toward zero
and then clamped at 0 (ReLU). Each output term `hidden*weight/1000` is truncated
toward zero on its own and added to the output bias. The highest raw score wins;
a tie goes to the earliest label in the order NORMAL, HIGH_LOAD,
MEMORY_PRESSURE, ANOMALY, CRITICAL. The score is that raw fixed-point value, not a
probability or calibrated confidence.

Supported model envelope: every weight and bias is scaled by 1000 and must be
within +/-8000 (the range `tools/train_heart_ai.py` can export), with exactly 6
inputs, 5 hidden units, and 5 classes. `classifier.cpp` enforces this with
`static_assert`, so a model outside it fails to compile instead of wrapping. In
that envelope hidden activations are at most 56000 and the score stays within
+/-2,248,000 (`HeartAI::SCORE_ABS_BOUND`), well inside `int32_t`.

`make test-heart-ai` checks rejection without partial results, every
all-0/all-1000 feature combination, tie and truncation behavior for the starter
weights, the exact maximum and minimum scores for models at the +/-8000 limit,
truncation toward zero for negative terms, and that a model one unit past the
limit does not compile. These are host tests of the arithmetic only; they do not
validate any model's quality. The classification stays advisory: the shell
reports it unavailable while I/O load and temperature have no live source, and
no model result affects Heart state, ValveManager, or any action.


## Offline training and export

`tools/train_heart_ai.py` uses only Python's standard library. It requires a
labeled CSV with this exact header:

```text
cpu_load,memory_pressure,process_load,io_load,temperature_pressure,security_threat,label
```

Each feature is an integer from 0 to 1000. Labels are `NORMAL`, `HIGH_LOAD`,
`MEMORY_PRESSURE`, `ANOMALY`, and `CRITICAL`; provide at least two rows for
each label so each one appears in the training, validation, and test splits
(at least three per label; fewer is rejected). The tool does not generate or
infer labels. Its deterministic, seeded stratified split reserves 20% for
validation (`--validation-fraction`) and 20% for a held-out test set
(`--test-fraction`); the two fractions must each be in (0, 0.5) and sum to at
most 0.5. The partitions are disjoint and every label appears in each. It trains
the same 6-input/5-hidden/5-class network on the training split, prints
validation and test accuracy with confusion matrices, then quantizes and exports
a C++ header. The test split is reported only: it is evaluated once after
training and never drives export or tuning.

In Ubuntu, train and export with:

```bash
make HEARTAI_DATA=path/to/labeled.csv train-heart-ai
```

The output is `heart/HeartAI/trained_model.hpp`; the C++ classifier uses it
when present, otherwise it falls back to the hand-authored starter weights.
For an explicit validation gate, run the script directly with
`--min-validation-accuracy 0.80`; the gate uses validation accuracy only, not
the test split. Small datasets give very noisy test numbers, and a test result
is evidence about that dataset only, not proof the labels or model are valid for
real systems. Inspect the dataset and validation results
before using or committing generated weights. This model classifies OS health
and security features; it is not a model of human cardiac physiology. Trusted
security-event sources, real hardware signals, suitable labels, and connecting
a user-space service remain future work.

Run `make test-heart-ai` for deterministic host inference scenarios and
`make test-heart-ai-training` for CSV validation, training, validation-split,
and export checks.

### Provenance manifest (Phase 14)

Each successful export also writes a deterministic JSON provenance manifest
next to the model. By default its path is the `--output` path plus
`.manifest.json` (for `make train-heart-ai`:
`heart/HeartAI/trained_model.hpp.manifest.json`); `--manifest PATH` overrides
it, and it must differ from `--output`. It records: the schema version
(`manifest_schema_version`), the SHA-256 and size of the exact CSV bytes that
were parsed, row and per-class counts, the seed, split fractions, per-partition
and per-class counts, epochs and learning rate, the network shape, validation
and test accuracy with confusion matrices, the fixed-point scale (1000) and
weight limit (8.0, quantized 8000), whether `--min-validation-accuracy` was
requested and passed, and the SHA-256 of the exported header. It contains no
paths, timestamps, host details, or sample contents.

Behavior to rely on:

- The model and manifest are written as a unit. Both files are staged first;
  if the manifest cannot be written after the model was replaced, the previous
  model is restored (or removed if there was none) and the tool exits non-zero
  with a message saying so. A staging or write failure reports that nothing was
  exported. If the restore itself fails, the message says the model has no
  matching manifest and must not be used.
- A model rejected by the validation gate writes neither a model nor a
  manifest, and leaves any earlier model and manifest untouched.
- The test split is recorded as `informational_only` with
  `used_for_export_decision: false`; it is evaluated once and cannot affect
  training, the gate, or export.
- The same input bytes and options produce a byte-identical manifest on the same
  Python and platform. Training uses floating-point math, so a different
  platform or Python build could in principle round differently; compare
  `model_header.sha256` to detect that.

The manifest is provenance only. It does not validate labels, dataset quality,
or model fitness, and its metrics are not evidence that a model is accurate or
safe. It is unsigned, so it shows what a run recorded, not that the file was not
edited afterwards. No real, reviewed telemetry dataset is included and none is
implied: a real reviewed dataset and trained-model validation are still
required, and the checked-in starter weights remain hand-authored.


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

Optional, from kernel records only: `security_threat` (see "Security evidence
semantics" below).

Not available, never defaulted or zero-filled: `io_load` and
`temperature_pressure`; the kernel has no sensor for either. The classifier needs
all six, so the bridge reports `classification: unavailable` and names what is
missing, with or without security evidence. Heart state is shown as context only
and is never mapped to `security_threat`, because ALERT/PROTECT can come from
memory or run-queue monitors as well as security events. Any classification the
bridge would emit is labeled raw/uncalibrated and the model is reported as not
validated; the starter weights are hand-authored and no validation record exists
for any model in this tree.

#### Security evidence semantics

`security_threat` has exactly one source: the result of one existing, read-only
`GET_HEART_RECORDS` call (up to 32 kernel-generated `HeartOSHeartRecord`
entries, returned oldest to newest; `RAX` is the number copied, `0` when empty,
or a negative errno-style error). `assess_heart_records` validates the result
and `apply_security_evidence` folds it into the sample. It is never inferred
from the Heart state or from user-provided values, and no syscall was added.

Validation is all-or-nothing over the returned window. Every record needs
version `1`, `size == sizeof(HeartOSHeartRecord)`, previous/next state in
NORMAL..RECOVERY, a known signal, a zero `reserved` field, and a nonzero
`sequence` strictly greater than its predecessor's. The kernel itself never
returns a gap: its window is consecutive, and overwriting only drops the oldest
entries. The bridge still tolerates gaps around a breach record and in a full
(32-record) window. A count above 32, or a positive count with
no buffer, is malformed. One bad record anywhere discards the whole read.

| Records result | `security_threat` | Meaning |
| --- | --- | --- |
| a `SECURITY_BREACH` record in the returned window (full or not) | `1000` | a breach was **recorded** in retained history; not a claim that a threat is active now, and not aged or cleared by later records |
| fewer than 32 records (including 0), none a breach, exactly sequences `1..count` | `0` | the kernel returned the complete since-boot history, because entries are only overwritten after 32 events; "no recorded breach", not proof of safety |
| exactly 32 records, none a breach | unavailable | history is full, so an older breach record may have been overwritten; absence is ambiguous |
| negative result (read failed) | unavailable | nothing was learned |
| malformed or misordered records, a count above 32, or a short breach-free window that is not exactly sequences `1..count` | unavailable | fail closed |
| records not read at all | unavailable | the default for a cleared sample |

The "complete history" rule rests on the documented `GET_HEART_RECORDS`
retention semantics (kernel/syscall/README.md: 32 entries, oldest overwritten
after 32 events, reset at boot); the kernel record-keeping code is not part of
this change and the behaviour has not been checked at runtime (see below). A
record only exists for a signal the kernel accepted, so "no breach record" means
no accepted breach signal, not that no attack occurred. The history is volatile (memory only, reset at
boot); persistence awaits a safe writable storage design.

A failed or malformed record read only makes the security feature unavailable.
Valid CPU, memory, and process values are still reported, and the baseline is
unaffected. An invalid telemetry snapshot still rejects the whole report, and the
records are not read in that case.

Run `make test-heart-ai-bridge` for host tests and
`make heart-ai-bridge-freestanding` for a compile-only check with the kernel's
freestanding flags.

### HeartShell `hai` command

`bridge_shell.h`/`bridge_shell.cpp` expose two C-callable functions:
`heartai_shell_report` (telemetry only; security reported unavailable) and
`heartai_shell_report_with_records`, which also takes the result and buffer of
one `GET_HEART_RECORDS` call. They run the bridge's own `derive_from_telemetry`,
`assess_heart_records`, `advise`, and `render_report` on data the shell already
read. They make no syscalls and have no write path. The shell command
(`user/shell/main.c`) reads one snapshot with the existing `GET_TELEMETRY`
syscall, then one `GET_HEART_RECORDS` read of 32 entries; no syscall was added.
`hai` works in the shell and the desktop Terminal, takes no arguments, and
prints the advisory report: three derived features, `security_threat` when
validated record evidence allows (otherwise unavailable with the reason), two
named-unavailable features (I/O, temperature), `classification: unavailable`,
and a footer stating that no state, capability, launch, file, or ValveManager
action is taken.

Limits to keep in mind:

- `hai` keeps its own CPU baseline, separate from `status`, so neither command
  disturbs the other's sampling. The first `hai` after boot reports
  `cpu_load: unavailable (no baseline ...)`; run it again for a CPU sample. The
  window is the time since the previous `hai`, and the shell's own work counts
  as non-idle, so very short windows are noisy.
- A snapshot that fails validation, or a failed `GET_TELEMETRY` call, prints an
  "unavailable" message and no feature values; a rejected snapshot does not
  replace the baseline.
- No kernel source exists for I/O load or temperature pressure, so `hai` never
  prints a classification even when security evidence is available. If a
  classification path is ever enabled, scores are raw and uncalibrated, not
  probabilities. The model remains unvalidated.
- Heart state is shown as context only and is not an input.
- The record read is advisory evidence only: it writes no record, changes no
  Heart state, authorizes nothing, and touches no capability, launch, or
  ValveManager path.
- The desktop Terminal's output buffer is bounded; the report is about 700 to
  750 bytes (the 1280-byte limit leaves headroom) and is truncated safely if the
  buffer is smaller.

Run `make test-shell-hai` for the shell integration test (host-only telemetry
and record seams, enabled by `HEARTOS_SHELL_HOST_TEST`), and
`make check-shell-hai-production` to confirm the freestanding shell contains no
test seam and the HeartAI user objects need no libc or C++ runtime symbols.

QEMU runtime verification is complete for the ring-3 `hai` path: the user
confirmed an empty-history read reports complete no-breach history, and
`PROBE.ELF` produced a retained `SECURITY_BREACH` record that both `hai` and
`Hrecords` displayed. The PROTECT policy also blocked a later program launch.
Host and boot self-tests cover ring ordering and overwrite behavior; the QEMU
run did not fill the ring to exercise rollover live.

Phase 9 is **not complete**. Remaining: trusted I/O and temperature sensors
(security evidence here is only recorded kernel events); a reviewed labeled
dataset and model validation; any use of classifications beyond this advisory
display; voice integration; BrainAI orchestration.
