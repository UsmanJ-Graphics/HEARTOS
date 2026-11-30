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
