# HeartAI

`classifier.cpp` is a small, deterministic, fixed-point feed-forward inference
prototype. It accepts five caller-normalized features (CPU load, memory
pressure, process load, I/O load, and temperature pressure; each 0..1000) and
returns one advisory label: NORMAL, HIGH_LOAD, MEMORY_PRESSURE, ANOMALY, or
CRITICAL.

The current weights are hand-authored starter weights, not trained or
validated weights. The returned score is a raw model score, not a probability
or calibrated confidence. This library is not linked into the kernel and must
not authorize actions. No live sensor pipeline currently supplies these
features. Model training/export and a user-space service are later steps.

Run `make test-heart-ai` for deterministic host scenarios covering each label
and invalid feature/output inputs.
