#!/usr/bin/env python3
"""Train and export HeartAI v1 from user-labeled CSV data (stdlib only)."""

import argparse
import csv
import hashlib
import io
import json
import math
import random
import sys
from pathlib import Path


FEATURES = (
    "cpu_load",
    "memory_pressure",
    "process_load",
    "io_load",
    "temperature_pressure",
    "security_threat",
)
LABELS = ("NORMAL", "HIGH_LOAD", "MEMORY_PRESSURE", "ANOMALY", "CRITICAL")
INPUTS = len(FEATURES)
HIDDEN = 5
OUTPUTS = len(LABELS)
WEIGHT_LIMIT = 8.0
FIXED_POINT_SCALE = 1000
FIXED_POINT_LIMIT = int(WEIGHT_LIMIT * FIXED_POINT_SCALE)
MANIFEST_SCHEMA_VERSION = 1
MANIFEST_SUFFIX = ".manifest.json"
MANIFEST_NOTICE = (
    "Provenance only: this manifest records how a model file was produced. "
    "It does not validate labels, dataset quality, or model fitness, and the "
    "metrics are not evidence that the model is safe or accurate."
)


def load_dataset(path):
    return parse_dataset(Path(path).read_bytes())


def parse_dataset(data):
    """Parse CSV bytes. Callers that need provenance hash the same bytes."""
    samples = []
    with io.StringIO(data.decode("utf-8"), newline="") as source:
        reader = csv.DictReader(source)
        expected = list(FEATURES) + ["label"]
        if reader.fieldnames != expected:
            raise ValueError("CSV header must be: " + ",".join(expected))

        for line_number, row in enumerate(reader, start=2):
            values = []
            for feature in FEATURES:
                try:
                    value = int(row[feature])
                except (TypeError, ValueError) as error:
                    raise ValueError(
                        f"line {line_number}: {feature} must be an integer"
                    ) from error
                if not 0 <= value <= 1000:
                    raise ValueError(
                        f"line {line_number}: {feature} must be in 0..1000"
                    )
                values.append(value / 1000.0)

            label = (row["label"] or "").strip().upper()
            if label not in LABELS:
                raise ValueError(
                    f"line {line_number}: unknown label {label!r}; "
                    f"expected one of {', '.join(LABELS)}"
                )
            samples.append((values, LABELS.index(label)))

    if not samples:
        raise ValueError("CSV has no labeled examples")
    return samples


def split_counts(size, validation_fraction, test_fraction):
    """Return (train, validation, test) sizes for one class; each is >= 1."""
    validation = max(1, int(round(size * validation_fraction)))
    test = max(1, int(round(size * test_fraction)))
    while validation + test > size - 1:
        if validation >= test and validation > 1:
            validation -= 1
        elif test > 1:
            test -= 1
        else:
            break
    return size - validation - test, validation, test


def stratified_split(samples, validation_fraction, seed, test_fraction=0.2):
    """Deterministic per-class split into (training, validation, test).

    Every label contributes at least one example to each partition, so a
    label with fewer than three examples is rejected. The three partitions
    are disjoint. The test partition is for final reporting only.
    """
    by_label = [[] for _ in LABELS]
    for sample in samples:
        by_label[sample[1]].append(sample)

    rng = random.Random(seed)
    training = []
    validation = []
    test = []
    for index, group in enumerate(by_label):
        if len(group) < 3:
            raise ValueError(
                f"need at least three examples for {LABELS[index]} "
                f"(found {len(group)}) to create a train/validation/test split"
            )
        rng.shuffle(group)
        _, validation_count, test_count = split_counts(
            len(group), validation_fraction, test_fraction)
        validation.extend(group[:validation_count])
        test.extend(group[validation_count:validation_count + test_count])
        training.extend(group[validation_count + test_count:])

    rng.shuffle(training)
    rng.shuffle(validation)
    rng.shuffle(test)
    return training, validation, test


def softmax(logits):
    peak = max(logits)
    exponents = [math.exp(value - peak) for value in logits]
    total = sum(exponents)
    return [value / total for value in exponents]


def initialize_model(seed):
    rng = random.Random(seed)
    first_scale = math.sqrt(6.0 / (INPUTS + HIDDEN))
    second_scale = math.sqrt(6.0 / (HIDDEN + OUTPUTS))
    return {
        "w1": [[rng.uniform(-first_scale, first_scale)
                for _ in range(INPUTS)] for _ in range(HIDDEN)],
        "b1": [0.0 for _ in range(HIDDEN)],
        "w2": [[rng.uniform(-second_scale, second_scale)
                for _ in range(HIDDEN)] for _ in range(OUTPUTS)],
        "b2": [0.0 for _ in range(OUTPUTS)],
    }


def forward(model, inputs):
    preactivation = [
        model["b1"][h] + sum(model["w1"][h][i] * inputs[i]
                             for i in range(INPUTS))
        for h in range(HIDDEN)
    ]
    hidden = [max(0.0, value) for value in preactivation]
    logits = [
        model["b2"][o] + sum(model["w2"][o][h] * hidden[h]
                             for h in range(HIDDEN))
        for o in range(OUTPUTS)
    ]
    return preactivation, hidden, logits


def train_model(training, epochs, learning_rate, seed):
    model = initialize_model(seed)
    rng = random.Random(seed + 1)

    for _ in range(epochs):
        rng.shuffle(training)
        for inputs, expected in training:
            preactivation, hidden, logits = forward(model, inputs)
            output_delta = softmax(logits)
            output_delta[expected] -= 1.0

            hidden_delta = [
                sum(output_delta[o] * model["w2"][o][h]
                    for o in range(OUTPUTS))
                if preactivation[h] > 0 else 0.0
                for h in range(HIDDEN)
            ]

            for output in range(OUTPUTS):
                for neuron in range(HIDDEN):
                    model["w2"][output][neuron] -= (
                        learning_rate * output_delta[output] * hidden[neuron]
                    )
                model["b2"][output] -= learning_rate * output_delta[output]

            for neuron in range(HIDDEN):
                for feature in range(INPUTS):
                    model["w1"][neuron][feature] -= (
                        learning_rate * hidden_delta[neuron] * inputs[feature]
                    )
                model["b1"][neuron] -= learning_rate * hidden_delta[neuron]

            for matrix in (model["w1"], model["w2"]):
                for row in matrix:
                    for index, value in enumerate(row):
                        row[index] = max(-WEIGHT_LIMIT,
                                         min(WEIGHT_LIMIT, value))
            for vector in (model["b1"], model["b2"]):
                for index, value in enumerate(vector):
                    vector[index] = max(-WEIGHT_LIMIT,
                                        min(WEIGHT_LIMIT, value))

    return model


def evaluate(model, samples):
    correct = 0
    confusion = [[0 for _ in LABELS] for _ in LABELS]
    for inputs, expected in samples:
        _, _, logits = forward(model, inputs)
        predicted = max(range(OUTPUTS), key=lambda index: logits[index])
        confusion[expected][predicted] += 1
        correct += predicted == expected
    return correct / len(samples), confusion


def quantize(value):
    scaled = int(round(value * FIXED_POINT_SCALE))
    if not -FIXED_POINT_LIMIT <= scaled <= FIXED_POINT_LIMIT:
        raise ValueError("trained weight is outside the supported fixed-point range")
    return scaled


def format_vector(values):
    return "{" + ", ".join(str(quantize(value)) for value in values) + "}"


def format_matrix(rows):
    return "{\n" + ",\n".join("        " + format_vector(row)
                               for row in rows) + "\n    }"


def render_model_header(model):
    return """#pragma once

#include <stdint.h>

/* Generated by tools/train_heart_ai.py. Fixed-point scale: 1000. */
namespace HeartAIModel
{
    constexpr int16_t hidden_weights[5][6] = %s;
    constexpr int32_t hidden_bias[5] = %s;
    constexpr int16_t output_weights[5][5] = %s;
    constexpr int32_t output_bias[5] = %s;
}
""" % (
        format_matrix(model["w1"]),
        format_vector(model["b1"]),
        format_matrix(model["w2"]),
        format_vector(model["b2"]),
    )


def export_model(model, path):
    content = render_model_header(model)
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8", newline="\n")
    temporary.replace(destination)


def class_counts(samples):
    counts = [0] * OUTPUTS
    for _, label in samples:
        counts[label] += 1
    return {name: counts[index] for index, name in enumerate(LABELS)}


def metrics_record(samples, accuracy, confusion):
    return {
        "accuracy": round(accuracy, 6),
        "confusion_matrix": confusion,
        "correct": sum(confusion[index][index] for index in range(OUTPUTS)),
        "rows": len(samples),
    }


def build_manifest(dataset_bytes, samples, partitions, options,
                   validation_result, test_result, model_header):
    """Deterministic provenance record for one exported model.

    It holds no paths, timestamps, host details, or sample contents, so the
    same input bytes and options always produce the same manifest bytes. It
    describes how the model was made; it does not validate anything.
    """
    training, validation, test = partitions
    minimum = options["min_validation_accuracy"]
    header_bytes = model_header.encode("utf-8")
    return {
        "manifest_schema_version": MANIFEST_SCHEMA_VERSION,
        "generator": "tools/train_heart_ai.py",
        "notice": MANIFEST_NOTICE,
        "dataset": {
            "sha256": hashlib.sha256(dataset_bytes).hexdigest(),
            "bytes": len(dataset_bytes),
            "rows": len(samples),
            "class_counts": class_counts(samples),
            "features": list(FEATURES),
            "labels": list(LABELS),
        },
        "split": {
            "seed": options["seed"],
            "validation_fraction": options["validation_fraction"],
            "test_fraction": options["test_fraction"],
            "partitions": {
                "train": {"rows": len(training),
                          "class_counts": class_counts(training)},
                "validation": {"rows": len(validation),
                               "class_counts": class_counts(validation)},
                "test": {"rows": len(test),
                         "class_counts": class_counts(test)},
            },
        },
        "training": {
            "seed": options["seed"],
            "epochs": options["epochs"],
            "learning_rate": options["learning_rate"],
            "inputs": INPUTS,
            "hidden": HIDDEN,
            "outputs": OUTPUTS,
        },
        "validation_gate": {
            "requested": minimum is not None,
            "minimum_validation_accuracy": minimum,
            "passed": True if minimum is not None else None,
        },
        "validation": metrics_record(validation, *validation_result),
        "test": dict(
            metrics_record(test, *test_result),
            informational_only=True,
            used_for_export_decision=False,
        ),
        "fixed_point": {
            "scale": FIXED_POINT_SCALE,
            "weight_limit": WEIGHT_LIMIT,
            "quantized_limit": FIXED_POINT_LIMIT,
        },
        "model_header": {
            "sha256": hashlib.sha256(header_bytes).hexdigest(),
            "bytes": len(header_bytes),
        },
    }


def render_manifest(manifest):
    return json.dumps(manifest, indent=2, sort_keys=True,
                      ensure_ascii=True) + "\n"


def default_manifest_path(output):
    return str(output) + MANIFEST_SUFFIX


def _stage(path, data):
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".tmp")
    temporary.write_bytes(data)
    return temporary


def _discard(*paths):
    for path in paths:
        try:
            Path(path).unlink()
        except OSError:
            pass


def write_artifacts(model_path, model_text, manifest_path, manifest_text):
    """Write the model header and its manifest as one unit.

    Both files are staged first, so a staging failure changes nothing. The
    model is then replaced and the manifest replaced; if the second step fails
    the previous model (or its absence) is restored, so a manifest is never
    left describing a model that is not the one on disk. Raises OSError with a
    message saying exactly what state the files are in.
    """
    model = Path(model_path)
    manifest = Path(manifest_path)
    model_tmp = manifest_tmp = None
    try:
        model_tmp = _stage(model, model_text.encode("utf-8"))
        manifest_tmp = _stage(manifest, manifest_text.encode("utf-8"))
    except OSError as error:
        _discard(*[p for p in (model_tmp, manifest_tmp) if p])
        raise OSError(f"{error}; nothing was exported") from error

    try:
        previous = model.read_bytes() if model.is_file() else None
    except OSError as error:
        _discard(model_tmp, manifest_tmp)
        raise OSError(f"{error}; nothing was exported") from error

    try:
        model_tmp.replace(model)
    except OSError as error:
        _discard(model_tmp, manifest_tmp)
        raise OSError(f"{error}; nothing was exported") from error

    try:
        manifest_tmp.replace(manifest)
    except OSError as error:
        _discard(manifest_tmp)
        try:
            if previous is None:
                model.unlink()
            else:
                restore = _stage(model, previous)
                restore.replace(model)
        except OSError as rollback_error:
            raise OSError(
                f"{error}; the manifest was not written and restoring the "
                f"previous model failed ({rollback_error}); the model file "
                "has NO matching manifest and must not be used") from error
        raise OSError(
            f"{error}; the manifest was not written, so the model export was "
            "rolled back") from error


def print_report(name, accuracy, confusion):
    print(f"{name} accuracy: {accuracy:.1%}")
    print(f"{name} confusion matrix (actual rows, predicted columns):")
    print("labels: " + ", ".join(LABELS))
    for label, row in zip(LABELS, confusion):
        print(label + ": " + ", ".join(str(count) for count in row))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", help="labeled CSV; never generated by this tool")
    parser.add_argument("--output", default="heart/HeartAI/trained_model.hpp")
    parser.add_argument(
        "--manifest",
        help="provenance manifest path (default: the --output path plus "
             f"{MANIFEST_SUFFIX}); written only for an exported model")
    parser.add_argument("--epochs", type=int, default=300)
    parser.add_argument("--learning-rate", type=float, default=0.03)
    parser.add_argument("--validation-fraction", type=float, default=0.2)
    parser.add_argument("--test-fraction", type=float, default=0.2)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--min-validation-accuracy", type=float)
    args = parser.parse_args(argv)

    if args.epochs < 1 or not 0.0 < args.learning_rate <= 1.0:
        parser.error("epochs must be positive and learning-rate must be in (0, 1]")
    if not 0.0 < args.validation_fraction < 0.5:
        parser.error("validation-fraction must be greater than 0 and less than 0.5")
    if not 0.0 < args.test_fraction < 0.5:
        parser.error("test-fraction must be greater than 0 and less than 0.5")
    if args.validation_fraction + args.test_fraction > 0.5:
        parser.error("validation-fraction plus test-fraction must not exceed 0.5")
    if args.min_validation_accuracy is not None and not (
            0.0 <= args.min_validation_accuracy <= 1.0):
        parser.error("min-validation-accuracy must be in 0..1")

    manifest_path = args.manifest or default_manifest_path(args.output)
    if Path(manifest_path).absolute() == Path(args.output).absolute():
        parser.error("manifest path must differ from the model output path")

    try:
        dataset_bytes = Path(args.dataset).read_bytes()
        samples = parse_dataset(dataset_bytes)
        training, validation, test = stratified_split(
            samples, args.validation_fraction, args.seed, args.test_fraction)
        model = train_model(training, args.epochs,
                            args.learning_rate, args.seed)
        accuracy, confusion = evaluate(model, validation)
        test_accuracy, test_confusion = evaluate(model, test)
        print(f"samples: {len(samples)} (train {len(training)}, "
              f"validation {len(validation)}, test {len(test)})")
        print_report("validation", accuracy, confusion)
        print_report("test", test_accuracy, test_confusion)
        print("The test split is reported only; it does not affect export.")

        if args.min_validation_accuracy is not None and \
                accuracy < args.min_validation_accuracy:
            print("model not exported: validation accuracy is below the "
                  "requested minimum", file=sys.stderr)
            return 1

        # Reached only after the validation gate (if any) passed. The test
        # result is recorded for review and was not consulted for this decision.
        header = render_model_header(model)
        manifest = build_manifest(
            dataset_bytes, samples, (training, validation, test),
            {"seed": args.seed, "epochs": args.epochs,
             "learning_rate": args.learning_rate,
             "validation_fraction": args.validation_fraction,
             "test_fraction": args.test_fraction,
             "min_validation_accuracy": args.min_validation_accuracy},
            (accuracy, confusion), (test_accuracy, test_confusion), header)
        write_artifacts(args.output, header, manifest_path,
                        render_manifest(manifest))
        print(f"fixed-point weights exported to {args.output}")
        print(f"provenance manifest written to {manifest_path}")
        print("The manifest records provenance only; it does not validate "
              "labels, data quality, or model fitness.")
        print("Review the validation results before using this model.")
        return 0
    except (OSError, ValueError, csv.Error) as error:
        print(f"HeartAI training failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
