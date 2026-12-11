import csv
import contextlib
import hashlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools import train_heart_ai


class HeartAITrainingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.csv_path = self.root / "samples.csv"
        base = {
            "NORMAL": (100, 100, 100, 100, 100, 0),
            "HIGH_LOAD": (950, 100, 850, 850, 100, 0),
            "MEMORY_PRESSURE": (100, 950, 100, 100, 100, 0),
            "ANOMALY": (100, 100, 100, 100, 100, 950),
            "CRITICAL": (100, 950, 100, 100, 950, 0),
        }
        with self.csv_path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(list(train_heart_ai.FEATURES) + ["label"])
            for label, vector in base.items():
                for offset in (0, 1, 2, 3, 4):
                    sample = list(vector)
                    sample[0] = min(1000, sample[0] + offset)
                    writer.writerow(sample + [label])

    def tearDown(self):
        self.temporary.cleanup()

    def test_training_validation_and_weight_export(self):
        samples = train_heart_ai.load_dataset(self.csv_path)
        training, validation, test = train_heart_ai.stratified_split(
            samples, 0.2, 7)
        self.assertEqual(len(samples), 25)
        self.assertEqual(len(validation), 5)
        self.assertEqual(len(test), 5)
        self.assertEqual(len(training), 15)

        model = train_heart_ai.train_model(training, 30, 0.03, 7)
        accuracy, matrix = train_heart_ai.evaluate(model, validation)
        self.assertGreaterEqual(accuracy, 0.0)
        self.assertEqual(sum(map(sum, matrix)), len(validation))

        output = self.root / "trained_model.hpp"
        train_heart_ai.export_model(model, output)
        exported = output.read_text(encoding="utf-8")
        self.assertIn("namespace HeartAIModel", exported)
        self.assertIn("hidden_weights[5][6]", exported)
        self.assertIn("output_weights[5][5]", exported)

    def test_split_is_stratified_disjoint_and_deterministic(self):
        samples = []
        for label in range(len(train_heart_ai.LABELS)):
            for n in range(10):
                samples.append(([n / 1000.0] * 6, label))
        first = train_heart_ai.stratified_split(samples, 0.2, 3, 0.3)
        again = train_heart_ai.stratified_split(samples, 0.2, 3, 0.3)
        other = train_heart_ai.stratified_split(samples, 0.2, 4, 0.3)
        self.assertEqual(first, again)
        self.assertNotEqual(first[2], other[2])
        training, validation, test = first
        self.assertEqual(
            (len(training), len(validation), len(test)), (25, 10, 15))
        keys = [{(tuple(v), l) for v, l in part} for part in first]
        self.assertEqual(sum(len(k) for k in keys), len(samples))
        self.assertFalse(keys[0] & keys[1] or keys[0] & keys[2]
                         or keys[1] & keys[2])
        for part in first:
            self.assertEqual({l for _, l in part},
                             set(range(len(train_heart_ai.LABELS))))

    def test_smallest_class_fills_every_partition(self):
        self.assertEqual(train_heart_ai.split_counts(3, 0.2, 0.2), (1, 1, 1))
        for size in range(3, 40):
            for vf, tf in ((0.2, 0.2), (0.4, 0.1), (0.1, 0.4), (0.25, 0.25)):
                t, v, e = train_heart_ai.split_counts(size, vf, tf)
                self.assertGreaterEqual(min(t, v, e), 1)
                self.assertEqual(t + v + e, size)

    def test_cli_reports_test_split_and_rejects_bad_fractions(self):
        output = self.root / "cli_model2.hpp"
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            result = train_heart_ai.main([
                str(self.csv_path), "--output", str(output), "--epochs", "5"])
        self.assertEqual(result, 0)
        text = buffer.getvalue()
        self.assertIn("train 15, validation 5, test 5", text)
        self.assertIn("validation confusion matrix", text)
        self.assertIn("test confusion matrix", text)
        for bad in (["--test-fraction", "0"], ["--test-fraction", "0.5"],
                    ["--validation-fraction", "0.3", "--test-fraction", "0.3"]):
            with contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                train_heart_ai.main([str(self.csv_path)] + bad)

    def test_gate_uses_validation_not_test_and_blocks_export(self):
        real = train_heart_ai.evaluate
        zero = [[0] * 5 for _ in range(5)]
        calls = []

        def fake(validation_accuracy, test_accuracy):
            def evaluate(model, samples):
                calls.append(len(samples))
                value = validation_accuracy if len(calls) % 2 else test_accuracy
                return value, zero
            return evaluate

        args = lambda out: [str(self.csv_path), "--output", str(out),
                            "--epochs", "1", "--min-validation-accuracy", "0.5"]
        try:
            blocked = self.root / "blocked.hpp"
            train_heart_ai.evaluate = fake(0.0, 1.0)
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(train_heart_ai.main(args(blocked)), 1)
            self.assertFalse(blocked.exists())

            allowed = self.root / "allowed.hpp"
            train_heart_ai.evaluate = fake(1.0, 0.0)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(train_heart_ai.main(args(allowed)), 0)
            self.assertTrue(allowed.is_file())
        finally:
            train_heart_ai.evaluate = real

    def test_cli_exports_only_after_validation(self):
        output = self.root / "cli_model.hpp"
        with contextlib.redirect_stdout(io.StringIO()):
            result = train_heart_ai.main([
                str(self.csv_path), "--output", str(output),
                "--epochs", "30", "--min-validation-accuracy", "0.0"
            ])
        self.assertEqual(result, 0)
        self.assertTrue(output.is_file())

    def test_rejects_missing_class_and_out_of_range_feature(self):
        only_normal = self.root / "one-class.csv"
        with only_normal.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(list(train_heart_ai.FEATURES) + ["label"])
            writer.writerow([100, 100, 100, 100, 100, 0, "NORMAL"])
            writer.writerow([110, 100, 100, 100, 100, 0, "NORMAL"])
        with self.assertRaisesRegex(ValueError, "at least three examples"):
            train_heart_ai.stratified_split(
                train_heart_ai.load_dataset(only_normal), 0.2, 1)

        invalid = self.root / "invalid.csv"
        with invalid.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(list(train_heart_ai.FEATURES) + ["label"])
            writer.writerow([1001, 100, 100, 100, 100, 0, "NORMAL"])
        with self.assertRaisesRegex(ValueError, "0..1000"):
            train_heart_ai.load_dataset(invalid)


class HeartAIManifestTests(unittest.TestCase):
    """Provenance manifest behavior. Uses a tiny fixture generated here; it is
    a test fixture for tooling only, not telemetry and not a product dataset."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        base = {
            "NORMAL": (100, 100, 100, 100, 100, 0),
            "HIGH_LOAD": (950, 100, 850, 850, 100, 0),
            "MEMORY_PRESSURE": (100, 950, 100, 100, 100, 0),
            "ANOMALY": (100, 100, 100, 100, 100, 950),
            "CRITICAL": (100, 950, 100, 100, 950, 0),
        }
        self.csv_path = self.root / "samples.csv"
        with self.csv_path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.writer(stream)
            writer.writerow(list(train_heart_ai.FEATURES) + ["label"])
            for label, vector in base.items():
                for offset in range(5):
                    sample = list(vector)
                    sample[0] = min(1000, sample[0] + offset)
                    writer.writerow(sample + [label])

    def tearDown(self):
        self.temporary.cleanup()

    def run_cli(self, extra, csv_path=None, expect=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = train_heart_ai.main(
                [str(csv_path or self.csv_path), "--epochs", "5"] + extra)
        self.assertEqual(result, expect, err.getvalue())
        return out.getvalue(), err.getvalue()

    def fake_evaluate(self, validation_accuracy, test_accuracy):
        zero = [[0] * 5 for _ in range(5)]
        calls = []

        def evaluate(model, samples):
            calls.append(len(samples))
            return (validation_accuracy if len(calls) % 2 else
                    test_accuracy), zero
        return evaluate

    def leftovers(self):
        return sorted(p.name for p in self.root.rglob("*.tmp"))

    def test_manifest_is_deterministic_and_path_independent(self):
        first_dir = self.root / "first" / "deep"
        second_dir = self.root / "second"
        other_csv = self.root / "renamed-copy.csv"
        other_csv.write_bytes(self.csv_path.read_bytes())
        self.run_cli(["--output", str(first_dir / "model.hpp")])
        self.run_cli(["--output", str(second_dir / "m.hpp")], csv_path=other_csv)
        first = (first_dir / "model.hpp.manifest.json").read_bytes()
        second = (second_dir / "m.hpp.manifest.json").read_bytes()
        self.assertEqual(first, second)
        text = first.decode("utf-8")
        for forbidden in (self.temporary.name, "samples.csv", "renamed-copy",
                          "model.hpp", str(self.root), str(ROOT),
                          str(Path.cwd()), "/tmp", "\\"):
            self.assertNotIn(forbidden, text)
        # No absolute POSIX or Windows-drive path of any kind.
        self.assertIsNone(re.search(r'(?<![\w.])/[\w.-]+/|[A-Za-z]:\\', text))
        self.assertTrue(text.endswith("\n"))
        self.assertNotIn("\r", text)
        self.assertEqual(
            (first_dir / "model.hpp").read_bytes(),
            (second_dir / "m.hpp").read_bytes())

    def test_manifest_records_hash_counts_options_and_metrics(self):
        output = self.root / "model.hpp"
        self.run_cli(["--output", str(output), "--seed", "9",
                      "--learning-rate", "0.05", "--validation-fraction",
                      "0.2", "--test-fraction", "0.2"])
        manifest = json.loads(
            (self.root / "model.hpp.manifest.json").read_text("utf-8"))
        data = self.csv_path.read_bytes()
        labels = list(train_heart_ai.LABELS)

        self.assertEqual(manifest["manifest_schema_version"], 1)
        self.assertIn("does not validate labels", manifest["notice"])
        self.assertEqual(manifest["dataset"]["sha256"],
                         hashlib.sha256(data).hexdigest())
        self.assertEqual(manifest["dataset"]["bytes"], len(data))
        self.assertEqual(manifest["dataset"]["rows"], 25)
        self.assertEqual(manifest["dataset"]["class_counts"],
                         {name: 5 for name in labels})
        self.assertEqual(manifest["dataset"]["labels"], labels)

        split = manifest["split"]
        self.assertEqual((split["seed"], split["validation_fraction"],
                          split["test_fraction"]), (9, 0.2, 0.2))
        parts = split["partitions"]
        self.assertEqual([parts[n]["rows"] for n in ("train", "validation",
                                                     "test")], [15, 5, 5])
        for name in ("train", "validation", "test"):
            self.assertEqual(sum(parts[name]["class_counts"].values()),
                             parts[name]["rows"])
        self.assertEqual(manifest["training"]["epochs"], 5)
        self.assertEqual(manifest["training"]["learning_rate"], 0.05)
        self.assertEqual(manifest["fixed_point"],
                         {"scale": 1000, "weight_limit": 8.0,
                          "quantized_limit": 8000})
        self.assertEqual(manifest["validation_gate"],
                         {"requested": False,
                          "minimum_validation_accuracy": None,
                          "passed": None})

        # Independently reproduce the run and compare metrics exactly.
        samples = train_heart_ai.parse_dataset(data)
        training, validation, test = train_heart_ai.stratified_split(
            samples, 0.2, 9, 0.2)
        model = train_heart_ai.train_model(training, 5, 0.05, 9)
        for key, partition in (("validation", validation), ("test", test)):
            accuracy, confusion = train_heart_ai.evaluate(model, partition)
            record = manifest[key]
            self.assertEqual(record["accuracy"], round(accuracy, 6))
            self.assertEqual(record["confusion_matrix"], confusion)
            self.assertEqual(record["rows"], len(partition))
            self.assertEqual(sum(map(sum, record["confusion_matrix"])),
                             len(partition))
        self.assertTrue(manifest["test"]["informational_only"])
        self.assertFalse(manifest["test"]["used_for_export_decision"])

        header = output.read_bytes()
        self.assertEqual(manifest["model_header"]["sha256"],
                         hashlib.sha256(header).hexdigest())
        self.assertEqual(manifest["model_header"]["bytes"], len(header))

    def test_dataset_hash_changes_with_input_bytes(self):
        hashes = []
        variants = [
            self.csv_path.read_bytes(),
            self.csv_path.read_bytes() + b"\n",      # same rows, new bytes
            self.csv_path.read_bytes().replace(b"101,", b"102,", 1),
        ]
        for index, data in enumerate(variants):
            source = self.root / f"variant{index}.csv"
            source.write_bytes(data)
            output = self.root / f"out{index}.hpp"
            self.run_cli(["--output", str(output)], csv_path=source)
            manifest = json.loads(
                Path(str(output) + ".manifest.json").read_text("utf-8"))
            hashes.append(manifest["dataset"]["sha256"])
            self.assertEqual(manifest["dataset"]["sha256"],
                             hashlib.sha256(data).hexdigest())
        self.assertEqual(len(set(hashes)), 3)

    def test_explicit_and_default_manifest_paths(self):
        default_out = self.root / "a" / "model.hpp"
        self.run_cli(["--output", str(default_out)])
        self.assertTrue(Path(str(default_out) + ".manifest.json").is_file())

        explicit = self.root / "reports" / "run.json"
        out, _ = self.run_cli(["--output", str(self.root / "b.hpp"),
                               "--manifest", str(explicit)])
        self.assertTrue(explicit.is_file())
        self.assertFalse((self.root / "b.hpp.manifest.json").exists())
        self.assertIn("provenance manifest written", out)
        self.assertIn("does not validate", out)

        with contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit):
            train_heart_ai.main([str(self.csv_path), "--output",
                                 str(self.root / "same"), "--manifest",
                                 str(self.root / "same")])

    def test_gate_records_requested_and_passed(self):
        output = self.root / "gated.hpp"
        self.run_cli(["--output", str(output),
                      "--min-validation-accuracy", "0.0"])
        manifest = json.loads(
            Path(str(output) + ".manifest.json").read_text("utf-8"))
        self.assertEqual(manifest["validation_gate"],
                         {"requested": True,
                          "minimum_validation_accuracy": 0.0, "passed": True})

    def test_failed_gate_writes_no_model_and_no_manifest(self):
        real = train_heart_ai.evaluate
        try:
            train_heart_ai.evaluate = self.fake_evaluate(0.0, 1.0)
            fresh = self.root / "fresh.hpp"
            _, err = self.run_cli(["--output", str(fresh),
                                   "--min-validation-accuracy", "0.5"],
                                  expect=1)
            self.assertIn("model not exported", err)
            self.assertFalse(fresh.exists())
            self.assertFalse(Path(str(fresh) + ".manifest.json").exists())

            # Existing artifacts from an earlier successful run are untouched.
            old = self.root / "old.hpp"
            old.write_text("old model", encoding="utf-8")
            old_manifest = Path(str(old) + ".manifest.json")
            old_manifest.write_text("old manifest", encoding="utf-8")
            self.run_cli(["--output", str(old),
                          "--min-validation-accuracy", "0.5"], expect=1)
            self.assertEqual(old.read_text("utf-8"), "old model")
            self.assertEqual(old_manifest.read_text("utf-8"), "old manifest")
            self.assertEqual(self.leftovers(), [])
        finally:
            train_heart_ai.evaluate = real

    def test_test_metrics_never_affect_export_decision_or_artifacts(self):
        real = train_heart_ai.evaluate
        results = {}
        try:
            for name, test_accuracy in (("low", 0.0), ("high", 1.0)):
                train_heart_ai.evaluate = self.fake_evaluate(1.0, test_accuracy)
                output = self.root / f"{name}.hpp"
                self.run_cli(["--output", str(output),
                              "--min-validation-accuracy", "0.9"])
                results[name] = (
                    output.read_bytes(),
                    json.loads(Path(str(output) + ".manifest.json")
                               .read_text("utf-8")))
            # A terrible test score still exports; a perfect one changes only
            # the informational test block, never the model or the gate.
            self.assertEqual(results["low"][0], results["high"][0])
            low, high = results["low"][1], results["high"][1]
            self.assertEqual(low["validation_gate"], high["validation_gate"])
            self.assertEqual(low["validation"], high["validation"])
            self.assertEqual(low["test"]["accuracy"], 0.0)
            self.assertEqual(high["test"]["accuracy"], 1.0)
            low["test"] = high["test"] = None
            self.assertEqual(low, high)
        finally:
            train_heart_ai.evaluate = real

    def test_manifest_write_failure_rolls_back_model_and_reports_failure(self):
        # Manifest path is an existing directory: staging works, replace fails.
        blocked = self.root / "manifest-is-dir"
        blocked.mkdir()
        output = self.root / "model.hpp"
        out, err = self.run_cli(["--output", str(output),
                                 "--manifest", str(blocked)], expect=1)
        self.assertFalse(output.exists())
        self.assertIn("rolled back", err)
        self.assertNotIn("exported to", out)
        self.assertNotIn("manifest written", out)
        self.assertEqual(self.leftovers(), [])

        # A previous model is restored byte-for-byte.
        output.write_bytes(b"previous model\r\n")
        self.run_cli(["--output", str(output), "--manifest", str(blocked)],
                     expect=1)
        self.assertEqual(output.read_bytes(), b"previous model\r\n")
        self.assertEqual(self.leftovers(), [])

    def test_model_write_failure_leaves_no_manifest(self):
        model_dir = self.root / "model-is-dir"
        model_dir.mkdir()
        manifest = self.root / "m.json"
        out, err = self.run_cli(["--output", str(model_dir),
                                 "--manifest", str(manifest)], expect=1)
        self.assertIn("nothing was exported", err)
        self.assertFalse(manifest.exists())
        self.assertNotIn("manifest written", out)
        self.assertEqual(self.leftovers(), [])

    def test_unwritable_parent_exports_nothing(self):
        blocker = self.root / "blocker"
        blocker.write_text("a file, not a directory", encoding="utf-8")
        output = self.root / "good.hpp"
        out, err = self.run_cli(["--output", str(output), "--manifest",
                                 str(blocker / "run.json")], expect=1)
        self.assertFalse(output.exists())
        self.assertIn("nothing was exported", err)
        self.assertNotIn("exported to", out)
        self.assertEqual(self.leftovers(), [])

    def test_parse_dataset_matches_load_dataset(self):
        self.assertEqual(
            train_heart_ai.load_dataset(self.csv_path),
            train_heart_ai.parse_dataset(self.csv_path.read_bytes()))
        with self.assertRaises(ValueError):
            train_heart_ai.parse_dataset(b"\xff\xfe not utf-8 \x80")


if __name__ == "__main__":
    unittest.main()
