import csv
import contextlib
import io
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


if __name__ == "__main__":
    unittest.main()
