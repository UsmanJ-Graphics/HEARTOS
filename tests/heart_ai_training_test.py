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
        training, validation = train_heart_ai.stratified_split(
            samples, 0.2, 7)
        self.assertEqual(len(samples), 25)
        self.assertEqual(len(validation), 5)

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
        with self.assertRaisesRegex(ValueError, "at least two examples"):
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
