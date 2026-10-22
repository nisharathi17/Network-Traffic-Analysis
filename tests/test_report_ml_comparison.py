"""Unit tests for ML vs Rule comparison report generation."""

import csv
import json
import os
import shutil
import tempfile
import unittest

from report_ml_comparison import (
    generate_comparison_chart,
    generate_comparison_csv,
    generate_reports,
    load_evaluation_results,
)


class TestReportMLComparison(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_report_ml_")
        self.mock_results = {
            "experiment": "window_level_isolation_forest",
            "window_size_seconds": 10.0,
            "train_windows": 75,
            "eval_windows": 48,
            "actual_normal_windows": 43,
            "actual_anomaly_windows": 5,
            "window_ml_metrics": {
                "total": 48,
                "tp": 4,
                "fp": 0,
                "tn": 43,
                "fn": 1,
                "precision": 1.0,
                "recall": 0.8,
                "f1_score": 0.888888888888889,
                "false_positive_rate": 0.0,
                "accuracy": 0.9791666666666666,
            },
            "rule_based_metrics": {
                "total": 48,
                "tp": 3,
                "fp": 0,
                "tn": 43,
                "fn": 2,
                "precision": 1.0,
                "recall": 0.6,
                "f1_score": 0.75,
                "false_positive_rate": 0.0,
                "accuracy": 0.9583333333333334,
            },
        }
        self.json_path = os.path.join(self.test_dir, "test_eval_results.json")
        with open(self.json_path, "w", encoding="utf-8") as f:
            json.dump(self.mock_results, f)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_load_evaluation_results_existing_file(self):
        """Loading from an existing JSON file should return the parsed dictionary."""
        loaded = load_evaluation_results(self.json_path)
        self.assertEqual(loaded["experiment"], "window_level_isolation_forest")
        self.assertEqual(loaded["window_ml_metrics"]["tp"], 4)
        self.assertEqual(loaded["rule_based_metrics"]["tp"], 3)

    def test_generate_comparison_csv_format_and_values(self):
        """Generated CSV must contain exact headers and populated rows for both models."""
        csv_path = os.path.join(self.test_dir, "comparison.csv")
        generate_comparison_csv(self.mock_results, output_path=csv_path)

        self.assertTrue(os.path.exists(csv_path))
        with open(csv_path, "r", encoding="utf-8") as f:
            reader = list(csv.DictReader(f))

        self.assertEqual(len(reader), 2)

        # Check expected header fields
        expected_fields = [
            "model",
            "tp",
            "fp",
            "tn",
            "fn",
            "precision",
            "recall",
            "f1_score",
            "false_positive_rate",
            "accuracy",
        ]
        for field in expected_fields:
            self.assertIn(field, reader[0])
            self.assertIn(field, reader[1])

        # Validate Model 1 (Isolation Forest)
        ml_row = reader[0]
        self.assertEqual(ml_row["model"], "Isolation Forest (Window ML)")
        self.assertEqual(int(ml_row["tp"]), 4)
        self.assertEqual(int(ml_row["fp"]), 0)
        self.assertEqual(int(ml_row["tn"]), 43)
        self.assertEqual(int(ml_row["fn"]), 1)
        self.assertEqual(float(ml_row["precision"]), 1.0)
        self.assertEqual(float(ml_row["recall"]), 0.8)
        self.assertAlmostEqual(float(ml_row["f1_score"]), 0.8889, places=3)
        self.assertEqual(float(ml_row["false_positive_rate"]), 0.0)
        self.assertAlmostEqual(float(ml_row["accuracy"]), 0.9792, places=3)

        # Validate Model 2 (Rule-Based Detector)
        rb_row = reader[1]
        self.assertEqual(rb_row["model"], "Rule-Based Detector")
        self.assertEqual(int(rb_row["tp"]), 3)
        self.assertEqual(int(rb_row["fp"]), 0)
        self.assertEqual(int(rb_row["tn"]), 43)
        self.assertEqual(int(rb_row["fn"]), 2)
        self.assertEqual(float(rb_row["precision"]), 1.0)
        self.assertEqual(float(rb_row["recall"]), 0.6)
        self.assertAlmostEqual(float(rb_row["f1_score"]), 0.7500, places=3)
        self.assertEqual(float(rb_row["false_positive_rate"]), 0.0)
        self.assertAlmostEqual(float(rb_row["accuracy"]), 0.9583, places=3)

    def test_generate_comparison_chart_creates_valid_png(self):
        """Chart generator must produce a non-empty PNG file."""
        png_path = os.path.join(self.test_dir, "comparison.png")
        generate_comparison_chart(self.mock_results, output_path=png_path)

        self.assertTrue(os.path.exists(png_path))
        # Ensure file size is non-trivial (> 5KB for 300 DPI plot)
        self.assertGreater(os.path.getsize(png_path), 5000)

    def test_generate_reports_integration(self):
        """generate_reports must create both CSV and PNG files in a single invocation."""
        csv_path = os.path.join(self.test_dir, "out", "ml_comparison.csv")
        png_path = os.path.join(self.test_dir, "out", "ml_comparison.png")

        res = generate_reports(
            results_path=self.json_path,
            csv_path=csv_path,
            png_path=png_path,
        )

        self.assertEqual(res["csv"], csv_path)
        self.assertEqual(res["chart"], png_path)
        self.assertTrue(os.path.exists(csv_path))
        self.assertTrue(os.path.exists(png_path))


if __name__ == "__main__":
    unittest.main()
