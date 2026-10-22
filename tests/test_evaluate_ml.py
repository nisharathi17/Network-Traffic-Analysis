"""Unit tests for ML evaluation metrics, label alignment, and detector comparison."""

import os
import shutil
import tempfile
import unittest

from evaluate_ml import (
    align_flows_with_ground_truth,
    calculate_metrics,
    map_rule_alerts_to_flows,
    run_evaluation,
)


class TestEvaluateML(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_eval_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_metrics_perfect_predictions(self):
        """Perfect predictions should yield 1.0 precision, recall, F1, accuracy, and 0.0 FPR."""
        y_true = [True] * 5 + [False] * 5
        y_pred = [True] * 5 + [False] * 5

        m = calculate_metrics(y_true, y_pred)
        self.assertEqual(m["tp"], 5)
        self.assertEqual(m["tn"], 5)
        self.assertEqual(m["fp"], 0)
        self.assertEqual(m["fn"], 0)
        self.assertEqual(m["precision"], 1.0)
        self.assertEqual(m["recall"], 1.0)
        self.assertEqual(m["f1_score"], 1.0)
        self.assertEqual(m["false_positive_rate"], 0.0)
        self.assertEqual(m["accuracy"], 1.0)

    def test_metrics_all_false_positives(self):
        """All normal flows predicted as anomalies: precision=0.0, recall=0.0, FPR=1.0."""
        y_true = [False] * 10
        y_pred = [True] * 10

        m = calculate_metrics(y_true, y_pred)
        self.assertEqual(m["tp"], 0)
        self.assertEqual(m["fp"], 10)
        self.assertEqual(m["tn"], 0)
        self.assertEqual(m["fn"], 0)
        self.assertEqual(m["precision"], 0.0)
        self.assertEqual(m["recall"], 0.0)
        self.assertEqual(m["f1_score"], 0.0)
        self.assertEqual(m["false_positive_rate"], 1.0)

    def test_metrics_all_false_negatives(self):
        """All anomaly flows predicted as normal: precision=0.0, recall=0.0, FPR=0.0."""
        y_true = [True] * 10
        y_pred = [False] * 10

        m = calculate_metrics(y_true, y_pred)
        self.assertEqual(m["tp"], 0)
        self.assertEqual(m["fp"], 0)
        self.assertEqual(m["tn"], 0)
        self.assertEqual(m["fn"], 10)
        self.assertEqual(m["precision"], 0.0)
        self.assertEqual(m["recall"], 0.0)
        self.assertEqual(m["f1_score"], 0.0)
        self.assertEqual(m["false_positive_rate"], 0.0)

    def test_metrics_zero_denominators_safe(self):
        """Zero denominators must safely return 0.0 without ZeroDivisionError."""
        # Empty input
        m_empty = calculate_metrics([], [])
        self.assertEqual(m_empty["total"], 0)
        self.assertEqual(m_empty["precision"], 0.0)
        self.assertEqual(m_empty["recall"], 0.0)
        self.assertEqual(m_empty["f1_score"], 0.0)
        self.assertEqual(m_empty["false_positive_rate"], 0.0)

        # No positive predictions (TP + FP == 0)
        m_no_pos = calculate_metrics([True, False], [False, False])
        self.assertEqual(m_no_pos["precision"], 0.0)

        # No actual positives (TP + FN == 0)
        m_no_act_pos = calculate_metrics([False, False], [True, False])
        self.assertEqual(m_no_act_pos["recall"], 0.0)

        # No negative actuals (FP + TN == 0)
        m_no_act_neg = calculate_metrics([True, True], [True, False])
        self.assertEqual(m_no_act_neg["false_positive_rate"], 0.0)

    def test_metrics_length_mismatch_raises(self):
        """Mismatched y_true and y_pred lengths should raise ValueError."""
        with self.assertRaises(ValueError):
            calculate_metrics([True, False], [True])

    def test_flow_label_alignment(self):
        """Label alignment must match flows by key and timestamp regardless of list order."""
        key_1 = ("TCP", (("10.0.0.1", 5000), ("192.168.1.1", 80)))
        key_2 = ("TCP", (("10.0.0.2", 6000), ("192.168.1.1", 80)))

        gt_flows = [
            {"flow_key": key_1, "start_time": 10.0, "is_anomaly": False, "attack_type": "normal"},
            {"flow_key": key_2, "start_time": 20.0, "is_anomaly": True, "attack_type": "port_scan"},
        ]

        # Extracted flows provided in reversed order
        extracted_flows = [
            {"flow_key": key_2, "start_time": 20.0, "end_time": 25.0, "feature_vector": [1, 2, 3, 4, 5, 6]},
            {"flow_key": key_1, "start_time": 10.0, "end_time": 15.0, "feature_vector": [7, 8, 9, 10, 11, 12]},
        ]

        aligned = align_flows_with_ground_truth(extracted_flows, gt_flows)
        self.assertEqual(len(aligned), 2)

        # Verify key_2 correctly mapped to anomaly port_scan
        self.assertEqual(aligned[0]["flow_key"], key_2)
        self.assertTrue(aligned[0]["is_anomaly"])
        self.assertEqual(aligned[0]["attack_type"], "port_scan")

        # Verify key_1 correctly mapped to normal
        self.assertEqual(aligned[1]["flow_key"], key_1)
        self.assertFalse(aligned[1]["is_anomaly"])
        self.assertEqual(aligned[1]["attack_type"], "normal")

    def test_flow_label_alignment_missing_key_raises(self):
        """Attempting to align a flow not present in ground truth must raise KeyError."""
        gt_flows = [{"flow_key": ("TCP", (("10.0.0.1", 1), ("10.0.0.2", 2))), "start_time": 1.0, "is_anomaly": False, "attack_type": "normal"}]
        extracted_flows = [{"flow_key": ("UDP", (("1.1.1.1", 53), ("2.2.2.2", 53))), "start_time": 1.0, "end_time": 2.0, "feature_vector": [0]*6}]

        with self.assertRaises(KeyError):
            align_flows_with_ground_truth(extracted_flows, gt_flows)

    def test_flow_label_alignment_stringified_json_keys(self):
        """Alignment should succeed when ground truth has stringified flow_keys from JSON."""
        key = ("TCP", (("10.0.0.1", 5000), ("192.168.1.1", 80)))
        gt_flows = [{"flow_key": str(key), "start_time": 10.0, "is_anomaly": True, "attack_type": "port_scan"}]
        extracted_flows = [{"flow_key": key, "start_time": 10.0, "end_time": 12.0, "feature_vector": [1, 2, 3, 4, 5, 6]}]

        aligned = align_flows_with_ground_truth(extracted_flows, gt_flows)
        self.assertEqual(len(aligned), 1)
        self.assertTrue(aligned[0]["is_anomaly"])
        self.assertEqual(aligned[0]["attack_type"], "port_scan")

    def test_map_rule_alerts_to_flows(self):
        """Rule alert mapping should correctly identify flows overlapping alert windows and matching IPs."""
        key_attack = ("TCP", (("10.0.0.66", 44444), ("192.168.1.5", 80)))
        key_normal = ("TCP", (("192.168.1.10", 50000), ("192.168.1.1", 80)))

        flows = [
            {"flow_key": key_attack, "start_time": 20.0, "end_time": 25.0},
            {"flow_key": key_normal, "start_time": 5.0, "end_time": 10.0},
        ]

        alerts = [{
            "type": "Port Scan",
            "source": "10.0.0.66",
            "target": "192.168.1.5",
            "time": 20.0, # Covers [20.0, 30.0]
        }]

        predictions = map_rule_alerts_to_flows(flows, alerts, window_size=10.0)
        self.assertEqual(predictions, [True, False])

    def test_run_evaluation_pipeline(self):
        """End-to-end evaluation pipeline should run cleanly and produce structured results."""
        results = run_evaluation(
            train_seed=42,
            eval_seed=100,
            contamination=0.05,
            train_count=100,
            normal_eval_count=50,
            port_scan_count=30,
            syn_flood_count=50,
            icmp_flood_count=20,
            output_dir=self.test_dir,
        )

        self.assertIn("isolation_forest_metrics", results)
        self.assertIn("rule_based_metrics", results)
        self.assertIn("scenario_counts", results)
        self.assertGreater(results["eval_flows"], 0)

        ml_m = results["isolation_forest_metrics"]
        self.assertIn("precision", ml_m)
        self.assertIn("recall", ml_m)
        self.assertIn("f1_score", ml_m)
        self.assertIn("false_positive_rate", ml_m)
        self.assertIsInstance(ml_m["f1_score"], float)

    def test_rule_mapping_avoids_false_positives_on_victim_traffic(self):
        """Normal traffic communicating with victim during SYN flood must not be falsely flagged."""
        # Active SYN flood alert on victim port 80
        alerts = [{
            "type": "SYN Flood",
            "source": "Multiple IPs",
            "target": "192.168.1.5:80",
            "time": 30.0,
        }]

        # Flows occurring concurrently during the SYN flood window [30.0, 40.0]
        flow_benign_dns = {
            "flow_key": ("UDP", (("192.168.1.10", 54321), ("192.168.1.5", 53))),
            "start_time": 32.0,
            "end_time": 33.0,
        }
        flow_benign_https = {
            "flow_key": ("TCP", (("192.168.1.10", 54322), ("192.168.1.5", 443))),
            "start_time": 32.0,
            "end_time": 34.0,
        }
        flow_attack_syn = {
            "flow_key": ("TCP", (("203.0.113.5", 12345), ("192.168.1.5", 80))),
            "start_time": 32.0,
            "end_time": 32.0,
            "tcp_syn_count": 1,
        }

        preds = map_rule_alerts_to_flows(
            [flow_benign_dns, flow_benign_https, flow_attack_syn],
            alerts,
            window_size=10.0,
        )
        self.assertEqual(preds, [False, False, True])

    def test_rule_mapping_avoids_false_positives_on_port_scan_victim(self):
        """Normal hosts talking to victim during a port scan must not be flagged as attackers."""
        alerts = [{
            "type": "Port Scan",
            "source": "10.0.0.66",
            "target": "192.168.1.5",
            "time": 20.0,
        }]

        flow_benign = {
            "flow_key": ("TCP", (("192.168.1.20", 50000), ("192.168.1.5", 80))),
            "start_time": 22.0,
            "end_time": 25.0,
        }
        flow_scan_probe = {
            "flow_key": ("TCP", (("10.0.0.66", 44444), ("192.168.1.5", 22))),
            "start_time": 22.0,
            "end_time": 22.0,
            "tcp_syn_count": 1,
        }

        preds = map_rule_alerts_to_flows([flow_benign, flow_scan_probe], alerts, window_size=10.0)
        self.assertEqual(preds, [False, True])

    def test_rule_mapping_cross_protocol_isolation(self):
        """ICMP alerts must not flag TCP traffic between the same hosts."""
        alerts = [{
            "type": "ICMP Flood",
            "source": "10.0.0.77",
            "target": "192.168.1.5",
            "time": 40.0,
        }]

        flow_tcp = {
            "flow_key": ("TCP", (("10.0.0.77", 40000), ("192.168.1.5", 80))),
            "start_time": 42.0,
            "end_time": 45.0,
        }
        flow_icmp = {
            "flow_key": ("ICMP", (("10.0.0.77", None), ("192.168.1.5", None))),
            "start_time": 42.0,
            "end_time": 44.0,
        }

        preds = map_rule_alerts_to_flows([flow_tcp, flow_icmp], alerts, window_size=10.0)
        self.assertEqual(preds, [False, True])


if __name__ == "__main__":
    unittest.main()
