"""Unit tests for window-level traffic feature extraction and evaluation."""

import os
import shutil
import tempfile
import unittest

from evaluate_window_ml import map_rule_alerts_to_windows, run_window_evaluation
from window_features import (
    DEFAULT_WINDOW_SIZE,
    align_windows_with_ground_truth,
    derive_window_ground_truth,
    extract_window_features,
    to_window_feature_vector,
)


class TestWindowFeatures(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_win_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_empty_input(self):
        """Empty packet lists must return empty records without raising exceptions."""
        self.assertEqual(extract_window_features([]), [])
        self.assertEqual(derive_window_ground_truth([]), [])
        self.assertEqual(align_windows_with_ground_truth([], []), [])

    def test_invalid_window_size_raises(self):
        """Non-positive window_size must raise ValueError."""
        dummy_pkt = [{"time": 1.0, "src": "10.0.0.1", "dst": "10.0.0.2", "length": 40}]
        with self.assertRaises(ValueError):
            extract_window_features(dummy_pkt, window_size=0.0)
        with self.assertRaises(ValueError):
            extract_window_features(dummy_pkt, window_size=-5.0)
        with self.assertRaises(ValueError):
            derive_window_ground_truth(dummy_pkt, window_size=0.0)

    def test_feature_aggregation_values(self):
        """Verify feature calculation: packet count, bytes, unique ports, syn count, icmp count."""
        packets = [
            # Window 0: [0.0, 10.0s) -> dst 192.168.1.5
            {"time": 1.0, "src": "10.0.0.1", "dst": "192.168.1.5", "proto": "TCP", "dport": 80, "flags": "S", "length": 60},
            {"time": 2.0, "src": "10.0.0.1", "dst": "192.168.1.5", "proto": "TCP", "dport": 443, "flags": "S", "length": 60},
            {"time": 3.0, "src": "10.0.0.2", "dst": "192.168.1.5", "proto": "TCP", "dport": 8080, "flags": "SA", "length": 50},
            {"time": 4.0, "src": "10.0.0.3", "dst": "192.168.1.5", "proto": "ICMP", "dport": None, "flags": "", "length": 84},
            # Window 0: [0.0, 10.0s) -> dst 192.168.1.1 (gateway)
            {"time": 1.5, "src": "10.0.0.1", "dst": "192.168.1.1", "proto": "UDP", "dport": 53, "flags": "", "length": 70},
            # Window 1: [10.0, 20.0s) -> dst 192.168.1.5
            {"time": 12.0, "src": "10.0.0.1", "dst": "192.168.1.5", "proto": "TCP", "dport": 22, "flags": "S", "length": 60},
        ]

        windows = extract_window_features(packets, window_size=10.0, include_metadata=True)
        self.assertEqual(len(windows), 3)

        # 1. Window (0, '192.168.1.1')
        w0_gw = [w for w in windows if w["window_key"] == (0, "192.168.1.1")][0]
        self.assertEqual(w0_gw["packet_count"], 1)
        self.assertEqual(w0_gw["total_bytes"], 70)
        self.assertEqual(w0_gw["unique_src_ips"], 1)
        self.assertEqual(w0_gw["unique_dst_ports"], 1)
        self.assertEqual(w0_gw["tcp_syn_count"], 0)
        self.assertEqual(w0_gw["icmp_count"], 0)

        # 2. Window (0, '192.168.1.5')
        w0_victim = [w for w in windows if w["window_key"] == (0, "192.168.1.5")][0]
        self.assertEqual(w0_victim["packet_count"], 4)
        self.assertEqual(w0_victim["total_bytes"], 60 + 60 + 50 + 84)  # 254
        self.assertEqual(w0_victim["unique_src_ips"], 3)  # 10.0.0.1, 10.0.0.2, 10.0.0.3
        self.assertEqual(w0_victim["unique_dst_ports"], 3)  # 80, 443, 8080
        self.assertEqual(w0_victim["tcp_syn_count"], 3)  # 2 'S' + 1 'SA'
        self.assertEqual(w0_victim["icmp_count"], 1)

        # 3. Window (1, '192.168.1.5')
        w1_victim = [w for w in windows if w["window_key"] == (1, "192.168.1.5")][0]
        self.assertEqual(w1_victim["packet_count"], 1)
        self.assertEqual(w1_victim["total_bytes"], 60)
        self.assertEqual(w1_victim["unique_src_ips"], 1)
        self.assertEqual(w1_victim["unique_dst_ports"], 1)
        self.assertEqual(w1_victim["tcp_syn_count"], 1)
        self.assertEqual(w1_victim["icmp_count"], 0)

    def test_numerical_feature_vector_purity(self):
        """Feature vectors must contain exactly 6 numeric floats and no strings/None."""
        packet = [{"time": 5.0, "src": "10.0.0.1", "dst": "192.168.1.5", "proto": "TCP", "dport": 80, "flags": "S", "length": 60}]
        windows = extract_window_features(packet, window_size=10.0)
        vec = to_window_feature_vector(windows[0])

        self.assertEqual(len(vec), 6)
        self.assertTrue(all(isinstance(x, (int, float)) for x in vec))
        self.assertTrue(all(not isinstance(x, bool) for x in vec))
        self.assertEqual(vec, [1.0, 60.0, 1.0, 1.0, 1.0, 0.0])

    def test_mixed_window_label_derivation(self):
        """Mixed window with both normal and attack packets must be labeled is_anomaly=True."""
        meta = [
            # Benign packets
            {"time": 2.0, "dst": "192.168.1.5", "is_attack": False, "scenario": "normal"},
            {"time": 3.0, "dst": "192.168.1.5", "is_attack": False, "scenario": "normal"},
            # Stealth attack packets (slow port scan)
            {"time": 4.0, "dst": "192.168.1.5", "is_attack": True, "scenario": "slow_port_scan"},
            {"time": 6.0, "dst": "192.168.1.5", "is_attack": True, "scenario": "slow_port_scan"},
            {"time": 8.0, "dst": "192.168.1.5", "is_attack": True, "scenario": "slow_port_scan"},
        ]

        gt_windows = derive_window_ground_truth(meta, window_size=10.0)
        self.assertEqual(len(gt_windows), 1)

        gw = gt_windows[0]
        self.assertEqual(gw["window_key"], (0, "192.168.1.5"))
        self.assertTrue(gw["is_anomaly"])
        self.assertEqual(gw["attack_packet_count"], 3)
        self.assertEqual(gw["normal_packet_count"], 2)
        self.assertEqual(gw["attack_type"], "slow_port_scan")
        self.assertEqual(gw["scenarios_present"], ["normal", "slow_port_scan"])

    def test_all_normal_window_label_derivation(self):
        """Window containing solely normal packets must be labeled is_anomaly=False."""
        meta = [
            {"time": 2.0, "dst": "192.168.1.1", "is_attack": False, "scenario": "normal"},
            {"time": 4.0, "dst": "192.168.1.1", "is_attack": False, "scenario": "normal"},
        ]

        gt_windows = derive_window_ground_truth(meta, window_size=10.0)
        self.assertEqual(len(gt_windows), 1)

        gw = gt_windows[0]
        self.assertFalse(gw["is_anomaly"])
        self.assertEqual(gw["attack_packet_count"], 0)
        self.assertEqual(gw["normal_packet_count"], 2)
        self.assertEqual(gw["attack_type"], "normal")
        self.assertEqual(gw["scenarios_present"], ["normal"])

    def test_window_alignment_and_ordering(self):
        """Alignment must correctly pair extracted windows with ground truth regardless of order."""
        key_1 = (0, "192.168.1.1")
        key_2 = (0, "192.168.1.5")

        extracted = [
            {"window_key": key_2, "window_index": 0, "destination_host": "192.168.1.5", "start_time": 0.0, "end_time": 10.0, "feature_vector": [10, 500, 1, 10, 10, 0]},
            {"window_key": key_1, "window_index": 0, "destination_host": "192.168.1.1", "start_time": 0.0, "end_time": 10.0, "feature_vector": [2, 100, 1, 1, 0, 0]},
        ]

        ground_truth = [
            {"window_key": key_1, "is_anomaly": False, "attack_type": "normal", "attack_packet_count": 0, "normal_packet_count": 2, "scenarios_present": ["normal"]},
            {"window_key": key_2, "is_anomaly": True, "attack_type": "port_scan", "attack_packet_count": 10, "normal_packet_count": 0, "scenarios_present": ["port_scan"]},
        ]

        aligned = align_windows_with_ground_truth(extracted, ground_truth)
        self.assertEqual(len(aligned), 2)

        self.assertEqual(aligned[0]["window_key"], key_2)
        self.assertTrue(aligned[0]["is_anomaly"])
        self.assertEqual(aligned[0]["attack_type"], "port_scan")

        self.assertEqual(aligned[1]["window_key"], key_1)
        self.assertFalse(aligned[1]["is_anomaly"])
        self.assertEqual(aligned[1]["attack_type"], "normal")

    def test_window_alignment_missing_key_raises(self):
        """Alignment must raise KeyError when an extracted window key is not in ground truth."""
        extracted = [{"window_key": (5, "10.0.0.99"), "window_index": 5, "destination_host": "10.0.0.99", "start_time": 50.0, "end_time": 60.0, "feature_vector": [1]*6}]
        ground_truth = [{"window_key": (0, "10.0.0.1"), "is_anomaly": False, "attack_type": "normal", "attack_packet_count": 0, "normal_packet_count": 1, "scenarios_present": ["normal"]}]

        with self.assertRaises(KeyError):
            align_windows_with_ground_truth(extracted, ground_truth)

    def test_rule_alert_window_mapping(self):
        """Rule alerts must accurately map to (window_index, target_host)."""
        windows = [
            {"window_index": 10, "destination_host": "192.168.1.5"},
            {"window_index": 10, "destination_host": "192.168.1.1"},
            {"window_index": 12, "destination_host": "192.168.1.5"},
        ]
        alerts = [
            # Alert at time 105.0 -> window 10, target 192.168.1.5:80
            {"type": "SYN Flood", "time": 105.0, "target": "192.168.1.5:80"},
        ]

        preds = map_rule_alerts_to_windows(windows, alerts, window_size=10.0)
        self.assertEqual(preds, [True, False, False])

    def test_reproducibility_of_window_evaluation(self):
        """Repeated evaluation runs with identical inputs must produce identical metrics."""
        res1 = run_window_evaluation(
            train_seed=42,
            eval_seed=100,
            output_json=None,
        )
        res2 = run_window_evaluation(
            train_seed=42,
            eval_seed=100,
            output_json=None,
        )

        self.assertEqual(res1["train_windows"], res2["train_windows"])
        self.assertEqual(res1["eval_windows"], res2["eval_windows"])
        self.assertEqual(res1["window_ml_metrics"], res2["window_ml_metrics"])
        self.assertEqual(res1["rule_based_metrics"], res2["rule_based_metrics"])


if __name__ == "__main__":
    unittest.main()
