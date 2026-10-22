"""Unit tests for synthetic traffic generator and evaluation dataset design."""

import json
import os
import shutil
import tempfile
import unittest

from flow_features import extract_feature_vectors, extract_flow_features
from generate_traffic import (
    generate_evaluation_dataset,
    generate_sample_pcap,
    generate_training_dataset,
    map_packet_labels_to_flows,
)
from packet_parser import parse_pcap


class TestTrafficGenerator(unittest.TestCase):

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="test_traffic_")

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_sample_pcap_backward_compatibility(self):
        """Standard sample generation should maintain the 720-packet total and composition."""
        pcap_path = os.path.join(self.test_dir, "sample.pcap")
        packets = generate_sample_pcap(output_path=pcap_path, seed=1, start_time=100.0)

        self.assertEqual(len(packets), 720)
        self.assertTrue(os.path.exists(pcap_path))

    def test_normal_training_data_has_no_attacks(self):
        """Normal training dataset must be 100% benign with zero attack packets or flows."""
        train_pcap = os.path.join(self.test_dir, "train_normal.pcap")
        packets, metadata = generate_training_dataset(
            output_pcap=train_pcap,
            count=250,
            seed=42,
            start_time=0.0,
        )

        self.assertEqual(len(packets), 250)
        self.assertEqual(len(metadata), 250)

        # Verify all packet metadata is labeled normal
        self.assertTrue(all(m["scenario"] == "normal" for m in metadata))
        self.assertTrue(all(not m["is_attack"] for m in metadata))

        # Attacker IPs must never appear in normal training data
        sources = {m["src"] for m in metadata}
        self.assertNotIn("10.0.0.66", sources)
        self.assertNotIn("10.0.0.77", sources)
        self.assertTrue(all(not ip.startswith("203.0.113.") for ip in sources))

        # Check flow labels derived from records
        packet_records = [(pkt, meta) for pkt, meta in zip(packets, metadata)]
        flow_labels = map_packet_labels_to_flows(packet_records)
        self.assertTrue(all(not f["is_anomaly"] for f in flow_labels))
        self.assertTrue(all(f["attack_type"] == "normal" for f in flow_labels))

    def test_evaluation_data_contains_expected_scenarios(self):
        """Held-out evaluation dataset must contain normal traffic and all 3 attack types."""
        eval_pcap = os.path.join(self.test_dir, "eval_mixed.pcap")
        labels_json = os.path.join(self.test_dir, "eval_labels.json")

        packets, metadata, flow_labels = generate_evaluation_dataset(
            output_pcap=eval_pcap,
            labels_path=labels_json,
            seed=100,
            start_time=1000.0,
            normal_count=100,
            port_scan_count=50,
            syn_flood_count=150,
            icmp_flood_count=60,
        )

        expected_total = 100 + 50 + 150 + 60
        self.assertEqual(len(packets), expected_total)
        self.assertEqual(len(metadata), expected_total)

        # Verify all 4 scenarios are present in metadata
        scenarios = {m["scenario"] for m in metadata}
        self.assertEqual(scenarios, {"normal", "port_scan", "syn_flood", "icmp_flood"})

        # Verify flow-level labels contain normal and attack flows
        attack_types_in_flows = {f["attack_type"] for f in flow_labels}
        self.assertIn("normal", attack_types_in_flows)
        self.assertIn("port_scan", attack_types_in_flows)
        self.assertIn("syn_flood", attack_types_in_flows)
        self.assertIn("icmp_flood", attack_types_in_flows)

        # Check JSON export
        self.assertTrue(os.path.exists(labels_json))
        with open(labels_json, "r", encoding="utf-8") as f:
            data = json.load(f)
            self.assertEqual(data["total_packets"], expected_total)
            self.assertEqual(data["total_flows"], len(flow_labels))
            self.assertGreater(data["attack_flows"], 0)
            self.assertGreater(data["normal_flows"], 0)

    def test_reproducibility_with_seed(self):
        """Repeated generation runs with identical seeds must produce identical traffic."""
        pcap_1 = os.path.join(self.test_dir, "run1.pcap")
        pcap_2 = os.path.join(self.test_dir, "run2.pcap")

        pkts_1, meta_1 = generate_training_dataset(pcap_1, count=100, seed=77, start_time=10.0)
        pkts_2, meta_2 = generate_training_dataset(pcap_2, count=100, seed=77, start_time=10.0)

        self.assertEqual(len(pkts_1), len(pkts_2))
        for m1, m2 in zip(meta_1, meta_2):
            self.assertEqual(m1["time"], m2["time"])
            self.assertEqual(m1["src"], m2["src"])
            self.assertEqual(m1["dst"], m2["dst"])
            self.assertEqual(m1["proto"], m2["proto"])
            self.assertEqual(m1["sport"], m2["sport"])
            self.assertEqual(m1["dport"], m2["dport"])

        # Different seed should produce different traffic
        pcap_3 = os.path.join(self.test_dir, "run3.pcap")
        _, meta_3 = generate_training_dataset(pcap_3, count=100, seed=88, start_time=10.0)
        timestamps_1 = [m["time"] for m in meta_1]
        timestamps_3 = [m["time"] for m in meta_3]
        self.assertNotEqual(timestamps_1, timestamps_3)

    def test_train_and_eval_are_disjoint(self):
        """Training and evaluation datasets must not overlap in time or share identical flows."""
        train_pcap = os.path.join(self.test_dir, "train.pcap")
        eval_pcap = os.path.join(self.test_dir, "eval.pcap")

        _, train_meta = generate_training_dataset(
            train_pcap,
            count=150,
            seed=42,
            start_time=0.0,
            duration=60.0,
        )
        _, eval_meta, _ = generate_evaluation_dataset(
            eval_pcap,
            labels_path=None,
            seed=100,
            start_time=1000.0,
        )

        train_times = [m["time"] for m in train_meta]
        eval_times = [m["time"] for m in eval_meta]

        # Time ranges must be strictly separated
        self.assertLess(max(train_times), min(eval_times))

    def test_parser_and_feature_extractor_integration(self):
        """Generated PCAP files must be cleanly parsed by packet_parser and flow_features."""
        eval_pcap = os.path.join(self.test_dir, "eval_integration.pcap")
        generate_evaluation_dataset(
            output_pcap=eval_pcap,
            labels_path=None,
            seed=200,
            start_time=500.0,
            normal_count=50,
            port_scan_count=20,
            syn_flood_count=30,
            icmp_flood_count=10,
        )

        # Parse with project's existing packet_parser
        parsed_packets = parse_pcap(eval_pcap)
        self.assertEqual(len(parsed_packets), 110)

        # Extract features
        features = extract_flow_features(parsed_packets)
        self.assertGreater(len(features), 0)

        # Extract numerical feature vectors
        vectors = extract_feature_vectors(parsed_packets)
        self.assertEqual(len(vectors), len(features))
        for vec in vectors:
            self.assertEqual(len(vec), 6)
            self.assertTrue(all(isinstance(x, (int, float)) for x in vec))

    def test_generate_bidirectional_tcp_session(self):
        """Bidirectional TCP sessions should group into a single multi-packet flow with duration > 0."""
        from generate_traffic import generate_bidirectional_tcp_session
        from flow_features import compute_flow_features, group_flows

        records = generate_bidirectional_tcp_session(
            client_ip="192.168.1.15",
            server_ip="192.168.1.1",
            client_port=52345,
            server_port=80,
            start_time=10.0,
            payload_size=1000,
        )

        self.assertEqual(len(records), 9)

        # Check packet flow grouping
        packet_dicts = [meta for _, meta in records]
        flows = group_flows(packet_dicts)
        self.assertEqual(len(flows), 1)
        self.assertEqual(len(flows[0]), 9)

        # Check extracted features
        feats = compute_flow_features(flows[0])
        self.assertEqual(feats["packet_count"], 9)
        self.assertGreater(feats["total_bytes"], 1000)
        self.assertGreater(feats["flow_duration"], 0.05)
        self.assertGreater(feats["packets_per_second"], 0.0)
        self.assertGreater(feats["bytes_per_second"], 0.0)
        self.assertEqual(feats["tcp_syn_count"], 2)  # Client SYN + Server SYN-ACK

    def test_generate_dns_transaction(self):
        """DNS query and response pair should group into a single bidirectional UDP flow."""
        from generate_traffic import generate_dns_transaction
        from flow_features import group_flows

        records = generate_dns_transaction(
            client_ip="192.168.1.15",
            dns_server_ip="192.168.1.1",
            client_port=53333,
            start_time=5.0,
        )
        self.assertEqual(len(records), 2)

        packet_dicts = [meta for _, meta in records]
        flows = group_flows(packet_dicts)
        self.assertEqual(len(flows), 1)
        self.assertEqual(len(flows[0]), 2)
        self.assertEqual(flows[0][0]["proto"], "UDP")

    def test_generate_rich_normal_traffic_includes_victim_ip_safely(self):
        """Rich normal traffic includes packets to victim IP without being labeled as attacks."""
        from generate_traffic import generate_rich_normal_traffic

        records = generate_rich_normal_traffic(
            target_sessions=20,
            start_time=0.0,
            duration=30.0,
            servers=["192.168.1.5"],  # Direct legitimate traffic only to victim
        )
        self.assertGreater(len(records), 20)

        # All packets must be normal and non-attack, and involve 192.168.1.5
        for _, meta in records:
            self.assertEqual(meta["scenario"], "normal")
            self.assertFalse(meta["is_attack"])
            self.assertTrue(meta["src"] == "192.168.1.5" or meta["dst"] == "192.168.1.5")


    def test_slow_port_scan_stays_below_rule_threshold(self):
        """Slow port scan (1 probe every 1.8s) must not trigger detector.py port scan alert."""
        from detector import detect_port_scan
        from generate_traffic import generate_slow_port_scan_traffic

        records = generate_slow_port_scan_traffic(
            count=30,
            start_time=10.0,
            rate_interval=1.8,
        )
        packet_dicts = [meta for _, meta in records]

        # Rule-based detector checks 10s windows for >= 15 distinct ports
        alerts = detect_port_scan(packet_dicts)
        self.assertEqual(len(alerts), 0)

    def test_low_rate_syn_flood_stays_below_rule_threshold(self):
        """Low-rate SYN flood (1 pkt every 0.35s) must not trigger detector.py SYN flood alert."""
        from detector import detect_syn_flood
        from generate_traffic import generate_low_rate_syn_flood_traffic

        records = generate_low_rate_syn_flood_traffic(
            count=70,
            start_time=10.0,
            rate_interval=0.35,
        )
        packet_dicts = [meta for _, meta in records]

        # Rule-based detector checks 10s windows for >= 100 SYN packets
        alerts = detect_syn_flood(packet_dicts)
        self.assertEqual(len(alerts), 0)

    def test_rich_dataset_generation_and_label_alignment(self):
        """Advanced evaluation dataset with stealth attacks must cleanly generate and align."""
        from generate_traffic import generate_rich_evaluation_dataset, generate_rich_training_dataset
        from evaluate_ml import align_flows_with_ground_truth

        train_pcap = os.path.join(self.test_dir, "train_rich.pcap")
        eval_pcap = os.path.join(self.test_dir, "eval_rich.pcap")
        labels_json = os.path.join(self.test_dir, "eval_rich_labels.json")

        # 1. Training dataset
        pkts_train, meta_train = generate_rich_training_dataset(
            output_pcap=train_pcap,
            target_sessions=20,
            seed=42,
        )
        self.assertGreater(len(pkts_train), 0)
        self.assertTrue(all(m["scenario"] == "normal" for m in meta_train))

        # 2. Evaluation dataset
        pkts_eval, meta_eval, flow_labels = generate_rich_evaluation_dataset(
            output_pcap=eval_pcap,
            labels_path=labels_json,
            seed=100,
            start_time=1000.0,
            normal_sessions=20,
            port_scan_count=30,
            syn_flood_count=80,
            icmp_flood_count=40,
            slow_scan_count=20,
            low_rate_syn_count=30,
        )

        scenarios = {m["scenario"] for m in meta_eval}
        self.assertIn("normal", scenarios)
        self.assertIn("port_scan", scenarios)
        self.assertIn("syn_flood", scenarios)
        self.assertIn("icmp_flood", scenarios)
        self.assertIn("slow_port_scan", scenarios)
        self.assertIn("low_rate_syn_flood", scenarios)

        # Parse written PCAP and verify flow alignment
        parsed_eval = parse_pcap(eval_pcap)
        extracted = extract_flow_features(parsed_eval, include_metadata=True)

        aligned = align_flows_with_ground_truth(extracted, flow_labels)
        self.assertEqual(len(aligned), len(extracted))


if __name__ == "__main__":
    unittest.main()
