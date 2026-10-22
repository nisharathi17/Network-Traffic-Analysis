"""Unit tests for the flow feature extraction module."""

import unittest
from flow_features import (
    FEATURE_NAMES,
    INACTIVITY_TIMEOUT,
    compute_flow_features,
    extract_feature_vectors,
    extract_flow_features,
    get_flow_key,
    group_flows,
    is_tcp_syn,
    to_feature_vector,
)


def make_packet(
    time=0.0,
    src="10.0.0.1",
    dst="192.168.1.1",
    proto="TCP",
    sport=40000,
    dport=80,
    flags="",
    length=60,
):
    """Helper to create a packet dictionary matching packet_parser output."""
    return {
        "time": float(time),
        "src": src,
        "dst": dst,
        "proto": proto,
        "sport": sport,
        "dport": dport,
        "flags": flags,
        "length": length,
    }


class TestFlowFeatures(unittest.TestCase):

    def test_empty_input(self):
        """Empty input should return empty lists and not raise errors."""
        self.assertEqual(group_flows([]), [])
        self.assertEqual(extract_flow_features([]), [])
        self.assertEqual(extract_feature_vectors([]), [])

        empty_features = compute_flow_features([])
        self.assertEqual(empty_features["packet_count"], 0)
        self.assertEqual(empty_features["total_bytes"], 0)
        self.assertEqual(empty_features["flow_duration"], 0.0)
        self.assertEqual(empty_features["packets_per_second"], 0.0)
        self.assertEqual(empty_features["bytes_per_second"], 0.0)
        self.assertEqual(empty_features["tcp_syn_count"], 0)

    def test_bidirectional_grouping(self):
        """Packets in forward and reverse directions should group into the same flow."""
        pkt_fwd = make_packet(time=1.0, src="10.0.0.1", dst="192.168.1.5", proto="TCP", sport=54321, dport=80)
        pkt_rev = make_packet(time=2.0, src="192.168.1.5", dst="10.0.0.1", proto="TCP", sport=80, dport=54321)

        # Keys should match
        self.assertEqual(get_flow_key(pkt_fwd), get_flow_key(pkt_rev))

        flows = group_flows([pkt_fwd, pkt_rev])
        self.assertEqual(len(flows), 1)
        self.assertEqual(len(flows[0]), 2)

    def test_bidirectional_grouping_missing_ports(self):
        """Packets without ports (e.g. ICMP or OTHER) should group bidirectionally."""
        pkt_icmp_fwd = make_packet(time=1.0, src="10.0.0.1", dst="192.168.1.5", proto="ICMP", sport=None, dport=None)
        pkt_icmp_rev = make_packet(time=1.5, src="192.168.1.5", dst="10.0.0.1", proto="ICMP", sport=None, dport=None)

        self.assertEqual(get_flow_key(pkt_icmp_fwd), get_flow_key(pkt_icmp_rev))

        flows = group_flows([pkt_icmp_fwd, pkt_icmp_rev])
        self.assertEqual(len(flows), 1)
        self.assertEqual(len(flows[0]), 2)

    def test_inactivity_timeout_splitting(self):
        """Flows should split when idle gap exceeds 60 seconds."""
        # Conversation with gap > 60 seconds between packet 2 and packet 3
        packets = [
            make_packet(time=10.0),
            make_packet(time=25.0),   # gap = 15s (<= 60s, same flow)
            make_packet(time=86.0),   # gap = 61s (> 60s, new flow segment)
            make_packet(time=90.0),   # gap = 4s (<= 60s, same segment as pkt 3)
        ]

        flows = group_flows(packets, inactivity_timeout=60.0)
        self.assertEqual(len(flows), 2)
        self.assertEqual(len(flows[0]), 2)
        self.assertEqual(len(flows[1]), 2)
        self.assertEqual(flows[0][0]["time"], 10.0)
        self.assertEqual(flows[1][0]["time"], 86.0)

    def test_inactivity_timeout_boundary(self):
        """Inactivity of exactly 60.0s should not split; >60.0s should split."""
        # Exactly 60.0s gap
        pkts_boundary = [
            make_packet(time=0.0),
            make_packet(time=60.0),
        ]
        flows_boundary = group_flows(pkts_boundary, inactivity_timeout=60.0)
        self.assertEqual(len(flows_boundary), 1)

        # 60.001s gap (> 60.0s)
        pkts_split = [
            make_packet(time=0.0),
            make_packet(time=60.001),
        ]
        flows_split = group_flows(pkts_split, inactivity_timeout=60.0)
        self.assertEqual(len(flows_split), 2)

    def test_feature_calculations(self):
        """Feature calculations should accurately compute volume, rate, and duration."""
        packets = [
            make_packet(time=10.0, length=100, flags="S"),
            make_packet(time=11.0, length=200, flags="SA"),
            make_packet(time=12.0, length=300, flags="A"),
            make_packet(time=14.0, length=400, flags="A"),
        ]

        features = compute_flow_features(packets)

        self.assertEqual(features["packet_count"], 4)
        self.assertEqual(features["total_bytes"], 1000)
        self.assertAlmostEqual(features["flow_duration"], 4.0)
        self.assertAlmostEqual(features["packets_per_second"], 1.0)       # 4 pkts / 4.0s
        self.assertAlmostEqual(features["bytes_per_second"], 250.0)      # 1000 bytes / 4.0s
        self.assertEqual(features["tcp_syn_count"], 2)                   # "S" and "SA"

    def test_tcp_syn_counting(self):
        """Only TCP packets with SYN flag should be counted in tcp_syn_count."""
        packets = [
            make_packet(time=1.0, proto="TCP", flags="S"),
            make_packet(time=2.0, proto="TCP", flags="SA"),
            make_packet(time=3.0, proto="TCP", flags="A"),
            make_packet(time=4.0, proto="TCP", flags="PA"),
            make_packet(time=5.0, proto="TCP", flags="F"),
            make_packet(time=6.0, proto="UDP", flags="S"),      # UDP packet with "S" should not count
            make_packet(time=7.0, proto="ICMP", flags=""),      # ICMP packet should not count
            make_packet(time=8.0, proto="TCP", flags=""),       # TCP with empty flags should not count
        ]

        self.assertTrue(is_tcp_syn(packets[0]))
        self.assertTrue(is_tcp_syn(packets[1]))
        self.assertFalse(is_tcp_syn(packets[2]))
        self.assertFalse(is_tcp_syn(packets[3]))
        self.assertFalse(is_tcp_syn(packets[4]))
        self.assertFalse(is_tcp_syn(packets[5]))
        self.assertFalse(is_tcp_syn(packets[6]))
        self.assertFalse(is_tcp_syn(packets[7]))

        features = compute_flow_features(packets)
        self.assertEqual(features["tcp_syn_count"], 2)

    def test_zero_duration_flows(self):
        """Single-packet flows and flows with equal timestamps should safely have duration 0.0 and rate 0.0."""
        # Single packet
        single_packet = [make_packet(time=5.0, length=120)]
        feat_single = compute_flow_features(single_packet)
        self.assertEqual(feat_single["packet_count"], 1)
        self.assertEqual(feat_single["total_bytes"], 120)
        self.assertEqual(feat_single["flow_duration"], 0.0)
        self.assertEqual(feat_single["packets_per_second"], 0.0)
        self.assertEqual(feat_single["bytes_per_second"], 0.0)

        # Equal timestamps
        same_time_packets = [
            make_packet(time=42.0, length=50),
            make_packet(time=42.0, length=150),
        ]
        feat_same = compute_flow_features(same_time_packets)
        self.assertEqual(feat_same["packet_count"], 2)
        self.assertEqual(feat_same["total_bytes"], 200)
        self.assertEqual(feat_same["flow_duration"], 0.0)
        self.assertEqual(feat_same["packets_per_second"], 0.0)
        self.assertEqual(feat_same["bytes_per_second"], 0.0)

    def test_missing_packet_fields_safe(self):
        """Packets with missing fields should not raise KeyError or TypeError."""
        incomplete_packets = [
            {},
            {"time": "5.5"},
            {"length": "100", "proto": "TCP"},
            {"src": "10.0.0.1", "dst": "10.0.0.2"},
        ]

        # Grouping should work safely
        flows = group_flows(incomplete_packets)
        self.assertIsInstance(flows, list)

        # Feature computation should handle missing values
        features = compute_flow_features(incomplete_packets)
        self.assertEqual(features["packet_count"], 4)
        self.assertEqual(features["total_bytes"], 100)
        self.assertGreaterEqual(features["flow_duration"], 0.0)
        self.assertGreaterEqual(features["packets_per_second"], 0.0)
        self.assertGreaterEqual(features["bytes_per_second"], 0.0)
        self.assertEqual(features["tcp_syn_count"], 0)

    def test_numerical_feature_vector_purity(self):
        """Feature vector for ML must contain only numeric values and no IPs or ports."""
        packets = [
            make_packet(time=1.0, src="10.0.0.99", dst="192.168.1.1", sport=12345, dport=80, length=100, flags="S"),
            make_packet(time=2.0, src="192.168.1.1", dst="10.0.0.99", sport=80, dport=12345, length=200, flags="SA"),
        ]

        vectors = extract_feature_vectors(packets)
        self.assertEqual(len(vectors), 1)

        vec = vectors[0]
        self.assertEqual(len(vec), len(FEATURE_NAMES))
        self.assertEqual(len(vec), 6)

        # Ensure all elements are numeric floats or ints
        for val in vec:
            self.assertIsInstance(val, (int, float))
            # Must not be NaN or Inf
            self.assertFalse(val != val)

        # Verify numerical feature dictionary
        features = extract_flow_features(packets)[0]
        self.assertEqual(set(features.keys()), set(FEATURE_NAMES))
        for key, val in features.items():
            self.assertIsInstance(val, (int, float))

        # Check metadata extraction when explicitly requested
        meta_flows = extract_flow_features(packets, include_metadata=True)
        self.assertIn("flow_key", meta_flows[0])
        self.assertIn("feature_vector", meta_flows[0])
        self.assertEqual(meta_flows[0]["feature_vector"], vec)


if __name__ == "__main__":
    unittest.main()
