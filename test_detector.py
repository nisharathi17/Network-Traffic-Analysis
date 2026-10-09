
"""Tests for the network traffic attack detector."""

import unittest

from detector import (
    detect_port_scan,
    detect_syn_flood,
    detect_icmp_flood,
    detect_all,
)


def make_packet(time, src, dst, proto, dport=None, flags=""):
    """Create a packet dictionary matching the parser's data format."""
    return {
        "time": time,
        "src": src,
        "dst": dst,
        "proto": proto,
        "sport": 40000 if proto == "TCP" else None,
        "dport": dport,
        "flags": flags,
        "length": 60,
    }


class TestDetector(unittest.TestCase):

    def test_port_scan(self):
        """20 distinct ports from one source should trigger an alert."""
        packets = [
            make_packet(
                time=1,
                src="10.0.0.66",
                dst="192.168.1.5",
                proto="TCP",
                dport=port,
                flags="S",
            )
            for port in range(20, 40)
        ]

        alerts = detect_port_scan(packets)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "Port Scan")

    def test_syn_flood(self):
        """150 SYN packets to one target port should trigger an alert."""
        packets = [
            make_packet(
                time=1,
                src=f"10.0.0.{i % 50 + 1}",
                dst="192.168.1.5",
                proto="TCP",
                dport=80,
                flags="S",
            )
            for i in range(150)
        ]

        alerts = detect_syn_flood(packets)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "SYN Flood")

    def test_icmp_flood(self):
        """60 ICMP packets from one source should trigger an alert."""
        packets = [
            make_packet(
                time=1,
                src="10.0.0.77",
                dst="192.168.1.5",
                proto="ICMP",
            )
            for _ in range(60)
        ]

        alerts = detect_icmp_flood(packets)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "ICMP Flood")

    def test_detect_all(self):
        """The combined detector should identify all three attacks."""
        packets = []

        # Simulate a port scan across 20 distinct destination ports.
        packets.extend(
            make_packet(
                time=1,
                src="10.0.0.66",
                dst="192.168.1.5",
                proto="TCP",
                dport=port,
                flags="S",
            )
            for port in range(20, 40)
        )

        # Simulate a SYN flood with 150 packets to port 80.
        packets.extend(
            make_packet(
                time=2,
                src=f"10.0.0.{i % 50 + 1}",
                dst="192.168.1.5",
                proto="TCP",
                dport=80,
                flags="S",
            )
            for i in range(150)
        )

        # Simulate an ICMP flood with 60 packets.
        packets.extend(
            make_packet(
                time=3,
                src="10.0.0.77",
                dst="192.168.1.5",
                proto="ICMP",
            )
            for _ in range(60)
        )

        alerts = detect_all(packets)

        self.assertEqual(len(alerts), 3)
        self.assertEqual(
            {alert["type"] for alert in alerts},
            {"Port Scan", "SYN Flood", "ICMP Flood"},
        )


if __name__ == "__main__":
    unittest.main()
