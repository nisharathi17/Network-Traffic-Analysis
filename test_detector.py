
"""Tests for the network traffic attack detector."""

import unittest
from detector import (
    detect_port_scan, detect_syn_flood, detect_icmp_flood,
    detect_udp_flood, detect_all,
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

    
    def test_port_scan_below_threshold(self):
        """14 distinct ports should not trigger a port scan alert."""
        packets = [
            make_packet(1, "10.0.0.66", "192.168.1.5", "TCP",
                        dport=port, flags="S")
            for port in range(20, 34)
        ]

        alerts = detect_port_scan(packets)
        self.assertEqual(len(alerts), 0)

    def test_port_scan_at_threshold(self):
        """15 distinct ports should trigger a port scan alert."""
        packets = [
            make_packet(1, "10.0.0.66", "192.168.1.5", "TCP",
                        dport=port, flags="S")
            for port in range(20, 35)
        ]

        alerts = detect_port_scan(packets)
        self.assertEqual(len(alerts), 1)

    def test_syn_ack_is_not_counted(self):
        """SYN-ACK packets should not count as SYN-only packets."""
        packets = [
            make_packet(1, "10.0.0.1", "192.168.1.5", "TCP",
                        dport=80, flags="SA")
            for _ in range(150)
        ]

        alerts = detect_syn_flood(packets)
        self.assertEqual(len(alerts), 0)

    def test_packets_in_separate_windows(self):
        """Packets in different windows should be counted separately."""
        packets = [
            make_packet(9, "10.0.0.1", "192.168.1.5", "TCP",
                        dport=80, flags="S")
            for _ in range(50)
        ]
        packets.extend([
            make_packet(10, "10.0.0.1", "192.168.1.5", "TCP",
                        dport=80, flags="S")
            for _ in range(50)
        ])

        alerts = detect_syn_flood(packets)
        self.assertEqual(len(alerts), 0)

    def test_syn_flood_multiple_sources_displayed_cleanly(self):
        """Multiple source IPs should be summarized as Multiple IPs."""
        packets = [
            make_packet(
                time=i * 0.01,
                src="10.0.0.1" if i % 2 == 0 else "10.0.0.2",
                dst="192.168.1.5",
                proto="TCP",
                dport=80,
                flags="S",
            )
            for i in range(100)
        ]

        alert = detect_syn_flood(packets)[0]

        self.assertEqual(alert["source"], "Multiple IPs")
        self.assertEqual(alert["target"], "192.168.1.5:80")
        self.assertEqual(alert["detail"], "100 SYN packets in 10s")

    def test_syn_flood_single_source_displays_ip(self):
        """A single source IP should be displayed directly."""
        packets = [
            make_packet(
                time=i * 0.01,
                src="10.0.0.1",
                dst="192.168.1.5",
                proto="TCP",
                dport=80,
                flags="S",
            )
            for i in range(100)
        ]

        alert = detect_syn_flood(packets)[0]

        self.assertEqual(alert["source"], "10.0.0.1")

    def test_udp_flood(self):
        packets = [
            make_packet(time=1, src=f"10.0.0.{i % 50 + 1}",
                        dst="192.168.1.5", proto="UDP", dport=53)
            for i in range(150)
        ]
        alerts = detect_udp_flood(packets)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "UDP Flood")

    def test_udp_flood_below_threshold(self):
        packets = [
            make_packet(time=1, src="10.0.0.1", dst="192.168.1.5",
                        proto="UDP", dport=53)
            for _ in range(99)
        ]
        self.assertEqual(len(detect_udp_flood(packets)), 0)

    def test_alert_has_severity(self):
        packets = [
            make_packet(1, "10.0.0.66", "192.168.1.5",
                        "TCP", dport=p, flags="S")
            for p in range(20, 40)
        ]
        alerts = detect_port_scan(packets)
        self.assertIn("severity", alerts[0])
        self.assertIn(alerts[0]["severity"], {"LOW", "MEDIUM", "HIGH"})

    def test_severity_high(self):
        # 100 ports >> 5 × PORT_SCAN_LIMIT(15) → HIGH
        packets = [
            make_packet(1, "10.0.0.66", "192.168.1.5",
                        "TCP", dport=p, flags="S")
            for p in range(0, 100)
        ]
        self.assertEqual(detect_port_scan(packets)[0]["severity"], "HIGH")

    def test_detect_all_includes_udp_flood(self):
        packets = []
        packets += [make_packet(1, "10.0.0.66", "192.168.1.5",
                                "TCP", dport=p, flags="S") for p in range(20)]
        packets += [make_packet(2, f"10.0.0.{i%50+1}", "192.168.1.5",
                                "TCP", dport=80, flags="S") for i in range(150)]
        packets += [make_packet(3, "10.0.0.77", "192.168.1.5",
                                "ICMP") for _ in range(60)]
        packets += [make_packet(4, f"10.0.0.{i%50+1}", "192.168.1.5",
                                "UDP", dport=53) for i in range(150)]
        alerts = detect_all(packets)
        types  = {a["type"] for a in alerts}
        self.assertEqual(types, {"Port Scan", "SYN Flood", "ICMP Flood", "UDP Flood"})



from detector import (
    detect_port_scan, detect_syn_flood, detect_icmp_flood,
    detect_udp_flood, detect_all,
)

# ------------------------------------------------------------------

if __name__ == "__main__":
    unittest.main()
