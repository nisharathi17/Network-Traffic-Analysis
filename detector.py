from collections import defaultdict
from math import floor

WINDOW           = 10
PORT_SCAN_LIMIT  = 15
SYN_FLOOD_LIMIT  = 100
ICMP_FLOOD_LIMIT = 50
UDP_FLOOD_LIMIT  = 100


def get_severity(count, limit):
    """Return LOW / MEDIUM / HIGH based on how far count exceeds limit."""
    ratio = count / limit
    if ratio >= 5:
        return "HIGH"
    elif ratio >= 2:
        return "MEDIUM"
    else:
        return "LOW"


def detect_port_scan(packets):
    port_scans = defaultdict(set)
    for packet in packets:
        if packet["proto"] != "TCP" or packet["flags"] != "S":
            continue
        window = floor(packet["time"] / WINDOW)
        key = (window, packet["src"], packet["dst"])
        port_scans[key].add(packet["dport"])

    alerts = []
    for (window, source, target), ports in port_scans.items():
        if len(ports) >= PORT_SCAN_LIMIT:
            alerts.append({
                "type":     "Port Scan",
                "source":   source,
                "target":   target,
                "time":     window * WINDOW,
                "detail":   f"{len(ports)} different ports probed in {WINDOW}s",
                "severity": get_severity(len(ports), PORT_SCAN_LIMIT),
            })
    return alerts


def detect_syn_flood(packets):
    syn_counts = defaultdict(int)
    sources    = defaultdict(set)
    for packet in packets:
        if packet["proto"] != "TCP" or packet["flags"] != "S":
            continue
        window = floor(packet["time"] / WINDOW)
        key = (window, packet["dst"], packet["dport"])
        syn_counts[key] += 1
        sources[key].add(packet["src"])

    alerts = []
    for (window, target, port), count in syn_counts.items():
        if count >= SYN_FLOOD_LIMIT:
            source_ips     = sources[(window, target, port)]
            source_display = next(iter(source_ips)) if len(source_ips) == 1 else "Multiple IPs"
            alerts.append({
                "type":     "SYN Flood",
                "source":   source_display,
                "target":   f"{target}:{port}",
                "time":     window * WINDOW,
                "detail":   f"{count} SYN packets in {WINDOW}s",
                "severity": get_severity(count, SYN_FLOOD_LIMIT),
            })
    return alerts


def detect_icmp_flood(packets):
    icmp_counts = defaultdict(int)
    for packet in packets:
        if packet["proto"] != "ICMP":
            continue
        window = floor(packet["time"] / WINDOW)
        key = (window, packet["src"], packet["dst"])
        icmp_counts[key] += 1

    alerts = []
    for (window, source, target), count in icmp_counts.items():
        if count >= ICMP_FLOOD_LIMIT:
            alerts.append({
                "type":     "ICMP Flood",
                "source":   source,
                "target":   target,
                "time":     window * WINDOW,
                "detail":   f"{count} ICMP packets in {WINDOW}s",
                "severity": get_severity(count, ICMP_FLOOD_LIMIT),
            })
    return alerts


def detect_udp_flood(packets):
    """Detect UDP-based DDoS / amplification floods."""
    udp_counts = defaultdict(int)
    sources    = defaultdict(set)
    for packet in packets:
        if packet["proto"] != "UDP":
            continue
        window = floor(packet["time"] / WINDOW)
        key = (window, packet["dst"], packet["dport"])
        udp_counts[key] += 1
        sources[key].add(packet["src"])

    alerts = []
    for (window, target, port), count in udp_counts.items():
        if count >= UDP_FLOOD_LIMIT:
            source_ips     = sources[(window, target, port)]
            source_display = next(iter(source_ips)) if len(source_ips) == 1 else "Multiple IPs"
            alerts.append({
                "type":     "UDP Flood",
                "source":   source_display,
                "target":   f"{target}:{port}",
                "time":     window * WINDOW,
                "detail":   f"{count} UDP packets in {WINDOW}s",
                "severity": get_severity(count, UDP_FLOOD_LIMIT),
            })
    return alerts


def detect_all(packets):
    alerts = (
        detect_port_scan(packets)
        + detect_syn_flood(packets)
        + detect_icmp_flood(packets)
        + detect_udp_flood(packets)
    )
    return sorted(alerts, key=lambda a: a["time"])