"""Window-level traffic feature extraction and label derivation module.

Aggregates network packet activity over discrete time windows and host/destination
context (e.g. 10-second intervals per destination host) to capture multi-packet and
multi-flow behavioral patterns (such as port scanning, SYN flooding, and ICMP flooding)
that cannot be detected when evaluating single-packet flows in isolation.

Window Grouping Semantics:
--------------------------
Each window entity is identified by a 2-tuple:
    `window_key = (window_index, destination_host)`
where:
    `window_index = math.floor(packet["time"] / window_size)`
    `destination_host = packet["dst"]`

Numerical Features Extracted (per window entity):
-------------------------------------------------
1. `packet_count` (float): Total packets received by destination in the window.
2. `total_bytes` (float): Total length in bytes across all packets received.
3. `unique_src_ips` (float): Number of distinct source IP addresses contacting destination.
4. `unique_dst_ports` (float): Number of distinct destination ports probed on destination.
5. `tcp_syn_count` (float): Total TCP packets with SYN flag directed to destination.
6. `icmp_count` (float): Total ICMP packets directed to destination.

Ground-Truth Labeling Convention (Mixed Windows):
-------------------------------------------------
A window entity is labeled as anomalous (`is_anomaly = True`) if it contains ANY attack
packet (`attack_packet_count > 0`). If a window contains both benign packets and attack
packets, it is labeled as an active attack window, because malicious traffic was actively
directed at that destination host during that 10-second interval. The primary attack
scenario is assigned to the attack type contributing the largest number of attack packets
in the window, while `scenarios_present` preserves all contributing scenarios.
"""

import math
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Default window duration matching detector.py WINDOW constant
DEFAULT_WINDOW_SIZE = 10.0

EXPECTED_WINDOW_FEATURE_COUNT = 6

WINDOW_FEATURE_NAMES = (
    "packet_count",
    "total_bytes",
    "unique_src_ips",
    "unique_dst_ports",
    "tcp_syn_count",
    "icmp_count",
)


def extract_window_features(
    packets: Sequence[Dict[str, Any]],
    window_size: float = DEFAULT_WINDOW_SIZE,
    include_metadata: bool = True,
) -> List[Dict[str, Any]]:
    """Aggregate packet activity into window-level feature records per destination host.

    Args:
        packets: Sequence of packet dictionaries from `packet_parser.parse_pcap()`.
        window_size: Duration of each aggregation window in seconds (default 10.0s).
        include_metadata: Whether to include metadata (window_index, dst, timestamps).

    Returns:
        List of window feature dictionaries sorted by (window_index, destination_host).
    """
    if not packets:
        return []

    if window_size <= 0.0:
        raise ValueError(f"window_size must be positive, got {window_size}")

    # Group packets by (window_index, destination_host)
    groups: Dict[Tuple[int, str], List[Dict[str, Any]]] = defaultdict(list)
    for pkt in packets:
        t = float(pkt.get("time", 0.0))
        dst = str(pkt.get("dst", ""))
        w_idx = math.floor(t / window_size)
        groups[(w_idx, dst)].append(pkt)

    window_records: List[Dict[str, Any]] = []

    for (w_idx, dst), plist in sorted(groups.items(), key=lambda item: (item[0][0], item[0][1])):
        pkt_count = len(plist)
        total_bytes = sum(int(p.get("length", 0)) for p in plist)

        # Unique source hosts contacting this destination
        unique_src_ips = len(set(p.get("src") for p in plist if p.get("src")))

        # Unique destination ports probed on this destination
        unique_dst_ports = len(set(
            p.get("dport") for p in plist
            if p.get("dport") is not None
        ))

        # TCP SYN packets (probes or flood packets)
        tcp_syn_count = sum(
            1 for p in plist
            if p.get("proto") == "TCP"
            and p.get("flags")
            and "S" in str(p.get("flags", ""))
        )

        # ICMP packets
        icmp_count = sum(
            1 for p in plist
            if p.get("proto") == "ICMP"
        )

        vector = [
            float(pkt_count),
            float(total_bytes),
            float(unique_src_ips),
            float(unique_dst_ports),
            float(tcp_syn_count),
            float(icmp_count),
        ]

        record: Dict[str, Any] = {
            "packet_count": pkt_count,
            "total_bytes": total_bytes,
            "unique_src_ips": unique_src_ips,
            "unique_dst_ports": unique_dst_ports,
            "tcp_syn_count": tcp_syn_count,
            "icmp_count": icmp_count,
            "feature_vector": vector,
        }

        if include_metadata:
            record["window_key"] = (w_idx, dst)
            record["window_index"] = w_idx
            record["destination_host"] = dst
            record["start_time"] = float(w_idx * window_size)
            record["end_time"] = float((w_idx + 1) * window_size)
            record["window_size"] = float(window_size)

        window_records.append(record)

    return window_records


def to_window_feature_vector(feature_dict: Dict[str, Any]) -> List[float]:
    """Extract pure 6-element numeric feature vector from a window dictionary.

    Args:
        feature_dict: Dictionary containing numeric window features.

    Returns:
        List of 6 floats: [packet_count, total_bytes, unique_src_ips,
                           unique_dst_ports, tcp_syn_count, icmp_count]
    """
    if "feature_vector" in feature_dict:
        vec = feature_dict["feature_vector"]
        if len(vec) == EXPECTED_WINDOW_FEATURE_COUNT:
            return [float(x) for x in vec]

    return [
        float(feature_dict.get("packet_count", 0)),
        float(feature_dict.get("total_bytes", 0)),
        float(feature_dict.get("unique_src_ips", 0)),
        float(feature_dict.get("unique_dst_ports", 0)),
        float(feature_dict.get("tcp_syn_count", 0)),
        float(feature_dict.get("icmp_count", 0)),
    ]


def derive_window_ground_truth(
    packet_metadata: Sequence[Dict[str, Any]],
    window_size: float = DEFAULT_WINDOW_SIZE,
) -> List[Dict[str, Any]]:
    """Derive ground-truth window labels from packet synthesis metadata.

    Mixed Window Labeling Policy:
    -----------------------------
    If a window entity contains ANY attack packet (attack_packet_count > 0),
    the window is labeled as an anomaly (`is_anomaly = True`).
    If all packets are benign, the window is labeled normal (`is_anomaly = False`).
    The primary `attack_type` is assigned to the attack scenario contributing the
    most attack packets in the window.

    Args:
        packet_metadata: Sequence of packet metadata dictionaries from generator.
        window_size: Window duration in seconds (default 10.0s).

    Returns:
        List of ground-truth window dictionaries.
    """
    if not packet_metadata:
        return []

    if window_size <= 0.0:
        raise ValueError(f"window_size must be positive, got {window_size}")

    groups: Dict[Tuple[int, str], List[Dict[str, Any]]] = defaultdict(list)
    for m in packet_metadata:
        t = float(m.get("time", 0.0))
        dst = str(m.get("dst", ""))
        w_idx = math.floor(t / window_size)
        groups[(w_idx, dst)].append(m)

    ground_truth_windows: List[Dict[str, Any]] = []

    for (w_idx, dst), plist in sorted(groups.items(), key=lambda item: (item[0][0], item[0][1])):
        attack_packets = [p for p in plist if p.get("is_attack")]
        attack_packet_count = len(attack_packets)
        normal_packet_count = len(plist) - attack_packet_count
        is_anomaly = attack_packet_count > 0

        scenarios_present = sorted(list(set(p.get("scenario", "normal") for p in plist)))

        if is_anomaly:
            # Pick scenario with highest count among attack packets
            atk_counter = Counter(p.get("scenario", "attack") for p in attack_packets)
            primary_attack_type = atk_counter.most_common(1)[0][0]
        else:
            primary_attack_type = "normal"

        ground_truth_windows.append({
            "window_key": (w_idx, dst),
            "window_index": w_idx,
            "destination_host": dst,
            "start_time": float(w_idx * window_size),
            "end_time": float((w_idx + 1) * window_size),
            "window_size": float(window_size),
            "total_packet_count": len(plist),
            "attack_packet_count": attack_packet_count,
            "normal_packet_count": normal_packet_count,
            "is_anomaly": is_anomaly,
            "attack_type": primary_attack_type,
            "scenarios_present": scenarios_present,
        })

    return ground_truth_windows


def align_windows_with_ground_truth(
    extracted_windows: Sequence[Dict[str, Any]],
    ground_truth_windows: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Align extracted window features with ground-truth records by window_key.

    Args:
        extracted_windows: Windows from `extract_window_features(include_metadata=True)`.
        ground_truth_windows: Windows from `derive_window_ground_truth()`.

    Returns:
        List of aligned dictionaries containing features, labels, and metadata.

    Raises:
        KeyError: If an extracted window cannot be matched to ground truth.
    """
    gt_by_key: Dict[Any, Dict[str, Any]] = {}
    for gt in ground_truth_windows:
        key = gt["window_key"]
        gt_by_key[key] = gt
        # Also index by stringified key for JSON deserialization compatibility
        gt_by_key[str(key)] = gt

    aligned: List[Dict[str, Any]] = []

    for w in extracted_windows:
        w_key = w["window_key"]
        gt_match = gt_by_key.get(w_key) or gt_by_key.get(str(w_key))

        if gt_match is None:
            raise KeyError(f"Unable to align window {w_key} with ground truth.")

        aligned.append({
            "window_key": w_key,
            "window_index": w["window_index"],
            "destination_host": w["destination_host"],
            "start_time": w["start_time"],
            "end_time": w["end_time"],
            "feature_vector": w["feature_vector"],
            "features": w,
            "is_anomaly": gt_match["is_anomaly"],
            "attack_type": gt_match["attack_type"],
            "attack_packet_count": gt_match["attack_packet_count"],
            "normal_packet_count": gt_match["normal_packet_count"],
            "scenarios_present": gt_match["scenarios_present"],
        })

    return aligned
