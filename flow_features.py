"""Flow feature extraction module for network traffic analysis and anomaly detection."""

from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

# Default inactivity timeout in seconds to split a flow
INACTIVITY_TIMEOUT = 60.0

# Numerical feature names extracted for ML models
FEATURE_NAMES = (
    "packet_count",
    "total_bytes",
    "flow_duration",
    "packets_per_second",
    "bytes_per_second",
    "tcp_syn_count",
)


def _safe_float(val: Any, default: float = 0.0) -> float:
    """Convert value to float safely without throwing exceptions."""
    if val is None:
        return default
    try:
        return float(val)
    except (ValueError, TypeError):
        return default


def _safe_int(val: Any, default: int = 0) -> int:
    """Convert value to int safely without throwing exceptions."""
    if val is None:
        return default
    try:
        return int(val)
    except (ValueError, TypeError):
        return default


def _endpoint_sort_key(ip: Any, port: Any) -> Tuple[str, int]:
    """Create a sort key for an endpoint (ip, port) to enable bidirectional normalization."""
    ip_str = str(ip) if ip is not None else ""
    if port is None:
        port_num = -1
    else:
        try:
            port_num = int(port)
        except (ValueError, TypeError):
            port_num = hash(str(port))
    return (ip_str, port_num)


def get_flow_key(packet: Dict[str, Any]) -> Tuple[str, Tuple[Tuple[str, Optional[int]], Tuple[str, Optional[int]]]]:
    """Generate a canonical bidirectional flow key for a packet.

    The key consists of:
        (protocol, (endpoint_a, endpoint_b))
    where endpoint_a and endpoint_b are ordered canonically so packets in either
    direction map to the exact same flow key. Missing ports (e.g. for ICMP) are
    handled safely as None.
    """
    proto = str(packet.get("proto") or "OTHER").upper()
    src = str(packet.get("src") or "")
    dst = str(packet.get("dst") or "")

    sport = packet.get("sport")
    dport = packet.get("dport")

    sport_norm = _safe_int(sport) if sport is not None else None
    dport_norm = _safe_int(dport) if dport is not None else None

    ep_src = (src, sport_norm)
    ep_dst = (dst, dport_norm)

    if _endpoint_sort_key(src, sport_norm) <= _endpoint_sort_key(dst, dport_norm):
        endpoints = (ep_src, ep_dst)
    else:
        endpoints = (ep_dst, ep_src)

    return (proto, endpoints)


def is_tcp_syn(packet: Dict[str, Any]) -> bool:
    """Check if a packet is a TCP packet with the SYN flag set."""
    if str(packet.get("proto") or "").upper() != "TCP":
        return False

    flags = packet.get("flags")
    if not flags:
        return False

    if isinstance(flags, str):
        return "S" in flags.upper()

    try:
        # Standard TCP SYN flag bit mask is 0x02
        return bool(int(flags) & 0x02)
    except (ValueError, TypeError):
        return False


def group_flows(
    packets: List[Dict[str, Any]],
    inactivity_timeout: float = INACTIVITY_TIMEOUT,
) -> List[List[Dict[str, Any]]]:
    """Group packets into bidirectional flows, splitting flows after inactivity.

    A flow is split whenever the time gap between consecutive packets in that flow
    strictly exceeds `inactivity_timeout` seconds.

    Returns:
        A list of packet lists, where each sub-list represents an active flow segment.
    """
    if not packets:
        return []

    # Group packets by their bidirectional flow key
    flows_by_key = defaultdict(list)
    for pkt in packets:
        key = get_flow_key(pkt)
        flows_by_key[key].append(pkt)

    flow_segments: List[List[Dict[str, Any]]] = []

    # Process each bidirectional conversation
    for _, flow_pkts in flows_by_key.items():
        # Sort chronologically by packet timestamp
        sorted_pkts = sorted(flow_pkts, key=lambda p: _safe_float(p.get("time"), 0.0))

        current_segment: List[Dict[str, Any]] = [sorted_pkts[0]]

        for pkt in sorted_pkts[1:]:
            prev_time = _safe_float(current_segment[-1].get("time"), 0.0)
            curr_time = _safe_float(pkt.get("time"), 0.0)

            # Split flow if idle duration strictly exceeds inactivity timeout
            if curr_time - prev_time > inactivity_timeout:
                flow_segments.append(current_segment)
                current_segment = [pkt]
            else:
                current_segment.append(pkt)

        if current_segment:
            flow_segments.append(current_segment)

    # Sort resulting flows chronologically by their first packet timestamp
    flow_segments.sort(key=lambda seg: _safe_float(seg[0].get("time"), 0.0))
    return flow_segments


def compute_flow_features(flow_packets: List[Dict[str, Any]]) -> Dict[str, float]:
    """Calculate the 6 numerical flow features for a single flow segment.

    Features extracted:
        - packet_count: Total number of packets in the flow.
        - total_bytes: Sum of packet lengths in bytes.
        - flow_duration: Time difference between first and last packet (seconds).
        - packets_per_second: Packets divided by flow duration (0.0 if duration is 0).
        - bytes_per_second: Total bytes divided by flow duration (0.0 if duration is 0).
        - tcp_syn_count: Number of TCP packets with SYN flag set.
    """
    if not flow_packets:
        return {
            "packet_count": 0,
            "total_bytes": 0,
            "flow_duration": 0.0,
            "packets_per_second": 0.0,
            "bytes_per_second": 0.0,
            "tcp_syn_count": 0,
        }

    packet_count = len(flow_packets)
    total_bytes = sum(_safe_int(p.get("length"), 0) for p in flow_packets)

    start_time = _safe_float(flow_packets[0].get("time"), 0.0)
    end_time = _safe_float(flow_packets[-1].get("time"), 0.0)
    duration = max(0.0, end_time - start_time)

    if duration > 0.0:
        packets_per_second = packet_count / duration
        bytes_per_second = total_bytes / duration
    else:
        packets_per_second = 0.0
        bytes_per_second = 0.0

    tcp_syn_count = sum(1 for p in flow_packets if is_tcp_syn(p))

    return {
        "packet_count": packet_count,
        "total_bytes": total_bytes,
        "flow_duration": duration,
        "packets_per_second": packets_per_second,
        "bytes_per_second": bytes_per_second,
        "tcp_syn_count": tcp_syn_count,
    }


def to_feature_vector(features: Dict[str, Any]) -> List[float]:
    """Convert a flow features dictionary into a pure numerical feature vector.

    Contains only the numerical features in canonical order:
        [packet_count, total_bytes, flow_duration, packets_per_second, bytes_per_second, tcp_syn_count]

    Explicitly excludes raw IP addresses, ports, or non-numeric identifiers.
    """
    return [
        float(features.get("packet_count", 0)),
        float(features.get("total_bytes", 0)),
        float(features.get("flow_duration", 0.0)),
        float(features.get("packets_per_second", 0.0)),
        float(features.get("bytes_per_second", 0.0)),
        float(features.get("tcp_syn_count", 0)),
    ]


def extract_flow_features(
    packets: List[Dict[str, Any]],
    inactivity_timeout: float = INACTIVITY_TIMEOUT,
    include_metadata: bool = False,
) -> List[Dict[str, Any]]:
    """Extract flow features from packet dictionaries.

    Args:
        packets: List of packet dictionaries (e.g. from packet_parser.py).
        inactivity_timeout: Idle time in seconds after which a flow is split.
        include_metadata: If True, also includes flow_key, start_time, end_time,
            and feature_vector alongside the numerical features. If False (default),
            returns only the dictionary of numerical features suitable for ML.

    Returns:
        A list of feature dictionaries, one per extracted flow segment.
    """
    flows = group_flows(packets, inactivity_timeout=inactivity_timeout)
    results = []

    for flow in flows:
        features = compute_flow_features(flow)
        if include_metadata:
            flow_key = get_flow_key(flow[0])
            start_time = _safe_float(flow[0].get("time"), 0.0)
            end_time = _safe_float(flow[-1].get("time"), 0.0)
            results.append({
                "flow_key": flow_key,
                "start_time": start_time,
                "end_time": end_time,
                **features,
                "feature_vector": to_feature_vector(features),
            })
        else:
            results.append(features)

    return results


def extract_feature_vectors(
    packets: List[Dict[str, Any]],
    inactivity_timeout: float = INACTIVITY_TIMEOUT,
) -> List[List[float]]:
    """Extract pure numerical feature vectors from packet dictionaries for ML models.

    Returns a list of vectors:
        [[packet_count, total_bytes, flow_duration, packets_per_second, bytes_per_second, tcp_syn_count], ...]
    """
    flows = group_flows(packets, inactivity_timeout=inactivity_timeout)
    vectors = []
    for flow in flows:
        features = compute_flow_features(flow)
        vectors.append(to_feature_vector(features))
    return vectors
