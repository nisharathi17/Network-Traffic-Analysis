
"""
Unsupervised anomaly detection using Isolation Forest.
Accepts packet dictionaries from packet_parser.py.
"""

from collections import defaultdict
from math import floor

import numpy as np
from sklearn.ensemble import IsolationForest

WINDOW = 10


def _port_entropy(ports):
    """Calculate Shannon entropy of destination-port distribution."""
    if not ports:
        return 0.0

    counts = np.array(
        list({port: ports.count(port) for port in set(ports)}.values()),
        dtype=float,
    )
    probabilities = counts / counts.sum()

    return float(
        -np.sum(probabilities * np.log2(probabilities + 1e-10))
    )


def _extract_windows(packets):
    """Extract eight features from each 10-second window."""
    if not packets:
        return [], np.empty((0, 8), dtype=float)

    start_time = min(packet["time"] for packet in packets)
    buckets = defaultdict(list)

    for packet in packets:
        window = floor(packet["time"] / WINDOW)
        buckets[window].append(packet)

    times = []
    features = []

    for window in sorted(buckets):
        window_packets = buckets[window]
        count = len(window_packets)

        unique_sources = {p["src"] for p in window_packets}
        unique_destinations = {p["dst"] for p in window_packets}
        destination_ports = [
            p["dport"]
            for p in window_packets
            if p.get("dport") is not None
        ]

        syn_count = sum(
            1 for p in window_packets
            if p.get("proto") == "TCP" and p.get("flags") == "S"
        )
        icmp_count = sum(
            1 for p in window_packets if p.get("proto") == "ICMP"
        )
        udp_count = sum(
            1 for p in window_packets if p.get("proto") == "UDP"
        )

        features.append([
            count / WINDOW,
            len(unique_sources),
            len(unique_destinations),
            len(set(destination_ports)),
            syn_count / max(count, 1),
            icmp_count / max(count, 1),
            udp_count / max(count, 1),
            _port_entropy(destination_ports),
        ])

        times.append(window * WINDOW)

    return times, np.asarray(features, dtype=float)


def train_model(normal_packets):
    """Train Isolation Forest using known-normal traffic."""
    _, features = _extract_windows(normal_packets)
    print(f"Training packets: {len(normal_packets)}")
    print(f"Training windows: {len(features)}")

    if len(features) < 5:
        raise ValueError(
            "Need at least 5 windows of normal traffic to train. "
            "Provide a longer normal PCAP."
        )

    model = IsolationForest(
        n_estimators=100,
        contamination=0.05,
        random_state=42,
    )
    model.fit(features)

    return model


def detect_anomalies(model, packets):
    """Return ML anomaly alerts in the project's existing alert format."""
    times, features = _extract_windows(packets)

    if len(features) == 0:
        return []

    predictions = model.predict(features)
    scores = model.decision_function(features)

    alerts = []

    for prediction, score, timestamp in zip(predictions, scores, times):
        if prediction != -1:
            continue

        if score < -0.2:
            severity = "HIGH"
        elif score < -0.1:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        alerts.append({
            "type": "ML Anomaly",
            "source": "ML Model",
            "target": "Network",
            "time": timestamp,
            "detail": f"Anomaly score {score:.3f} in {WINDOW}s window",
            "severity": severity,
        })

    return alerts
