"""
ml_detector.py
Unsupervised anomaly detection using Isolation Forest.
Works on parsed packet dicts from packet_parser.py.
"""
import numpy as np
from collections import defaultdict
from math import floor
from sklearn.ensemble import IsolationForest

WINDOW = 10          # seconds — must match detector.py


# ── feature extraction ────────────────────────────────────────────

def _port_entropy(dports):
    """Shannon entropy of destination port distribution."""
    if not dports:
        return 0.0
    counts = np.array(list(defaultdict(int, {p: dports.count(p) for p in set(dports)}).values()),
                      dtype=float)
    probs  = counts / counts.sum()
    return float(-np.sum(probs * np.log2(probs + 1e-10)))


def _extract_windows(packets):
    """Return list of (window_time, feature_vector) tuples."""
    buckets = defaultdict(list)
    for p in packets:
        buckets[floor(p["time"] / WINDOW)].append(p)

    rows, times = [], []
    for w_idx in sorted(buckets):
        pkts = buckets[w_idx]
        n    = len(pkts)

        srcs    = {p["src"]   for p in pkts}
        dsts    = {p["dst"]   for p in pkts}
        dports  = [p["dport"] for p in pkts if "dport" in p]
        syn_n   = sum(1 for p in pkts if p.get("proto") == "TCP" and p.get("flags") == "S")
        icmp_n  = sum(1 for p in pkts if p.get("proto") == "ICMP")
        udp_n   = sum(1 for p in pkts if p.get("proto") == "UDP")

        rows.append([
            n / WINDOW,                        # packet_rate
            len(srcs),                         # unique_src
            len(dsts),                         # unique_dst
            len(set(dports)),                  # unique_dports
            syn_n  / max(n, 1),               # syn_ratio
            icmp_n / max(n, 1),               # icmp_ratio
            udp_n  / max(n, 1),               # udp_ratio
            _port_entropy(dports),             # port_entropy
        ])
        times.append(w_idx * WINDOW)

    return times, np.array(rows, dtype=float)


# ── training ──────────────────────────────────────────────────────

def train_model(normal_packets):
    """
    Train Isolation Forest on packets known to be normal.

    Parameters
    ----------
    normal_packets : list[dict]
        Parsed packets (same format as packet_parser output).

    Returns
    -------
    sklearn.ensemble.IsolationForest  (fitted)
    """
    _, X = _extract_windows(normal_packets)
    if len(X) < 5:
        raise ValueError(
            "Need at least 5 windows of normal traffic to train. "
            "Provide a longer normal pcap or the first 30% of the traffic file."
        )
    model = IsolationForest(
        n_estimators=100,
        contamination=0.05,    # assume ≤5 % of training windows are weird
        random_state=42,
    )
    model.fit(X)
    return model


# ── inference ─────────────────────────────────────────────────────

def detect_anomalies(model, packets):
    """
    Run inference on full packet list.

    Returns
    -------
    list[dict]  alert dicts, one per anomalous window
    """
    times, X = _extract_windows(packets)
    if len(X) == 0:
        return []

    predictions = model.predict(X)          # 1 = normal, -1 = anomaly
    scores      = model.decision_function(X)  # more negative = more anomalous

    alerts = []
    for i, (pred, score, t) in enumerate(zip(predictions, scores, times)):
        if pred == -1:
            if score < -0.2:
                severity = "HIGH"
            elif score < -0.1:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            alerts.append({
                "type":     "ML Anomaly",
                "source":   "ML Model",
                "target":   "Network",
                "time":     t,
                "detail":   f"Anomaly score {score:.3f} in {WINDOW}s window",
                "severity": severity,
            })
    return alerts