"""Window-Level Anomaly Detection Evaluation Module.

Evaluates an Isolation Forest trained on host-window aggregated traffic against
the rule-based detector on the rich synthetic network dataset.

Architectural Purpose:
----------------------
Flow-level ML evaluates each bidirectional session in isolation. For attacks composed
of individual 1-packet flows (e.g. port scan probes or randomized SYN floods), individual
flow features lack the volumetric context needed to detect anomalies.
In contrast, window-level ML aggregates traffic across discrete time windows (10s)
for each destination host, matching the host-window aggregation scale of `detector.py`
while learning multi-variate anomaly patterns without hard-coded thresholds.
"""

import argparse
import json
import math
import os
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Tuple

from detector import detect_all
from evaluate_ml import calculate_metrics
from generate_traffic import (
    generate_rich_evaluation_dataset,
    generate_rich_training_dataset,
)
from ml_detector import (
    DEFAULT_CONTAMINATION,
    DEFAULT_RANDOM_STATE,
    IsolationForestDetector,
    score_flow_vectors,
)
from packet_parser import parse_pcap
from window_features import (
    DEFAULT_WINDOW_SIZE,
    align_windows_with_ground_truth,
    derive_window_ground_truth,
    extract_window_features,
    to_window_feature_vector,
)


def map_rule_alerts_to_windows(
    windows: Sequence[Dict[str, Any]],
    alerts: Sequence[Dict[str, Any]],
    window_size: float = DEFAULT_WINDOW_SIZE,
) -> List[bool]:
    """Map detector.py alerts to discrete (window_index, destination_host) entities.

    Args:
        windows: List of aligned window dictionaries containing 'window_index' and 'destination_host'.
        alerts: List of alert dictionaries from `detector.detect_all()`.
        window_size: Duration of window in seconds.

    Returns:
        List of booleans (True if window matches an alert, False otherwise).
    """
    # Build set of (window_index, target_host) with alerts
    alerted_entities = set()
    for alert in alerts:
        alert_time = float(alert.get("time", 0.0))
        w_idx = math.floor(alert_time / window_size)
        raw_target = str(alert.get("target", ""))
        # Strip port if present (e.g. "192.168.1.5:80" -> "192.168.1.5")
        target_host = raw_target.split(":")[0]
        alerted_entities.add((w_idx, target_host))

    predictions = []
    for w in windows:
        key = (w["window_index"], w["destination_host"])
        predictions.append(key in alerted_entities)

    return predictions


def run_window_evaluation(
    train_pcap: str = "data/train_rich_normal.pcap",
    eval_pcap: str = "data/eval_rich_mixed.pcap",
    train_seed: int = 42,
    eval_seed: int = 100,
    window_size: float = DEFAULT_WINDOW_SIZE,
    contamination: float = DEFAULT_CONTAMINATION,
    output_json: Optional[str] = "data/eval_window_results.json",
) -> Dict[str, Any]:
    """Execute reproducible end-to-end window-level ML evaluation.

    Args:
        train_pcap: Path to normal training PCAP.
        eval_pcap: Path to held-out evaluation PCAP.
        train_seed: Random seed for training dataset generation if not present.
        eval_seed: Random seed for evaluation dataset generation if not present.
        window_size: Window duration in seconds (default 10.0s).
        contamination: Contamination rate for Isolation Forest.
        output_json: Optional path to save structured results.

    Returns:
        Dictionary containing all evaluation metrics, confusion matrices, and scenario breakdown.
    """
    # Step 1: Ensure datasets exist
    if not os.path.exists(train_pcap):
        print(f"Generating rich normal training dataset: {train_pcap}")
        generate_rich_training_dataset(output_pcap=train_pcap, seed=train_seed)

    if not os.path.exists(eval_pcap):
        print(f"Generating rich mixed evaluation dataset: {eval_pcap}")
        _, packet_meta, _ = generate_rich_evaluation_dataset(output_pcap=eval_pcap, seed=eval_seed)
    else:
        # Re-derive packet metadata reproducibly with identical seed to avoid stale state
        _, packet_meta, _ = generate_rich_evaluation_dataset(output_pcap=eval_pcap, seed=eval_seed)

    # Step 2: Parse packets
    train_pkts = parse_pcap(train_pcap)
    eval_pkts = parse_pcap(eval_pcap)

    # Step 3: Extract window features
    train_windows = extract_window_features(train_pkts, window_size=window_size, include_metadata=False)
    train_vectors = [to_window_feature_vector(w) for w in train_windows]

    eval_windows = extract_window_features(eval_pkts, window_size=window_size, include_metadata=True)

    # Step 4: Derive ground-truth labels and align
    ground_truth_windows = derive_window_ground_truth(packet_meta, window_size=window_size)
    aligned_eval_windows = align_windows_with_ground_truth(eval_windows, ground_truth_windows)

    eval_vectors = [w["feature_vector"] for w in aligned_eval_windows]
    y_true = [w["is_anomaly"] for w in aligned_eval_windows]

    # Step 5: Train Isolation Forest on normal training windows ONLY
    detector = IsolationForestDetector(
        contamination=contamination,
        random_state=DEFAULT_RANDOM_STATE,
    )
    detector.fit(train_vectors)

    # Step 6: Score evaluation windows with Isolation Forest
    ml_scores = score_flow_vectors(detector, eval_vectors)
    y_pred_ml = [res["is_anomaly"] for res in ml_scores]
    ml_metrics = calculate_metrics(y_true, y_pred_ml)

    # Step 7: Run rule-based detector on evaluation packets and map to windows
    rule_alerts = detect_all(eval_pkts)
    y_pred_rules = map_rule_alerts_to_windows(aligned_eval_windows, rule_alerts, window_size=window_size)
    rule_metrics = calculate_metrics(y_true, y_pred_rules)

    # Step 8: Per-scenario detection breakdown
    scenario_counts = Counter(w["attack_type"] for w in aligned_eval_windows)
    scenario_breakdown = {}

    for scenario in sorted(scenario_counts.keys()):
        scen_windows = [w for w in aligned_eval_windows if w["attack_type"] == scenario]
        total_scen = len(scen_windows)

        scen_ml_preds = [
            yp for w, yp in zip(aligned_eval_windows, y_pred_ml)
            if w["attack_type"] == scenario
        ]
        scen_rule_preds = [
            yp for w, yp in zip(aligned_eval_windows, y_pred_rules)
            if w["attack_type"] == scenario
        ]

        ml_detected = sum(scen_ml_preds)
        rule_detected = sum(scen_rule_preds)

        scenario_breakdown[scenario] = {
            "total_windows": total_scen,
            "ml_detected": ml_detected,
            "ml_rate": ml_detected / total_scen if total_scen > 0 else 0.0,
            "rule_detected": rule_detected,
            "rule_rate": rule_detected / total_scen if total_scen > 0 else 0.0,
        }

    # Step 9: Specific inspection of windows containing stealth attacks
    stealth_windows = []
    for idx, (w, s_ml, s_rb) in enumerate(zip(aligned_eval_windows, y_pred_ml, y_pred_rules)):
        scens = w.get("scenarios_present", [])
        if "slow_port_scan" in scens or "low_rate_syn_flood" in scens:
            stealth_windows.append({
                "window_index": w["window_index"],
                "destination_host": w["destination_host"],
                "start_time": w["start_time"],
                "end_time": w["end_time"],
                "primary_attack_type": w["attack_type"],
                "scenarios_present": scens,
                "attack_packet_count": w["attack_packet_count"],
                "normal_packet_count": w["normal_packet_count"],
                "feature_vector": w["feature_vector"],
                "ml_is_anomaly": s_ml,
                "ml_score": ml_scores[idx]["anomaly_score"],
                "rule_is_anomaly": s_rb,
            })

    # Step 10: Collect every window flagged as anomalous by the ML model.
    # These are stored in the results dict so report_ml_comparison.py can read them
    # directly from data/eval_window_results.json without retraining the model.
    feature_names = ["packet_count", "total_bytes", "unique_src_ips",
                     "unique_dst_ports", "tcp_syn_count", "icmp_count"]
    ml_alerts_windows = []
    for idx, (w, s_ml) in enumerate(zip(aligned_eval_windows, y_pred_ml)):
        if s_ml:
            vec = w["feature_vector"]
            ml_alerts_windows.append({
                "window_index": w["window_index"],
                "destination_host": w["destination_host"],
                "start_time": w["start_time"],
                "end_time": w["end_time"],
                "anomaly_score": ml_scores[idx]["anomaly_score"],
                "ml_prediction": "anomaly",
                # Ground truth from generator metadata — evaluation-only label
                "actual_label": "anomaly" if w["is_anomaly"] else "normal",
                "packet_count": vec[0],
                "total_bytes": vec[1],
                "unique_src_ips": vec[2],
                "unique_dst_ports": vec[3],
                "tcp_syn_count": vec[4],
                "icmp_count": vec[5],
            })

    results: Dict[str, Any] = {
        "experiment": "window_level_isolation_forest",
        "window_size_seconds": window_size,
        "contamination": contamination,
        "train_seed": train_seed,
        "eval_seed": eval_seed,
        "train_packets": len(train_pkts),
        "train_windows": len(train_vectors),
        "eval_packets": len(eval_pkts),
        "eval_windows": len(aligned_eval_windows),
        "actual_normal_windows": sum(1 for yt in y_true if not yt),
        "actual_anomaly_windows": sum(1 for yt in y_true if yt),
        "scenario_counts": dict(scenario_counts),
        "scenario_breakdown": scenario_breakdown,
        "stealth_windows_detail": stealth_windows,
        "ml_alerts_windows": ml_alerts_windows,
        "window_ml_metrics": ml_metrics,
        "rule_based_metrics": rule_metrics,
        "total_rule_alerts": len(rule_alerts),
    }


    if output_json:
        os.makedirs(os.path.dirname(output_json) or ".", exist_ok=True)
        with open(output_json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)

    return results


def print_window_evaluation_report(results: Dict[str, Any]) -> None:
    """Print formatted evaluation report comparing Window ML with Rule-based detector."""
    print("\n" + "=" * 80)
    print("WINDOW-LEVEL MACHINE LEARNING ANOMALY DETECTION REPORT")
    print("=" * 80)

    print("\n--- Aggregation Configuration ---")
    print(f"Aggregation Scope:         Destination Host per {results['window_size_seconds']}s Time Window")
    print(f"Window Entity Key:         (window_index, destination_host)")
    print(f"Contamination Parameter:   {results['contamination']} (decision threshold offset)")
    print(f"Normal Training Windows:   {results['train_windows']} (from {results['train_packets']} packets)")
    print(f"Held-Out Eval Windows:     {results['eval_windows']} (from {results['eval_packets']} packets)")
    print(f"Actual Normal Windows:     {results['actual_normal_windows']}")
    print(f"Actual Anomaly Windows:    {results['actual_anomaly_windows']}")

    # Scenario Breakdown Table
    print("\n--- Detection Breakdown by Primary Scenario ---")
    print(f"{'SCENARIO':<24}{'WINDOWS':<10}{'WINDOW ML (IF)':<24}{'RULE DETECTOR':<24}")
    print("-" * 80)
    for scenario, data in sorted(results["scenario_breakdown"].items()):
        total_w = data["total_windows"]
        ml_det = data["ml_detected"]
        ml_pct = data["ml_rate"] * 100
        rb_det = data["rule_detected"]
        rb_pct = data["rule_rate"] * 100

        print(
            f"{scenario:<24}"
            f"{total_w:<10}"
            f"{ml_det}/{total_w} ({ml_pct:>5.1f}%)" + " " * 6 +
            f"{rb_det}/{total_w} ({rb_pct:>5.1f}%)"
        )
    print("-" * 80)

    # Window ML Metrics
    ml = results["window_ml_metrics"]
    print("\n--- Model 1: Window-Level Isolation Forest ---")
    print(f"True Positives (TP):       {ml['tp']}")
    print(f"False Positives (FP):      {ml['fp']}")
    print(f"True Negatives (TN):       {ml['tn']}")
    print(f"False Negatives (FN):      {ml['fn']}")
    print(f"Precision:                 {ml['precision']:.4f}")
    print(f"Recall (TPR):              {ml['recall']:.4f}")
    print(f"F1-Score:                  {ml['f1_score']:.4f}")
    print(f"False Positive Rate (FPR): {ml['false_positive_rate']:.4f}")
    print(f"Accuracy:                  {ml['accuracy']:.4f}")

    # Rule-Based Detector Metrics
    rb = results["rule_based_metrics"]
    print("\n--- Model 2: Rule-Based Detector (Host-Window Alerts) ---")
    print(f"Total Rule Alerts:         {results['total_rule_alerts']}")
    print(f"True Positives (TP):       {rb['tp']}")
    print(f"False Positives (FP):      {rb['fp']}")
    print(f"True Negatives (TN):       {rb['tn']}")
    print(f"False Negatives (FN):      {rb['fn']}")
    print(f"Precision:                 {rb['precision']:.4f}")
    print(f"Recall (TPR):              {rb['recall']:.4f}")
    print(f"F1-Score:                  {rb['f1_score']:.4f}")
    print(f"False Positive Rate (FPR): {rb['false_positive_rate']:.4f}")
    print(f"Accuracy:                  {rb['accuracy']:.4f}")

    # Stealth Attack Windows Breakdown
    print("\n--- Detailed Inspection of Windows with Stealth Attacks ---")
    for sw in results["stealth_windows_detail"]:
        w_time = f"{sw['start_time']:.0f}-{sw['end_time']:.0f}s"
        ml_flag = "[DETECTED]" if sw["ml_is_anomaly"] else "[MISSED]"
        rb_flag = "[DETECTED]" if sw["rule_is_anomaly"] else "[MISSED]"
        vec = sw["feature_vector"]
        print(
            f"  Window {sw['window_index']} ({w_time}) Dst {sw['destination_host']}:\n"
            f"    Scenarios Present:     {sw['scenarios_present']}\n"
            f"    Packet Composition:    {sw['attack_packet_count']} attack / {sw['normal_packet_count']} benign\n"
            f"    Aggregated Features:   pkts={vec[0]:.0f}, bytes={vec[1]:.0f}, ports={vec[3]:.0f}, syn={vec[4]:.0f}, icmp={vec[5]:.0f}\n"
            f"    Window ML:             {ml_flag} (score: {sw['ml_score']:+.4f})\n"
            f"    Rule Detector:         {rb_flag}\n"
        )

    print("=" * 80)


def main():
    parser = argparse.ArgumentParser(description="Evaluate Window-Level Isolation Forest Anomaly Detection")
    parser.add_argument("--train-pcap", default="data/train_rich_normal.pcap", help="Training PCAP path")
    parser.add_argument("--eval-pcap", default="data/eval_rich_mixed.pcap", help="Evaluation PCAP path")
    parser.add_argument("--window-size", type=float, default=DEFAULT_WINDOW_SIZE, help="Aggregation window in seconds")
    parser.add_argument("--contamination", type=float, default=DEFAULT_CONTAMINATION, help="Contamination rate")
    parser.add_argument("--output-json", default="data/eval_window_results.json", help="Path to save output results")
    args = parser.parse_args()

    results = run_window_evaluation(
        train_pcap=args.train_pcap,
        eval_pcap=args.eval_pcap,
        window_size=args.window_size,
        contamination=args.contamination,
        output_json=args.output_json,
    )
    print_window_evaluation_report(results)


if __name__ == "__main__":
    main()
