"""Reproducible Machine Learning Anomaly Detection Evaluation Module.

Evaluates the Isolation Forest flow anomaly detector against the rule-based detector
using dedicated, non-overlapping synthetic training and evaluation datasets.

Key Architectural Concepts:
----------------------------
1. Label Alignment:
   Flows extracted from the evaluation PCAP are explicitly aligned with ground-truth
   labels generated at packet synthesis time using (flow_key, start_time).
2. Contamination Parameter:
   When training on pure normal data, Isolation Forest computes an offset on the decision
   function corresponding to `contamination` (default 0.01 = 1% expected outliers).
   - Higher contamination (e.g. 0.05) shifts the threshold to classify more flows as
     anomalous, increasing sensitivity at the expense of higher False Positive Rate (FPR).
   - Lower contamination (e.g. 0.001) reduces FPR on normal traffic but may miss subtle anomalies.
3. Rule-Based vs Flow-Based Comparison:
   - Flow-level ML evaluates each bidirectional conversation segment independently.
   - The rule detector aggregates volume across hosts in 10-second windows.
   - Rule alerts are mapped to flows where source/destination IPs and timestamps match
     an alert window. This provides a baseline comparison while highlighting structural
     differences between per-flow and host-window aggregation.
4. Synthetic Evaluation Limitations:
   - Metrics obtained on synthetic traffic validate code correctness and pipeline integration,
     but DO NOT demonstrate real-world intrusion detection capability.
"""

import argparse
import math
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from detector import detect_all
from flow_features import extract_flow_features, to_feature_vector
from generate_traffic import (
    generate_evaluation_dataset,
    generate_rich_evaluation_dataset,
    generate_rich_training_dataset,
    generate_training_dataset,
)

from ml_detector import (
    DEFAULT_CONTAMINATION,
    DEFAULT_RANDOM_STATE,
    IsolationForestDetector,
    score_flow_vectors,
)
from packet_parser import parse_pcap


def calculate_metrics(y_true: List[bool], y_pred: List[bool]) -> Dict[str, Any]:
    """Calculate classification performance metrics with explicit zero-division guards.

    Args:
        y_true: List of ground-truth booleans (True = anomaly, False = normal).
        y_pred: List of predicted booleans (True = anomaly, False = normal).

    Returns:
        Dictionary containing counts and rates:
            - tp, fp, tn, fn
            - precision, recall, f1_score, false_positive_rate, accuracy
            - confusion_matrix: formatted 2x2 dictionary
    """
    if len(y_true) != len(y_pred):
        raise ValueError(
            f"Dimension mismatch between y_true ({len(y_true)}) and y_pred ({len(y_pred)})"
        )

    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt and yp)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if not yt and yp)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if not yt and not yp)
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt and not yp)

    total = len(y_true)

    # Precision: TP / (TP + FP)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0

    # Recall (Sensitivity / TPR): TP / (TP + FN)
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0

    # F1-Score: Harmonic mean of precision and recall
    f1 = (
        (2.0 * precision * recall) / (precision + recall)
        if (precision + recall) > 0.0
        else 0.0
    )

    # False Positive Rate (FPR): FP / (FP + TN)
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    # Accuracy: (TP + TN) / Total
    accuracy = (tp + tn) / total if total > 0 else 0.0

    return {
        "total": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "false_positive_rate": fpr,
        "accuracy": accuracy,
        "confusion_matrix": {
            "actual_normal": {"predicted_normal": tn, "predicted_anomaly": fp},
            "actual_anomaly": {"predicted_normal": fn, "predicted_anomaly": tp},
        },
    }


def align_flows_with_ground_truth(
    extracted_flows: List[Dict[str, Any]],
    ground_truth_flows: List[Dict[str, Any]],
    time_tolerance: float = 0.05,
) -> List[Dict[str, Any]]:
    """Align extracted evaluation flows with ground-truth records by flow key and start time.

    Args:
        extracted_flows: List of flow dicts from `extract_flow_features(include_metadata=True)`.
        ground_truth_flows: List of ground-truth flow dicts from `map_packet_labels_to_flows()`.
        time_tolerance: Float tolerance in seconds for matching start times (default 0.05s).

    Returns:
        List of aligned records containing extracted features, ground-truth label, and attack_type.
    """
    # Index ground-truth records by flow_key
    gt_by_key: Dict[Any, List[Dict[str, Any]]] = {}
    for gt in ground_truth_flows:
        key = gt["flow_key"]
        gt_by_key.setdefault(key, []).append(gt)

    aligned: List[Dict[str, Any]] = []

    for flow in extracted_flows:
        f_key = flow["flow_key"]
        f_start = flow["start_time"]

        candidates = gt_by_key.get(f_key)
        if candidates is None:
            candidates = gt_by_key.get(str(f_key), [])
        match = None
        best_diff = float("inf")

        # Find candidate with closest matching start time within tolerance
        for cand in candidates:
            diff = abs(cand["start_time"] - f_start)
            if diff <= time_tolerance and diff < best_diff:
                best_diff = diff
                match = cand

        if match is None:
            raise KeyError(
                f"Unable to align flow {f_key} at start_time {f_start} with ground truth."
            )

        aligned.append({
            "flow_key": f_key,
            "start_time": f_start,
            "end_time": flow["end_time"],
            "features": flow,
            "feature_vector": flow["feature_vector"],
            "is_anomaly": match["is_anomaly"],
            "attack_type": match["attack_type"],
            "attack_packet_count": match.get("attack_packet_count", 0),
        })

    return aligned


def map_rule_alerts_to_flows(
    flows: List[Dict[str, Any]],
    alerts: List[Dict[str, Any]],
    window_size: float = 10.0,
) -> List[bool]:
    """Map rule-based detector alerts to flow-level anomaly predictions accurately.

    Unlike naive endpoint matching which causes rampant false positives on normal traffic
    talking to the victim or gateway, this mapping matches the specific attack semantics
    of each detector rule:
    - Port Scan: Requires TCP protocol, matching source attacker and destination victim IPs,
      time window overlap, and presence of SYN probe packets.
    - SYN Flood: Requires TCP protocol, matching destination victim IP and target port,
      time window overlap, and presence of SYN packets.
    - ICMP Flood: Requires ICMP protocol, matching source and destination IPs, and time window overlap.

    Args:
        flows: List of aligned flow dictionaries.
        alerts: List of alert dictionaries from `detector.detect_all()`.
        window_size: Window duration in seconds used by `detector.py` (default 10s).

    Returns:
        List of boolean predictions (True if flow matches an active attack alert, False otherwise).
    """
    rule_predictions = []

    for flow in flows:
        # Extract endpoints from flow_key: (proto, ((ip1, port1), (ip2, port2)))
        proto, (ep1, ep2) = flow["flow_key"]
        flow_ips = {ep1[0], ep2[0]}
        flow_ports = {ep1[1], ep2[1]}
        flow_start = flow["start_time"]
        flow_end = flow["end_time"]

        # Extract syn_count if available from flow or features
        syn_count = flow.get("tcp_syn_count")
        if syn_count is None and "features" in flow:
            syn_count = flow["features"].get("tcp_syn_count")
        if syn_count is None and "feature_vector" in flow and len(flow["feature_vector"]) >= 6:
            syn_count = flow["feature_vector"][5]
        if syn_count is None:
            # If not explicitly specified in simplified test fixtures, default to 1 for TCP
            syn_count = 1 if proto == "TCP" else 0


        flagged = False
        for alert in alerts:
            alert_type = alert.get("type", "")
            alert_start = alert.get("time", 0.0)
            alert_end = alert_start + window_size

            # Check time window overlap
            if flow_end < alert_start or flow_start > alert_end:
                continue

            alert_src = alert.get("source", "")
            alert_target_raw = alert.get("target", "")

            if alert_type == "Port Scan":
                # Port Scan requires TCP, both attacker and victim IPs in flow, and SYN packets
                if proto == "TCP" and alert_src in flow_ips and alert_target_raw in flow_ips:
                    if syn_count > 0:
                        flagged = True
                        break

            elif alert_type == "SYN Flood":
                # SYN flood alert target is formatted as 'target_ip:port' (e.g. '192.168.1.5:80')
                target_parts = alert_target_raw.split(":")
                target_ip = target_parts[0]
                target_port = int(target_parts[1]) if len(target_parts) > 1 else 80

                if proto == "TCP" and syn_count > 0:
                    # Check if victim IP and destination port are present in flow endpoints
                    victim_matched = (ep1[0] == target_ip and ep1[1] == target_port) or \
                                     (ep2[0] == target_ip and ep2[1] == target_port)
                    if victim_matched:
                        if alert_src == "Multiple IPs" or alert_src in flow_ips:
                            flagged = True
                            break

            elif alert_type == "ICMP Flood":
                # ICMP Flood requires ICMP protocol and matching endpoints
                if proto == "ICMP" and alert_src in flow_ips and alert_target_raw in flow_ips:
                    flagged = True
                    break

        rule_predictions.append(flagged)

    return rule_predictions



def run_evaluation(
    train_seed: int = 42,
    eval_seed: int = 100,
    contamination: float = DEFAULT_CONTAMINATION,
    train_count: int = 500,
    normal_eval_count: int = 200,
    port_scan_count: int = 100,
    syn_flood_count: int = 300,
    icmp_flood_count: int = 120,
    output_dir: str = "data",
    dataset_mode: str = "standard",
) -> Dict[str, Any]:
    """Run reproducible end-to-end evaluation pipeline.

    Args:
        train_seed: Seed for normal training data generation.
        eval_seed: Seed for held-out evaluation data generation.
        contamination: Contamination parameter for Isolation Forest.
        output_dir: Directory for generated PCAPs and label files.
        dataset_mode: 'standard' (baseline synthetic traffic) or 'rich' (varied benign + stealth attacks).

    Returns:
        Performance metrics dictionary including confusion matrices and per-scenario breakdown.
    """
    if dataset_mode == "rich":
        train_pcap = f"{output_dir}/train_rich_normal.pcap"
        eval_pcap = f"{output_dir}/eval_rich_mixed.pcap"
        eval_labels_json = f"{output_dir}/eval_rich_labels.json"

        # Step 1: Generate rich datasets
        generate_rich_training_dataset(
            output_pcap=train_pcap,
            target_sessions=50,
            seed=train_seed,
            start_time=0.0,
            duration=120.0,
        )
        _, _, ground_truth_flows = generate_rich_evaluation_dataset(
            output_pcap=eval_pcap,
            labels_path=eval_labels_json,
            seed=eval_seed,
            start_time=1000.0,
            normal_sessions=35,
            port_scan_count=50,
            syn_flood_count=150,
            icmp_flood_count=80,
            slow_scan_count=25,
            low_rate_syn_count=50,
        )
    else:
        train_pcap = f"{output_dir}/train_normal.pcap"
        eval_pcap = f"{output_dir}/eval_mixed.pcap"
        eval_labels_json = f"{output_dir}/eval_labels.json"

        # Step 1: Generate standard datasets
        generate_training_dataset(
            output_pcap=train_pcap,
            count=train_count,
            seed=train_seed,
            start_time=0.0,
            duration=120.0,
        )
        _, _, ground_truth_flows = generate_evaluation_dataset(
            output_pcap=eval_pcap,
            labels_path=eval_labels_json,
            seed=eval_seed,
            start_time=1000.0,
            normal_count=normal_eval_count,
            port_scan_count=port_scan_count,
            syn_flood_count=syn_flood_count,
            icmp_flood_count=icmp_flood_count,
        )

    # Step 2: Parse PCAP files
    train_pkts = parse_pcap(train_pcap)
    eval_pkts = parse_pcap(eval_pcap)

    # Step 3: Extract flow features
    train_flow_features = extract_flow_features(train_pkts, include_metadata=False)
    train_vectors = [to_feature_vector(f) for f in train_flow_features]

    eval_flows_meta = extract_flow_features(eval_pkts, include_metadata=True)

    # Step 4: Align evaluation flows with ground-truth labels
    aligned_eval_flows = align_flows_with_ground_truth(eval_flows_meta, ground_truth_flows)
    eval_vectors = [flow["feature_vector"] for flow in aligned_eval_flows]
    y_true = [flow["is_anomaly"] for flow in aligned_eval_flows]

    # Scenario breakdown counts
    scenario_counts = Counter(flow["attack_type"] for flow in aligned_eval_flows)

    # Step 5: Train Isolation Forest on normal flows only
    detector = IsolationForestDetector(
        contamination=contamination,
        random_state=DEFAULT_RANDOM_STATE,
    )
    detector.fit(train_vectors)

    # Step 6: Score evaluation flows with Isolation Forest
    ml_scores = score_flow_vectors(detector, eval_vectors)
    y_pred_ml = [res["is_anomaly"] for res in ml_scores]
    ml_metrics = calculate_metrics(y_true, y_pred_ml)

    # Step 7: Run rule-based detector on evaluation packets
    rule_alerts = detect_all(eval_pkts)
    y_pred_rules = map_rule_alerts_to_flows(aligned_eval_flows, rule_alerts)
    rule_metrics = calculate_metrics(y_true, y_pred_rules)

    # Step 8: Calculate detection breakdown by scenario
    scenario_breakdown = {}
    for scenario in sorted(scenario_counts.keys()):
        scen_flows = [flow for flow in aligned_eval_flows if flow["attack_type"] == scenario]
        total_scen = len(scen_flows)
        scen_ml_preds = [yp for flow, yp in zip(aligned_eval_flows, y_pred_ml) if flow["attack_type"] == scenario]
        scen_rule_preds = [yp for flow, yp in zip(aligned_eval_flows, y_pred_rules) if flow["attack_type"] == scenario]

        ml_detected = sum(scen_ml_preds)
        rule_detected = sum(scen_rule_preds)

        scenario_breakdown[scenario] = {
            "total_flows": total_scen,
            "ml_detected": ml_detected,
            "ml_rate": ml_detected / total_scen if total_scen > 0 else 0.0,
            "rule_detected": rule_detected,
            "rule_rate": rule_detected / total_scen if total_scen > 0 else 0.0,
        }

    return {
        "dataset_mode": dataset_mode,
        "train_seed": train_seed,
        "eval_seed": eval_seed,
        "contamination": contamination,
        "train_packets": len(train_pkts),
        "train_flows": len(train_vectors),
        "eval_packets": len(eval_pkts),
        "eval_flows": len(aligned_eval_flows),
        "total_anomalies_actual": sum(y_true),
        "total_normal_actual": len(y_true) - sum(y_true),
        "scenario_counts": dict(scenario_counts),
        "scenario_breakdown": scenario_breakdown,
        "isolation_forest_metrics": ml_metrics,
        "rule_based_metrics": rule_metrics,
        "rule_alerts_count": len(rule_alerts),
    }


def print_evaluation_report(results: Dict[str, Any]) -> None:
    """Print a structured evaluation summary to standard output."""
    print("\n" + "=" * 80)
    print("HYBRID ANOMALY DETECTION EVALUATION REPORT")
    print("=" * 80)

    print("\n--- Dataset Configuration ---")
    print(f"Dataset Mode:              {results.get('dataset_mode', 'standard').upper()}")
    print(f"Training Seed:             {results['train_seed']}")
    print(f"Evaluation Seed:           {results['eval_seed']}")
    print(f"Contamination Parameter:   {results['contamination']} (offset threshold)")
    print(f"Normal Training Flows:     {results['train_flows']} (from {results['train_packets']} packets)")
    print(f"Held-Out Evaluation Flows: {results['eval_flows']} (from {results['eval_packets']} packets)")

    print("\n--- Evaluation Flow Breakdown (Ground Truth) ---")
    print(f"Actual Normal Flows:       {results['total_normal_actual']}")
    print(f"Actual Anomalous Flows:    {results['total_anomalies_actual']}")

    # Scenario Breakdown Table
    if "scenario_breakdown" in results:
        print("\n--- Detection Breakdown by Scenario ---")
        print(f"{'SCENARIO':<22}{'TOTAL':<10}{'ISOLATION FOREST':<24}{'RULE DETECTOR':<24}")
        print("-" * 80)
        for scenario, data in sorted(results["scenario_breakdown"].items()):
            total_s = data["total_flows"]
            ml_det = data["ml_detected"]
            ml_pct = data["ml_rate"] * 100
            rb_det = data["rule_detected"]
            rb_pct = data["rule_rate"] * 100

            print(
                f"{scenario:<22}"
                f"{total_s:<10}"
                f"{ml_det}/{total_s} ({ml_pct:>5.1f}%)" + " " * 6 +
                f"{rb_det}/{total_s} ({rb_pct:>5.1f}%)"
            )
        print("-" * 80)

    # Isolation Forest Metrics
    ml = results["isolation_forest_metrics"]
    print("\n--- Model 1: Isolation Forest (Flow Feature Extractor) ---")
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
    print("\n--- Model 2: Rule-Based Detector (Host-Window Aggregator) ---")
    print(f"Total Rule Alerts:         {results['rule_alerts_count']}")
    print(f"True Positives (TP):       {rb['tp']}")
    print(f"False Positives (FP):      {rb['fp']}")
    print(f"True Negatives (TN):       {rb['tn']}")
    print(f"False Negatives (FN):      {rb['fn']}")
    print(f"Precision:                 {rb['precision']:.4f}")
    print(f"Recall (TPR):              {rb['recall']:.4f}")
    print(f"F1-Score:                  {rb['f1_score']:.4f}")
    print(f"False Positive Rate (FPR): {rb['false_positive_rate']:.4f}")
    print(f"Accuracy:                  {rb['accuracy']:.4f}")

    print("\n--- Architectural Comparison & Mismatch Explanation ---")
    print(
        "Notice: The rule-based detector inspects volume aggregated over 10-second windows\n"
        "per host (e.g. 15 distinct ports or 100 SYN packets), whereas Isolation Forest\n"
        "evaluates individual flows based on per-flow feature vectors (rates, counts, durations).\n"
        "For attacks composed of many short, single-packet flows (such as port scans and SYN floods),\n"
        "each individual flow exhibits minimal volume in isolation, requiring higher contamination\n"
        "sensitivity or windowed multi-flow aggregation to match host-level rule detection."
    )
    print("=" * 80)


def main():
    parser = argparse.ArgumentParser(description="Evaluate Isolation Forest and Rule-Based Detectors")
    parser.add_argument(
        "--mode",
        choices=["standard", "rich"],
        default="standard",
        help="Dataset mode to evaluate ('standard' or 'rich')",
    )
    parser.add_argument("--train-seed", type=int, default=42, help="Seed for normal training data")
    parser.add_argument("--eval-seed", type=int, default=100, help="Seed for evaluation data")
    parser.add_argument("--contamination", type=float, default=DEFAULT_CONTAMINATION, help="Contamination rate")
    args = parser.parse_args()

    results = run_evaluation(
        train_seed=args.train_seed,
        eval_seed=args.eval_seed,
        contamination=args.contamination,
        dataset_mode=args.mode,
    )
    print_evaluation_report(results)


if __name__ == "__main__":
    main()
