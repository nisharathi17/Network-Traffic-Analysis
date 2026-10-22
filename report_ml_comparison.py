"""Report generation module for Machine Learning vs Rule-Based detector comparison.

Exports evaluation metrics to:
- CSV: `output/ml_comparison.csv`
- Chart: `output/ml_comparison.png`

Reads from `data/eval_window_results.json` (or calls `run_window_evaluation()` if missing)
without altering existing datasets or previous report outputs.
"""

import argparse
import csv
import json
import os
from typing import Any, Dict, Optional

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


def load_evaluation_results(
    results_path: str = "data/eval_window_results.json",
) -> Dict[str, Any]:
    """Load window evaluation results from JSON, or recompute if file is missing.

    Args:
        results_path: Path to evaluation results JSON file.

    Returns:
        Dictionary of evaluation results containing window_ml_metrics and rule_based_metrics.
    """
    if os.path.exists(results_path):
        with open(results_path, "r", encoding="utf-8") as f:
            return json.load(f)

    # If results file does not exist, compute dynamically without modifying files
    from evaluate_window_ml import run_window_evaluation
    print(f"Results file '{results_path}' not found. Computing evaluation dynamically...")
    return run_window_evaluation(output_json=None)


def generate_comparison_csv(
    results: Dict[str, Any],
    output_path: str = "output/ml_comparison.csv",
) -> str:
    """Export detector performance comparison to a CSV file.

    Compares Isolation Forest and Rule-Based Detector across:
    - Confusion Matrix (TP, FP, TN, FN)
    - Classification Metrics (Precision, Recall, F1 Score)
    - Rates & Accuracy (False Positive Rate, Accuracy)

    Args:
        results: Dictionary containing 'window_ml_metrics' and 'rule_based_metrics'.
        output_path: Target CSV file path.

    Returns:
        Path to the saved CSV file.
    """
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

    ml = results.get("window_ml_metrics", {})
    rb = results.get("rule_based_metrics", {})

    fieldnames = [
        "model",
        "tp",
        "fp",
        "tn",
        "fn",
        "precision",
        "recall",
        "f1_score",
        "false_positive_rate",
        "accuracy",
    ]

    rows = [
        {
            "model": "Isolation Forest (Window ML)",
            "tp": ml.get("tp", 0),
            "fp": ml.get("fp", 0),
            "tn": ml.get("tn", 0),
            "fn": ml.get("fn", 0),
            "precision": f"{ml.get('precision', 0.0):.4f}",
            "recall": f"{ml.get('recall', 0.0):.4f}",
            "f1_score": f"{ml.get('f1_score', 0.0):.4f}",
            "false_positive_rate": f"{ml.get('false_positive_rate', 0.0):.4f}",
            "accuracy": f"{ml.get('accuracy', 0.0):.4f}",
        },
        {
            "model": "Rule-Based Detector",
            "tp": rb.get("tp", 0),
            "fp": rb.get("fp", 0),
            "tn": rb.get("tn", 0),
            "fn": rb.get("fn", 0),
            "precision": f"{rb.get('precision', 0.0):.4f}",
            "recall": f"{rb.get('recall', 0.0):.4f}",
            "f1_score": f"{rb.get('f1_score', 0.0):.4f}",
            "false_positive_rate": f"{rb.get('false_positive_rate', 0.0):.4f}",
            "accuracy": f"{rb.get('accuracy', 0.0):.4f}",
        },
    ]

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    print(f"Saved ML comparison CSV to: {output_path}")
    return output_path


def generate_comparison_chart(
    results: Dict[str, Any],
    output_path: str = "output/ml_comparison.png",
) -> str:
    """Generate and save a grouped bar chart comparing Precision, Recall, and F1 Score.

    Args:
        results: Dictionary containing 'window_ml_metrics' and 'rule_based_metrics'.
        output_path: Target PNG file path.

    Returns:
        Path to the saved PNG chart.
    """
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

    ml = results.get("window_ml_metrics", {})
    rb = results.get("rule_based_metrics", {})

    metrics = ["Precision", "Recall", "F1 Score"]
    ml_scores = [
        float(ml.get("precision", 0.0)),
        float(ml.get("recall", 0.0)),
        float(ml.get("f1_score", 0.0)),
    ]
    rb_scores = [
        float(rb.get("precision", 0.0)),
        float(rb.get("recall", 0.0)),
        float(rb.get("f1_score", 0.0)),
    ]

    x = np.arange(len(metrics))
    bar_width = 0.35

    fig, ax = plt.subplots(figsize=(9, 5.5))

    # Clean complementary colors matching technical report aesthetics
    color_ml = "#1f77b4"  # Modern Steel Blue
    color_rb = "#ff7f0e"  # Vivid Safety Amber

    rects1 = ax.bar(
        x - bar_width / 2,
        ml_scores,
        bar_width,
        label="Isolation Forest (Window ML)",
        color=color_ml,
        edgecolor="#0f3c5c",
        linewidth=1.2,
    )
    rects2 = ax.bar(
        x + bar_width / 2,
        rb_scores,
        bar_width,
        label="Rule-Based Detector",
        color=color_rb,
        edgecolor="#8c4405",
        linewidth=1.2,
    )

    # Axis labels, title, and styling
    ax.set_ylabel("Score (0.0 - 1.0)", fontsize=11)
    ax.set_title(
        "Detection Performance: Window-Level Isolation Forest vs. Rule-Based Detector",
        fontsize=12,
        fontweight="bold",
        pad=15,
    )
    ax.set_xticks(x)
    ax.set_xticklabels(metrics, fontsize=11)
    ax.set_ylim(0, 1.18)
    ax.legend(loc="upper right", framealpha=0.95, fontsize=10)
    ax.grid(axis="y", linestyle="--", alpha=0.5)

    # Numerical value annotations on top of each bar
    ax.bar_label(rects1, padding=3, fmt="%.3f", fontsize=10, fontweight="bold")
    ax.bar_label(rects2, padding=3, fmt="%.3f", fontsize=10, fontweight="bold")

    plt.tight_layout()
    plt.savefig(output_path, dpi=300)
    plt.close(fig)

    print(f"Saved ML comparison chart to: {output_path}")
    return output_path


def generate_ml_alerts_csv(
    results: Dict[str, Any],
    output_path: str = "output/ml_alerts.csv",
) -> str:
    """Export windows predicted as anomalous by the Isolation Forest to a CSV file.

    Reads ``ml_alerts_windows`` from the evaluation results dict.  Each row
    represents one (window_index, destination_host) entity that the model
    classified as an anomaly.  ``actual_label`` is the ground-truth label
    derived from generator metadata at evaluation time — it is an
    evaluation-only field and was never seen by the model during training.

    Args:
        results: Dictionary containing 'ml_alerts_windows' produced by
            ``run_window_evaluation()`` or loaded from
            ``data/eval_window_results.json``.
        output_path: Target CSV file path.

    Returns:
        Path to the saved CSV file.
    """
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

    alerts = results.get("ml_alerts_windows", [])

    fieldnames = [
        "window_index",
        "destination_host",
        "start_time",
        "end_time",
        "anomaly_score",
        "ml_prediction",
        "actual_label",
        "packet_count",
        "total_bytes",
        "unique_src_ips",
        "unique_dst_ports",
        "tcp_syn_count",
        "icmp_count",
    ]

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in alerts:
            writer.writerow({
                "window_index": row.get("window_index", ""),
                "destination_host": row.get("destination_host", ""),
                "start_time": f"{row.get('start_time', 0.0):.1f}",
                "end_time": f"{row.get('end_time', 0.0):.1f}",
                "anomaly_score": f"{row.get('anomaly_score', 0.0):.6f}",
                "ml_prediction": row.get("ml_prediction", "anomaly"),
                "actual_label": row.get("actual_label", ""),
                "packet_count": int(row.get("packet_count", 0)),
                "total_bytes": int(row.get("total_bytes", 0)),
                "unique_src_ips": int(row.get("unique_src_ips", 0)),
                "unique_dst_ports": int(row.get("unique_dst_ports", 0)),
                "tcp_syn_count": int(row.get("tcp_syn_count", 0)),
                "icmp_count": int(row.get("icmp_count", 0)),
            })

    print(f"Saved ML alerts CSV to: {output_path} ({len(alerts)} anomalous window(s))")
    return output_path


def generate_reports(
    results_path: str = "data/eval_window_results.json",
    csv_path: str = "output/ml_comparison.csv",
    png_path: str = "output/ml_comparison.png",
    alerts_csv_path: str = "output/ml_alerts.csv",
) -> Dict[str, str]:
    """Load evaluation results and generate comparison CSV, chart, and ML alerts CSV.

    Args:
        results_path: Path to evaluation results JSON file.
        csv_path: Target path for comparison CSV.
        png_path: Target path for comparison chart PNG.
        alerts_csv_path: Target path for ML-flagged anomaly windows CSV.

    Returns:
        Dictionary with 'csv', 'chart', and 'alerts_csv' file paths.
    """
    results = load_evaluation_results(results_path)
    csv_file = generate_comparison_csv(results, output_path=csv_path)
    chart_file = generate_comparison_chart(results, output_path=png_path)
    alerts_file = generate_ml_alerts_csv(results, output_path=alerts_csv_path)
    return {"csv": csv_file, "chart": chart_file, "alerts_csv": alerts_file}


def main():
    parser = argparse.ArgumentParser(description="Generate ML vs Rule Comparison Reports")
    parser.add_argument(
        "--results-json",
        default="data/eval_window_results.json",
        help="Path to evaluation results JSON",
    )
    parser.add_argument(
        "--csv-output",
        default="output/ml_comparison.csv",
        help="Path to save comparison CSV",
    )
    parser.add_argument(
        "--png-output",
        default="output/ml_comparison.png",
        help="Path to save comparison chart PNG",
    )
    parser.add_argument(
        "--alerts-csv-output",
        default="output/ml_alerts.csv",
        help="Path to save ML-flagged anomaly windows CSV",
    )
    args = parser.parse_args()

    generate_reports(
        results_path=args.results_json,
        csv_path=args.csv_output,
        png_path=args.png_output,
        alerts_csv_path=args.alerts_csv_output,
    )


if __name__ == "__main__":
    main()
