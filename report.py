import csv
import os
from collections import Counter
from datetime import datetime

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def format_time(timestamp):
    """Convert a Unix timestamp into a readable time."""
    return datetime.fromtimestamp(timestamp).strftime("%H:%M:%S")


def print_alerts(alerts):
    """Display detected anomalies in the terminal."""

    print("\n--- Detected Alerts ---")

    if not alerts:
        print("No anomalies detected.")
        return

    print(
        f"{'TIME':<12}"
        f"{'TYPE':<15}"
        f"{'SOURCE':<20}"
        f"{'TARGET':<25}"
        f"DETAIL"
    )

    print("-" * 95)

    for alert in alerts:
        print(
            f"{format_time(alert['time']):<12}"
            f"{alert['type']:<15}"
            f"{alert['source']:<20}"
            f"{alert['target']:<25}"
            f"{alert['detail']}"
        )

    print("-" * 95)
    print(f"Total alerts: {len(alerts)}")


def save_csv(alerts, path="output/alerts.csv"):
    """Export alerts to a CSV file."""

    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)

        writer.writerow([
            "time",
            "type",
            "source",
            "target",
            "detail"
        ])

        for alert in alerts:
            writer.writerow([
                format_time(alert["time"]),
                alert["type"],
                alert["source"],
                alert["target"],
                alert["detail"]
            ])

    print(f"Saved alert report to {path}")


def save_chart(packets, alerts, path="output/traffic.png"):
    """Create a graph showing packet volume over time."""

    if not packets:
        print("No packets available to create a chart.")
        return

    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    start_time = min(packet["time"] for packet in packets)

    # Count packets in each second relative to the capture start.
    packet_counts = Counter(
        int(packet["time"] - start_time)
        for packet in packets
    )

    seconds = list(range(max(packet_counts) + 1))

    counts = [
        packet_counts.get(second, 0)
        for second in seconds
    ]

    plt.figure(figsize=(12, 5))

    plt.plot(
        seconds,
        counts,
        label="Packets per second"
    )

    # Mark detected alert times on the graph.
    for index, alert in enumerate(alerts):
        alert_second = alert["time"] - start_time

        plt.axvline(
            x=alert_second,
            linestyle="--",
            alpha=0.7,
            label=(
                "Detected alert"
                if index == 0
                else None
            )
        )

    plt.xlabel("Seconds since capture start")
    plt.ylabel("Number of packets")
    plt.title("Network Traffic and Detected Anomalies")
    plt.legend()
    plt.grid(True, alpha=0.3)
    plt.tight_layout()

    plt.savefig(path, dpi=150)
    plt.close()

    print(f"Saved traffic chart to {path}")