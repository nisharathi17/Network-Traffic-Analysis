
import sys
import os

from packet_parser import parse_pcap, summarize
from detector import detect_all
from ml_detector import train_model, detect_anomalies
from ml_detector import _extract_windows
from report import print_alerts, save_csv, save_chart

OUTPUT_DIR = "output"


def main():
    if len(sys.argv) > 1:
        path = sys.argv[1]
    else:
        path = "data/sample.pcap"

    # Optional second PCAP containing normal traffic for ML training.
    normal_path = sys.argv[2] if len(sys.argv) > 2 else None

    print("Network Traffic Anomaly Detection — Hybrid IDS")
    print("=" * 50)

    # Step 1: Parse traffic.
    print(f"\nParsing {path}...")
    packets = parse_pcap(path)
    print(f"Loaded {len(packets)} packets.")

    if not packets:
        print("No packets found. Check the PCAP path and file.")
        return

    # Step 2: Summarize traffic.
    summarize(packets)

    # Step 3: Rule-based detection.
    print("\nRunning rule-based detection...")
    rule_alerts = detect_all(packets)
    print(f"Rule-based alerts: {len(rule_alerts)}")

    # Step 4: Train and run ML detector.
    print("\nRunning ML anomaly detection...")
    if normal_path:
        normal_packets = parse_pcap(normal_path)
        print(f"Loaded {len(normal_packets)} baseline packets.")
    else:
        # Fallback only: assumes the first 30% is representative of normal traffic.
        cutoff = int(len(packets) * 0.5)
        normal_packets = packets[:cutoff]
        times, features = _extract_windows(normal_packets)
        print("Window count:", len(features))
        print(
            "No normal PCAP supplied; using the first "
            f"{len(normal_packets)} packets as the training baseline."
        )

    try:
        model = train_model(normal_packets)
        ml_alerts = detect_anomalies(model, packets)
        print(f"ML anomalies: {len(ml_alerts)}")
    except ValueError as error:
        print(f"ML detection skipped: {error}")
        ml_alerts = []

    # Step 5: Merge and sort alerts.
    all_alerts = sorted(
        rule_alerts + ml_alerts,
        key=lambda alert: alert["time"]
    )

    # Step 6: Display and export results.
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    print("\nCombined detection results:")
    print_alerts(all_alerts)

    save_csv(all_alerts, path=os.path.join(OUTPUT_DIR, "all_alerts.csv"))
    save_chart(
        packets,
        all_alerts,
        path=os.path.join(OUTPUT_DIR, "traffic_report.png")
    )

    print(f"\nAnalysis completed. Total alerts: {len(all_alerts)}")


if __name__ == "__main__":
    main()
