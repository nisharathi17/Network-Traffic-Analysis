"""
main.py  —  Hybrid IDS pipeline
Usage:
  python main.py <pcap_file>
  python main.py <pcap_file> <normal_pcap>   # explicit normal traffic for ML training
"""
import sys
import os
from packet_parser import parse_pcap
from detector      import detect_all
from ml_detector   import train_model, detect_anomalies
from report        import save_csv, save_chart

OUTPUT_DIR = "output"


def main():
    if len(sys.argv) < 2:
        print("Usage: python main.py <pcap_file> [normal_pcap]")
        sys.exit(1)

    pcap_path    = sys.argv[1]
    normal_path  = sys.argv[2] if len(sys.argv) > 2 else None

    print(f"Parsing {pcap_path} …")
    packets = parse_pcap(pcap_path)
    print(f"  → {len(packets):,} packets parsed")

    # ── Rule-based detection ──────────────────────────────────────
    print("Running rule-based detection …")
    rule_alerts = detect_all(packets)
    print(f"  → {len(rule_alerts)} rule-based alerts")

    # ── ML detection ─────────────────────────────────────────────
    print("Training ML model …")
    if normal_path:
        normal_packets = parse_pcap(normal_path)
        print(f"  Using {len(normal_packets):,} packets from {normal_path}")
    else:
        # Fallback: treat first 30% of traffic as "normal"
        cutoff         = int(len(packets) * 0.3)
        normal_packets = packets[:cutoff]
        print(f"  No normal pcap supplied — using first {len(normal_packets)} packets as baseline")

    model     = train_model(normal_packets)
    ml_alerts = detect_anomalies(model, packets)
    print(f"  → {len(ml_alerts)} ML anomalies detected")

    # ── Combine & output ─────────────────────────────────────────
    all_alerts = sorted(rule_alerts + ml_alerts, key=lambda a: a["time"])
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    save_csv(all_alerts, path=os.path.join(OUTPUT_DIR, "all_alerts.csv"))
    save_chart(packets, all_alerts, path=os.path.join(OUTPUT_DIR, "traffic_report.png"))
    print(f"Done. {len(all_alerts)} total alerts ({len(rule_alerts)} rule + {len(ml_alerts)} ML)")


if __name__ == "__main__":
    main()