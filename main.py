import sys

from packet_parser import parse_pcap, summarize
from detector import detect_all
from report import print_alerts, save_csv, save_chart


def main():
    # Use a supplied PCAP path, or the default sample.
    if len(sys.argv) > 1:
        path = sys.argv[1]
    else:
        path = "data/sample.pcap"

    print("Network Traffic Anomaly Detection")
    print("=" * 40)

    # Step 1: Read and parse the capture.
    packets = parse_pcap(path)

    print(f"\nLoaded {len(packets)} packets from {path}")

    # Step 2: Summarize the network traffic.
    summarize(packets)

    # Step 3: Detect suspicious traffic.
    alerts = detect_all(packets)

    # Step 4: Display and export the results.
    print_alerts(alerts)
    save_csv(alerts)
    save_chart(packets, alerts)

    print("\nAnalysis completed.")


if __name__ == "__main__":
    main()