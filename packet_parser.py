from collections import Counter
from scapy.all import rdpcap, IP, TCP, UDP, ICMP


def parse_pcap(path):
    """Read a pcap file and return a list of packet dictionaries."""
    packets = []
    for pkt in rdpcap(path):
        if IP not in pkt:          # skip non-IP packets (e.g. ARP)
            continue
        info = {
            "time": float(pkt.time),
            "src": pkt[IP].src,
            "dst": pkt[IP].dst,
            "proto": "OTHER",
            "sport": None,
            "dport": None,
            "flags": "",
            "length": len(pkt),
        }
        if TCP in pkt:
            info["proto"] = "TCP"
            info["sport"] = pkt[TCP].sport
            info["dport"] = pkt[TCP].dport
            info["flags"] = str(pkt[TCP].flags)   # e.g. "S", "SA", "A"
        elif UDP in pkt:
            info["proto"] = "UDP"
            info["sport"] = pkt[UDP].sport
            info["dport"] = pkt[UDP].dport
        elif ICMP in pkt:
            info["proto"] = "ICMP"
        packets.append(info)
    return packets


def summarize(packets):
    """Print a short overview of the traffic."""
    print("\n--- Traffic summary ---")
    print("Total packets:", len(packets))
    print("By protocol:", dict(Counter(p["proto"] for p in packets)))
    print("Top 3 senders:")
    for ip, n in Counter(p["src"] for p in packets).most_common(3):
        print(f"  {ip}: {n} packets")