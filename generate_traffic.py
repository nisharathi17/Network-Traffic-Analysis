"""Synthetic network traffic generator for anomaly detection benchmarking.

Generates reproducible PCAP files for testing rule-based detectors and training/evaluating
machine learning flow anomaly detection models (e.g. Isolation Forest).

Dataset Design & Ground-Truth Mapping:
--------------------------------------
1. Normal Training Dataset:
   - Generated using a dedicated random seed and pure benign traffic templates (web, DNS,
     TCP data, ICMP echo).
   - Guaranteed to contain ZERO attack packets or attack flows.
2. Evaluation Dataset:
   - Generated with an independent random seed and separate time window to prevent
     flow sharing or data leakage.
   - Contains a mix of normal traffic and three explicit attack scenarios:
     * Port Scan: Sequential port probing against victim host.
     * SYN Flood: High-rate TCP SYN segments to victim port 80 from spoofed IPs.
     * ICMP Flood: High-rate ICMP echo request packets to victim host.
3. Ground-Truth Mapping:
   - Ground truth is established at generation time based on known scenario origins,
     completely independent of `detector.py`.
   - Flow-level label: A bidirectional flow is labeled as an attack/anomaly if ANY
     packet in that flow was produced by an attack generator. If all packets are benign,
     the flow is labeled as 'normal'.

Limitations of Synthetic Data:
------------------------------
- Low feature diversity: Simplified traffic patterns do not exhibit real-world payload
  distributions, full TCP state transitions, or complex application layer protocols.
- Periodic regularity: Attack packet inter-arrival times are artificially regular, making
  them easier to detect than real-world attacks with jitter or stealth evasion.
- Overfitting risk: Models achieving high metrics on this synthetic data will not
  directly generalize to heterogeneous enterprise or ISP network traffic.
"""

import argparse
import json
import os
import random
import time
from typing import Any, Dict, List, Optional, Tuple

from scapy.all import ICMP, IP, TCP, UDP, Packet, Raw, wrpcap

from flow_features import get_flow_key, group_flows


# Default hosts
DEFAULT_SERVER = "192.168.1.1"
DEFAULT_VICTIM = "192.168.1.5"
DEFAULT_HOST_POOL = [f"192.168.1.{i}" for i in range(10, 30)]


def create_packet_record(
    pkt: Packet,
    timestamp: float,
    scenario: str,
    is_attack: bool,
) -> Tuple[Packet, Dict[str, Any]]:
    """Attach timestamp to Scapy packet and build a ground-truth metadata record."""
    pkt.time = timestamp

    sport = None
    dport = None
    flags = ""
    proto = "OTHER"

    if TCP in pkt:
        proto = "TCP"
        sport = int(pkt[TCP].sport)
        dport = int(pkt[TCP].dport)
        flags = str(pkt[TCP].flags)
    elif UDP in pkt:
        proto = "UDP"
        sport = int(pkt[UDP].sport)
        dport = int(pkt[UDP].dport)
    elif ICMP in pkt:
        proto = "ICMP"

    metadata = {
        "time": float(timestamp),
        "src": pkt[IP].src,
        "dst": pkt[IP].dst,
        "proto": proto,
        "sport": sport,
        "dport": dport,
        "flags": flags,
        "length": len(pkt),
        "scenario": scenario,
        "is_attack": is_attack,
    }
    return pkt, metadata


def generate_normal_traffic(
    count: int = 200,
    start_time: float = 0.0,
    duration: float = 60.0,
    rng: Optional[random.Random] = None,
    hosts: Optional[List[str]] = None,
    server: str = DEFAULT_SERVER,
) -> List[Tuple[Packet, Dict[str, Any]]]:
    """Generate benign background traffic: web, DNS, TCP data, and ICMP pings."""
    if rng is None:
        rng = random.Random(1)
    if hosts is None:
        hosts = DEFAULT_HOST_POOL

    records = []
    for _ in range(count):
        timestamp = start_time + rng.uniform(0, duration)
        src = rng.choice(hosts)
        sport = rng.randint(40000, 60000)
        kind = rng.choice(["web", "dns", "data", "ping"])

        if kind == "web":
            pkt = (
                IP(src=src, dst=server)
                / TCP(sport=sport, dport=rng.choice([80, 443]), flags="S")
            )
        elif kind == "dns":
            pkt = (
                IP(src=src, dst=server)
                / UDP(sport=sport, dport=53)
            )
        elif kind == "data":
            pkt = (
                IP(src=src, dst=server)
                / TCP(sport=sport, dport=80, flags="PA")
            )
        else:
            pkt = IP(src=src, dst=server) / ICMP()

        records.append(create_packet_record(pkt, timestamp, scenario="normal", is_attack=False))

    return records


def generate_port_scan_traffic(
    count: int = 100,
    start_time: float = 20.0,
    rate_interval: float = 0.05,
    attacker_ip: str = "10.0.0.66",
    victim_ip: str = DEFAULT_VICTIM,
    sport: int = 44444,
) -> List[Tuple[Packet, Dict[str, Any]]]:
    """Generate synthetic port scan traffic from a single attacker to victim."""
    records = []
    for i in range(count):
        timestamp = start_time + i * rate_interval
        pkt = (
            IP(src=attacker_ip, dst=victim_ip)
            / TCP(sport=sport, dport=i + 1, flags="S")
        )
        records.append(create_packet_record(pkt, timestamp, scenario="port_scan", is_attack=True))
    return records


def generate_syn_flood_traffic(
    count: int = 300,
    start_time: float = 35.0,
    rate_interval: float = 0.01,
    victim_ip: str = DEFAULT_VICTIM,
    dport: int = 80,
    rng: Optional[random.Random] = None,
) -> List[Tuple[Packet, Dict[str, Any]]]:
    """Generate synthetic SYN flood traffic targeting a specific port."""
    if rng is None:
        rng = random.Random(1)

    records = []
    for i in range(count):
        src = f"203.0.113.{rng.randint(1, 254)}"
        timestamp = start_time + i * rate_interval
        sport = rng.randint(1024, 65535)
        pkt = (
            IP(src=src, dst=victim_ip)
            / TCP(sport=sport, dport=dport, flags="S")
        )
        records.append(create_packet_record(pkt, timestamp, scenario="syn_flood", is_attack=True))
    return records


def generate_bidirectional_tcp_session(
    client_ip: str,
    server_ip: str,
    client_port: int,
    server_port: int = 80,
    start_time: float = 0.0,
    payload_size: int = 800,
    rng: Optional[random.Random] = None,
    scenario: str = "normal",
    is_attack: bool = False,
) -> List[Tuple[Packet, Dict[str, Any]]]:
    """Generate a realistic bidirectional TCP session with handshake, data, and teardown."""
    records = []
    t = start_time

    # 1. Handshake: SYN (Client -> Server)
    pkt_syn = IP(src=client_ip, dst=server_ip) / TCP(sport=client_port, dport=server_port, flags="S", seq=1000)
    records.append(create_packet_record(pkt_syn, t, scenario=scenario, is_attack=is_attack))

    # 2. Handshake: SYN-ACK (Server -> Client)
    t += 0.008
    pkt_sa = IP(src=server_ip, dst=client_ip) / TCP(sport=server_port, dport=client_port, flags="SA", seq=5000, ack=1001)
    records.append(create_packet_record(pkt_sa, t, scenario=scenario, is_attack=is_attack))

    # 3. Handshake: ACK (Client -> Server)
    t += 0.005
    pkt_ack = IP(src=client_ip, dst=server_ip) / TCP(sport=client_port, dport=server_port, flags="A", seq=1001, ack=5001)
    records.append(create_packet_record(pkt_ack, t, scenario=scenario, is_attack=is_attack))

    # 4. Request: HTTP GET / Data (Client -> Server)
    t += 0.010
    req_payload = b"GET /data HTTP/1.1\r\nHost: server\r\n\r\n"
    pkt_req = IP(src=client_ip, dst=server_ip) / TCP(sport=client_port, dport=server_port, flags="PA", seq=1001, ack=5001) / Raw(req_payload)
    records.append(create_packet_record(pkt_req, t, scenario=scenario, is_attack=is_attack))

    # 5. Response: Data transfer segment 1 (Server -> Client)
    t += 0.020
    chunk_len = max(1, payload_size // 2)
    resp_chunk = b"X" * chunk_len
    pkt_resp1 = IP(src=server_ip, dst=client_ip) / TCP(sport=server_port, dport=client_port, flags="PA", seq=5001, ack=1001 + len(req_payload)) / Raw(resp_chunk)
    records.append(create_packet_record(pkt_resp1, t, scenario=scenario, is_attack=is_attack))

    # 6. Response: Data transfer segment 2 (Server -> Client)
    t += 0.015
    pkt_resp2 = IP(src=server_ip, dst=client_ip) / TCP(sport=server_port, dport=client_port, flags="PA", seq=5001 + len(resp_chunk), ack=1001 + len(req_payload)) / Raw(resp_chunk)
    records.append(create_packet_record(pkt_resp2, t, scenario=scenario, is_attack=is_attack))

    # 7. Teardown: FIN-ACK (Client -> Server)
    t += 0.025
    pkt_fin1 = IP(src=client_ip, dst=server_ip) / TCP(sport=client_port, dport=server_port, flags="FA", seq=1001 + len(req_payload), ack=5001 + 2 * len(resp_chunk))
    records.append(create_packet_record(pkt_fin1, t, scenario=scenario, is_attack=is_attack))

    # 8. Teardown: FIN-ACK (Server -> Client)
    t += 0.008
    pkt_fin2 = IP(src=server_ip, dst=client_ip) / TCP(sport=server_port, dport=client_port, flags="FA", seq=5001 + 2 * len(resp_chunk), ack=1002 + len(req_payload))
    records.append(create_packet_record(pkt_fin2, t, scenario=scenario, is_attack=is_attack))

    # 9. Final ACK (Client -> Server)
    t += 0.005
    pkt_last_ack = IP(src=client_ip, dst=server_ip) / TCP(sport=client_port, dport=server_port, flags="A", seq=1002 + len(req_payload), ack=5002 + 2 * len(resp_chunk))
    records.append(create_packet_record(pkt_last_ack, t, scenario=scenario, is_attack=is_attack))

    return records


def generate_dns_transaction(
    client_ip: str,
    dns_server_ip: str,
    client_port: int,
    start_time: float = 0.0,
    scenario: str = "normal",
    is_attack: bool = False,
) -> List[Tuple[Packet, Dict[str, Any]]]:
    """Generate a bidirectional DNS query/response pair."""
    records = []
    # Query: Client -> Server:53
    query_pkt = IP(src=client_ip, dst=dns_server_ip) / UDP(sport=client_port, dport=53) / Raw(b"\x00\x01query")
    records.append(create_packet_record(query_pkt, start_time, scenario=scenario, is_attack=is_attack))

    # Response: Server:53 -> Client
    resp_pkt = IP(src=dns_server_ip, dst=client_ip) / UDP(sport=53, dport=client_port) / Raw(b"\x00\x01response_data_with_answers")
    records.append(create_packet_record(resp_pkt, start_time + 0.015, scenario=scenario, is_attack=is_attack))
    return records


def generate_icmp_transaction(
    client_ip: str,
    server_ip: str,
    start_time: float = 0.0,
    scenario: str = "normal",
    is_attack: bool = False,
) -> List[Tuple[Packet, Dict[str, Any]]]:
    """Generate a bidirectional ICMP echo request and reply."""
    records = []
    req_pkt = IP(src=client_ip, dst=server_ip) / ICMP(type=8)
    records.append(create_packet_record(req_pkt, start_time, scenario=scenario, is_attack=is_attack))

    rep_pkt = IP(src=server_ip, dst=client_ip) / ICMP(type=0)
    records.append(create_packet_record(rep_pkt, start_time + 0.006, scenario=scenario, is_attack=is_attack))
    return records


def generate_rich_normal_traffic(
    target_sessions: int = 40,
    start_time: float = 0.0,
    duration: float = 60.0,
    rng: Optional[random.Random] = None,
    hosts: Optional[List[str]] = None,
    servers: Optional[List[str]] = None,
) -> List[Tuple[Packet, Dict[str, Any]]]:
    """Generate varied, realistic benign network traffic.

    Includes:
    - Multi-packet bidirectional TCP web sessions with full handshakes and payloads
    - Bidirectional DNS query/response transactions
    - Bidirectional ICMP echo request/reply transactions
    - Traffic directed to multiple destinations including DEFAULT_SERVER and DEFAULT_VICTIM
    """
    if rng is None:
        rng = random.Random(1)
    if hosts is None:
        hosts = DEFAULT_HOST_POOL
    if servers is None:
        # Legitimate traffic directed to both primary server and victim IP
        servers = [DEFAULT_SERVER, DEFAULT_VICTIM, "192.168.1.254"]

    records = []
    allocated_ports = set()

    for s_idx in range(target_sessions):
        t_session = start_time + rng.uniform(0.0, max(0.1, duration - 2.0))
        src = rng.choice(hosts)
        dst = rng.choice(servers)

        # Allocate unique ephemeral port per session to prevent accidental flow collision
        while True:
            sport = rng.randint(40000, 60000)
            if (src, sport) not in allocated_ports:
                allocated_ports.add((src, sport))
                break

        kind = rng.choice(["web", "web", "dns", "ping", "bulk"])

        if kind == "web":
            server_port = rng.choice([80, 443])
            payload = rng.randint(400, 1200)
            records.extend(generate_bidirectional_tcp_session(
                client_ip=src,
                server_ip=dst,
                client_port=sport,
                server_port=server_port,
                start_time=t_session,
                payload_size=payload,
                rng=rng,
            ))
        elif kind == "bulk":
            server_port = 80
            payload = rng.randint(1200, 2400)
            records.extend(generate_bidirectional_tcp_session(
                client_ip=src,
                server_ip=dst,
                client_port=sport,
                server_port=server_port,
                start_time=t_session,
                payload_size=payload,
                rng=rng,
            ))
        elif kind == "dns":
            records.extend(generate_dns_transaction(
                client_ip=src,
                dns_server_ip=dst,
                client_port=sport,
                start_time=t_session,
            ))
        else:  # ping
            records.extend(generate_icmp_transaction(
                client_ip=src,
                server_ip=dst,
                start_time=t_session,
            ))

    return records


def generate_slow_port_scan_traffic(
    count: int = 30,
    start_time: float = 10.0,
    rate_interval: float = 1.8,
    attacker_ip: str = "10.0.0.88",
    victim_ip: str = DEFAULT_VICTIM,
    sport: int = 55555,
) -> List[Tuple[Packet, Dict[str, Any]]]:
    """Generate a low-and-slow port scan staying below the 15-ports/10s rule threshold.

    At 1 probe every 1.8 seconds, at most ~6 destination ports are probed in any 10-second
    window, evading rule detection (PORT_SCAN_LIMIT = 15).
    """
    records = []
    for i in range(count):
        timestamp = start_time + i * rate_interval
        pkt = (
            IP(src=attacker_ip, dst=victim_ip)
            / TCP(sport=sport, dport=i + 1, flags="S")
        )
        records.append(create_packet_record(pkt, timestamp, scenario="slow_port_scan", is_attack=True))
    return records


def generate_low_rate_syn_flood_traffic(
    count: int = 80,
    start_time: float = 10.0,
    rate_interval: float = 0.35,
    victim_ip: str = DEFAULT_VICTIM,
    dport: int = 80,
    rng: Optional[random.Random] = None,
) -> List[Tuple[Packet, Dict[str, Any]]]:
    """Generate a low-rate SYN flood staying below the 100-packets/10s rule threshold.

    At 1 SYN packet every 0.35 seconds (~2.8 pkts/sec), at most ~29 packets arrive in any
    10-second window, evading rule detection (SYN_FLOOD_LIMIT = 100).
    """
    if rng is None:
        rng = random.Random(1)

    records = []
    for i in range(count):
        src = f"203.0.113.{rng.randint(1, 254)}"
        timestamp = start_time + i * rate_interval
        sport = rng.randint(1024, 65535)
        pkt = (
            IP(src=src, dst=victim_ip)
            / TCP(sport=sport, dport=dport, flags="S")
        )
        records.append(create_packet_record(pkt, timestamp, scenario="low_rate_syn_flood", is_attack=True))
    return records


def generate_icmp_flood_traffic(
    count: int = 120,
    start_time: float = 45.0,
    rate_interval: float = 0.02,
    attacker_ip: str = "10.0.0.77",
    victim_ip: str = DEFAULT_VICTIM,
) -> List[Tuple[Packet, Dict[str, Any]]]:
    """Generate synthetic ICMP flood traffic targeting a victim."""
    records = []
    for i in range(count):
        timestamp = start_time + i * rate_interval
        pkt = IP(src=attacker_ip, dst=victim_ip) / ICMP()
        records.append(create_packet_record(pkt, timestamp, scenario="icmp_flood", is_attack=True))
    return records



def map_packet_labels_to_flows(
    packet_records: List[Tuple[Packet, Dict[str, Any]]],
    inactivity_timeout: float = 60.0,
) -> List[Dict[str, Any]]:
    """Map packet-level scenario labels to flow-level evaluation ground-truth labels.

    Rule: If any packet in the flow was generated by an attack scenario, the flow
    is labeled as an attack with that attack scenario type. If all packets are benign,
    the flow is labeled as 'normal'.
    """
    packet_dicts = [meta for _, meta in packet_records]
    flow_segments = group_flows(packet_dicts, inactivity_timeout=inactivity_timeout)

    labeled_flows = []
    for segment in flow_segments:
        flow_key = get_flow_key(segment[0])
        scenarios = {p["scenario"] for p in segment}
        attack_types = [s for s in scenarios if s != "normal"]
        is_attack = len(attack_types) > 0

        attack_type = attack_types[0] if is_attack else "normal"
        attack_packet_count = sum(1 for p in segment if p.get("is_attack"))
        total_packet_count = len(segment)

        labeled_flows.append({
            "flow_key": flow_key,
            "start_time": segment[0]["time"],
            "end_time": segment[-1]["time"],
            "packet_count": total_packet_count,
            "attack_packet_count": attack_packet_count,
            "is_anomaly": is_attack,
            "attack_type": attack_type,
            "scenarios_present": sorted(list(scenarios)),
        })

    return labeled_flows


def generate_sample_pcap(
    output_path: str = "data/sample.pcap",
    seed: int = 1,
    start_time: Optional[float] = None,
) -> List[Packet]:
    """Generate the standard 720-packet sample PCAP with backward-compatible composition."""
    if start_time is None:
        start_time = float(int(time.time() // 10) * 10)

    rng = random.Random(seed)

    records: List[Tuple[Packet, Dict[str, Any]]] = []
    records.extend(generate_normal_traffic(count=200, start_time=start_time, rng=rng))
    records.extend(generate_port_scan_traffic(count=100, start_time=start_time + 20))
    records.extend(generate_syn_flood_traffic(count=300, start_time=start_time + 35, rng=rng))
    records.extend(generate_icmp_flood_traffic(count=120, start_time=start_time + 45))

    # Sort packets strictly by timestamp
    records.sort(key=lambda r: float(r[0].time))
    packets = [r[0] for r in records]

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    wrpcap(output_path, packets)

    print(f"Saved {len(packets)} packets to {output_path}")
    print("Normal packets: 200")
    print("Port scan packets: 100")
    print("SYN flood packets: 300")
    print("ICMP flood packets: 120")
    return packets


def generate_training_dataset(
    output_pcap: str = "data/train_normal.pcap",
    count: int = 500,
    seed: int = 42,
    start_time: float = 0.0,
    duration: float = 120.0,
) -> Tuple[List[Packet], List[Dict[str, Any]]]:
    """Generate a clean, normal-only training dataset with ZERO attack traffic."""
    rng = random.Random(seed)
    records = generate_normal_traffic(
        count=count,
        start_time=start_time,
        duration=duration,
        rng=rng,
    )
    records.sort(key=lambda r: float(r[0].time))
    packets = [r[0] for r in records]

    os.makedirs(os.path.dirname(output_pcap) or ".", exist_ok=True)
    wrpcap(output_pcap, packets)

    metadata = [r[1] for r in records]
    return packets, metadata


def generate_evaluation_dataset(
    output_pcap: str = "data/eval_mixed.pcap",
    labels_path: Optional[str] = "data/eval_labels.json",
    seed: int = 100,
    start_time: float = 1000.0,
    normal_count: int = 200,
    port_scan_count: int = 100,
    syn_flood_count: int = 300,
    icmp_flood_count: int = 120,
) -> Tuple[List[Packet], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Generate a held-out evaluation dataset containing normal traffic and all 3 attack types."""
    rng = random.Random(seed)

    records: List[Tuple[Packet, Dict[str, Any]]] = []
    records.extend(generate_normal_traffic(
        count=normal_count,
        start_time=start_time,
        duration=60.0,
        rng=rng,
    ))
    records.extend(generate_port_scan_traffic(
        count=port_scan_count,
        start_time=start_time + 20.0,
    ))
    records.extend(generate_syn_flood_traffic(
        count=syn_flood_count,
        start_time=start_time + 35.0,
        rng=rng,
    ))
    records.extend(generate_icmp_flood_traffic(
        count=icmp_flood_count,
        start_time=start_time + 45.0,
    ))

    records.sort(key=lambda r: float(r[0].time))
    packets = [r[0] for r in records]

    os.makedirs(os.path.dirname(output_pcap) or ".", exist_ok=True)
    wrpcap(output_pcap, packets)

    packet_metadata = [r[1] for r in records]
    flow_labels = map_packet_labels_to_flows(records)

    if labels_path:
        os.makedirs(os.path.dirname(labels_path) or ".", exist_ok=True)
        # Convert flow key tuples to string representation for clean JSON serialization
        serializable_flows = []
        for flow in flow_labels:
            serializable_flows.append({
                **flow,
                "flow_key": str(flow["flow_key"]),
            })
        with open(labels_path, "w", encoding="utf-8") as f:
            json.dump({
                "seed": seed,
                "total_packets": len(packets),
                "total_flows": len(flow_labels),
                "attack_flows": sum(1 for f in flow_labels if f["is_anomaly"]),
                "normal_flows": sum(1 for f in flow_labels if not f["is_anomaly"]),
                "flow_labels": serializable_flows,
            }, f, indent=2)

    return packets, packet_metadata, flow_labels


def generate_rich_training_dataset(
    output_pcap: str = "data/train_rich_normal.pcap",
    target_sessions: int = 50,
    seed: int = 42,
    start_time: float = 0.0,
    duration: float = 120.0,
) -> Tuple[List[Packet], List[Dict[str, Any]]]:
    """Generate a clean normal-only training dataset using rich multi-packet traffic."""
    rng = random.Random(seed)
    records = generate_rich_normal_traffic(
        target_sessions=target_sessions,
        start_time=start_time,
        duration=duration,
        rng=rng,
    )
    records.sort(key=lambda r: float(r[0].time))
    packets = [r[0] for r in records]

    os.makedirs(os.path.dirname(output_pcap) or ".", exist_ok=True)
    wrpcap(output_pcap, packets)

    metadata = [r[1] for r in records]
    return packets, metadata


def generate_rich_evaluation_dataset(
    output_pcap: str = "data/eval_rich_mixed.pcap",
    labels_path: Optional[str] = "data/eval_rich_labels.json",
    seed: int = 100,
    start_time: float = 1000.0,
    normal_sessions: int = 35,
    port_scan_count: int = 50,
    syn_flood_count: int = 150,
    icmp_flood_count: int = 80,
    slow_scan_count: int = 25,
    low_rate_syn_count: int = 50,
) -> Tuple[List[Packet], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Generate an advanced evaluation dataset combining rich normal traffic, standard attacks, and stealth attacks."""
    rng = random.Random(seed)

    records: List[Tuple[Packet, Dict[str, Any]]] = []

    # 1. Rich benign traffic
    records.extend(generate_rich_normal_traffic(
        target_sessions=normal_sessions,
        start_time=start_time,
        duration=60.0,
        rng=rng,
    ))

    # 2. Standard high-rate attacks
    records.extend(generate_port_scan_traffic(
        count=port_scan_count,
        start_time=start_time + 15.0,
    ))
    records.extend(generate_syn_flood_traffic(
        count=syn_flood_count,
        start_time=start_time + 25.0,
        rng=rng,
    ))
    records.extend(generate_icmp_flood_traffic(
        count=icmp_flood_count,
        start_time=start_time + 35.0,
    ))

    # 3. Stealth below-threshold attacks
    records.extend(generate_slow_port_scan_traffic(
        count=slow_scan_count,
        start_time=start_time + 5.0,
        rate_interval=1.8,
    ))
    records.extend(generate_low_rate_syn_flood_traffic(
        count=low_rate_syn_count,
        start_time=start_time + 5.0,
        rate_interval=0.35,
        rng=rng,
    ))

    records.sort(key=lambda r: float(r[0].time))
    packets = [r[0] for r in records]

    os.makedirs(os.path.dirname(output_pcap) or ".", exist_ok=True)
    wrpcap(output_pcap, packets)

    packet_metadata = [r[1] for r in records]
    flow_labels = map_packet_labels_to_flows(records)

    if labels_path:
        os.makedirs(os.path.dirname(labels_path) or ".", exist_ok=True)
        serializable_flows = []
        for flow in flow_labels:
            serializable_flows.append({
                **flow,
                "flow_key": str(flow["flow_key"]),
            })
        with open(labels_path, "w", encoding="utf-8") as f:
            json.dump({
                "seed": seed,
                "total_packets": len(packets),
                "total_flows": len(flow_labels),
                "attack_flows": sum(1 for f in flow_labels if f["is_anomaly"]),
                "normal_flows": sum(1 for f in flow_labels if not f["is_anomaly"]),
                "flow_labels": serializable_flows,
            }, f, indent=2)

    return packets, packet_metadata, flow_labels


def main():
    parser = argparse.ArgumentParser(description="Synthetic Traffic Generator")
    parser.add_argument(
        "--mode",
        choices=["sample", "split", "rich"],
        default="sample",
        help="Generate 'sample' (default sample.pcap), 'split' (standard train/eval), or 'rich' (advanced train/eval)",
    )
    parser.add_argument("--seed", type=int, default=1, help="Random seed for sample mode")
    parser.add_argument("--train-seed", type=int, default=42, help="Seed for training data")
    parser.add_argument("--eval-seed", type=int, default=100, help="Seed for evaluation data")
    args = parser.parse_args()

    if args.mode == "sample":
        generate_sample_pcap(seed=args.seed)
    elif args.mode == "split":
        train_pcap = "data/train_normal.pcap"
        eval_pcap = "data/eval_mixed.pcap"
        labels_json = "data/eval_labels.json"

        pkts_train, _ = generate_training_dataset(output_pcap=train_pcap, seed=args.train_seed)
        pkts_eval, _, flows_eval = generate_evaluation_dataset(
            output_pcap=eval_pcap,
            labels_path=labels_json,
            seed=args.eval_seed,
        )

        print(f"Generated training dataset: {train_pcap} ({len(pkts_train)} packets, 100% normal)")
        print(f"Generated evaluation dataset: {eval_pcap} ({len(pkts_eval)} packets, {len(flows_eval)} flows)")
        print(f"Saved evaluation ground-truth labels to: {labels_json}")
    elif args.mode == "rich":
        train_pcap = "data/train_rich_normal.pcap"
        eval_pcap = "data/eval_rich_mixed.pcap"
        labels_json = "data/eval_rich_labels.json"

        pkts_train, _ = generate_rich_training_dataset(output_pcap=train_pcap, seed=args.train_seed)
        pkts_eval, _, flows_eval = generate_rich_evaluation_dataset(
            output_pcap=eval_pcap,
            labels_path=labels_json,
            seed=args.eval_seed,
        )

        print(f"Generated rich training dataset: {train_pcap} ({len(pkts_train)} packets, 100% normal)")
        print(f"Generated rich evaluation dataset: {eval_pcap} ({len(pkts_eval)} packets, {len(flows_eval)} flows)")
        print(f"Saved rich evaluation ground-truth labels to: {labels_json}")


if __name__ == "__main__":
    main()