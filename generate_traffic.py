import os
import random
import time

from scapy.all import IP, TCP, UDP, ICMP, wrpcap

# Make the generated traffic reproducible
random.seed(1)

# Use a start time aligned to a 10-second boundary
START = int(time.time() // 10) * 10

SERVER = "192.168.1.1"
VICTIM = "192.168.1.5"

packets = []


def add(packet, timestamp):
    """Assign a timestamp and add a packet to the capture."""
    packet.time = timestamp
    packets.append(packet)


# --------------------------------------------------
# 1. Generate normal network traffic: 200 packets
# --------------------------------------------------

hosts = [f"192.168.1.{i}" for i in range(10, 30)]

for _ in range(200):
    timestamp = START + random.uniform(0, 60)
    src = random.choice(hosts)
    sport = random.randint(40000, 60000)

    kind = random.choice(["web", "dns", "data", "ping"])

    if kind == "web":
        packet = (
            IP(src=src, dst=SERVER)
            / TCP(
                sport=sport,
                dport=random.choice([80, 443]),
                flags="S"
            )
        )

    elif kind == "dns":
        packet = (
            IP(src=src, dst=SERVER)
            / UDP(sport=sport, dport=53)
        )

    elif kind == "data":
        packet = (
            IP(src=src, dst=SERVER)
            / TCP(sport=sport, dport=80, flags="PA")
        )

    else:
        packet = IP(src=src, dst=SERVER) / ICMP()

    add(packet, timestamp)


# --------------------------------------------------
# 2. Simulate a port scan: 100 packets
# --------------------------------------------------

# One source probes many destination ports.
# This is synthetic traffic, not a real network scan.

for i in range(100):
    timestamp = START + 20 + i * 0.05

    packet = (
        IP(src="10.0.0.66", dst=VICTIM)
        / TCP(
            sport=44444,
            dport=i + 1,
            flags="S"
        )
    )

    add(packet, timestamp)


# --------------------------------------------------
# 3. Simulate a SYN flood: 300 packets
# --------------------------------------------------

# Many source addresses send SYN packets to port 80.

for i in range(300):
    src = f"203.0.113.{random.randint(1, 254)}"
    timestamp = START + 35 + i * 0.01

    packet = (
        IP(src=src, dst=VICTIM)
        / TCP(
            sport=random.randint(1024, 65535),
            dport=80,
            flags="S"
        )
    )

    add(packet, timestamp)


# --------------------------------------------------
# 4. Simulate an ICMP flood: 120 packets
# --------------------------------------------------

for i in range(120):
    timestamp = START + 45 + i * 0.02

    packet = (
        IP(src="10.0.0.77", dst=VICTIM)
        / ICMP()
    )

    add(packet, timestamp)

# 5. Simulate a UDP flood: 150 packets targeting port 53 (DNS)
for i in range(150):
    src       = f"198.51.100.{random.randint(1, 254)}"
    timestamp = START + 55 + i * 0.01          # starts at T+55 s
    packet    = IP(src=src, dst=VICTIM) / UDP(
        sport=random.randint(1024, 65535),
        dport=53,
    )
    add(packet, timestamp)

# Total packets is now ~870 (200 normal + 100 PS + 300 SYN + 120 ICMP + 150 UDP)
# --------------------------------------------------
# 5. Save all packets to a PCAP file
# --------------------------------------------------

# PCAP files must be written in timestamp order.
packets.sort(key=lambda packet: float(packet.time))

os.makedirs("data", exist_ok=True)

output_path = "data/sample.pcap"
wrpcap(output_path, packets)

print(f"Saved {len(packets)} packets to {output_path}")
print("Normal packets: 200")
print("Port scan packets: 100")
print("SYN flood packets: 300")
print("ICMP flood packets: 120")