# Network Traffic Anomaly Detection

A Python-based network traffic analysis tool that reads recorded network captures (`.pcap` files),
analyzes packet-level information, and detects common network attacks using rule-based detection.

Built as a Computer Networks course project to demonstrate practical concepts including TCP/IP,
ports, TCP flags, the three-way handshake, ICMP, packet captures, and network traffic analysis.

> **Safety:** The project does not attack real systems or networks. All attack traffic is generated
> synthetically and saved to a PCAP file for safe, repeatable testing.

---

## 1. What we are building

**PCAP in, then parse, detect, alert and report.**

The system must:

- Read a recorded `.pcap` network capture
- Extract relevant packet header information
- Analyze traffic within 10-second windows
- Detect port scans, SYN floods and ICMP floods
- Generate alerts containing the attack type, source, target, timestamp and reason
- Save detected alerts to a CSV file
- Generate a traffic-over-time chart
- Provide a reproducible demonstration using simulated normal and attack traffic

The project uses **rule-based detection only**. No machine learning is used.

### Detection rules

| Attack | Packet behavior | Detection threshold |
|---|---|---|
| Port Scan | One source sends TCP SYN packets to many ports on one target | 15+ distinct ports in 10 seconds |
| SYN Flood | Large number of SYN packets target the same IP and port | 100+ SYN packets in 10 seconds |
| ICMP Flood | One source sends a large number of ICMP packets to one target | 50+ ICMP packets in 10 seconds |

---

## 2. Objectives

The main objectives of the project are:

- Understand how network packets contain information such as IP addresses, ports, protocols,
  timestamps, packet lengths and TCP flags.
- Read and analyze recorded network traffic using PCAP files.
- Understand the TCP three-way handshake and the behavior of SYN packets.
- Detect common network attacks from packet-level traffic patterns.
- Implement rule-based attack detection using fixed thresholds.
- Generate clear and explainable alerts.
- Produce machine-readable and visual reports of detected attacks.
- Demonstrate the complete detection pipeline using safe, simulated traffic.

---

## 3. Computer Networks Concepts

The project demonstrates the following Computer Networks concepts.

### TCP Three-Way Handshake

A TCP connection is established through:

```text
Client  ── SYN ──────>  Server
Client  <─ SYN-ACK ──  Server
Client  ── ACK ──────>  Server
```

The project uses TCP SYN packets as an important signal for detecting
port scans and SYN floods.

### Port Scanning

A port scan probes multiple ports on a target to discover available
network services.

A closed TCP port commonly responds with a RST packet, while an open
port responds with SYN-ACK.

### SYN Flood

A SYN flood sends a large number of SYN packets without completing
the TCP handshake. This causes the target to maintain many half-open
connections.

### ICMP

ICMP is the protocol used by utilities such as `ping`. Excessive ICMP
traffic can consume network bandwidth and system resources.

### Packet Headers

The project extracts information including:

- Source IP
- Destination IP
- Protocol
- Source port
- Destination port
- TCP flags
- Packet length
- Timestamp

---

## 4. Architecture

```mermaid
flowchart LR
    GEN["Fake Traffic Generator"]
    PCAP["sample.pcap"]
    PARSE["Packet Parser<br/>Person A"]
    PACKETS["Packet Dictionaries"]
    DETECT["Attack Detector<br/>Person B"]
    ALERTS["Alerts"]
    REPORT["Report Generator<br/>Person C"]
    CSV["alerts.csv"]
    CHART["traffic.png"]

    GEN --> PCAP
    PCAP --> PARSE
    PARSE --> PACKETS
    PACKETS --> DETECT
    DETECT --> ALERTS
    ALERTS --> REPORT
    REPORT --> CSV
    REPORT --> CHART
```

### Runtime pipeline

```text
Fake normal + attack traffic
            ↓
       sample.pcap
            ↓
      Packet Parser
            ↓
    Packet Dictionaries
            ↓
    10-second windows
            ↓
     Attack Detector
            ↓
 ┌──────────┼───────────┐
 ↓          ↓           ↓
Port Scan  SYN Flood  ICMP Flood
 └──────────┼───────────┘
            ↓
          Alerts
            ↓
    ┌───────┴────────┐
    ↓                ↓
alerts.csv      traffic.png
```

---

## 5. Data Contracts

The project uses simple Python dictionaries as the interface between
the packet parser and the attack detector.

### Packet contract

Every parsed packet follows this structure:

```python
{
    "time": 1700000000.5,
    "src": "10.0.0.66",
    "dst": "192.168.1.5",
    "proto": "TCP",
    "sport": 40000,
    "dport": 80,
    "flags": "S",
    "length": 60
}
```

| Field | Meaning |
|---|---|
| `time` | Packet timestamp |
| `src` | Source IP address |
| `dst` | Destination IP address |
| `proto` | `TCP`, `UDP`, `ICMP` or `OTHER` |
| `sport` | Source port, when applicable |
| `dport` | Destination port, when applicable |
| `flags` | TCP flags such as `S`, `SA` or `A` |
| `length` | Total packet length |

Non-IP packets such as ARP are skipped by the parser.

### Alert contract

Every detected attack follows this structure:

```python
{
    "type": "Port Scan",
    "source": "10.0.0.66",
    "target": "192.168.1.5",
    "time": 1700000000,
    "detail": "20 different ports probed in 10s"
}
```

| Field | Meaning |
|---|---|
| `type` | Attack type |
| `source` | Source IP or source description |
| `target` | Target IP or IP/port |
| `time` | Start of the detection window |
| `detail` | Explanation of why the alert was triggered |

These interfaces allow each team member to work independently without
depending on the implementation details of another module.

---

## 6. Project Structure

```text
cn-anomaly-detection/
│
├── requirements.txt
│
├── packet_parser.py          # Person A - PCAP parser
├── detector.py               # Person B - attack detection
├── test_detector.py          # Person B - detector tests
├── generate_traffic.py       # Person C - synthetic traffic generator
├── report.py                 # Person C - alerts and chart
├── main.py                   # Person C - application entry point
├── README.md                 # Person C - project documentation
│
├── data/
│   └── sample.pcap           # Generated test capture
│
└── output/
    ├── alerts.csv            # Generated alert report
    └── traffic.png           # Generated traffic chart
```

---

## 7. Team Roles

| Role | Responsibility | Files |
|---|---|---|
| **Person A** | Team lead, repository setup and packet parsing | `requirements.txt`, `packet_parser.py` |
| **Person B** | Attack detection rules and detector testing | `detector.py`, `test_detector.py` |
| **Person C** | Synthetic traffic, reporting, main script and documentation | `generate_traffic.py`, `report.py`, `main.py`, `README.md` |

Each person owns their assigned files to minimize merge conflicts.

---

## 8. Role Responsibilities

### Person A — Packet Parser

Person A is responsible for:

- Creating and managing the initial repository structure.
- Creating the project skeleton.
- Reading PCAP files using Scapy.
- Extracting packet information.
- Converting packets into the agreed packet dictionary format.
- Providing a traffic summary.
- Testing the complete project at the end.
- Keeping the repository organized.

**Main file:**

```text
packet_parser.py
```

**Done when:**

The parser can read `data/sample.pcap`, produce packet dictionaries,
and display a traffic summary.

### Person B — Attack Detector

Person B is responsible for:

- Implementing the 10-second detection window.
- Detecting port scans.
- Detecting SYN floods.
- Detecting ICMP floods.
- Returning alerts using the agreed alert format.
- Writing detector tests using fake packets.
- Adjusting thresholds if the final test produces false positives or
  misses an attack.

**Main files:**

```text
detector.py
test_detector.py
```

**Done when:**

The detector correctly identifies all three simulated attacks and the
test produces exactly three alerts.

### Person C — Traffic, Reporting and Main Application

Person C is responsible for:

- Generating safe synthetic network traffic.
- Generating normal traffic.
- Generating simulated port scans.
- Generating simulated SYN floods.
- Generating simulated ICMP floods.
- Saving the generated traffic as `data/sample.pcap`.
- Printing alerts.
- Saving alerts to CSV.
- Generating the traffic chart.
- Connecting all modules through `main.py`.
- Maintaining the README.

**Main files:**

```text
generate_traffic.py
report.py
main.py
README.md
```

---

## 9. Synthetic Traffic

The project does not send attacks over a real network.

Instead, `generate_traffic.py` creates a PCAP containing:

1. Normal traffic
2. A simulated port scan
3. A simulated SYN flood
4. A simulated ICMP flood

The traffic is generated with a fixed random seed so the same capture
can be reproduced across different systems.

Expected output:

```text
Saved 720 packets to data/sample.pcap
```

The generated PCAP can then be opened in Wireshark for inspection.

---

## 10. Detection Rules

### Port Scan

The detector looks for TCP SYN packets.

For each 10-second window it tracks:

```text
(source IP, destination IP) → distinct destination ports
```

If the number of distinct ports is at least 15:

```text
Port Scan Alert
```

Example:

```text
Source: 10.0.0.66
Target: 192.168.1.5
Detail: 20 different ports probed in 10s
```

### SYN Flood

The detector counts SYN packets targeting the same destination IP and
port within a 10-second window.

If the count reaches 100 or more:

```text
SYN Flood Alert
```

Example:

```text
Source: 50 hosts
Target: 192.168.1.5:80
Detail: 150 SYN packets in 10s
```

### ICMP Flood

The detector counts ICMP packets from one source to one target within
a 10-second window.

If the count reaches 50 or more:

```text
ICMP Flood Alert
```

Example:

```text
Source: 10.0.0.77
Target: 192.168.1.5
Detail: 60 ICMP packets in 10s
```

---

## 11. Technologies Used

| Technology | Purpose |
|---|---|
| **Python** | Main programming language |
| **Scapy** | Reading and generating PCAP packets |
| **Matplotlib** | Traffic visualization |
| **Wireshark** | Inspecting captured packets |
| **CSV** | Storing generated alerts |
| **Git** | Version control |
| **GitHub** | Team collaboration and repository hosting |

---

## 12. Installation

### Requirements

- Python 3.9 or newer
- Git
- Wireshark
- Scapy
- Matplotlib

### Clone the repository

```bash
git clone <repo-url>
cd cn-anomaly-detection
```

### Install dependencies

```bash
pip install -r requirements.txt
```

---

## 13. Running the Project

### Step 1 — Generate the test traffic

```bash
python generate_traffic.py
```

This creates:

```text
data/sample.pcap
```

Expected:

```text
Saved 720 packets to data/sample.pcap
```

### Step 2 — Run the complete detector

```bash
python main.py
```

The program will:

1. Load the PCAP.
2. Parse the packets.
3. Print a traffic summary.
4. Run all three detection rules.
5. Print the detected alerts.
6. Save the alerts to CSV.
7. Generate the traffic chart.

---

## 14. Expected Results

The final run should load approximately:

```text
720 packets
```

The simulated capture contains three attacks, so the expected result
is exactly three alerts:

```text
Port Scan
SYN Flood
ICMP Flood
```

Expected attack sources/targets:

| Attack | Source | Target |
|---|---|---|
| Port Scan | `10.0.0.66` | `192.168.1.5` |
| SYN Flood | Multiple simulated hosts | `192.168.1.5:80` |
| ICMP Flood | `10.0.0.77` | `192.168.1.5` |

---

## 15. Output Files

### `output/alerts.csv`

A machine-readable record of detected attacks.

Columns:

```text
time,type,source,target,detail
```

### `output/traffic.png`

A graph showing packet traffic over time.

The beginning of each alert window is marked on the graph so that
attack activity can be visually correlated with the detected alerts.

---

## 16. Wireshark Demonstration

The generated PCAP can be opened in Wireshark to inspect the traffic
used by the detector.

Useful filters include:

### TCP SYN packets

```text
tcp.flags.syn == 1 && tcp.flags.ack == 0
```

### ICMP packets

```text
icmp
```

The Wireshark capture provides a visual demonstration that the
synthetic traffic contains the packet patterns targeted by the
detection rules.

---

## 17. Testing

### Detector unit test

`test_detector.py` creates fake packet dictionaries and tests the
three detection functions without requiring a PCAP file.

The test contains:

```text
20 ports from one host
        → Port Scan

150 SYN packets from multiple hosts
        → SYN Flood

60 ICMP packets from one host
        → ICMP Flood
```

Run:

```bash
python test_detector.py
```

Expected result:

```text
Exactly 3 alerts
```

One alert for each attack type.

---

## 18. Git Workflow

Each team member works on their own feature branch.

### Start from the latest main

```bash
git checkout main
git pull
```

### Create a branch

```bash
git checkout -b feature/<task>
```

### Check changes

```bash
git status
```

### Commit

```bash
git add <files>
git commit -m "Describe what you changed"
```

### Push

```bash
git push -u origin feature/<task>
```

### Pull Request

Open a Pull Request on GitHub and ask a teammate to review the
changes before merging into `main`.

After a merge:

```bash
git checkout main
git pull
```

---

## 19. Branch Rules

1. Do not commit directly to `main`, except for the initial skeleton
   created by Person A.
2. Only edit files assigned to your role.
3. Commit small, logical changes.
4. Pull the latest `main` before starting new work.
5. Check `git status` before committing or pushing.
6. Keep the packet and alert data contracts consistent.
7. Use Pull Requests for team integration.
8. Do not commit unnecessary generated files or temporary files.

---

## 20. Merge Order

The project uses the following merge order:

```text
1. Person C → Generator
       ↓
2. Person A → Parser
       ↓
3. Person B → Detector
       ↓
4. Person C → Report + Main
```

After every merge, all team members update their local `main` branch.

---

## 21. Final Validation

Run the complete project from the `main` branch:

```bash
git checkout main
git pull
pip install -r requirements.txt
python generate_traffic.py
python main.py
```

The expected final result is:

```text
~720 packets loaded
Traffic summary
3 alerts
```

The output directory should contain:

```text
output/
├── alerts.csv
└── traffic.png
```

The three alerts should correspond to:

```text
Port Scan
SYN Flood
ICMP Flood
```

---

## 22. Limitations

The current implementation has several limitations:

- Detection is based on fixed thresholds.
- The system analyzes recorded PCAP files rather than live traffic.
- Only three attack types are supported.
- Thresholds may need to be adjusted for different network
  environments.
- Synthetic traffic does not perfectly represent real-world attacks.
- The system does not detect every possible network attack.
- The project does not use machine learning.

These limitations are intentional for the scope of the Computer Networks
course project.

---

## 23. Project Deliverables

The final project should include:

- Working Python source code
- Synthetic sample PCAP
- Packet parser
- Attack detector
- Detector tests
- Alert CSV
- Traffic visualization
- README
- GitHub repository
- Wireshark screenshots
- Terminal output screenshots
- Written project report
- Project presentation/demo

---

## 24. Report Structure

The written report should cover:

1. **Introduction and Objective**
2. **Computer Networks Concepts**
   - TCP three-way handshake
   - TCP SYN
   - Ports
   - ICMP
   - Network attacks
3. **System Architecture**
4. **Team Responsibilities**
5. **Implementation**
   - PCAP parsing
   - Attack detection
   - Synthetic traffic generation
   - Reporting
6. **Detection Rules**
7. **Testing and Results**
8. **Wireshark Analysis**
9. **Traffic Visualization**
10. **Limitations**
11. **Conclusion**

---

## 25. Viva Preparation

Every team member should be able to explain:

- What a packet is.
- What a PCAP file is.
- What the TCP three-way handshake does.
- What a SYN packet is.
- What a SYN flood is.
- What a port scan is.
- What ICMP is.
- Why the project uses 10-second detection windows.
- Why each detection threshold was selected.
- How Scapy reads a PCAP.
- What information is extracted from each packet.
- How the packet parser communicates with the detector.
- How alerts are generated.
- Why the project uses simulated traffic.
- Why the project does not attack real systems.

---

## 26. Final Architecture

```text
                    ┌──────────────────────┐
                    │  Synthetic Traffic   │
                    │      Generator       │
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │     sample.pcap      │
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │    Packet Parser     │
                    │      Person A        │
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │  Packet Dictionaries │
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │    Attack Detector   │
                    │      Person B        │
                    └──────────┬───────────┘
                               │
                 ┌─────────────┼─────────────┐
                 ▼             ▼             ▼
            Port Scan      SYN Flood     ICMP Flood
                 │             │             │
                 └─────────────┼─────────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │        Alerts        │
                    └──────────┬───────────┘
                               │
                               ▼
                    ┌──────────────────────┐
                    │ Report + Main Script │
                    │      Person C        │
                    └──────────┬───────────┘
                               │
                    ┌──────────┴──────────┐
                    ▼                     ▼
               alerts.csv           traffic.png
```

---

## 27. Conclusion

This project implements a simple, safe and reproducible network
traffic anomaly detection system using packet-level analysis and
rule-based thresholds.

By analyzing PCAP files and identifying characteristic traffic
patterns, the system demonstrates how fundamental Computer Networks
concepts can be applied to detect port scans, SYN floods and ICMP
floods.

The project provides a complete workflow from packet capture and
analysis to attack detection, alert generation and visual reporting.
