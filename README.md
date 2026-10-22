# Network Traffic Anomaly Detection

A Python-based network traffic analysis and anomaly detection tool that reads recorded `.pcap` files, extracts packet-level information, and detects suspicious network activity using **rule-based detection and machine learning**.

Built as a Computer Networks course project, it demonstrates practical concepts including TCP/IP, ports, TCP flags, the TCP three-way handshake, ICMP, packet captures, feature extraction, and anomaly detection.

> **Safety:** The project uses synthetically generated traffic saved to PCAP files for safe, repeatable testing. It does not intentionally attack real systems or networks.

---

## 1. What We Are Building

**PCAP in, parse, detect, evaluate, alert, and report.**

The system supports two complementary detection approaches:

- **Rule-based detection:** Uses predefined thresholds to identify port scans, SYN floods, and ICMP floods.
- **Machine learning detection:** Uses flow-level and time-window features with an Isolation Forest model to identify anomalous traffic patterns.

The system can:

- Read recorded `.pcap` network captures.
- Extract relevant packet header information.
- Analyze traffic within 10-second windows.
- Detect common attacks using predefined rules.
- Extract numerical features from network flows and time windows.
- Train an Isolation Forest model on normal traffic.
- Identify anomalous flows or traffic windows.
- Evaluate detection results against synthetic ground-truth labels.
- Compare rule-based and ML detection performance.
- Generate CSV reports and visualization charts.
- Run reproducible evaluations using synthetic normal and attack traffic.

### Detection rules

| Attack | Packet behavior | Detection threshold |
|---|---|---|
| Port Scan | One source sends TCP SYN packets to many ports on one target | 15 or more distinct ports in 10 seconds |
| SYN Flood | A large number of SYN packets target the same IP and port | 100 or more SYN packets in 10 seconds |
| ICMP Flood | One source sends a large number of ICMP packets to one target | 50 or more ICMP packets in 10 seconds |

These thresholds apply to the rule-based detector. The ML detector identifies anomalies based on learned traffic patterns rather than using these same fixed thresholds.

---

## 2. Objectives

The main objectives of the project are:

- Understand packet headers, IP addresses, ports, protocols, timestamps, packet lengths, and TCP flags.
- Read and analyze recorded network traffic using PCAP files.
- Understand the TCP three-way handshake and the behavior of SYN packets.
- Implement rule-based detection for common network attacks.
- Extract numerical features from network flows and time windows.
- Apply Isolation Forest for unsupervised anomaly detection.
- Evaluate and compare rule-based and ML-based detection.
- Generate explainable alerts and machine-readable reports.
- Produce visualizations of traffic and detection performance.
- Demonstrate the complete pipeline using safe, reproducible synthetic traffic.

---

## 3. Computer Networks Concepts

### TCP Three-Way Handshake

A TCP connection is established through three steps:

```text
Client  ── SYN ──────>  Server
Client  <─ SYN-ACK ──  Server
Client  ── ACK ──────>  Server
```

TCP SYN packets are useful signals for detecting port scans and SYN floods. A SYN packet initiates a connection, while SYN-ACK indicates that a server has responded to the connection request.

### Port Scanning

A port scan probes multiple ports on a target to discover available network services.

A closed TCP port commonly responds with a RST packet, while an open port commonly responds with SYN-ACK.

### SYN Flood

A SYN flood sends a large number of TCP SYN packets, potentially leaving the target with many half-open connections and consuming resources.

### ICMP

ICMP is used for network diagnostics and error reporting. Utilities such as `ping` use ICMP echo requests and replies. Excessive ICMP traffic can consume network bandwidth and system resources.

### Packet Headers

The parser extracts information including:

- Source IP address
- Destination IP address
- Protocol
- Source port
- Destination port
- TCP flags
- Packet length
- Timestamp

### Network Flow Features

The ML pipeline aggregates packets into flows and extracts numerical characteristics such as:

- Packet count and total bytes
- Flow duration
- Packet rate and byte rate
- TCP SYN count
- Protocol-related traffic characteristics

The exact features depend on whether the flow-level or window-level evaluation pipeline is used.

---

## 4. Architecture

The project has two related analysis paths: the existing rule-based application and the ML evaluation pipeline.

### Rule-based application

```mermaid
flowchart LR
    GEN["Synthetic Traffic Generator"]
    PCAP["sample.pcap"]
    PARSE["Packet Parser"]
    PACKETS["Packet Dictionaries"]
    DETECT["Rule-Based Detector"]
    ALERTS["Alerts"]
    REPORT["Report Generator"]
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

### ML evaluation pipeline

```mermaid
flowchart TD
    GEN["Synthetic Traffic Generator"]
    TRAIN["Normal Training PCAP"]
    EVAL["Held-Out Evaluation PCAP"]
    PARSE["Packet Parser"]
    FLOW["Flow Feature Extraction"]
    WINDOW["10-Second Window Features"]
    MODEL["Isolation Forest"]
    PREDICT["Anomaly Predictions"]
    METRICS["Evaluation Metrics"]
    REPORT["Comparison Reports"]

    GEN --> TRAIN
    GEN --> EVAL
    TRAIN --> PARSE
    EVAL --> PARSE
    PARSE --> FLOW
    PARSE --> WINDOW
    FLOW --> MODEL
    WINDOW --> MODEL
    MODEL --> PREDICT
    PREDICT --> METRICS
    METRICS --> REPORT
```

The flow-level and window-level evaluators are separate evaluation paths. They use different feature representations and should be evaluated according to their corresponding scripts.

### Rule-based runtime pipeline

```text
Synthetic normal + attack traffic
              |
              v
        sample.pcap
              |
              v
         Packet Parser
              |
              v
       Packet Dictionaries
              |
              v
        10-second windows
              |
              v
       Rule-Based Detector
              |
      +-------+--------+
      |       |        |
      v       v        v
   Port Scan SYN Flood ICMP Flood
              |
              v
            Alerts
              |
         +----+-----+
         |          |
         v          v
     alerts.csv  traffic.png
```

---

## 5. Data Contracts

The project uses Python dictionaries as the interface between the packet parser and the detection components.

### Packet contract

A parsed packet follows this general structure:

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
| `proto` | `TCP`, `UDP`, `ICMP`, or `OTHER` |
| `sport` | Source port, when applicable |
| `dport` | Destination port, when applicable |
| `flags` | TCP flags such as `S`, `SA`, or `A` |
| `length` | Total packet length |

Non-IP packets such as ARP are skipped by the parser.

### Rule-based alert contract

A detected attack follows this general structure:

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

The ML pipeline also produces structured predictions, anomaly scores, feature values, and evaluation metrics. These are written to separate evaluation and reporting outputs.

---

## 6. Project Structure

```text
Network-Traffic-Analysis/
|
├── requirements.txt
├── README.md
|
├── main.py
├── packet_parser.py
├── detector.py
├── report.py
├── generate_traffic.py
|
├── flow_features.py
├── ml_detector.py
├── evaluate_ml.py
├── window_features.py
├── evaluate_window_ml.py
├── report_ml_comparison.py
|
├── data/
│   └── sample.pcap
|
├── output/                     # Generated; not committed
│   ├── alerts.csv
│   ├── traffic.png
│   ├── ml_alerts.csv
│   ├── ml_comparison.csv
│   └── ml_comparison.png
|
├── test_detector.py
├── test_evaluate_ml.py
├── test_flow_features.py
├── test_ml_detector.py
├── test_report_ml_comparison.py
├── test_traffic_generator.py
└── test_window_features.py
```

Generated evaluation PCAPs, ground-truth label files, and result JSON files may also be created under `data/`. They can be regenerated by the relevant scripts and are excluded from version control.

---

## 7. Team Roles

The original team responsibilities are retained for the initial rule-based application.

| Role | Responsibility | Original files |
|---|---|---|
| **Person A** | Team lead, repository setup, and packet parsing | `requirements.txt`, `packet_parser.py` |
| **Person B** | Attack detection rules and detector testing | `detector.py`, `test_detector.py` |
| **Person C** | Synthetic traffic, reporting, main script, and documentation | `generate_traffic.py`, `report.py`, `main.py`, `README.md` |

The ML pipeline adds supplementary feature extraction, anomaly detection, evaluation, and reporting modules. These additions extend the project beyond the original rule-based implementation.

---

## 8. Role Responsibilities

### Person A — Packet Parser

Responsibilities:

- Create and manage the initial repository structure.
- Create the project skeleton.
- Read PCAP files using Scapy.
- Extract packet information.
- Convert packets into the agreed packet dictionary format.
- Provide a traffic summary.
- Test the complete project.
- Keep the repository organized.

**Main file:** `packet_parser.py`

**Done when:** The parser can read `data/sample.pcap`, produce packet dictionaries, and display a traffic summary.

### Person B — Attack Detector

Responsibilities:

- Implement the 10-second detection window.
- Detect port scans.
- Detect SYN floods.
- Detect ICMP floods.
- Return alerts using the agreed alert format.
- Write detector tests using fake packets.
- Adjust thresholds if testing produces false positives or misses an attack.

**Main files:**

```text
detector.py
test_detector.py
```

**Done when:** The detector correctly identifies the three simulated attacks and the standard test produces exactly three alerts.

### Person C — Traffic, Reporting, and Main Application

Responsibilities:

- Generate safe synthetic network traffic.
- Generate normal traffic and simulated attacks.
- Save generated traffic as `data/sample.pcap`.
- Print alerts and save them to CSV.
- Generate traffic visualizations.
- Connect modules through `main.py`.
- Maintain the README.

**Main files:**

```text
generate_traffic.py
report.py
main.py
README.md
```

### ML Extension

The ML extension adds the following responsibilities across its supplementary modules:

- Extract flow-level and window-level features.
- Train and use an Isolation Forest model.
- Evaluate predictions against ground-truth labels.
- Calculate detection metrics.
- Compare ML results with rule-based detection.
- Generate ML comparison charts and CSV reports.
- Test feature extraction, model behavior, evaluation, and report generation.

---

## 9. Synthetic Traffic

The project generates synthetic traffic instead of intentionally sending attack traffic over a real network.

The standard sample generator creates a PCAP containing:

1. Normal traffic
2. A simulated port scan
3. A simulated SYN flood
4. A simulated ICMP flood

The standard sample is reproducible and contains 720 packets.

Expected output:

```text
Saved 720 packets to data/sample.pcap
```

The ML evaluation scripts also generate datasets for training and held-out evaluation. These include normal traffic and simulated attack scenarios. The richer evaluation scenarios include lower-rate or stealthier patterns to test how the detection methods behave beyond the original fixed thresholds.

The generated PCAP files can be opened in Wireshark for inspection.

---

## 10. Rule-Based Detection

### Port Scan

The detector looks for TCP SYN packets and tracks distinct destination ports for each source-destination IP pair within a 10-second window.

```text
(source IP, destination IP) → distinct destination ports
```

If the count reaches 15 or more, the detector generates a Port Scan alert.

Example:

```text
Source: 10.0.0.66
Target: 192.168.1.5
Detail: 20 different ports probed in 10s
```

### SYN Flood

The detector counts TCP SYN packets targeting the same destination IP and port within a 10-second window.

If the count reaches 100 or more, it generates a SYN Flood alert.

Example:

```text
Source: Multiple IPs
Target: 192.168.1.5:80
Detail: 150 SYN packets in 10s
```

### ICMP Flood

The detector counts ICMP packets from one source to one target within a 10-second window.

If the count reaches 50 or more, it generates an ICMP Flood alert.

Example:

```text
Source: 10.0.0.77
Target: 192.168.1.5
Detail: 60 ICMP packets in 10s
```

---

## 11. Machine Learning Anomaly Detection

### Isolation Forest

The ML component uses **Isolation Forest**, an unsupervised anomaly detection algorithm provided by scikit-learn.

Isolation Forest works by randomly partitioning the feature space. Unusual observations tend to be isolated with fewer partitions than typical observations.

In this project, the model is trained on generated normal traffic and used to score traffic observations for unusual behavior.

The model does not require attack labels to fit the normal training data. Ground-truth labels are used separately during evaluation to measure how well predictions match the known synthetic scenarios.

### Flow-level features

`flow_features.py` aggregates packets into network flows and extracts numerical features for ML analysis.

The flow-level evaluation is implemented in:

```text
evaluate_ml.py
```

### Window-level features

`window_features.py` aggregates traffic into 10-second windows grouped by destination host.

The window feature representation includes:

| Feature | Meaning |
|---|---|
| `packet_count` | Number of packets in the window |
| `total_bytes` | Total packet bytes in the window |
| `unique_src_ips` | Number of distinct source IP addresses |
| `unique_dst_ports` | Number of distinct destination ports |
| `tcp_syn_count` | Number of TCP SYN packets |
| `icmp_count` | Number of ICMP packets |

These features provide information about traffic volume, source diversity, port activity, and protocol behavior.

The window-level evaluation is implemented in:

```text
evaluate_window_ml.py
```

### Anomaly scores

The ML detector returns predictions and anomaly scores. The scores are used to compare how unusual observations appear to the fitted model; they are **not probabilities that an attack is occurring**.

### Evaluation metrics

The evaluation pipeline measures detection performance using metrics such as:

- True positives (TP)
- False positives (FP)
- True negatives (TN)
- False negatives (FN)
- Precision
- Recall
- F1-score
- Accuracy
- False-positive rate (FPR)

These metrics help evaluate the trade-off between detecting attacks and incorrectly flagging normal traffic.

---

## 12. Technologies Used

| Technology | Purpose |
|---|---|
| **Python** | Main programming language |
| **Scapy** | Reading and generating PCAP packets |
| **scikit-learn** | Machine learning and Isolation Forest |
| **Isolation Forest** | Unsupervised anomaly detection |
| **Matplotlib** | Traffic and evaluation visualizations |
| **Wireshark** | Inspecting captured packets |
| **CSV / JSON** | Storing alerts, labels, and evaluation results |
| **unittest** | Automated unit and integration testing |
| **Git** | Version control |
| **GitHub** | Repository hosting and team collaboration |

---

## 13. Installation

### Requirements

- Python 3.9 or newer
- Git
- Wireshark (optional, for inspecting PCAPs)
- Dependencies listed in `requirements.txt`

### Clone the repository

```bash
git clone <repo-url>
cd Network-Traffic-Analysis
```

Replace `<repo-url>` with the actual repository URL.

### Create and activate a virtual environment

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

### Install dependencies

```bash
python -m pip install -r requirements.txt
```

The project dependencies include Scapy, Matplotlib, and scikit-learn.

---

## 14. Running the Project

Run commands from the repository root.

### Step 1 — Generate the standard sample traffic

```bash
python generate_traffic.py
```

This generates:

```text
data/sample.pcap
```

The standard generator is expected to produce 720 packets.

### Step 2 — Run the rule-based detector

```bash
python main.py
```

The application:

1. Loads the PCAP.
2. Parses the packets.
3. Prints a traffic summary.
4. Runs the three detection rules.
5. Prints detected alerts.
6. Saves alerts to CSV.
7. Generates the traffic chart.

### Step 3 — Run flow-level ML evaluation

```bash
python evaluate_ml.py
```

This runs the flow-level ML evaluation using the evaluation pipeline implemented in the script.

### Step 4 — Run window-level ML evaluation

```bash
python evaluate_window_ml.py
```

This runs ML evaluation using traffic aggregated into 10-second destination-host windows.

### Step 5 — Generate comparison reports

```bash
python report_ml_comparison.py
```

This generates the ML comparison reports and the ML alerts CSV using the available evaluation results.

### Step 6 — Run all automated tests

```bash
python -m unittest discover -v
```

The test suite covers rule-based detection, feature extraction, ML model behavior, evaluation, synthetic traffic generation, and report generation.

---

## 15. Evaluation Results and Interpretation

The evaluation pipeline uses generated traffic with known labels, allowing predictions to be compared against expected normal and anomalous observations.

In one window-level synthetic evaluation run, the recorded metrics were:

| Metric | ML window-level detector |
|---|---:|
| True positives | 4 |
| False positives | 0 |
| True negatives | 43 |
| False negatives | 1 |
| Precision | 1.00 |
| Recall | 0.80 |
| F1-score | 0.8889 |
| Accuracy | 0.9792 |
| False-positive rate | 0.00 |

These figures are from a small synthetic evaluation containing only five anomalous windows. They are an example of the evaluation output, not a guarantee of performance on other datasets or real networks. Results may change when the data, features, training samples, or model configuration changes.

The comparison pipeline evaluates rule-based and ML detection using the corresponding evaluation labels and metrics. A fair comparison requires consistent evaluation data and clearly defined observation units.

---

## 16. Output Files

### `output/alerts.csv`

The rule-based detector's machine-readable alert report.

Typical columns:

```text
time,type,source,target,detail
```

### `output/traffic.png`

A graph showing packet traffic over time. Alert windows can be correlated with traffic activity in the visualization.

### `output/ml_alerts.csv`

Contains window-level ML predictions, anomaly scores, actual labels, and window features for the evaluated observations.

Typical columns include:

```text
window_index,destination_host,start_time,end_time,anomaly_score,ml_prediction,actual_label,packet_count,total_bytes,unique_src_ips,unique_dst_ports,tcp_syn_count,icmp_count
```

### `output/ml_comparison.csv`

A CSV comparison of the rule-based and ML evaluation metrics.

### `output/ml_comparison.png`

A visualization comparing the evaluated detection approaches.

Generated reports and evaluation artifacts are reproducible outputs and are not required to be committed to Git.

---

## 17. Wireshark Demonstration

Open `data/sample.pcap` or another generated PCAP in Wireshark to inspect the traffic used by the detector.

Useful display filters include:

### TCP SYN packets without ACK

```text
tcp.flags.syn == 1 && tcp.flags.ack == 0
```

### ICMP packets

```text
icmp
```

### TCP traffic

```text
tcp
```

Wireshark provides a visual demonstration of the packet patterns targeted by the rule-based detector and helps inspect the synthetic evaluation traffic.

---

## 18. Testing

Run the complete test suite:

```bash
python -m unittest discover -v
```

The tests cover the following areas:

| Test file | Purpose |
|---|---|
| `test_detector.py` | Tests port scan, SYN flood, and ICMP flood rules |
| `test_evaluate_ml.py` | Tests flow-level evaluation, label alignment, and metrics |
| `test_flow_features.py` | Tests flow grouping and feature calculations |
| `test_ml_detector.py` | Tests Isolation Forest integration, validation, and scoring |
| `test_report_ml_comparison.py` | Tests comparison CSV and chart generation |
| `test_traffic_generator.py` | Tests synthetic traffic generation and reproducibility |
| `test_window_features.py` | Tests window aggregation, features, and label alignment |

The complete suite previously passed **73 tests** in the development environment. Run it again after making code changes to verify the current checkout.

---

## 19. Git Workflow

Each team member should work on a feature branch.

### Check the current branch and changes

```bash
git status
git branch
```

### Create a feature branch

```bash
git checkout -b feature/<task>
```

Replace `<task>` with a descriptive name.

### Stage intended changes

```bash
git add <files>
git diff --cached
```

Review staged changes before committing.

### Commit

```bash
git commit -m "Describe the changes"
```

### Push

```bash
git push -u origin feature/<task>
```

### Pull request

Open a Pull Request on GitHub and request a teammate's review before merging into `main`.

Avoid committing generated reports, temporary files, or unnecessary evaluation artifacts.

---

## 20. Branch Rules

1. Do not commit directly to `main`, except where the team has explicitly agreed otherwise.
2. Follow the team's file ownership and coordination practices.
3. Commit small, logical changes.
4. Coordinate before integrating changes from other branches.
5. Check `git status` before committing or pushing.
6. Keep packet and alert data contracts consistent.
7. Use Pull Requests for team integration.
8. Do not commit unnecessary generated files or temporary files.
9. Run the test suite before submitting changes.
10. Do not force-push shared branches without explicit team agreement.

---

## 21. Final Validation

Run the following commands from the branch containing the intended project version:

```bash
python -m pip install -r requirements.txt
python -m unittest discover -v
python generate_traffic.py
python main.py
python evaluate_ml.py
python evaluate_window_ml.py
python report_ml_comparison.py
```

Review the generated reports and check that each script completes successfully.

The standard rule-based demonstration should process the 720-packet sample and identify the three simulated attack types. The ML evaluation scripts should produce their corresponding evaluation results and comparison outputs.

Exact ML metrics can vary with the dataset and configuration.

---

## 22. Limitations

The current implementation has several limitations:

- The rule-based detector depends on fixed thresholds.
- The project analyzes recorded PCAP files rather than continuously monitoring live traffic.
- The rule-based detector supports three specific attack types.
- The ML model's performance depends on its training data, feature representation, and configuration.
- Synthetic traffic does not perfectly represent real-world network behavior.
- The evaluation datasets are limited and cannot establish production-grade detection performance.
- An anomaly is not necessarily an attack; unusual legitimate activity may be flagged.
- The model's anomaly scores are not calibrated attack probabilities.
- The project does not detect every possible network attack.

These limitations are appropriate to the scope of a Computer Networks course project and provide directions for future improvements.

---

## 23. Project Deliverables

The project deliverables include:

- Python source code
- Synthetic sample PCAP
- Packet parser
- Rule-based attack detector
- Flow feature extractor
- Window feature extractor
- ML anomaly detector
- Evaluation scripts
- Comparison and reporting scripts
- Automated tests
- README
- GitHub repository
- Wireshark screenshots
- Terminal output screenshots
- Written project report
- Project presentation or demonstration

Generated PCAPs, labels, and reports may be recreated using the project's scripts.

---

## 24. Report Structure

The written project report should cover:

1. **Introduction and Objectives**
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
   - Rule-based detection
   - Synthetic traffic generation
   - Flow feature extraction
   - Window feature extraction
   - ML anomaly detection
   - Reporting
6. **Detection Rules**
7. **Machine Learning Methodology**
8. **Testing and Evaluation Results**
9. **Wireshark Analysis**
10. **Traffic Visualization**
11. **Limitations**
12. **Conclusion**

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
- Why the rule-based detection thresholds were selected.
- How Scapy reads a PCAP.
- What information is extracted from each packet.
- How the packet parser communicates with the detector.
- How rule-based alerts are generated.
- What a network flow is.
- What features the ML pipeline extracts.
- What Isolation Forest does.
- Why the model is trained on normal traffic.
- What an anomaly score represents.
- What precision, recall, F1-score, and false-positive rate mean.
- Why ground-truth labels are needed for evaluation.
- Why the project uses synthetic traffic.
- Why synthetic evaluation results may not generalize to real networks.

---

## 26. Final Architecture

The overall project contains a rule-based detection path and a supplementary ML evaluation path.

```text
                  Synthetic Traffic Generator
                              |
                              v
                  Generated PCAP Datasets
                              |
                              v
                       Packet Parser
                              |
                              v
                     Packet Dictionaries
                              |
                  +-----------+-----------+
                  |                       |
                  v                       v
           Rule-Based Path             ML Path
                  |                       |
                  v                       v
           10-Second Rules         Feature Extraction
                  |                 Flow / Windows
                  v                       |
           Port Scan, SYN Flood,          v
             ICMP Flood              Isolation Forest
                  |                       |
                  v                       v
              Rule Alerts          Anomaly Predictions
                  |                       |
                  v                       v
            alerts.csv              ML Evaluation
                  |                       |
                  v                       v
             traffic.png         Metrics and Comparisons
                                          |
                                          v
                                  CSV and PNG Reports
```

The rule-based path provides fixed, explainable detection rules, while the ML path evaluates deviations from learned normal traffic patterns.

---

## 27. Conclusion

This project implements a reproducible network traffic analysis and anomaly detection system using packet-level analysis, rule-based thresholds, and machine learning.

By analyzing PCAP files, extracting flow and window features, and identifying characteristic traffic patterns, the system demonstrates how Computer Networks concepts can be applied to detect simulated port scans, SYN floods, and ICMP floods.

The ML extension adds an Isolation Forest-based anomaly detection pipeline and evaluation tools for comparing detection performance against known synthetic labels.

Together, the components provide a workflow from traffic generation and packet parsing to detection, evaluation, alert generation, and visual reporting. The results demonstrate the project's functionality on synthetic datasets while highlighting the need for broader real-world evaluation before practical deployment.
