Who does what
Person	Job	Files (edit only these)	Branches
A	Creates the GitHub repo and invites B and C. Pushes the empty skeleton files. Writes the packet parser.	requirements.txt, packet_parser.py	feature/parser

B	Writes the three attack rules (port scan, SYN flood, ICMP flood) and a test file. Tunes the limits at the end if needed.	detector.py, test_detector.py	feature/detector

C	Writes the fake traffic generator, the alert printing, CSV and chart, and the main script. Writes the README.	generate_traffic.py, report.py, main.py, README.md	feature/generator, feature/report, feature/readme






generate_traffic.py  (C)
        |  creates fake normal + attack traffic
        v
  data/sample.pcap
        |
        v
packet_parser.py  (A)    reads packets into a list of dictionaries
        |
        v
  detector.py  (B)       checks the list against 3 rules, returns alerts
        |
        v
   report.py  (C)        prints alerts, saves alerts.csv and traffic.png

main.py  (C) runs the parser, detector and report in order
