# SentinelIDS - Network Intrusion Detection System
Python, Flask, Scapy, SQLite. Detects port scans, SYN floods, ICMP floods and brute-force attempts.

## Run on Windows
    python -m venv venv
    venv\Scripts\activate
    pip install -r requirements.txt
    python app.py --pcap traffic.pcap                        # analyse a capture
    python app.py --baseline normal.pcap                     # dashboard with anomaly detection
    python app.py                                            # dashboard, rules only
Open http://127.0.0.1:5000 (login admin / admin123; change with IDS_USER, IDS_PASSWORD).
Live capture needs Npcap and an Administrator terminal. Press Start capture on the dashboard. Without --baseline, only the rules run.

## Tests
    python -m unittest

## CICIDS2017 experiment (offline)
Put MachineLearningCSV.zip in data/ and run `python train_cicids.py`.

| Test (Random Forest, attack class) | Precision | Recall |
|---|---|---|
| Random 70/30 split | 0.991 | 0.995 |
| Train Mon-Thu, test unseen Friday attacks | 0.984 | 0.168 |

20% sample, duplicates removed. Full report in results.md.
The dataset has documented labelling and flow errors. The live dashboard does not use this model.

## Limitations
IPv4 only, detects but does not block, fixed thresholds can miss slow attacks.
Monitor only networks you own or have permission to test.
