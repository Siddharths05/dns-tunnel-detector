# DNS Tunneling Detection System

A real-time DNS traffic monitoring and anomaly detection system that identifies DNS tunneling attacks using rule-based analysis and machine learning.

![Python](https://img.shields.io/badge/Python-3.11-blue?style=flat-square&logo=python)
![Scapy](https://img.shields.io/badge/Scapy-2.5-green?style=flat-square)
![Flask](https://img.shields.io/badge/Flask-3.0-lightgrey?style=flat-square&logo=flask)
![Scikit-learn](https://img.shields.io/badge/Scikit--learn-1.4-orange?style=flat-square&logo=scikit-learn)
![Docker](https://img.shields.io/badge/Docker-ready-blue?style=flat-square&logo=docker)

---

## What it does

DNS tunneling is an attack technique that encodes data inside DNS queries to bypass firewalls and exfiltrate data. Tools like **Iodine** and **DNScat2** are commonly used by attackers to establish covert command-and-control (C2) channels through DNS.

This system detects these attacks in real time by:

- Capturing live DNS packets off the wire using Scapy
- Scoring each query using Shannon entropy, subdomain length, and query frequency rules
- Classifying traffic as Legitimate / Suspicious / Tunneling using a trained Random Forest model
- Streaming results to a live web dashboard via WebSockets

---

## Features

- **Live packet capture** — Scapy sniffs UDP port 53 traffic on your network interface
- **Entropy detection** — high Shannon entropy in subdomains indicates base64-encoded tunnel data
- **Frequency analysis** — beaconing behaviour (repeated queries from same IP) triggers alerts
- **ML classifier** — Random Forest trained on labeled DNS samples scores each packet 0.0–1.0
- **Multi-page dashboard** — live traffic graph, alert log with full details, packet inspector
- **Alert system** — CRITICAL/WARNING severity with detection reason, raw log, and ML score
- **Docker support** — single command deployment with NET_RAW capabilities for packet capture

---

## Project structure

```
dns-tunnel-detector/
├── capture/
│   └── sniffer.py          # Scapy packet capture (UDP port 53)
├── detection/
│   ├── rules.py            # Entropy, length, frequency detection rules
│   └── ml_model.py         # Random Forest classifier
├── api/
│   └── app.py              # Flask + SocketIO backend
├── frontend/
│   ├── index.html          # Main dashboard
│   ├── alerts.html         # Alert log with detail view
│   └── graph.html          # Fullscreen traffic graph
├── data/
│   └── generate_samples.py # Synthetic training data generator
├── generate_traffic.py     # Attack traffic simulator for testing
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

---

## Quick start

### Option 1 — Run locally

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Generate training data and train model
python data/generate_samples.py
python detection/ml_model.py

# 3. Start the app (requires admin for packet capture)
# Windows: run PowerShell as Administrator
# Linux/Mac: use sudo
python api/app.py
```

Open `http://localhost:5000` in your browser.

### Option 2 — Docker

```bash
docker-compose up --build
```

> **Note:** Docker uses `network_mode: host` and `NET_RAW` capability for packet capture. Linux only.

### Windows requirements

Install [Npcap](https://npcap.com/#download) with **WinPcap API-compatible mode** enabled before running. This is required for Scapy to capture packets.

---

## How detection works

### 1. Shannon entropy
DNS tunneling tools encode data as base64 in subdomains. Base64 has high character randomness — entropy above **3.5** triggers a flag.

```
Normal:  mail.google.com       → entropy 2.18  ✓ Legitimate
Tunnel:  aGVsbG8gd29ybGQ.c2.io → entropy 4.73  ✗ Flagged
```

### 2. Query length
Tunnel tools split data across multiple long subdomains. Subdomains over **30 characters** are flagged.

### 3. Frequency / beaconing
C2 tools ping home on a schedule. More than **50 queries** to the same domain per minute from the same IP triggers a beaconing alert.

### 4. ML classifier
A Random Forest model trained on 2,500 labeled samples (2,000 legitimate + 500 tunneling) combines all features — entropy, length, frequency, query type — into a single score from 0.0 to 1.0.

| Score | Label |
|-------|-------|
| > 0.75 | Tunneling |
| 0.45 – 0.75 | Suspicious |
| < 0.45 | Legitimate |

---

## Testing

Run the built-in traffic simulator to generate both legitimate and tunnel-like DNS queries:

```bash
python generate_traffic.py
```

This fires legitimate queries (google.com, github.com etc.) every 0.5 seconds and tunnel-like queries (high-entropy subdomains) every 5th query via nslookup.

---

## Dashboard pages

| Page | URL | Description |
|------|-----|-------------|
| Dashboard | `/` | Live metrics, traffic graph, recent alerts, packet inspector |
| Alerts | `/alerts` | Full alert log — click any alert to see detection reason, ML score, raw log |
| Graph | `/graph` | Fullscreen traffic graph with 100/300/600 packet windows and timeline |

---

## Tech stack

| Component | Technology |
|-----------|-----------|
| Packet capture | Scapy |
| Detection rules | Python (Shannon entropy, frequency tracking) |
| ML model | Scikit-learn RandomForestClassifier |
| Backend | Flask + Flask-SocketIO |
| Frontend | Vanilla JS + HTML5 Canvas |
| Deployment | Docker + docker-compose |

---

## Detection accuracy

Trained on synthetic data with realistic noise:

```
              precision    recall  f1-score
  Legitimate     0.98      0.97      0.98
   Tunneling     0.94      0.96      0.95
    accuracy                         0.97
```

> v2 will integrate real-world DNS datasets (DGTA, UNSW-NB15) for improved accuracy against novel attack patterns.

---

## Roadmap

- [ ] v2 — Real-world dataset training (DGTA-DATASET, UNSW-NB15)
- [ ] v2 — PCAP file upload and replay
- [ ] v2 — Export alerts to CSV / JSON
- [ ] v2 — Email / webhook alerting
- [ ] v3 — Integrate threat intelligence feeds
- [ ] v3 — Multi-interface support

---

## License

MIT