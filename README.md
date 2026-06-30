# MQTTfuzz — IoT Protocol Fuzzer

> A generation-based and mutation-based fuzzer targeting the MQTT v3.1.1 protocol, built to identify vulnerabilities in IoT broker implementations.

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Protocol](https://img.shields.io/badge/Protocol-MQTT%20v3.1.1-green)
![Platform](https://img.shields.io/badge/Lab-Docker-informational)

---

## Overview

MQTTfuzz sends crafted malformed MQTT packets to a target broker and monitors its behavior for anomalies — crashes, unexpected responses, or protocol violations.

It operates purely at the **raw TCP/socket level**, manually constructing MQTT packets without relying on a compliant MQTT library. This allows full control over every byte sent.

### Attack Surface Covered

| Category | Description |
|---|---|
| Malformed Fixed Header | Invalid packet types, broken remaining-length encoding |
| CONNECT Fuzzing | Oversized client IDs, invalid protocol versions, reserved flags |
| PUBLISH Topic Injection | Wildcards, path traversal, null bytes, `$SYS` topics, SQLi |
| Oversized Payloads | PUBLISH payloads up to 128KB |
| Invalid QoS Values | QoS 3/4/7/255 in PUBLISH packets |
| Random Mutation | Bit-flip and byte-substitution on valid packets |

---

## Lab Architecture

```
┌─────────────────────────────────┐
│         Docker Network          │
│                                 │
│  ┌─────────────────────────┐    │
│  │  eclipse-mosquitto:2.0  │    │
│  │  Port 1883 (MQTT)       │    │
│  │  Port 9001 (WebSocket)  │    │
│  └────────────┬────────────┘    │
│               │                 │
└───────────────┼─────────────────┘
                │ raw TCP
     ┌──────────▼──────────┐
     │   mqttfuzz.py       │
     │   (host machine)    │
     └─────────────────────┘
```

---

## Setup

### 1. Start the Lab

```bash
cd lab/
chmod +x lab.sh
./lab.sh start
```

### 2. Install Dependencies

```bash
cd fuzzer/
pip install -r requirements.txt
```

### 3. Run the Fuzzer

```bash
python mqttfuzz.py --host 127.0.0.1 --port 1883
```

### Options

```
--host      Broker IP (default: 127.0.0.1)
--port      Broker port (default: 1883)
--timeout   Socket timeout in seconds (default: 3.0)
--delay     Delay between cases (default: 0.1s)
--output    Report directory (default: ../reports)
```

---

## Output

Each run generates a JSON report in `reports/`:

```json
{
  "meta": {
    "target": "127.0.0.1:1883",
    "total_cases": 58,
    "anomalies": 24
  },
  "results": [
    {
      "id": 1,
      "category": "malformed_header",
      "description": "Invalid packet type: 0x00",
      "payload": "0000",
      "response": "20020001",
      "anomaly": false
    }
  ]
}
```

## HTML Report Generation

Convert any JSON report to an interactive HTML dashboard:

```bash
cd fuzzer/
python report_gen.py ../reports/report_20260629_133456.json
```

The HTML report includes:
- Interactive stats bar with anomaly counts
- Clickable case cards with hex payloads and responses
- Category sidebar filters
- Auto-detected key findings from the raw data

---

## Cross-Broker Comparison

Compare results between different MQTT brokers (e.g., Mosquitto vs EMQX):

```bash
cd fuzzer/
python compare.py ../reports/report_mosquitto.json ../reports/report_emqx.json \
    --name-a "Mosquitto" --name-b "EMQX" \
    --output ../reports/comparison.md
```

Produces a Markdown report with:
- Side-by-side anomaly counts
- Shared vs broker-only findings
- Auto-generated key observations

---

## Technical Documentation

For the full research methodology, findings analysis, and protocol background, see:

📄 [`docs/methodology.md`](docs/methodology.md)

---

## Project Structure

```
mqttfuzz/
├── lab/
│   ├── docker-compose.yml       # Mosquitto broker + client
│   ├── lab.sh                   # Lab management script
│   └── mosquitto/
│       └── config/
│           └── mosquitto.conf   # Broker configuration
├── fuzzer/
│   ├── mqttfuzz.py              # Core fuzzer
│   ├── report_gen.py            # HTML report generator
│   ├── compare.py               # Cross-broker comparison tool
│   └── requirements.txt
├── reports/                     # JSON output (auto-generated)
└── docs/
    └── methodology.md           # Technical write-up
```

---

## Legal & Ethics

> This tool is intended for use in **isolated lab environments only**.  
> Do not run against production brokers or systems you do not own.  
> Developed for academic research and portfolio purposes.

---

## Author

**Hamouda Mohamed Radhi**  
M1 Sécurité des Systèmes d'Information — USTHB, Algiers  
