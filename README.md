# Network Traffic Analyzer & Live Cyber Dashboard

A real-time **Mini-NIDS** (Network Intrusion Detection System) built with Python, Scapy, and Rich. It captures live traffic on an interface you own or are authorized to monitor, computes rolling traffic statistics, applies heuristic threat-detection rules (SYN-scan and port-scan), and renders everything in a live terminal dashboard — while streaming a CSV event log and a Wireshark-compatible PCAP file to disk.

> **This is a defensive learning/portfolio tool.** It is built for monitoring **your own computer or an explicitly authorized lab/network only**. Do not point it at networks you do not own or have written permission to test.

---
## 🎥 Live Demo

https://github.com/user-attachments/assets/61d9f763-58a7-4252-ac66-2dfaa29bec21



## Features

- Live packet capture via Scapy, decoupled from rendering by a thread-safe queue
- TCP / UDP / ICMP / IP metadata parsing (addresses, ports, flags, size, TTL, timestamp)
- Rolling packets/sec and bytes/sec, average packet size, protocol ratios
- Top network hosts and top traffic generators (by bytes)
- Live scrolling packet stream in the dashboard
- Threat watchlist with severity (LOW / MEDIUM / HIGH) and alert history
- Configurable SYN-scan and port-scan heuristics (thresholds, time windows)
- CSV session/event export and PCAP export (open the capture in Wireshark)
- Optional IP masking on-screen (safe for screen sharing/recording)
- Graceful shutdown (Ctrl+C) with clean thread teardown and file flush
- Clear, actionable errors for missing permissions or bad interfaces
- Configurable interface, filters, and thresholds — nothing hard-coded
- ~4 FPS dashboard refresh (configurable)

## Architecture

```
Scapy Capture (thread)
      │  raw packets
      ▼
Thread-Safe Queue
      │
      ▼
Analyzer (thread): Packet Parser → Traffic Statistics
      │                          → Threat Detection
      │                          → CSV / PCAP export sinks
      ▼
Rich Dashboard (main thread, ~4 FPS)
```

Capture and analysis run in independent daemon threads so a slow dashboard render never blocks packet capture, and a full queue applies backpressure instead of crashing the process.

## Project structure

```
network-traffic-analyzer/
├── main.py                # entry point, CLI, wiring
├── config.py               # all tunables (env-overridable), path setup
├── requirements.txt
├── README.md
├── core/
│   ├── capture.py           # Scapy sniff() in a background thread
│   ├── analyzer.py           # parsing + fan-out to stats/detection/exporters
│   ├── models.py              # PacketRecord, ThreatAlert, StatsSnapshot, ...
│   └── statistics.py           # rolling-window traffic statistics
├── detection/
│   ├── engine.py             # coordinates detectors + watchlist
│   ├── syn_scan.py            # bare-SYN distinct-port heuristic
│   └── port_scan.py           # any-protocol distinct-port heuristic
├── dashboard/
│   └── ui.py                 # Rich layout, panels, IP masking
├── exporters/
│   ├── csv_exporter.py        # streaming CSV of packets + alerts
│   └── pcap_exporter.py        # streaming Wireshark-compatible PCAP
├── tests/
│   ├── test_analyzer.py       # statistics + packet-parsing unit tests
│   └── test_detection.py       # SYN-scan / port-scan / engine unit tests
├── logs/                    # CSV output lands here by default
└── captures/                # PCAP output lands here by default
```

## Security & ethics

- **Authorized use only.** Only run this against a device or network you own or are explicitly authorized to test.
- **Metadata only.** The analyzer reads header fields (IPs, ports, protocol, size, TTL, timestamp, TCP flags). It never inspects, logs, or displays application payload contents, and therefore never captures passwords or other credentials.
- **PCAP export is the one exception by necessity** — a `.pcap` file only opens correctly in Wireshark if it contains real frames, so `exporters/pcap_exporter.py` does write full packets to that file. No other part of the codebase (stats, detection, dashboard, CSV) ever touches that raw data; they only see the metadata-only `PacketRecord`.
- **Detection is heuristic, not proof.** SYN-scan and port-scan alerts are based on distinct-port-count thresholds within a time window. Legitimate traffic (a browser opening many connections, a monitoring/health-check tool, NAT'd networks with many real users behind one IP) can trigger false positives. Treat every alert as a lead to investigate, not a verdict.
- Detection thresholds are not "everything above port 1024 is malicious" — they are purely about scan *behavior* (many distinct ports touched quickly), independent of which ports are involved.

## Requirements

- Python 3.11+
- [Scapy](https://scapy.net/) (packet capture/parsing)
- [Rich](https://github.com/Textualize/rich) (dashboard rendering)

## Installation

```bash
git clone <your-fork-url> network-traffic-analyzer
cd network-traffic-analyzer
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### Windows setup

Live capture on Windows requires **Npcap**:

1. Download Npcap from <https://npcap.com/#download>.
2. Run the installer **as Administrator**.
3. During install, check **"Install Npcap in WinPcap API-compatible Mode"**.
4. Run this tool from an **elevated (Administrator)** terminal.

If capture fails with a permission error, the program will print these exact steps.

### Linux setup

Raw packet capture needs elevated privileges. Either:

```bash
sudo python3 main.py
```

or grant the capability once to your interpreter so you don't need `sudo` every time:

```bash
sudo setcap cap_net_raw,cap_net_admin=eip $(readlink -f $(which python3))
```

## Usage

```bash
# List available interfaces
python3 main.py --list-interfaces

# Capture on a specific interface
python3 main.py --interface eth0

# Apply a BPF filter (only look at TCP/UDP)
python3 main.py --interface eth0 --bpf "tcp or udp"

# Mask IP addresses on screen (safe for demos/recordings)
python3 main.py --interface eth0 --mask-ips

# Stop automatically after 5,000 packets
python3 main.py --interface eth0 --max-packets 5000

# Tune detection sensitivity
python3 main.py --interface eth0 --syn-scan-threshold 10 --port-scan-threshold 25

# Disable exports if you only want the live view
python3 main.py --interface eth0 --no-pcap --no-csv
```

Press **Ctrl+C** at any time to stop cleanly — capture and analysis threads are joined, export files are flushed and closed, and a session summary is printed.

By default:
- CSV events are written to `logs/session_events.csv`
- PCAP capture is written to `captures/session_capture.pcap`

Both paths, plus every detection threshold and window, can also be overridden via environment variables — see the top of `config.py` for the full list (e.g. `NTA_INTERFACE`, `NTA_SYN_SCAN_PORT_THRESHOLD`, `NTA_CSV_PATH`).

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

Tests cover the statistics engine, packet parsing (skipped gracefully if Scapy isn't importable in the environment), and the SYN-scan/port-scan/detection-engine logic — all using synthetic data, so no live capture or elevated privileges are needed to run the suite.

## Notes on false positives

The detection engine flags **patterns**, not intent. A single alert simply means "one source touched an unusually high number of distinct destination ports within a short window." Common benign causes include:
- Browsers/apps opening many parallel connections on page load
- Internal monitoring or health-check tools
- Multiple real users sharing one public IP behind NAT

Use the watchlist and alert history as a starting point for investigation, and tune `--syn-scan-threshold` / `--port-scan-threshold` to match your environment's normal traffic pattern.

## License

MIT — see LICENSE (add one if publishing this to GitHub) or adapt as needed for your portfolio.
