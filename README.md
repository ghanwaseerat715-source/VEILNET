# VEILNET

VEILNET is a local tool that shows what is happening in network traffic **without decrypting it**.
You upload a capture file (PCAP/PCAPNG) or capture your own network live.

## What it does
- Groups packets into flows and shows protocols, ports, bytes and a timeline
- Shows TLS metadata (versions, cipher suites, visible certificate details)
- Flags unusual flows and gives an explainable risk score
- Alerts: random-looking DNS names, beaconing, matches against your threat list, possible C2
- Live capture with auto-refreshing alerts
- Search, charts, comparison of two captures, JSON/CSV/PDF reports
- Optional password login

## What is measured and what is guessed
Packet counts, addresses, ports and TLS/DNS fields are **read from the traffic**.
Risk scores, anomalies and alerts are **rules of thumb**. They can be wrong, and
"no alerts" does not mean a network is safe. VEILNET does not block anything and is
not an antivirus or firewall. Detection accuracy has not been measured on real malware.

## Requirements
- Python and Node.js
- For live capture on Windows: [Npcap](https://npcap.com), and possibly an Administrator terminal

## Setup (Windows PowerShell)
    git clone <repository-url>
    cd <repository-folder>
    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
    cd frontend
    npm ci

## Run
Terminal 1:

    cd backend
    ..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000

Terminal 2:

    cd frontend
    npm run dev

Open http://127.0.0.1:5173

For a login, set `$env:VEILNET_PASSWORD="your-password"` before starting the backend.

## Try it
    .\.venv\Scripts\python.exe scripts\generate_synthetic_pcap.py

This creates synthetic (not real) traffic. For real results, capture your own traffic
with Wireshark and upload the file, or use Live monitoring.

## Threat list (optional)
Create `data/threat_intel.txt` with one IP or domain per line. It is not updated automatically.

## Privacy and legal use
Capture only networks you own or have permission to monitor. Capture files contain
private browsing information, so do not share or commit them. Use on localhost only:
there is no HTTPS or user accounts.