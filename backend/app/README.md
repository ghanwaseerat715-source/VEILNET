# VEILNET

VEILNET is a local, offline PCAP/PCAPNG metadata analysis MVP. It extracts
network-flow metadata and visible TLS handshake fields. It does not decrypt
application traffic, reconstruct application content, or bypass encryption.

## Architecture

```mermaid
flowchart LR
    Capture[Authorized PCAP/PCAPNG]
    UI[React + TypeScript]
    API[FastAPI on localhost]
    Reader[Scapy streaming reader]
    Flows[Flow metadata and features]
    TLS[Visible TLS metadata]
    Detection[Statistical baseline and optional Isolation Forest]
    DB[(SQLite metadata)]
    Reports[Redacted JSON/CSV reports]

    Capture --> UI --> API --> Reader
    Reader --> Flows
    Flows --> TLS
    Flows --> Detection
    Flows --> DB
    TLS --> DB
    Detection --> DB
    DB --> API --> UI
    API --> Reports