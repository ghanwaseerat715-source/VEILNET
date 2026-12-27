# VEILNET Development Progress

## Environment

- Windows 11 Pro, 64-bit; PowerShell 5.1.
- Python 3.15.2 and project virtual environment `.venv`.
- Git and VS Code are available.
- Node.js and npm are installed.
- TShark and Zeek were not found during environment inspection.
- Development is using native Windows and PowerShell.

## Previously verified

- The basic FastAPI health endpoint returned HTTP 200.
- The initial health test passed: 1 passed.
- That initial test run showed a Starlette/httpx deprecation warning.

## Current full MVP source

- Offline PCAP/PCAPNG reader: verification pending.
- Visible TLS metadata extraction: verification pending.
- Flow features and anomaly ranking: verification pending.
- SQLite and upload/report API: verification pending.
- React dashboard: build/run verification pending.
- Synthetic capture: generation pending.

## Scope and privacy

- No live capture is implemented in this milestone.
- VEILNET does not decrypt application traffic or bypass encryption.
- TLS fields are reported only when they are visible in the capture.
- Raw capture data is not stored in SQLite.
- The local `data/` folder and capture files are excluded from Git.
- No test result or model accuracy is claimed before verification.
- No commit or GitHub push has been made.

## Verification update

- Backend dependencies are installed in `.venv`.
- Backend test suite: 9 passed, 1 Starlette/httpx deprecation warning.
- Synthetic sample capture was generated with 79 packets.
- Browser run with the full backend and React dashboard: pending.
- No test accuracy or model accuracy claim is made.
- No commit or GitHub push has been made.