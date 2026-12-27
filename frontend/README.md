# VEILNET

Local network metadata analyzer: PCAP upload, live capture, alerts, reports.
Alerts are reasons to investigate, not proof.

## Run (Windows PowerShell)
Backend, from the project root (live capture needs Npcap and may need Administrator):

    .\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
    cd backend
    $env:VEILNET_PASSWORD="choose-a-password"   # optional login
    ..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000

Frontend, in a second terminal:

    cd frontend
    npm install
    npm run dev

Open http://127.0.0.1:5173

## Limits
Localhost use only (no HTTPS or user accounts). Threat indicators are read from
data/threat_intel.txt and are not updated automatically.