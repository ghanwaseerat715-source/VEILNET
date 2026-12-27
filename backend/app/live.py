"""Live capture. Recent packets stay in memory; nothing is saved to the database."""
import tempfile
import time
from collections import deque
from pathlib import Path

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from scapy.all import AsyncSniffer, conf, wrpcap

from app.config import TEMP_DIR
from app.pcap_reader import analyze_capture


def local_only(request: Request, x_veilnet: str = Header(default="")):
    # Blocks other websites from controlling or reading the capture.
    if x_veilnet != "1" or request.url.hostname not in {"127.0.0.1", "localhost", "testserver"}:
        raise HTTPException(403, "Local dashboard requests only.")


router = APIRouter(prefix="/api/v1/live", dependencies=[Depends(local_only)])
packets = deque(maxlen=20000)
sniffer = None


def running():
    return bool(sniffer and sniffer.thread and sniffer.thread.is_alive())


@router.get("/interfaces")
def interfaces():
    return [{"name": i.name, "ip": i.ip} for i in conf.ifaces.values() if i.ip]


@router.post("/start")
def start(interface: str):
    global sniffer
    if running():
        raise HTTPException(409, "Capture is already running.")
    if interface not in {i["name"] for i in interfaces()}:
        raise HTTPException(400, "Unknown interface.")
    packets.clear()
    sniffer = AsyncSniffer(iface=interface, prn=packets.append, store=False)
    sniffer.start()
    time.sleep(1)
    if not running():
        raise HTTPException(500, "Capture did not start. Run the terminal as Administrator.")
    return {"running": True}


@router.post("/stop")
def stop():
    if running():
        sniffer.stop()
    return {"running": False}


@router.get("/status")
def status():
    result = {"running": running(), "packets": len(packets), "flows": 0, "alerts": []}
    snapshot = list(packets)
    if snapshot:
        TEMP_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=TEMP_DIR) as folder:
            path = Path(folder) / "live.pcap"
            wrpcap(str(path), snapshot)
            summary = analyze_capture(path)["summary"]
        result.update(flows=summary["flow_count"], alerts=summary["alerts"])
    return result