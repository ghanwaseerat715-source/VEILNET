"""What is new in one capture compared with an earlier one."""
from fastapi import APIRouter, HTTPException

from app import storage

router = APIRouter()


def load(capture_id):
    capture = storage.get_capture(capture_id)
    if capture is None:
        raise HTTPException(404, "Capture not found.")
    return capture["summary"], storage.get_all_flows(capture_id)


@router.get("/api/v1/compare")
def compare(old: str, new: str):
    (a, old_flows), (b, new_flows) = load(old), load(new)

    def added(key):
        return sorted({str(f[key]) for f in new_flows} - {str(f[key]) for f in old_flows})[:50]

    return {"packet_change": b["packet_count"] - a["packet_count"],
            "flow_change": b["flow_count"] - a["flow_count"],
            "new_destinations": added("dst_ip"), "new_ports": added("dst_port")}