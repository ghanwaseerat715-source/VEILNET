"""Local-only FastAPI API for offline PCAP/PCAPNG metadata analysis."""

import csv
import hashlib
import io
import tempfile
from contextlib import asynccontextmanager
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from app.config import DATA_DIR, TEMP_DIR, MAX_UPLOAD_BYTES
from app.pcap_reader import (
    AnalysisLimitError,
    CaptureError,
    CaptureLimitError,
    analyze_capture,
)
from app import storage
from app.auth import require_login, router as auth_router
from app.history import router as history_router
from app.live import router as live_router
from app.report_pdf import router as pdf_router


@asynccontextmanager
async def lifespan(application: FastAPI):
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    TEMP_DIR.mkdir(parents=True, exist_ok=True)
    storage.initialize_database()
    yield


app = FastAPI(
    title="VEILNET",
    version="0.1.0",
    description=(
        "Offline encrypted-traffic metadata analysis. "
        "Application payloads are not decrypted."
    ),
    lifespan=lifespan,
)

app.middleware("http")(require_login)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
)


app.include_router(live_router)
app.include_router(pdf_router)
app.include_router(auth_router)
app.include_router(history_router)


@app.get("/api/v1/health")
def health():
    return {
        "status": "ok",
        "mode": "offline_metadata_analysis",
    }


def _get_capture_or_404(capture_id: str):
    capture = storage.get_capture(capture_id)

    if capture is None:
        raise HTTPException(
            status_code=404,
            detail="Capture not found.",
        )

    return capture


@app.post("/api/v1/captures", status_code=201)
async def upload_capture(file: UploadFile = File(...)):
    raw_name = (file.filename or "capture.pcap").replace("\\", "/")
    filename = Path(raw_name).name[:160] or "capture.pcap"
    extension = Path(filename).suffix.lower()

    if extension not in {".pcap", ".pcapng"}:
        raise HTTPException(
            status_code=400,
            detail="Upload a file with a .pcap or .pcapng extension.",
        )

    temporary_path = None
    digest = hashlib.sha256()
    bytes_written = 0

    try:
        TEMP_DIR.mkdir(parents=True, exist_ok=True)

        with tempfile.NamedTemporaryFile(
            mode="wb",
            prefix="veilnet_",
            suffix=extension,
            dir=str(TEMP_DIR),
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)

            # Read in chunks; do not read the entire uploaded file at once.
            while True:
                chunk = await file.read(1024 * 1024)

                if not chunk:
                    break

                bytes_written += len(chunk)

                if bytes_written > MAX_UPLOAD_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="Upload exceeds the configured size limit.",
                    )

                digest.update(chunk)
                temporary_file.write(chunk)

        analysis = await run_in_threadpool(
            analyze_capture,
            temporary_path,
        )

        capture_id = uuid4().hex
        created_at = datetime.now(timezone.utc).isoformat()
        sha256 = digest.hexdigest()

        storage.save_analysis(
            capture_id=capture_id,
            filename=filename,
            sha256=sha256,
            created_at=created_at,
            analysis=analysis,
        )

        return {
            "id": capture_id,
            "filename": filename,
            "sha256": sha256,
            "created_at": created_at,
            "summary": analysis["summary"],
        }

    except HTTPException:
        raise
    except (CaptureLimitError, AnalysisLimitError) as exc:
        raise HTTPException(
            status_code=413,
            detail=str(exc),
        ) from exc
    except CaptureError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc
    finally:
        await file.close()

        if temporary_path is not None:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                # Deletion is best-effort, not secure erasure.
                pass


@app.get("/api/v1/captures")
def get_captures(
    limit: int = Query(default=50, ge=1, le=200),
):
    return {
        "items": storage.list_captures(limit=limit),
    }


@app.get("/api/v1/captures/{capture_id}")
def get_capture(capture_id: str):
    return _get_capture_or_404(capture_id)


@app.get("/api/v1/captures/{capture_id}/summary")
def get_summary(capture_id: str):
    capture = _get_capture_or_404(capture_id)
    return {
        "id": capture["capture_id"],
        "created_at": capture["created_at"],
        "summary": capture["summary"],
    }


@app.get("/api/v1/captures/{capture_id}/flows")
def get_flows(
    capture_id: str,
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
):
    _get_capture_or_404(capture_id)
    return storage.get_flow_page(
        capture_id,
        limit=limit,
        offset=offset,
    )


@app.get("/api/v1/captures/{capture_id}/findings")
def get_findings(capture_id: str):
    _get_capture_or_404(capture_id)
    flows = storage.get_all_flows(capture_id)

    findings = [
        flow
        for flow in flows
        if (
            flow["risk"]["category"] in {"GUARDED", "ELEVATED", "HIGH"}
            or flow["anomaly"]["is_anomaly"]
        )
    ]

    return {
        "total": len(findings),
        "items": findings,
    }


@app.get("/api/v1/captures/{capture_id}/timeline")
def get_timeline(capture_id: str):
    _get_capture_or_404(capture_id)
    flows = storage.get_all_flows(capture_id)
    buckets = {}

    for flow in flows:
        timestamp = int(float(flow["first_seen"]) // 60) * 60

        bucket = buckets.setdefault(
            timestamp,
            {
                "timestamp": timestamp,
                "flow_count": 0,
                "packet_count": 0,
                "captured_bytes": 0,
            },
        )

        bucket["flow_count"] += 1
        bucket["packet_count"] += int(flow["packet_count"])
        bucket["captured_bytes"] += int(flow["captured_bytes"])

    items = []

    for timestamp in sorted(buckets):
        item = buckets[timestamp]
        item["time_utc"] = datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc,
        ).isoformat()
        items.append(item)

    return {"items": items}


def _redact_flow(flow: dict) -> dict:
    result = deepcopy(flow)
    result["src_ip"] = "REDACTED"
    result["dst_ip"] = "REDACTED"

    # Certificate identities can also reveal information about endpoints.
    if result.get("dns_queries"):
        result["dns_queries"] = ["REDACTED"]

    tls = result.get("tls", {})

    for certificate in tls.get("certificate_metadata", []):
        certificate["subject"] = "REDACTED"
        certificate["issuer"] = "REDACTED"
        certificate["sha256_fingerprint"] = "REDACTED"

    return result


@app.get("/api/v1/captures/{capture_id}/report")
def get_report(
    capture_id: str,
    format: str = "json",
    redact: bool = True,
):
    capture = _get_capture_or_404(capture_id)

    if format not in {"json", "csv"}:
        raise HTTPException(
            status_code=400,
            detail="format must be 'json' or 'csv'.",
        )

    flows = storage.get_all_flows(capture_id)

    if redact:
        flows = [_redact_flow(flow) for flow in flows]
        for alert in capture["summary"].get("alerts", []):
            alert["source"] = alert["target"] = "REDACTED"

    if format == "json":
        return JSONResponse(
            {
                "capture": {
                    "id": capture["capture_id"],
                    "created_at": capture["created_at"],
                    "summary": capture["summary"],
                },
                "flows": flows,
                "privacy": {
                    "ip_and_certificate_identity_redacted": redact,
                    "payloads_included": False,
                },
            }
        )

    output = io.StringIO()
    fields = [
        "flow_id",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "transport",
        "packet_count",
        "captured_bytes",
        "duration_seconds",
        "anomaly_method",
        "anomaly_score",
        "is_anomaly",
        "risk_score",
        "risk_category",
        "risk_reasons",
    ]

    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()

    for flow in flows:
        anomaly = flow.get("anomaly", {})
        risk = flow.get("risk", {})

        writer.writerow(
            {
                "flow_id": flow.get("flow_id"),
                "src_ip": flow.get("src_ip"),
                "src_port": flow.get("src_port"),
                "dst_ip": flow.get("dst_ip"),
                "dst_port": flow.get("dst_port"),
                "transport": flow.get("transport"),
                "packet_count": flow.get("packet_count"),
                "captured_bytes": flow.get("captured_bytes"),
                "duration_seconds": flow.get("duration_seconds"),
                "anomaly_method": anomaly.get("method"),
                "anomaly_score": anomaly.get("anomaly_score"),
                "is_anomaly": anomaly.get("is_anomaly"),
                "risk_score": risk.get("score"),
                "risk_category": risk.get("category"),
                "risk_reasons": "; ".join(risk.get("reasons", [])),
            }
        )

    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={
            "Content-Disposition":
                'attachment; filename="veilnet-report.csv"'
        },
    )


@app.delete("/api/v1/captures/{capture_id}", status_code=204)
def delete_capture(capture_id: str):
    if not storage.delete_capture(capture_id):
        raise HTTPException(
            status_code=404,
            detail="Capture not found.",
        )

    return Response(status_code=204)