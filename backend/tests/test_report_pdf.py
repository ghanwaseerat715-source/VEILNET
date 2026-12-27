from fastapi.testclient import TestClient

from app import storage
from app.main import app


def test_pdf_report(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "pdf.sqlite3")
    summary = {"packet_count": 1, "flow_count": 1, "tls_metadata_observed_flows": 0,
               "protocol_distribution_by_flow": {"TCP": 1}, "risk_distribution": {"LOW": 1}, "alerts": []}
    with TestClient(app) as client:
        storage.save_analysis("abc", "a<b>.pcap", "x", "2026-12-27T00:00:00",
                              {"summary": summary, "flows": []})
        response = client.get("/api/v1/captures/abc/report.pdf")
    assert response.status_code == 200
    assert response.content.startswith(b"%PDF")