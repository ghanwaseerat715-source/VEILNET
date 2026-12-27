from fastapi.testclient import TestClient

from app import storage
from app.main import app


def test_login_and_compare(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "a.sqlite3")
    monkeypatch.setenv("VEILNET_PASSWORD", "test-password")
    with TestClient(app) as client:
        assert client.get("/api/v1/captures").status_code == 401
        assert client.post("/api/v1/login", headers={"X-Password": "bad"}).status_code == 401
        client.post("/api/v1/login", headers={"X-Password": "test-password"})
        for name, packets in (("old", 1), ("new", 3)):
            storage.save_analysis(name, "a.pcap", name, "2026-12-27T00:00:00",
                                  {"summary": {"packet_count": packets, "flow_count": 0}, "flows": []})
        result = client.get("/api/v1/compare?old=old&new=new")
    assert result.json()["packet_change"] == 2