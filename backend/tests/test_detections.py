from app import detections


def flow(time, dst="198.51.100.9", names=()):
    return {"src_ip": "192.0.2.10", "dst_ip": dst, "dst_port": 443,
            "transport": "TCP", "first_seen": time, "dns_queries": list(names)}


def types(flows):
    return {a["type"] for a in detections.detect(flows)}


def test_regular_and_irregular(monkeypatch, tmp_path):
    monkeypatch.setattr(detections, "DATA_DIR", tmp_path)
    assert types([flow(i * 60) for i in range(8)]) == {"beaconing"}
    assert types([flow(t) for t in (0, 7, 90, 100, 400, 410)]) == set()


def test_dns_and_c2(monkeypatch, tmp_path):
    monkeypatch.setattr(detections, "DATA_DIR", tmp_path)
    (tmp_path / "threat_intel.txt").write_text("198.51.100.9\n")
    assert "possible_c2" in types([flow(i * 60) for i in range(8)])
    name = "a8f3k2q9zx7m4c1v6b0n5j2h8g4d7s.example.test"
    assert "dns_anomaly" in types([flow(0, "203.0.113.5", [name])])