from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import PcapNgWriter, wrpcap

from app import pcap_reader
from app.main import app
from app import storage


def make_packets():
    packets = [
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=51515, dport=443, flags="S"),
        Ether()
        / IP(src="198.51.100.20", dst="192.0.2.10")
        / TCP(sport=443, dport=51515, flags="SA"),
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.53")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.test")),
    ]

    for index, packet in enumerate(packets):
        packet.time = 1_700_000_000 + index * 0.25

    return packets


def test_reads_pcap_and_groups_bidirectional_flows(tmp_path: Path):
    capture_path = tmp_path / "sample.pcap"
    wrpcap(str(capture_path), make_packets())

    result = pcap_reader.analyze_capture(capture_path)

    assert result["summary"]["capture_format"] == "pcap"
    assert result["summary"]["packet_count"] == 3
    assert result["summary"]["flow_count"] == 2
    assert result["summary"]["protocol_distribution_by_flow"] == {
        "TCP": 1,
        "UDP": 1,
    }

    tcp_flow = next(
        flow
        for flow in result["flows"]
        if flow["transport"] == "TCP"
    )

    assert tcp_flow["packet_count"] == 2
    assert tcp_flow["forward_packets"] == 1
    assert tcp_flow["reverse_packets"] == 1
    assert tcp_flow["duration_seconds"] == 0.25
    assert "tls_port_candidate" in tcp_flow["application_hints"]
    assert tcp_flow["tls"]["observed"] is False


def test_reads_pcapng(tmp_path: Path):
    capture_path = tmp_path / "sample.pcapng"

    writer = PcapNgWriter(str(capture_path))
    try:
        writer.write(make_packets()[0])
    finally:
        writer.close()

    result = pcap_reader.analyze_capture(capture_path)

    assert result["summary"]["capture_format"] == "pcapng"
    assert result["summary"]["packet_count"] == 1
    assert result["summary"]["flow_count"] == 1


def test_rejects_invalid_file_signature(tmp_path: Path):
    capture_path = tmp_path / "invalid.pcap"
    capture_path.write_bytes(b"this is not a capture")

    with pytest.raises(pcap_reader.CaptureError):
        pcap_reader.validate_capture(capture_path)


def test_rejects_capture_over_size_limit(tmp_path: Path, monkeypatch):
    capture_path = tmp_path / "sample.pcap"
    wrpcap(str(capture_path), make_packets())

    monkeypatch.setattr(pcap_reader, "MAX_UPLOAD_BYTES", 8)

    with pytest.raises(
        pcap_reader.CaptureLimitError,
        match="size limit",
    ):
        pcap_reader.validate_capture(capture_path)


def test_visible_tls_client_hello_fields():
    class NoPayload:
        pass

    class TLSClientHello:
        def __init__(self):
            self.version = 0x0303
            self.ciphers = [0x1301, 0x1302]
            self.payload = NoPayload()

    class FakePacket:
        def __init__(self):
            self.payload = TLSClientHello()

    result = pcap_reader.extract_tls_metadata(FakePacket())

    assert result["observed"] is True
    assert result["client_cipher_suites"] == [
        "0x1301",
        "0x1302",
    ]
    assert result["legacy_versions"][0]["code"] == "0x0303"
    assert "TLS 1.3 may also use" in (
        result["legacy_versions"][0]["interpretation"]
    )


def test_small_anomaly_sample_is_not_a_probability():
    flows = [
        {
            "packet_count": 1,
            "captured_bytes": 60,
            "duration_seconds": 0,
            "mean_packet_size": 60,
            "mean_interarrival_seconds": None,
            "source_flow_count": 1,
            "packet_rate": None,
            "byte_rate": None,
        }
    ]

    pcap_reader.annotate_anomalies(flows)

    assert flows[0]["anomaly"]["method"] == "insufficient_sample"
    assert flows[0]["anomaly"]["anomaly_score"] is None
    assert flows[0]["anomaly"]["is_anomaly"] is False


def test_api_upload_summary_and_redacted_report(tmp_path, monkeypatch):
    capture_path = tmp_path / "api-sample.pcap"

    packet = (
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=50000, dport=443, flags="S")
    )
    packet.time = 1_700_000_000
    wrpcap(str(capture_path), [packet])

    monkeypatch.setattr(
        storage,
        "DB_PATH",
        tmp_path / "test-veilnet.sqlite3",
    )

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/captures",
            files={
                "file": (
                    "api-sample.pcap",
                    capture_path.read_bytes(),
                    "application/octet-stream",
                )
            },
        )

        assert response.status_code == 201
        capture_id = response.json()["id"]

        summary_response = client.get(
            f"/api/v1/captures/{capture_id}/summary"
        )
        assert summary_response.status_code == 200
        assert summary_response.json()["summary"]["packet_count"] == 1

        flows_response = client.get(
            f"/api/v1/captures/{capture_id}/flows"
        )
        assert flows_response.status_code == 200
        assert flows_response.json()["total"] == 1

        report_response = client.get(
            f"/api/v1/captures/{capture_id}/report?format=json"
        )
        assert report_response.status_code == 200
        assert (
            report_response.json()["privacy"]["payloads_included"]
            is False
        )
        assert report_response.json()["flows"][0]["src_ip"] == "REDACTED"

        csv_response = client.get(
            f"/api/v1/captures/{capture_id}/report?format=csv"
        )
        assert csv_response.status_code == 200
        assert "risk_category" in csv_response.text


def test_api_rejects_invalid_capture(tmp_path, monkeypatch):
    monkeypatch.setattr(
        storage,
        "DB_PATH",
        tmp_path / "invalid-test.sqlite3",
    )

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/captures",
            files={
                "file": (
                    "invalid.pcap",
                    b"not a packet capture",
                    "application/octet-stream",
                )
            },
        )

    assert response.status_code == 400