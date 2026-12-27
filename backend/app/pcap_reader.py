"""Offline PCAP/PCAPNG metadata reader.

Only packet/flow metadata and visible TLS handshake fields are extracted.
Application payloads are not stored or decrypted.
"""

from collections import Counter
import hashlib
import math
from pathlib import Path
import secrets
import statistics

from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapReader

# Importing Scapy TLS registers its TLS dissectors where applicable.
try:
    from scapy.layers.tls.all import TLS as _SCAPY_TLS  # noqa: F401
except Exception:
    _SCAPY_TLS = None

# Certificate fields are parsed only if a certificate is visible in the capture.
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
except Exception:
    x509 = None
    hashes = None

from app.detections import detect
from app.config import MAX_FLOWS, MAX_PACKETS, MAX_UPLOAD_BYTES


class CaptureError(ValueError):
    """Base error for invalid or unprocessable capture files."""


class CaptureLimitError(CaptureError):
    """Capture is larger than the configured file-size limit."""


class AnalysisLimitError(CaptureError):
    """Packet or flow processing limit was reached."""


PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",  # PCAP little-endian, microseconds
    b"\xa1\xb2\xc3\xd4",  # PCAP big-endian, microseconds
    b"\x4d\x3c\xb2\xa1",  # PCAP little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d",  # PCAP big-endian, nanoseconds
}

TLS_VERSION_LABELS = {
    0x0300: "SSL 3.0 (obsolete)",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2 legacy_version; TLS 1.3 may also use this value",
    0x0304: "TLS 1.3",
}

FEATURE_NAMES = (
    "packet_count",
    "captured_bytes",
    "duration_seconds",
    "mean_packet_size",
    "mean_interarrival_seconds",
    "source_flow_count",
    "packet_rate",
    "byte_rate",
)


def validate_capture(path: Path) -> str:
    """Check size and file signature; return 'pcap' or 'pcapng'."""

    capture_path = Path(path)

    try:
        size = capture_path.stat().st_size
        with capture_path.open("rb") as capture_file:
            magic = capture_file.read(4)
    except OSError as exc:
        raise CaptureError("Capture file could not be opened.") from exc

    if size <= 0:
        raise CaptureError("Capture file is empty.")

    if size > MAX_UPLOAD_BYTES:
        raise CaptureLimitError("Capture exceeds the configured size limit.")

    if magic == PCAPNG_MAGIC:
        return "pcapng"

    if magic in PCAP_MAGICS:
        return "pcap"

    raise CaptureError("File signature is not classic PCAP or PCAPNG.")


def _walk_layers(packet):
    stack = [packet]
    while stack:
        current = stack.pop()
        if current is None or current.__class__.__name__ == "NoPayload":
            continue
        yield current
        stack.append(getattr(current, "payload", None))
        for field in ("msg", "ext"):
            children = getattr(current, field, None)
            if isinstance(children, list):
                stack.extend(reversed(children))


def _safe_int(value):
    if value is None:
        return None

    if hasattr(value, "val"):
        value = value.val

    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _hex_code(value):
    number = _safe_int(value)
    if number is None:
        return None
    return f"0x{number:04x}"


def _version_record(value):
    number = _safe_int(value)
    if number is None:
        return None

    return {
        "code": f"0x{number:04x}",
        "interpretation": TLS_VERSION_LABELS.get(
            number,
            "Unrecognized version code",
        ),
    }


def _add_unique(values: list, value) -> None:
    if value is not None and value not in values:
        values.append(value)


def empty_tls_metadata() -> dict:
    return {
        "observed": False,
        "handshake_messages": [],
        "legacy_versions": [],
        "supported_versions": [],
        "client_cipher_suites": [],
        "server_cipher_suites": [],
        "certificate_messages_observed": 0,
        "certificate_metadata": [],
        "visibility_note": (
            "Only fields visible in this capture are reported. TLS 1.3 server "
            "certificate messages are ordinarily encrypted in passive captures."
        ),
    }


def _certificate_der(candidate):
    """Return DER bytes when a candidate looks like an X.509 certificate."""

    if isinstance(candidate, (bytes, bytearray, memoryview)):
        raw = bytes(candidate)
        return raw if raw[:1] == b"\x30" else None

    if isinstance(candidate, (list, tuple)):
        for part in candidate:
            raw = _certificate_der(part)
            if raw is not None:
                return raw
        return None

    for attribute in ("der", "original"):
        value = getattr(candidate, attribute, None)
        if isinstance(value, (bytes, bytearray, memoryview)):
            raw = bytes(value)
            if raw[:1] == b"\x30":
                return raw

    try:
        raw = bytes(candidate)
    except Exception:
        return None

    return raw if raw[:1] == b"\x30" else None


def _certificate_summary(candidate):
    """Return safe certificate metadata, or None if parsing is unavailable."""

    if x509 is None or hashes is None:
        return None

    der = _certificate_der(candidate)
    if der is None:
        return None

    try:
        certificate = x509.load_der_x509_certificate(der)

        not_before = getattr(certificate, "not_valid_before_utc", None)
        not_after = getattr(certificate, "not_valid_after_utc", None)

        # Compatibility fallback for cryptography releases exposing naive dates.
        if not_before is None:
            not_before = certificate.not_valid_before
        if not_after is None:
            not_after = certificate.not_valid_after

        try:
            signature_hash = certificate.signature_hash_algorithm.name
        except Exception:
            signature_hash = "unavailable"

        return {
            "subject": certificate.subject.rfc4514_string(),
            "issuer": certificate.issuer.rfc4514_string(),
            "not_valid_before": not_before.isoformat(),
            "not_valid_after": not_after.isoformat(),
            "sha256_fingerprint": certificate.fingerprint(
                hashes.SHA256()
            ).hex(),
            "public_key_type": certificate.public_key().__class__.__name__,
            "signature_hash": signature_hash,
        }
    except Exception:
        # Malformed or unsupported certificates are reported as unavailable.
        return None


def extract_tls_metadata(packet) -> dict:
    """Extract visible TLS layer fields; never decrypt a record."""

    result = empty_tls_metadata()

    for layer in _walk_layers(packet):
        name = layer.__class__.__name__

        if name.startswith("TLS") or name.startswith("SSL"):
            result["observed"] = True

        if name in {"TLSClientHello", "TLSServerHello", "TLSCertificate"}:
            _add_unique(result["handshake_messages"], name)

        if name in {"TLS", "TLSClientHello", "TLSServerHello"}:
            version = _version_record(getattr(layer, "version", None))
            _add_unique(result["legacy_versions"], version)

        if name == "TLSClientHello":
            for cipher in getattr(layer, "ciphers", None) or []:
                _add_unique(
                    result["client_cipher_suites"],
                    _hex_code(cipher),
                )

        if name == "TLSServerHello":
            selected_cipher = _hex_code(
                getattr(layer, "cipher", None)
            )
            _add_unique(
                result["server_cipher_suites"],
                selected_cipher,
            )

        if "SupportedVersion" in name:
            versions = getattr(layer, "versions", None)
            if versions is None:
                versions = getattr(layer, "version", None)
            if not isinstance(versions, (list, tuple)):
                versions = [versions]

            for version_value in versions:
                _add_unique(
                    result["supported_versions"],
                    _version_record(version_value),
                )

        if name == "TLSCertificate":
            result["certificate_messages_observed"] += 1
            certificates = getattr(layer, "certs", None) or []

            for candidate in certificates:
                summary = _certificate_summary(candidate)
                if summary is not None:
                    _add_unique(
                        result["certificate_metadata"],
                        summary,
                    )

                if len(result["certificate_metadata"]) >= 5:
                    break

    return result


def _merge_tls(target: dict, source: dict) -> None:
    target["observed"] = bool(target["observed"] or source["observed"])

    list_fields = (
        "handshake_messages",
        "legacy_versions",
        "supported_versions",
        "client_cipher_suites",
        "server_cipher_suites",
        "certificate_metadata",
    )

    for field in list_fields:
        for value in source.get(field, []):
            _add_unique(target[field], value)

    target["certificate_messages_observed"] += int(
        source.get("certificate_messages_observed", 0)
    )


def _application_hints(packet, transport, source_port, destination_port, tls):
    """Return conservative hints; a port number alone never proves a protocol."""

    hints = set()
    ports = {
        port
        for port in (source_port, destination_port)
        if port is not None
    }

    if tls["observed"]:
        hints.add("tls_metadata_observed")

    if packet.haslayer(DNS):
        hints.add("dns_observed")
    elif 53 in ports:
        hints.add("dns_port_candidate")

    if transport == "TCP":
        if 80 in ports:
            hints.add("http_port_candidate")
        if 443 in ports or 8443 in ports:
            hints.add("tls_port_candidate")

    if transport == "UDP" and 443 in ports:
        hints.add("udp_443_candidate_possibly_quic")

    return sorted(hints)


def _endpoint(address, port):
    return address, -1 if port is None else port


def _flow_key(version, transport, source_ip, source_port, destination_ip, destination_port):
    """Create a bidirectional key so both directions share one flow."""

    source = _endpoint(source_ip, source_port)
    destination = _endpoint(destination_ip, destination_port)
    first, second = sorted((source, destination))
    return version, transport, first, second


def _new_flow(flow_id, version, transport, source_ip, source_port, destination_ip, destination_port, timestamp):
    return {
        "flow_id": flow_id,
        "ip_version": version,
        "transport": transport,
        # Direction is the first observed packet direction, not a proven
        # client/server role.
        "src_ip": source_ip,
        "src_port": source_port,
        "dst_ip": destination_ip,
        "dst_port": destination_port,
        "first_seen": timestamp,
        "last_seen": timestamp,
        "packet_count": 0,
        # These are captured frame bytes, not decrypted application bytes.
        "captured_bytes": 0,
        "forward_packets": 0,
        "reverse_packets": 0,
        "forward_captured_bytes": 0,
        "reverse_captured_bytes": 0,
        "application_hints": set(),
        "tls": empty_tls_metadata(),
        "dns_queries": [],
        "_size_sum": 0.0,
        "_size_sum_sq": 0.0,
        "_minimum_size": None,
        "_maximum_size": 0,
        "_interarrival_sum": 0.0,
        "_interarrival_count": 0,
        "_previous_timestamp": None,
    }


def _nonnegative_number(flow, field):
    try:
        value = float(flow.get(field) or 0.0)
    except (TypeError, ValueError):
        return 0.0

    if not math.isfinite(value) or value < 0:
        return 0.0

    return value


def _feature_vector(flow):
    values = [
        _nonnegative_number(flow, "packet_count"),
        _nonnegative_number(flow, "captured_bytes"),
        _nonnegative_number(flow, "duration_seconds"),
        _nonnegative_number(flow, "mean_packet_size"),
        _nonnegative_number(flow, "mean_interarrival_seconds"),
        _nonnegative_number(flow, "source_flow_count"),
        _nonnegative_number(flow, "packet_rate"),
        _nonnegative_number(flow, "byte_rate"),
    ]
    return [round(math.log1p(value), 2) for value in values]


def _insufficient_anomaly_result(sample_count):
    return {
        "method": "insufficient_sample",
        "anomaly_score": None,
        "score_semantics": "No calibrated probability is produced.",
        "is_anomaly": False,
        "sample_count": sample_count,
        "reasons": ["Too few flows for a useful per-capture baseline."],
    }


def _statistical_anomaly_results(flows):
    """Robust, capture-relative baseline using median absolute deviation."""

    count = len(flows)
    if count < 5:
        return [
            _insufficient_anomaly_result(count)
            for _ in flows
        ]

    matrix = [_feature_vector(flow) for flow in flows]
    centers = []
    scales = []

    for column in range(len(FEATURE_NAMES)):
        values = [row[column] for row in matrix]
        center = statistics.median(values)
        deviations = [abs(value - center) for value in values]
        mad = statistics.median(deviations)

        if mad > 1e-12:
            scale = mad / 0.6744897501960817
        else:
            scale = statistics.pstdev(values)

        centers.append(center)
        scales.append(scale)

    results = []

    for row in matrix:
        feature_scores = []

        for index, value in enumerate(row):
            scale = scales[index]
            if scale > 1e-12:
                feature_scores.append(abs(value - centers[index]) / scale)
            else:
                feature_scores.append(0.0)

        maximum_score = max(feature_scores, default=0.0)
        unusual_features = [
            FEATURE_NAMES[index]
            for index, score in enumerate(feature_scores)
            if score >= 3.5
        ]

        results.append(
            {
                "method": "robust_statistical_baseline",
                "anomaly_score": round(float(maximum_score), 4),
                "score_semantics": (
                    "Maximum robust z-score within this capture; not a probability."
                ),
                "is_anomaly": bool(unusual_features),
                "sample_count": count,
                "reasons": [
                    f"Unusual relative to this capture: {feature}"
                    for feature in unusual_features
                ],
            }
        )

    return results


def annotate_anomalies(flows):
    """Attach anomaly results to flows.

    Isolation Forest is fit to this capture only at 20 or more flows. Its
    returned rank is relative to this capture, not a maliciousness probability.
    """

    if not flows:
        return

    if len(flows) < 20:
        results = _statistical_anomaly_results(flows)
        for flow, result in zip(flows, results):
            flow["anomaly"] = result
        return

    try:
        import numpy as np
        from sklearn.ensemble import IsolationForest

        matrix = np.asarray(
            [_feature_vector(flow) for flow in flows],
            dtype=float,
        )

        model = IsolationForest(
            n_estimators=100,
            contamination="auto",
            random_state=42,
        )
        labels = model.fit_predict(matrix)
        decision_values = model.decision_function(matrix)
        strengths = [-float(value) for value in decision_values]

        ordered_indices = sorted(
            range(len(flows)),
            key=lambda index: strengths[index],
        )
        ranks = [0.0] * len(flows)
        denominator = max(1, len(flows) - 1)

        for rank, index in enumerate(ordered_indices):
            ranks[index] = rank / denominator

        for index, flow in enumerate(flows):
            is_outlier = int(labels[index]) == -1
            flow["anomaly"] = {
                "method": "isolation_forest_within_capture_rank",
                "anomaly_score": round(100.0 * ranks[index], 2),
                "score_semantics": (
                    "Relative outlier rank from 0 to 100 within this capture; "
                    "not a probability."
                ),
                "is_anomaly": bool(is_outlier),
                "sample_count": len(flows),
                "reasons": (
                    [
                        "Isolation Forest marked this flow as an outlier "
                        "within this capture."
                    ]
                    if is_outlier
                    else []
                ),
            }

    except Exception:
        # The robust baseline remains available if the optional ML runtime fails.
        results = _statistical_anomaly_results(flows)
        for flow, result in zip(flows, results):
            result["method"] = "robust_statistical_baseline_fallback"
            flow["anomaly"] = result


def score_flow(flow):
    """Return an explainable heuristic triage score, not a probability."""

    score = 0
    reasons = []

    if flow.get("anomaly", {}).get("is_anomaly"):
        score += 30
        reasons.append(
            "Relative anomaly detector flagged this flow (+30)."
        )

    try:
        target_count = int(flow.get("source_target_count") or 0)
    except (TypeError, ValueError):
        target_count = 0

    if target_count >= 25:
        score += 20
        reasons.append(
            "This source contacted 25 or more different IP/port targets (+20)."
        )

    packet_rate = _nonnegative_number(flow, "packet_rate")
    if packet_rate >= 1000:
        score += 15
        reasons.append("Very high measured packet rate (+15).")

    if _nonnegative_number(flow, "captured_bytes") >= 100 * 1024 * 1024:
        score += 15
        reasons.append(
            "Large captured flow size (+15); size alone is not malicious."
        )

    score = min(score, 100)

    if score >= 70:
        category = "HIGH"
    elif score >= 40:
        category = "ELEVATED"
    elif score >= 20:
        category = "GUARDED"
    else:
        category = "LOW"

    return {
        "score": score,
        "category": category,
        "reasons": reasons,
        "interpretation": (
            "Explainable heuristic triage score only; not a verdict or "
            "probability of maliciousness."
        ),
    }


def analyze_capture(path: Path) -> dict:
    """Stream a PCAP/PCAPNG and return flow metadata and a capture summary."""

    capture_path = Path(path)
    capture_format = validate_capture(capture_path)

    flows_by_key = {}
    packets_read = 0
    packets_without_ip = 0
    total_frame_bytes = 0
    reader = None

    try:
        reader = PcapReader(str(capture_path))

        for packet in reader:
            packets_read += 1

            if packets_read > MAX_PACKETS:
                raise AnalysisLimitError(
                    f"Packet limit reached ({MAX_PACKETS}); "
                    "analyze a smaller capture."
                )

            packet_size = int(len(packet))
            total_frame_bytes += packet_size

            if packet.haslayer(IP):
                network = packet[IP]
                ip_version = 4
                source_ip = str(network.src)
                destination_ip = str(network.dst)
            elif packet.haslayer(IPv6):
                network = packet[IPv6]
                ip_version = 6
                source_ip = str(network.src)
                destination_ip = str(network.dst)
            else:
                packets_without_ip += 1
                continue

            if packet.haslayer(TCP):
                transport_layer = packet[TCP]
                transport = "TCP"
                source_port = int(transport_layer.sport)
                destination_port = int(transport_layer.dport)
            elif packet.haslayer(UDP):
                transport_layer = packet[UDP]
                transport = "UDP"
                source_port = int(transport_layer.sport)
                destination_port = int(transport_layer.dport)
            else:
                transport = "OTHER"
                source_port = None
                destination_port = None

            try:
                timestamp = float(packet.time)
                if not math.isfinite(timestamp):
                    timestamp = 0.0
            except (TypeError, ValueError, OverflowError):
                timestamp = 0.0

            key = _flow_key(
                ip_version,
                transport,
                source_ip,
                source_port,
                destination_ip,
                destination_port,
            )

            flow = flows_by_key.get(key)

            if flow is None:
                if len(flows_by_key) >= MAX_FLOWS:
                    raise AnalysisLimitError(
                        f"Flow limit reached ({MAX_FLOWS}); "
                        "analyze a smaller capture."
                    )

                flow_id = secrets.token_hex(8)

                flow = _new_flow(
                    flow_id,
                    ip_version,
                    transport,
                    source_ip,
                    source_port,
                    destination_ip,
                    destination_port,
                    timestamp,
                )
                flows_by_key[key] = flow
                forward = True
            else:
                forward = (
                    source_ip == flow["src_ip"]
                    and source_port == flow["src_port"]
                    and destination_ip == flow["dst_ip"]
                    and destination_port == flow["dst_port"]
                )

            flow["packet_count"] += 1
            flow["captured_bytes"] += packet_size
            flow["first_seen"] = min(flow["first_seen"], timestamp)
            flow["last_seen"] = max(flow["last_seen"], timestamp)

            flow["_size_sum"] += packet_size
            flow["_size_sum_sq"] += packet_size * packet_size
            flow["_minimum_size"] = (
                packet_size
                if flow["_minimum_size"] is None
                else min(flow["_minimum_size"], packet_size)
            )
            flow["_maximum_size"] = max(
                flow["_maximum_size"],
                packet_size,
            )

            if forward:
                flow["forward_packets"] += 1
                flow["forward_captured_bytes"] += packet_size
            else:
                flow["reverse_packets"] += 1
                flow["reverse_captured_bytes"] += packet_size

            previous_timestamp = flow["_previous_timestamp"]
            if (
                previous_timestamp is not None
                and timestamp >= previous_timestamp
            ):
                flow["_interarrival_sum"] += (
                    timestamp - previous_timestamp
                )
                flow["_interarrival_count"] += 1

            flow["_previous_timestamp"] = timestamp

            if packet.haslayer(DNS) and packet[DNS].qd:
                question = packet[DNS].qd[0]
                name = question.qname.decode("utf-8", "replace").lower().rstrip(".")
                if len(flow["dns_queries"]) < 50:
                    _add_unique(flow["dns_queries"], name)

            tls_metadata = extract_tls_metadata(packet)
            _merge_tls(flow["tls"], tls_metadata)
            flow["application_hints"].update(
                _application_hints(
                    packet,
                    transport,
                    source_port,
                    destination_port,
                    tls_metadata,
                )
            )

    except CaptureError:
        raise
    except Exception as exc:
        raise CaptureError(
            f"Could not parse capture ({exc.__class__.__name__})."
        ) from exc
    finally:
        if reader is not None:
            reader.close()

    flows = list(flows_by_key.values())
    first_observed_source_counts = Counter(
        flow["src_ip"] for flow in flows
    )

    source_targets = {}
    for flow in flows:
        source_targets.setdefault(flow["src_ip"], set()).add(
            (flow["dst_ip"], flow["dst_port"])
        )

    for flow in flows:
        packet_count = flow["packet_count"]
        duration = max(0.0, flow["last_seen"] - flow["first_seen"])
        mean_size = (
            flow["_size_sum"] / packet_count
            if packet_count
            else 0.0
        )

        variance = (
            max(
                0.0,
                flow["_size_sum_sq"] / packet_count - mean_size * mean_size,
            )
            if packet_count
            else 0.0
        )

        flow["duration_seconds"] = round(duration, 6)
        flow["mean_packet_size"] = round(mean_size, 3)
        flow["stddev_packet_size"] = round(math.sqrt(variance), 3)
        flow["min_packet_size"] = flow["_minimum_size"] or 0
        flow["max_packet_size"] = flow["_maximum_size"]

        if flow["_interarrival_count"]:
            flow["mean_interarrival_seconds"] = round(
                flow["_interarrival_sum"] / flow["_interarrival_count"],
                6,
            )
        else:
            flow["mean_interarrival_seconds"] = None

        if duration > 0:
            flow["packet_rate"] = round(packet_count / duration, 3)
            flow["byte_rate"] = round(
                flow["captured_bytes"] / duration,
                3,
            )
        else:
            flow["packet_rate"] = None
            flow["byte_rate"] = None

        flow["source_flow_count"] = first_observed_source_counts[
            flow["src_ip"]
        ]
        flow["source_target_count"] = len(source_targets[flow["src_ip"]])
        flow["application_hints"] = sorted(flow["application_hints"])

        for internal_key in [
            key for key in flow if key.startswith("_")
        ]:
            del flow[internal_key]

    annotate_anomalies(flows)

    for flow in flows:
        flow["risk"] = score_flow(flow)

    protocol_distribution = dict(
        sorted(Counter(flow["transport"] for flow in flows).items())
    )
    risk_distribution = dict(
        sorted(Counter(flow["risk"]["category"] for flow in flows).items())
    )

    findings = [
        flow
        for flow in flows
        if flow["risk"]["score"] > 0 or flow["anomaly"]["is_anomaly"]
    ]
    findings.sort(
        key=lambda flow: (
            flow["risk"]["score"],
            flow["anomaly"]["is_anomaly"],
        ),
        reverse=True,
    )

    summary = {
        "alerts": detect(flows),
        "capture_format": capture_format,
        "packet_count": packets_read,
        "flow_count": len(flows),
        "packets_without_ip": packets_without_ip,
        "total_frame_bytes": total_frame_bytes,
        "protocol_distribution_by_flow": protocol_distribution,
        "tls_metadata_observed_flows": sum(
            1 for flow in flows if flow["tls"]["observed"]
        ),
        "tls_port_candidate_flows": sum(
            1
            for flow in flows
            if "tls_port_candidate" in flow["application_hints"]
        ),
        "risk_distribution": risk_distribution,
        "top_findings": [
            {
                "flow_id": flow["flow_id"],
                "risk": flow["risk"],
                "anomaly": flow["anomaly"],
            }
            for flow in findings[:10]
        ],
    }

    return {
        "summary": summary,
        "flows": flows,
    }