"""Heuristic alerts. An alert is a reason to investigate, not proof."""
import math
import statistics
from collections import Counter

from app.config import DATA_DIR


def _entropy(text):
    return -sum(n / len(text) * math.log2(n / len(text)) for n in Counter(text).values())


def _indicators():
    """One IP or domain per line in data/threat_intel.txt."""
    path = DATA_DIR / "threat_intel.txt"
    if not path.exists():
        return set()
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    return {x.strip().lower().rstrip(".") for x in lines if x.strip() and not x.startswith("#")}


def detect(flows):
    alerts = []

    def add(kind, source, target, reason):
        alerts.append({"type": kind, "source": source, "target": target, "reason": reason})

    intel = _indicators()
    groups = {}
    for flow in flows:
        src, dst = flow["src_ip"], flow["dst_ip"]
        for name in flow["dns_queries"]:
            first = name.split(".")[0]
            if len(first) >= 30 and _entropy(first) >= 3.5:
                add("dns_anomaly", src, name, "Long, random-looking DNS label.")
            if name in intel:
                add("threat_intel", src, name, "Domain is in your indicator list.")
        for ip in (src, dst):
            if ip in intel:
                add("threat_intel", src, ip, "IP is in your indicator list.")
        if flow["dst_port"] != 53:
            groups.setdefault((src, dst, flow["dst_port"], flow["transport"]), []).append(flow["first_seen"])

    for (src, dst, port, _), times in groups.items():
        times.sort()
        gaps = [b - a for a, b in zip(times, times[1:])]
        if len(gaps) < 5:
            continue
        mean = statistics.mean(gaps)
        if mean >= 5 and statistics.pstdev(gaps) / mean <= 0.1:
            add("beaconing", src, dst, f"{len(times)} connections to port {port}, about every {mean:.0f}s.")

    # Possible C2: beaconing plus a threat-intel match between the same hosts.
    listed = {(a["source"], a["target"]) for a in alerts if a["type"] == "threat_intel"}
    for a in [a for a in alerts if a["type"] == "beaconing"]:
        if (a["source"], a["target"]) in listed:
            add("possible_c2", a["source"], a["target"], "Regular connections to a listed address.")

    unique = {(a["type"], a["source"], a["target"], a["reason"]): a for a in alerts}
    return list(unique.values())[:200]