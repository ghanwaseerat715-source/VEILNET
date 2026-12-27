"""Create a local-only synthetic demo PCAP with reserved example addresses."""

from pathlib import Path

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap


def main():
    project_root = Path(__file__).resolve().parents[1]
    output_path = (
        project_root
        / "data"
        / "captures"
        / "veilnet_synthetic_demo.pcap"
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)

    packets = []
    base_time = 1_700_000_000.0

    # 24 small TCP flows to documentation-reserved example addresses.
    for index in range(24):
        client_port = 51000 + index
        connection_time = base_time + index * 0.2

        outbound = (
            Ether()
            / IP(src="192.0.2.10", dst="198.51.100.20")
            / TCP(sport=client_port, dport=443, flags="S")
        )
        outbound.time = connection_time
        packets.append(outbound)

        inbound = (
            Ether()
            / IP(src="198.51.100.20", dst="192.0.2.10")
            / TCP(sport=443, dport=client_port, flags="SA")
        )
        inbound.time = connection_time + 0.05
        packets.append(inbound)

        # Add extra metadata-only packets to one synthetic flow. No application
        # payload is added.
        if index == 0:
            for repeat in range(30):
                extra = (
                    Ether()
                    / IP(src="192.0.2.10", dst="198.51.100.20")
                    / TCP(
                        sport=client_port,
                        dport=443,
                        flags="PA",
                    )
                )
                extra.time = connection_time + 0.1 + repeat * 0.01
                packets.append(extra)

    dns_packet = (
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.53")
        / UDP(sport=53000, dport=53)
        / DNS(
            rd=1,
            qd=DNSQR(qname="example.test"),
        )
    )
    dns_packet.time = base_time + 6.0
    packets.append(dns_packet)

    wrpcap(str(output_path), packets)

    print(f"Created synthetic capture: {output_path}")
    print(f"Packet count: {len(packets)}")
    print("This is generated test traffic, not a real network capture.")


if __name__ == "__main__":
    main()