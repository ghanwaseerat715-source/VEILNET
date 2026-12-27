from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.layers.tls.all import TLS, TLSClientHello
from scapy.packet import Raw
from scapy.utils import wrpcap

from app.pcap_reader import analyze_capture


def test_real_client_hello(tmp_path):
    hello = TLS(msg=[TLSClientHello(ciphers=[0x1301, 0xC02F])])
    packet = (
        Ether()
        / IP(src="192.0.2.10", dst="198.51.100.20")
        / TCP(sport=50000, dport=443, flags="PA")
        / Raw(bytes(hello))
    )
    path = tmp_path / "tls.pcap"
    wrpcap(str(path), [packet])

    tls = analyze_capture(path)["flows"][0]["tls"]

    assert "TLSClientHello" in tls["handshake_messages"]
    assert tls["client_cipher_suites"] == ["0x1301", "0xc02f"]