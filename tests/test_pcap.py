import struct
import tempfile
import unittest
from pathlib import Path

from dnsentinel.pcap import PcapError, read_queries
from tests.test_dnsparse import build_query


def wrap_dns_in_pcap(path: Path, names: list[tuple[str, int]]) -> None:
    """Crea un .pcap de verdad con varias consultas DNS metidas en Ethernet, IP y UDP."""
    # Cabecera global: marca, versión 2.4, sin zona ni límite, snaplen, linktype 1 (Ethernet)
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for name, qtype in names:
        dns = build_query(name, qtype)
        udp = struct.pack("!HHHH", 40000, 53, 8 + len(dns), 0) + dns
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                         b"\xc0\xa8\x01\x14", b"\xc0\xa8\x01\x01") + udp
        eth = b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + b"\x08\x00" + ip
        out += struct.pack("<IIII", 0, 0, len(eth), len(eth)) + eth
    path.write_bytes(out)


class TestPcap(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "captura.pcap"

    def tearDown(self):
        self.tmp.cleanup()

    def test_reads_dns_queries(self):
        wrap_dns_in_pcap(self.path, [("www.google.com", 1), ("datos.tunel.com", 16)])
        queries = list(read_queries(str(self.path)))
        self.assertEqual([q.name for q in queries], ["www.google.com", "datos.tunel.com"])
        self.assertEqual(queries[1].qtype_name, "TXT")

    def test_bad_magic(self):
        self.path.write_bytes(b"not a pcap file at all........................")
        with self.assertRaises(PcapError):
            list(read_queries(str(self.path)))

    def test_too_short(self):
        self.path.write_bytes(b"\x00\x01")
        with self.assertRaises(PcapError):
            list(read_queries(str(self.path)))


if __name__ == "__main__":
    unittest.main()
