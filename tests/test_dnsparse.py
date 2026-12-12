import struct
import unittest

from dnsentinel.dnsparse import parse_query


def build_query(name: str, qtype: int = 1) -> bytes:
    """Construye un mensaje de consulta DNS, como el que manda un equipo al preguntar."""
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)  # flags 0x0100 = consulta
    question = b""
    for label in name.split("."):
        question += bytes([len(label)]) + label.encode("ascii")
    question += b"\x00" + struct.pack("!HH", qtype, 1)
    return header + question


class TestParseQuery(unittest.TestCase):
    def test_simple_name(self):
        query = parse_query(build_query("www.google.com"))
        self.assertEqual(query.name, "www.google.com")
        self.assertEqual(query.qtype_name, "A")

    def test_txt_type(self):
        query = parse_query(build_query("datos.tunel.com", qtype=16))
        self.assertEqual(query.qtype_name, "TXT")

    def test_response_is_ignored(self):
        # Ponemos el bit QR (respuesta) a 1
        data = bytearray(build_query("www.google.com"))
        data[2] |= 0x80
        self.assertIsNone(parse_query(bytes(data)))

    def test_too_short(self):
        self.assertIsNone(parse_query(b"\x00\x01"))

    def test_no_questions(self):
        header = struct.pack("!HHHHHH", 1, 0x0100, 0, 0, 0, 0)
        self.assertIsNone(parse_query(header))


if __name__ == "__main__":
    unittest.main()
