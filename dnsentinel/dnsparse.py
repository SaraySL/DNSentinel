"""Lectura de una consulta DNS byte a byte.

Un mensaje DNS tiene 12 bytes de cabecera y luego la pregunta. La pregunta es
el nombre del dominio (dividido en etiquetas con su longitud delante) y, al
final, el tipo y la clase. Aquí solo me interesa sacar el nombre y el tipo.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

DNS_HEADER = struct.Struct("!HHHHHH")

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR",
          15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY"}


@dataclass(frozen=True)
class DnsQuery:
    name: str
    qtype: int

    @property
    def qtype_name(self) -> str:
        return QTYPES.get(self.qtype, str(self.qtype))


def parse_query(payload: bytes) -> DnsQuery | None:
    """Saca el nombre y el tipo de la primera pregunta de un mensaje DNS.

    Devuelve None si no es una consulta válida o no tiene preguntas.
    """
    if len(payload) < DNS_HEADER.size:
        return None
    _id, flags, qdcount, _an, _ns, _ar = DNS_HEADER.unpack_from(payload, 0)
    # El bit QR (el más alto de flags) a 0 significa que es una consulta
    if flags & 0x8000 or qdcount < 1:
        return None

    labels = []
    offset = DNS_HEADER.size
    while offset < len(payload):
        length = payload[offset]
        if length == 0:  # un 0 marca el final del nombre
            offset += 1
            break
        if length & 0xC0:  # punteros de compresión, no deberían salir en una pregunta
            return None
        offset += 1
        if offset + length > len(payload):
            return None
        labels.append(payload[offset:offset + length].decode("ascii", errors="replace"))
        offset += length

    if offset + 2 > len(payload):
        return None
    (qtype,) = struct.unpack_from("!H", payload, offset)
    name = ".".join(labels)
    if not name:
        return None
    return DnsQuery(name=name, qtype=qtype)
