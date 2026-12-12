"""Lectura de un archivo .pcap para analizar una captura sin necesidad de root.

Un .pcap es como lo guarda Wireshark: una cabecera global y luego un registro
por paquete. Aquí recorro los paquetes, me quedo con los de DNS (UDP puerto 53)
y saco la consulta. Así puedo probar el detector con una captura de ejemplo.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator

from .dnsparse import DnsQuery, parse_query

GLOBAL_HEADER = 24
RECORD_HEADER = 16
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101


class PcapError(Exception):
    """El archivo no es un .pcap válido o está dañado."""


def _extract_dns(frame: bytes, linktype: int) -> bytes | None:
    """Del paquete entero saca el trozo de DNS, atravesando Ethernet, IP y UDP."""
    if linktype == LINKTYPE_ETHERNET:
        if len(frame) < 14 or frame[12:14] != b"\x08\x00":  # tiene que ser IPv4
            return None
        ip = frame[14:]
    elif linktype == LINKTYPE_RAW:
        ip = frame
    else:
        return None

    if len(ip) < 20 or (ip[0] >> 4) != 4:  # versión 4 de IP
        return None
    ihl = (ip[0] & 0x0F) * 4
    if ip[9] != 17:  # protocolo 17 = UDP
        return None
    udp = ip[ihl:]
    if len(udp) < 8:
        return None
    src_port, dst_port = struct.unpack_from("!HH", udp, 0)
    if 53 not in (src_port, dst_port):
        return None
    return udp[8:]


def read_queries(path: str) -> Iterator[DnsQuery]:
    """Recorre el .pcap y va devolviendo cada consulta DNS que encuentra."""
    with open(path, "rb") as f:
        header = f.read(GLOBAL_HEADER)
        if len(header) < GLOBAL_HEADER:
            raise PcapError("El archivo es demasiado corto para ser un .pcap")
        magic = header[:4]
        if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            endian = ">"
        elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            endian = "<"
        else:
            raise PcapError("No es un archivo .pcap (marca inicial desconocida)")
        linktype = struct.unpack(endian + "I", header[20:24])[0]

        while True:
            rec = f.read(RECORD_HEADER)
            if len(rec) < RECORD_HEADER:
                break
            _ts, _us, incl_len, _orig = struct.unpack(endian + "IIII", rec)
            frame = f.read(incl_len)
            if len(frame) < incl_len:
                break
            dns = _extract_dns(frame, linktype)
            if dns is None:
                continue
            query = parse_query(dns)
            if query is not None:
                yield query
