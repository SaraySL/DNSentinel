"""Captura de consultas DNS en vivo con un socket raw. Necesita root.

Escucha el tráfico IP, se queda con los paquetes UDP al puerto 53 y saca la
consulta. Es el mismo tipo de socket que usa mi detector ARP.
"""

from __future__ import annotations

import socket
import struct
from collections.abc import Callable, Iterator

from .dnsparse import DnsQuery, parse_query

ETH_P_IP = 0x0800


def _extract_dns(frame: bytes) -> bytes | None:
    if len(frame) < 14 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:]
    if len(ip) < 20 or (ip[0] >> 4) != 4:
        return None
    ihl = (ip[0] & 0x0F) * 4
    if ip[9] != 17:
        return None
    udp = ip[ihl:]
    if len(udp) < 8:
        return None
    src_port, dst_port = struct.unpack_from("!HH", udp, 0)
    if 53 not in (src_port, dst_port):
        return None
    return udp[8:]


def open_socket(interface: str | None = None) -> socket.socket:
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
    if interface:
        sock.bind((interface, 0))
    return sock


def iter_queries(sock: socket.socket, should_stop: Callable[[], bool] | None = None) -> Iterator[DnsQuery]:
    sock.settimeout(1.0)
    while should_stop is None or not should_stop():
        try:
            frame = sock.recv(65535)
        except socket.timeout:
            continue
        dns = _extract_dns(frame)
        if dns is None:
            continue
        query = parse_query(dns)
        if query is not None:
            yield query
