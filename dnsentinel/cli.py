"""Interfaz de línea de comandos de DNSentinel."""

from __future__ import annotations

import argparse
import base64
import json
import os
import random
import sys
from datetime import datetime

from . import __version__
from .detector import ALERTA, Alert, TunnelDetector
from .dnsparse import DnsQuery

RED = "\033[1;31m"
YELLOW = "\033[1;33m"
GREY = "\033[0;90m"
RESET = "\033[0m"


class Reporter:
    def __init__(self, log_path: str | None, use_color: bool) -> None:
        self.log_path = log_path
        self.use_color = use_color
        self.alert_count = 0

    def _paint(self, text: str, color: str) -> str:
        return f"{color}{text}{RESET}" if self.use_color else text

    def info(self, text: str) -> None:
        print(self._paint(f"[{datetime.now():%H:%M:%S}] {text}", GREY))

    def alert(self, alert: Alert) -> None:
        self.alert_count += 1
        color = RED if alert.level == ALERTA else YELLOW
        motivos = " / ".join(alert.reasons)
        line = f"[{alert.level}] {alert.domain} (puntos: {alert.score}) -> {motivos}. Ejemplo: {alert.sample}"
        print(self._paint(f"[{datetime.now():%H:%M:%S}] {line}", color))
        if self.log_path:
            record = {
                "time": datetime.now().isoformat(timespec="seconds"),
                "level": alert.level, "domain": alert.domain,
                "score": alert.score, "reasons": alert.reasons, "sample": alert.sample,
            }
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")


def _run(queries, reporter: Reporter, detector: TunnelDetector, verbose: bool) -> int:
    analyzed = 0
    for query in queries:
        analyzed += 1
        if verbose:
            reporter.info(f"{query.name} ({query.qtype_name})")
        alert = detector.process(query)
        if alert:
            reporter.alert(alert)
    reporter.info(f"Consultas analizadas: {analyzed}. Alertas: {reporter.alert_count}")
    return 0


def _demo_queries():
    """Genera tráfico normal y, en medio, un túnel DNS simulado."""
    benign = ["www.google.com", "youtube.com", "api.github.com", "cdn.cloudflare.com",
              "mail.proton.me", "es.wikipedia.org", "aulavirtual.iesreal.es"]
    for name in benign:
        yield DnsQuery(name, 1), f"consulta normal a {name}"
    # El atacante saca datos poco a poco: cada consulta lleva un trozo codificado
    secret = (b"usuario=saray clave=1234 saldo=... documento confidencial de la "
              b"empresa que un programa esta sacando trozo a trozo escondido en DNS")
    for i in range(0, len(secret), 6):
        chunk = base64.b32encode(secret[i:i + 6]).decode().strip("=").lower()
        extra = "".join(random.choice("abcdefghijklmnop234567") for _ in range(20))
        name = f"{chunk}{extra}.tunel.example.com"
        yield DnsQuery(name, 16), "trozo de datos escondido en una consulta TXT"


def run_demo(reporter: Reporter, detector: TunnelDetector) -> int:
    reporter.info("MODO DEMO: consultas simuladas, no se toca la red")
    def gen():
        for query, desc in _demo_queries():
            reporter.info(f"{desc}: {query.name[:45]}... ({query.qtype_name})")
            yield query
    return _run(gen(), reporter, detector, verbose=False)


def run_pcap(path: str, reporter: Reporter, detector: TunnelDetector, verbose: bool) -> int:
    from .pcap import PcapError, read_queries
    reporter.info(f"Analizando la captura {path}")
    try:
        return _run(read_queries(path), reporter, detector, verbose)
    except (PcapError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def run_live(interface: str | None, reporter: Reporter, detector: TunnelDetector, verbose: bool) -> int:
    from .sniffer import iter_queries, open_socket
    try:
        sock = open_socket(interface)
    except PermissionError:
        print("Necesito permisos de root para leer la red. Prueba con sudo.", file=sys.stderr)
        return 1
    except AttributeError:
        print("DNSentinel en vivo solo funciona en Linux. Usa --pcap en otros sistemas.", file=sys.stderr)
        return 1
    reporter.info(f"Escuchando consultas DNS en {interface or 'todas las interfaces'}")
    reporter.info("Para parar, Ctrl+C")
    try:
        return _run(iter_queries(sock), reporter, detector, verbose)
    except KeyboardInterrupt:
        print()
        reporter.info(f"Fin. Alertas: {reporter.alert_count}")
        return 0
    finally:
        sock.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dnsentinel",
        description="Detector de DNS tunneling. Avisa si alguien esconde datos dentro de consultas DNS.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--demo", action="store_true", help="Simular un túnel sin tocar la red (no necesita root)")
    parser.add_argument("--pcap", help="Analizar una captura .pcap (no necesita root)")
    parser.add_argument("-i", "--interface", help="Interfaz a escuchar en vivo")
    parser.add_argument("--log", help="Guardar las alertas en un archivo JSON Lines")
    parser.add_argument("-v", "--verbose", action="store_true", help="Mostrar cada consulta")
    parser.add_argument("--no-color", action="store_true", help="Sin colores")
    parser.add_argument("--entropy", type=float, default=4.0, help="Umbral de entropía (por defecto 4.0)")
    parser.add_argument("--unique", type=int, default=20, help="Subdominios distintos para sospechar (por defecto 20)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    reporter = Reporter(args.log, use_color=not args.no_color and sys.stdout.isatty())
    detector = TunnelDetector(entropy_threshold=args.entropy, unique_threshold=args.unique)
    if args.demo:
        return run_demo(reporter, detector)
    if args.pcap:
        return run_pcap(args.pcap, reporter, detector, args.verbose)
    return run_live(args.interface, reporter, detector, args.verbose)
