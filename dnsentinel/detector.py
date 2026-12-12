"""Motor de detección. Junta varias señales en una puntuación.

No se fía de una sola pista. Cada consulta suma puntos por varios motivos
(nombre largo, entropía alta, tipo de consulta raro) y, además, vigila cuántos
subdominios distintos pide cada dominio, porque un túnel genera muchísimos.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from .dnsparse import DnsQuery
from .features import (
    is_ignored,
    longest_label,
    registered_domain,
    shannon_entropy,
    subdomain,
)

# Los túneles suelen usar estos tipos porque caben más datos en la respuesta
SUSPICIOUS_QTYPES = {"TXT", "NULL", "CNAME"}

ALERTA, AVISO = "ALERTA", "AVISO"
_RANK = {AVISO: 1, ALERTA: 2}


@dataclass(frozen=True)
class Alert:
    level: str
    domain: str
    score: int
    reasons: list[str]
    sample: str


class TunnelDetector:
    def __init__(self, entropy_threshold: float = 4.0, length_threshold: int = 25,
                 unique_threshold: int = 20, alert_score: int = 4):
        # Entropía muy alta (datos codificados) suma más que la alta (palabras largas)
        self.entropy_high = entropy_threshold
        self.entropy_medium = entropy_threshold - 0.5
        self.length_threshold = length_threshold
        self.unique_threshold = unique_threshold
        self.alert_score = alert_score
        self.subdomains_seen: dict[str, set[str]] = defaultdict(set)
        # Guarda el nivel más alto ya avisado de cada dominio, para no repetir
        # pero sí poder subir de AVISO a ALERTA cuando el túnel se confirma
        self._level_sent: dict[str, int] = defaultdict(int)

    def score_query(self, query: DnsQuery) -> tuple[int, list[str]]:
        """Puntúa una consulta por sí sola y devuelve (puntos, motivos)."""
        reasons: list[str] = []
        score = 0
        sub = subdomain(query.name)

        if sub:
            entropy = shannon_entropy(sub.replace(".", ""))
            if entropy >= self.entropy_high:
                score += 2
                reasons.append(f"nombre con entropía muy alta ({entropy:.1f} bits)")
            elif entropy >= self.entropy_medium:
                score += 1
                reasons.append(f"nombre con entropía alta ({entropy:.1f} bits)")

        if longest_label(query.name) >= self.length_threshold:
            score += 1
            reasons.append("etiqueta muy larga")

        if query.qtype_name in SUSPICIOUS_QTYPES:
            score += 1
            reasons.append(f"tipo de consulta poco común ({query.qtype_name})")

        return score, reasons

    def process(self, query: DnsQuery) -> Alert | None:
        """Analiza una consulta. Devuelve una alerta si el dominio parece un túnel."""
        if is_ignored(query.name):
            return None

        domain = registered_domain(query.name)
        sub = subdomain(query.name)
        if sub:
            self.subdomains_seen[domain].add(sub)

        score, reasons = self.score_query(query)

        unique = len(self.subdomains_seen[domain])
        if unique >= self.unique_threshold:
            score += 2
            reasons.append(f"{unique} subdominios distintos bajo el mismo dominio")

        if score < self.alert_score:
            return None
        level = ALERTA if score >= self.alert_score + 2 else AVISO
        # Solo aviso si este nivel es más alto que el último que ya di de este dominio
        if _RANK[level] <= self._level_sent[domain]:
            return None
        self._level_sent[domain] = _RANK[level]
        return Alert(level, domain, score, reasons, query.name)
