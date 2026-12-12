"""Señales que se calculan de cada nombre de dominio.

Un dominio normal como www.google.com tiene nombres cortos y con sentido.
Cuando alguien esconde datos dentro de una consulta DNS, el nombre sale largo
y con pinta aleatoria, porque lleva datos codificados. Estas funciones miden eso.
"""

from __future__ import annotations

import math
from collections import Counter

# Estos dominios no son navegación, los usa el propio sistema, así que no cuentan
IGNORED_SUFFIXES = (".in-addr.arpa", ".ip6.arpa", ".local", ".lan")


def shannon_entropy(text: str) -> float:
    """Mide lo aleatorio que es un texto, en bits por carácter (entropía de Shannon).

    Un texto muy repetitivo da un número bajo. Un texto aleatorio da uno alto.
    Los datos escondidos parecen aleatorios, así que dan entropía alta.
    """
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def registered_domain(name: str) -> str:
    """Se queda con las dos últimas etiquetas, por ejemplo tunnel.com de a.b.tunnel.com.

    Es una forma sencilla. No acierta con dominios como .co.uk, y eso lo aviso
    en el README.
    """
    parts = name.rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


def subdomain(name: str) -> str:
    """Devuelve todo lo que va delante del dominio registrado, que es donde se esconden los datos."""
    parts = name.rstrip(".").split(".")
    return ".".join(parts[:-2]) if len(parts) > 2 else ""


def longest_label(name: str) -> int:
    return max((len(label) for label in name.split(".")), default=0)


def is_ignored(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(suffix) for suffix in IGNORED_SUFFIXES)
