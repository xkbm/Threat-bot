"""Conjunto cerrado de veredictos: fuente única de verdad."""

from __future__ import annotations

from enum import Enum
from typing import Dict, Optional

from core import config

class Veredicto(Enum):
    """Cada veredicto sabe cómo se pinta y qué hacer con él."""

    SEGURO = "seguro"
    SOSPECHOSO = "sospechoso"
    MALICIOSO = "malicioso"
    NSFW = "nsfw"
    RESTRINGIDO = "restringido"
    PHISHING = "phishing"
    ERROR = "error"
    IGNORADO = "ignorado"

    @property
    def es_amenaza(self) -> bool:
        """Amenaza confirmada: borra y avisa pase lo que pase el resto de ajustes."""
        return self in (Veredicto.MALICIOSO, Veredicto.NSFW)

    @property
    def es_ignorado(self) -> bool:
        """El bot decidió no mirar nada en este mensaje."""
        return self is Veredicto.IGNORADO

    @property
    def es_hallazgo(self) -> bool:
        """Algo que un moderador debería mirar aunque no haya amenaza confirmada."""
        return self in (
            Veredicto.SOSPECHOSO,
            Veredicto.RESTRINGIDO,
            Veredicto.PHISHING,
            Veredicto.MALICIOSO,
            Veredicto.NSFW,
        )

    @property
    def color(self) -> int:
        return _COLORES[self]

    @property
    def emoji(self) -> str:
        return _EMOJIS[self]

    @property
    def titulo(self) -> str:
        """Titular del mensaje cuando este veredicto es el más grave."""
        return _TITULOS[self]

    @property
    def contador(self) -> str:
        """Sustantivo para la línea de recuento del embed."""
        return _CONTADORES[self]

    @property
    def borra_en_modo_estricto(self) -> bool:
        """Solo el malware confirmado y la pornografía borran solas."""
        return self in (Veredicto.MALICIOSO, Veredicto.NSFW)

    @classmethod
    def desde(cls, valor: Optional[str]) -> "Veredicto":
        """Convierte un literal antiguo en Veredicto. Desconocido -> ERROR."""
        if isinstance(valor, cls):
            return valor
        if not valor:
            return cls.ERROR
        for veredicto in cls:
            if veredicto.value == str(valor).lower():
                return veredicto
        return cls.ERROR

_COLORES: Dict[Veredicto, int] = {
    Veredicto.SEGURO: config.COLOR_SEGURO,
    Veredicto.SOSPECHOSO: config.COLOR_SOSPECHOSO,
    Veredicto.MALICIOSO: config.COLOR_MALICIOSO,
    Veredicto.NSFW: config.COLOR_NSFW,
    Veredicto.RESTRINGIDO: config.COLOR_SOSPECHOSO,
    Veredicto.PHISHING: config.COLOR_SOSPECHOSO,
    Veredicto.ERROR: config.COLOR_ERROR,
    Veredicto.IGNORADO: config.COLOR_NEUTRAL,
}

_EMOJIS: Dict[Veredicto, str] = {
    Veredicto.SEGURO: config.EMOJI_CORRECTO,
    Veredicto.SOSPECHOSO: config.EMOJI_GUARDIAN,
    Veredicto.MALICIOSO: config.EMOJI_WARNING,
    Veredicto.NSFW: config.EMOJI_NSFW,
    Veredicto.RESTRINGIDO: config.EMOJI_RESTRINGIDO,
    Veredicto.PHISHING: config.EMOJI_PHISHING,
    Veredicto.ERROR: config.EMOJI_ERROR,
    Veredicto.IGNORADO: config.EMOJI_WHITELIST,
}

_TITULOS: Dict[Veredicto, str] = {
    Veredicto.SEGURO: "Todos los elementos son seguros",
    Veredicto.SOSPECHOSO: "Elementos sospechosos",
    Veredicto.MALICIOSO: "Amenazas detectadas",
    Veredicto.NSFW: "Contenido NSFW detectado",
    Veredicto.RESTRINGIDO: "Contenido restringido detectado",
    Veredicto.PHISHING: "Posible suplantación de marca",
    Veredicto.ERROR: "Análisis completado con errores",
    Veredicto.IGNORADO: "Enlaces permitidos por tu lista de confianza",
}

_CONTADORES: Dict[Veredicto, str] = {
    Veredicto.SEGURO: "Seguros",
    Veredicto.SOSPECHOSO: "Sospechosos",
    Veredicto.MALICIOSO: "Maliciosos",
    Veredicto.NSFW: "NSFW",
    Veredicto.RESTRINGIDO: "Restringidos",
    Veredicto.PHISHING: "Suplantaciones",
    Veredicto.ERROR: "Errores",
    Veredicto.IGNORADO: "Permitidos",
}

ORDEN_CONTADORES = (
    Veredicto.SEGURO,
    Veredicto.SOSPECHOSO,
    Veredicto.RESTRINGIDO,
    Veredicto.PHISHING,
    Veredicto.NSFW,
    Veredicto.MALICIOSO,
    Veredicto.ERROR,
    Veredicto.IGNORADO,
)

PRECEDENCIA = (
    Veredicto.MALICIOSO,
    Veredicto.NSFW,
    Veredicto.RESTRINGIDO,
    Veredicto.PHISHING,
    Veredicto.SOSPECHOSO,
    Veredicto.ERROR,
    Veredicto.IGNORADO,
    Veredicto.SEGURO,
)

def peor(veredictos) -> Veredicto:
    """Devuelve el veredicto más grave de la colección."""
    presentes = set(veredictos)
    for candidato in PRECEDENCIA:
        if candidato in presentes:
            return candidato
    return Veredicto.SEGURO