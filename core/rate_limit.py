"""Límites de uso por usuario para proteger las cuotas de las APIs.

Política única, por usuario y servidor (en mensajes directos, por usuario):

- 10 segundos entre análisis que consultan a la API.
- 30 análisis nuevos por hora.
- 4 análisis nuevos de VirusTotal por minuto.

Un "análisis" es un comando o mensaje que necesita llamar a la API. Los
resultados que salen de la caché no gastan cupo ni activan el cooldown.

El estado vive en `bot.limites_uso`, con una entrada por usuario:
`{"ultimo": float, "historial": [float], "vt": [float]}`.
"""

from __future__ import annotations

import json
import math
import time
from dataclasses import dataclass
from typing import Optional

from core.config import (
    LIMITE_USUARIO_COOLDOWN,
    LIMITE_USUARIO_POR_HORA,
    LIMITE_USUARIO_VT_POR_MINUTO,
    VENTANA_HORA,
    VENTANA_MINUTO,
)
from core.i18n import t
from core.utils import formatear_espera


@dataclass(frozen=True)
class Limite:
    """Resultado de comprobar un límite. `motivo` es cooldown, hora o vt_minuto."""

    permitido: bool
    espera: int = 0
    motivo: str = ""


def _clave(guild_id: Optional[int], user_id: int) -> tuple[int, int] | int:
    return (guild_id, user_id) if guild_id else user_id


def _entrada(bot, guild_id: Optional[int], user_id: int) -> dict:
    estado = getattr(bot, "limites_uso", None)
    if estado is None:
        estado = {}
        bot.limites_uso = estado
    clave = _clave(guild_id, user_id)
    entrada = estado.get(clave)
    if not isinstance(entrada, dict):
        entrada = {"ultimo": 0.0, "historial": [], "vt": []}
        estado[clave] = entrada
    entrada.setdefault("ultimo", 0.0)
    entrada.setdefault("historial", [])
    entrada.setdefault("vt", [])
    return entrada


def _podar(entrada: dict, ahora: float) -> None:
    entrada["historial"] = [
        marca for marca in entrada["historial"] if ahora - marca < VENTANA_HORA
    ]
    entrada["vt"] = [
        marca for marca in entrada["vt"] if ahora - marca < VENTANA_MINUTO
    ]


def iniciar_analisis(
    bot,
    guild_id: Optional[int],
    user_id: int,
    *,
    virus_total: bool = False,
    ahora: Optional[float] = None,
) -> Limite:
    """Reserva un análisis nuevo o dice cuánto esperar.

    Comprueba todos los topes antes de anotar nada: si falla uno, no se gasta
    cupo en los demás. Con `virus_total=True` incluye también el tope por
    minuto de VirusTotal.
    """
    ahora = time.time() if ahora is None else ahora
    entrada = _entrada(bot, guild_id, user_id)
    _podar(entrada, ahora)

    marcas_vt = entrada["vt"]
    if virus_total and len(marcas_vt) >= LIMITE_USUARIO_VT_POR_MINUTO:
        espera = math.ceil(marcas_vt[0] + VENTANA_MINUTO - ahora)
        return Limite(False, espera, "vt_minuto")

    ultimo = entrada["ultimo"]
    if ultimo and ahora - ultimo < LIMITE_USUARIO_COOLDOWN:
        espera = math.ceil(LIMITE_USUARIO_COOLDOWN - (ahora - ultimo))
        return Limite(False, espera, "cooldown")

    historial = entrada["historial"]
    if len(historial) >= LIMITE_USUARIO_POR_HORA:
        espera = math.ceil(historial[0] + VENTANA_HORA - ahora)
        return Limite(False, espera, "hora")

    historial.append(ahora)
    entrada["ultimo"] = ahora
    if virus_total:
        marcas_vt.append(ahora)
    return Limite(True)


def reservar_vt(
    bot, guild_id: Optional[int], user_id: int, *, ahora: Optional[float] = None
) -> Limite:
    """Reserva un análisis nuevo de VirusTotal (tope por minuto).

    Se usa para cada elemento adicional de un mismo mensaje, cuando el cupo
    general ya se comprobó una sola vez con `iniciar_analisis`.
    """
    ahora = time.time() if ahora is None else ahora
    entrada = _entrada(bot, guild_id, user_id)
    _podar(entrada, ahora)

    marcas = entrada["vt"]
    if len(marcas) >= LIMITE_USUARIO_VT_POR_MINUTO:
        espera = math.ceil(marcas[0] + VENTANA_MINUTO - ahora)
        return Limite(False, espera, "vt_minuto")

    marcas.append(ahora)
    return Limite(True)


def mensaje_limite(limite: Limite, lang: str = "es") -> str:
    """Texto traducido que explica el límite y cuánto falta para poder seguir."""
    espera = formatear_espera(limite.espera)
    if limite.motivo == "vt_minuto":
        return t("rate_limit.vt_minuto", lang, wait=espera)
    if limite.motivo == "hora":
        return t(
            "rate_limit.hora", lang,
            per_hour=LIMITE_USUARIO_POR_HORA, wait=espera,
        )
    return t("rate_limit.cooldown", lang, wait=espera)


def limpiar_limites(bot, *, ahora: Optional[float] = None) -> int:
    """Borra las entradas caducadas y devuelve cuántas se eliminaron."""
    ahora = time.time() if ahora is None else ahora
    estado = getattr(bot, "limites_uso", None)
    if not isinstance(estado, dict):
        return 0
    caducadas = []
    for clave, entrada in estado.items():
        if not isinstance(entrada, dict):
            caducadas.append(clave)
            continue
        historial = entrada.get("historial") or []
        ultimo = entrada.get("ultimo") or 0
        if not historial and not ultimo:
            caducadas.append(clave)
        elif max([ultimo, *historial]) + VENTANA_HORA < ahora:
            caducadas.append(clave)
    for clave in caducadas:
        del estado[clave]
    return len(caducadas)


def serializar_limites(estado: dict) -> dict:
    """Convierte `bot.limites_uso` a algo que el JSON de datos pueda guardar."""
    return {"usuarios": {_serializar_clave(k): v for k, v in estado.items()}}


def restaurar_limites(datos: dict) -> dict:
    """Invierte `serializar_limites` y descarta entradas corruptas."""
    usuarios = datos.get("usuarios", {}) if isinstance(datos, dict) else {}
    resultado: dict = {}
    for clave, entrada in usuarios.items():
        try:
            if clave.startswith("["):
                partes = json.loads(clave)
                k = tuple(partes) if isinstance(partes, list) else partes
            else:
                k = int(clave)
        except (ValueError, TypeError):
            continue
        if not isinstance(entrada, dict):
            continue
        historial = [float(x) for x in entrada.get("historial", []) if isinstance(x, (int, float))]
        vt = [float(x) for x in entrada.get("vt", []) if isinstance(x, (int, float))]
        ultimo = entrada.get("ultimo", 0.0)
        if not isinstance(ultimo, (int, float)):
            ultimo = 0.0
        resultado[k] = {"ultimo": float(ultimo), "historial": historial, "vt": vt}
    return resultado


def _serializar_clave(k: object) -> str:
    return json.dumps(list(k)) if isinstance(k, tuple) else str(k)


__all__ = [
    "Limite",
    "iniciar_analisis",
    "reservar_vt",
    "mensaje_limite",
    "limpiar_limites",
    "serializar_limites",
    "restaurar_limites",
]
