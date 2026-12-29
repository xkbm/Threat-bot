"""Decide si un mensaje merece un embed en el canal."""

from __future__ import annotations

from typing import Any, Mapping, Set

from core.senales import Senales

CONFIG_AVISO: tuple[str, ...] = (
    "avisar_todo",
    "notificar",
    "reacciones",
)

CLAVE_LEGADA = "silent_mode"

def config_aviso_por_defecto(avisar: bool = True) -> dict[str, Any]:
    """Defaults de aviso, para una guild que no tenga nada configurado."""
    from core.config_schema import CATEGORIAS_POR_DEFECTO

    return {
        "avisar_todo": bool(avisar),
        "notificar": list(CATEGORIAS_POR_DEFECTO),
        "reacciones": True,
    }

def migrar_aviso(config: dict) -> dict:
    """Traduce `silent_mode` a `avisar_todo` una sola vez, al leer."""
    if CLAVE_LEGADA in config and "avisar_todo" not in config:
        config["avisar_todo"] = bool(config.pop(CLAVE_LEGADA))
    return config

def categorias_aviso(config: Mapping[str, Any]) -> Set[str]:
    """Las categorías que este servidor tiene activadas."""
    from core.config_schema import CATEGORIAS_POR_DEFECTO

    valor = config.get("notificar")
    if valor is None:
        return set(CATEGORIAS_POR_DEFECTO)
    return set(valor)

def debe_enviar_embed(senales: Senales, config: Mapping[str, Any]) -> bool:
    """¿Va este mensaje al canal como embed?"""
    if not config.get("avisar_todo", True):
        return False
    return bool(senales.categorias & categorias_aviso(config))

def reacciones_activas(config: Mapping[str, Any]) -> bool:
    """Si este servidor quiere el emoji sobre el mensaje."""
    return bool(config.get("reacciones", True))

def razon_para_embeder(senales: Senales, config: Mapping[str, Any]) -> str:
    """Qué decidió mandar (o no mandar) el embed. Para logs y tests."""
    if not config.get("avisar_todo", True):
        return "avisar_todo apagado: no sale nada"
    pedidas = senales.categorias & categorias_aviso(config)
    if pedidas:
        return ", ".join(sorted(pedidas))
    if senales.categorias:
        return f"todo silenciado ({len(senales.categorias)} categoría(s))"
    return "nada que avisar"
