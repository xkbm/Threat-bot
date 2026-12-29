"""Modo beta: funciones nuevas visibles solo en servidores autorizados."""

from core import config

def es_beta_global() -> bool:
    """¿Está activado el modo beta globalmente?"""
    return config.BETA_MODE

def es_beta(guild_id: int | None) -> bool:
    """¿Este servidor puede ver funciones beta?"""
    if not config.BETA_MODE:
        return False
    if guild_id is None:
        return False
    return guild_id in config.BETA_GUILD_IDS
