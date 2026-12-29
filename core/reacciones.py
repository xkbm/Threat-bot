"""Una sola reacción de Threat por mensaje."""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from core import config
from core.senales import Senales
from core.veredictos import Veredicto

log = logging.getLogger("reacciones")

def resolver_reaccion(senales: Senales) -> str:
    """Devuelve el único emoji que corresponde a este mensaje."""
    if senales.malicious:
        return config.EMOJI_WARNING
    if senales.nsfw:
        return config.EMOJI_NSFW
    if senales.restringido:
        return config.EMOJI_RESTRINGIDO
    if senales.phishing:
        return config.EMOJI_PHISHING
    if senales.cooldown:
        return config.EMOJI_COOLDOWN
    if senales.error:
        return config.EMOJI_ERROR
    if senales.suspicious:
        return config.EMOJI_GUARDIAN
    if senales.hay_senal_de_nombre:
        return config.EMOJI_NOMBRE_SOSPECHOSO
    if senales.whitelist_omitidos and not senales.elementos:
        return config.EMOJI_WHITELIST
    return config.EMOJI_CORRECTO

class ReactionController:
    """Dueño de las reacciones de un mensaje. Garantiza un solo veredicto."""

    def __init__(self, message: Any) -> None:
        self.message = message
        self.veredicto_actual: Optional[str] = None
        self.loading_actual: bool = False

    async def set(self, emoji: str) -> None:
        """Pone `emoji` como veredicto, retirando antes el que hubiera."""
        if emoji == self.veredicto_actual:
            return
        if not self.message:
            return

        await self._quitar_loading()

        anterior = self.veredicto_actual
        if anterior and anterior != emoji:
            try:
                await self.message.remove_reaction(anterior, self.message.author.bot)
            except Exception:
                log.debug(f"No se pudo quitar {anterior} de {self.message.id}")

        try:
            await self.message.add_reaction(emoji)
        except Exception as e:
            log.debug(f"No se pudo poner {emoji} en {self.message.id}: {e}")
            return
        self.veredicto_actual = emoji

    async def loading(self) -> None:
        """Marca progreso. Nunca sustituye a un veredicto, solo se añade."""
        if self.loading_actual or not self.message:
            return
        try:
            await self.message.add_reaction(config.EMOJI_LOADING)
            self.loading_actual = True
        except Exception as e:
            log.debug(f"No se pudo poner loading en {self.message.id}: {e}")

    async def _quitar_loading(self) -> None:
        if not self.loading_actual or not self.message:
            return
        try:
            await self.message.remove_reaction(config.EMOJI_LOADING, self.message.author.bot)
        except Exception:
            pass
        self.loading_actual = False

    async def limpiar(self) -> None:
        """Retira loading. El veredicto se queda: es el resumen del análisis."""
        await self._quitar_loading()

MAPA_EMOJI_VEREDICTO: Dict[str, Veredicto] = {
    config.EMOJI_WARNING: Veredicto.MALICIOSO,
    config.EMOJI_NSFW: Veredicto.NSFW,
    config.EMOJI_RESTRINGIDO: Veredicto.RESTRINGIDO,
    config.EMOJI_PHISHING: Veredicto.PHISHING,
    config.EMOJI_COOLDOWN: Veredicto.ERROR,
    config.EMOJI_ERROR: Veredicto.ERROR,
    config.EMOJI_GUARDIAN: Veredicto.SOSPECHOSO,
    config.EMOJI_CORRECTO: Veredicto.SEGURO,
}