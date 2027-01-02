"""`/history` y el menú contextual "Analizar con Threat"."""

from __future__ import annotations

import logging
import time
from typing import Optional

import discord
from discord import app_commands
from discord.ext import commands

from api.virustotal import analizar_url
from core.database import obtener_eventos
from core.i18n import idioma_de_interaccion, t
from core.utils import (
    PATRON_URL_D, check_vt_user_limit, comprobar_antispam, limpiar_url,
)
from core.veredictos import Veredicto
from ui import embed as emb

log = logging.getLogger("historial")


class HistorialCog(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    async def _safe_followup(self, interaction: discord.Interaction, *args, **kwargs) -> None:
        try:
            await interaction.followup.send(*args, **kwargs)
        except discord.errors.NotFound:
            pass

    async def _embed(self, interaction: discord.Interaction, embed, ephemeral: bool = True) -> None:
        """Envía un embed."""
        await self._safe_followup(interaction, embed=embed, ephemeral=ephemeral)

    @app_commands.command(
        name="history",
        description="Muestra los últimos análisis de un canal (solo mods)",
    )
    @app_commands.default_permissions(manage_messages=True)
    @app_commands.describe(
        canal="Canal a consultar. Por defecto, el actual.",
        usuario="Filtra por autor. Por defecto, cualquiera.",
        cantidad="Cuántos mostrar (1-25). Por defecto, 10.",
    )
    async def history(
        self,
        interaction: discord.Interaction,
        canal: Optional[discord.TextChannel] = None,
        usuario: Optional[discord.Member] = None,
        cantidad: int = 10,
    ) -> None:
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.defer(ephemeral=True)
        if not interaction.guild:
            await self._safe_followup(
                interaction,
                f"{getattr(self.bot, 'EMOJI_INCORRECTO', '')} {t('common.server_only', lang)}",
                ephemeral=True,
            )
            return

        objetivo = canal or interaction.channel
        eventos = await obtener_eventos(
            interaction.guild.id,
            channel_id=objetivo.id,
            author_id=usuario.id if usuario else None,
            limite=cantidad,
        )
        log.debug(f"HISTORY → guild={interaction.guild.id} canal={objetivo.id} n={len(eventos)}")

        if not eventos:
            await self._embed(
                interaction,
                emb.aviso(
                    t("history.title", lang, channel=objetivo.mention),
                    t(
                        "history.empty", lang,
                        channel=objetivo.mention,
                        user=t("history.empty_user", lang, user=usuario.mention) if usuario else "",
                    ),
                ),
                ephemeral=True,
            )
            return

        lineas = []
        for ev in eventos:
            veredicto = Veredicto.desde(ev["veredicto"])
            enlace = (f"https://discord.com/channels/{interaction.guild.id}"
                      f"/{ev['channel_id']}/{ev['message_id']}")
            member = interaction.guild.get_member(ev["author_id"]) if interaction.guild else None
            autor = member.mention if member is not None else f"<@{ev['author_id']}>"
            n = ev["total"]
            cuenta = t("history.count_one" if n == 1 else "history.count_many", lang, n=n)
            detalle = t("history.detail", lang, detail=ev["detalle"]) if ev["detalle"] else ""
            linea = t(
                "history.line", lang,
                emoji=veredicto.emoji, author=autor, link=enlace,
                time=_tiempo_relativo(ev["created_at"], lang), count=cuenta, detail=detalle,
            )
            lineas.append(linea)

        await self._embed(
            interaction,
            emb.aviso(
                t("history.title", lang, channel=objetivo.name),
                "\n".join(lineas)[:4000],
                con_pie=False,
            ),
        )


async def _responder(interaction: discord.Interaction, texto: str) -> None:
    try:
        await interaction.followup.send(texto, ephemeral=True)
    except discord.errors.NotFound:
        pass


def _extraer_objetivo(message: discord.Message) -> Optional[tuple[str, str]]:
    """Decide qué analizar: un hash si el texto parece uno, si no la primera URL."""
    texto = (message.content or "").strip()

    for palabra in texto.split():
        limpia = palabra.strip(",.;:()[]<>")
        if len(limpia) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in limpia):
            return "hash", limpia

    for candidato in PATRON_URL_D.findall(texto):
        url = limpiar_url(candidato)
        if url:
            return "url", url

    if message.attachments:
        return "file", message.attachments[0].filename
    return None


async def _analizar_mensaje(interaction: discord.Interaction, message: discord.Message) -> None:
    """Analiza lo que haya en el mensaje sobre el que se hizo clic derecho."""
    bot = interaction.client
    lang = await idioma_de_interaccion(interaction)
    await interaction.response.defer(ephemeral=True)

    objetivo = _extraer_objetivo(message)
    if objetivo is None:
        await _responder(
            interaction,
            f"{bot.EMOJI_INCORRECTO} {t('history.no_target', lang)}",
        )
        return

    permitido, espera = await comprobar_antispam(bot, interaction.guild_id, interaction.user.id)
    if not permitido:
        mins = max(1, espera // 60) if espera >= 60 else 0
        texto = (t("history.wait_min", lang, m=mins) if mins
                 else t("history.wait_sec", lang, s=espera))
        await _responder(interaction, f"{bot.EMOJI_COOLDOWN} {t('history.cooldown', lang, wait=texto)}")
        return

    tipo, valor = objetivo
    guild_id = interaction.guild_id

    if tipo == "file":
        await _responder(interaction, f"{bot.EMOJI_LOADING} {t('history.analyzing_file', lang)}")
        _veredicto, e, _m = await bot.analizar_archivo(message.attachments[0], guild_id=guild_id)
    else:
        if not await check_vt_user_limit(bot, guild_id, interaction.user.id):
            await _responder(interaction, f"{bot.EMOJI_COOLDOWN} {t('history.limit', lang)}")
            return
        await _responder(interaction, f"{bot.EMOJI_LOADING} {t('history.analyzing', lang)}")
        _veredicto, e, _m = await analizar_url(
            valor, guild_id=guild_id, guardar_cache=True, registrar_para=interaction.user
        )

    log.debug(f"MENU → guild={guild_id} tipo={tipo}")
    try:
        await interaction.followup.send(embed=e, ephemeral=True)
    except discord.errors.NotFound:
        pass


menu_analizar = app_commands.context_menu(name="Analizar con Threat")(_analizar_mensaje)


def _tiempo_relativo(epoch: float, lang: str = "es") -> str:
    delta = max(0, int(time.time() - epoch))
    if delta < 60:
        return t("history.ago_now", lang)
    if delta < 3600:
        return t("history.ago_min", lang, n=delta // 60)
    if delta < 86400:
        return t("history.ago_hour", lang, n=delta // 3600)
    return t("history.ago_day", lang, n=delta // 86400)


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(HistorialCog(bot))
    bot.tree.add_command(menu_analizar)
