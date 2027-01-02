import discord
from discord.ext import commands
from discord import app_commands
from typing import Any, Optional
import logging

from core import config_schema as esq
from core.guild_config import actualizar_config, obtener_config_guild
from core.i18n import idioma_de_interaccion, t
from ui import embed as emb
from ui.panel import _legible as _legible_local, panel_por_guild

log = logging.getLogger("configuracion")


def _que_reviso(config: dict, lang: str = "es") -> str:
    """Primera línea del explicador, según lo que el servidor tenga activado."""
    if not config.get("auto_scan_enabled", True):
        return t("status.no_scan", lang)
    enlaces = (
        t("status.scan_links_extra", lang)
        if config.get("detectar_phishing", True)
        else t("status.scan_links_plain", lang)
    )
    return t("status.scan_links", lang, enlaces=enlaces)


class ConfiguracionCog(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    async def _safe_followup(self, interaction: discord.Interaction, *args: Any, **kwargs: Any) -> None:
        """Envía un followup."""
        try:
            await interaction.followup.send(*args, **kwargs)
        except discord.errors.NotFound:
            pass
        except discord.HTTPException:
            log.error(
                "Fallo al enviar el followup: HTTP de Discord. La interaction probablemente "
                "no se difirió antes de enviar. Comando fallido en silencio.",
                exc_info=True,
            )
            raise

    @app_commands.command(
        name="settings",
        description="Abre los ajustes del bot en este servidor (solo administradores)",
    )
    @app_commands.guild_only()
    @app_commands.default_permissions(administrator=True)
    @app_commands.describe(seccion="Elige la sección que quieres abrir. Por defecto, Avisos.")
    @app_commands.choices(seccion=[
        app_commands.Choice(name=esq.TITULOS_SECCION[s], value=s)
        for s in esq.secciones()
    ])
    async def settings(
        self,
        interaction: discord.Interaction,
        seccion: Optional[str] = None,
    ) -> None:
        """Abre el panel de configuración."""
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.defer(ephemeral=True)
        if not interaction.guild:
            await self._safe_followup(
                interaction,
                f"{self.bot.EMOJI_INCORRECTO} {t('common.server_only', lang)}",
                ephemeral=True)
            return

        elegida = seccion if seccion in esq.secciones() else esq.AVISO
        embed, vista = await panel_por_guild(interaction.guild, elegida)
        log.debug(f"SETTINGS → guild={interaction.guild.id} seccion={elegida}")
        await self._safe_followup(interaction, embed=embed, view=vista, ephemeral=True)

    @app_commands.command(
        name="status",
        description="Qué hace el bot en este servidor y en qué estado está",
    )
    @app_commands.guild_only()
    @app_commands.default_permissions(administrator=True)
    async def puesta_en_marcha(self, interaction: discord.Interaction) -> None:
        """Explica, en texto, qué está haciendo el bot aquí y ahora."""
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.defer(ephemeral=True)
        if not interaction.guild:
            await self._safe_followup(
                interaction,
                f"{self.bot.EMOJI_INCORRECTO} {t('common.server_only', lang)}",
                ephemeral=True)
            return

        config = await obtener_config_guild(interaction.guild.id)
        revisa = config.get("auto_scan_enabled", True)

        if not revisa:
            descripcion = _que_reviso(config, lang)
        else:
            borrado = (
                t("status.delete_now", lang)
                if config.get("strict_mode", False)
                else t("status.no_delete", lang)
            )
            descripcion = f"{_que_reviso(config, lang)}\n\n{borrado}"

        campos = []
        for nombre in ("auto_scan_enabled", "strict_mode", "whitelist"):
            clave = esq.POR_NOMBRE[nombre]
            etiqueta = t(f"schema.{nombre}.label", lang)
            if etiqueta == f"schema.{nombre}.label":
                etiqueta = clave.etiqueta
            valor = _legible_local(clave, config.get(nombre, clave.default), lang)
            campos.append((etiqueta, valor, True))

        embed = emb.aviso(
            t("status.title", lang),
            descripcion,
            campos,
            icono=self.bot.EMOJI_SHIELD,
            pie_texto=t("status.footer", lang),
        )
        log.debug(f"STATUS → guild={interaction.guild.id}")
        await self._safe_followup(interaction, embed=embed, ephemeral=True)


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(ConfiguracionCog(bot))
