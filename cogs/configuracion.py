import discord
from discord.ext import commands
from discord import app_commands
from typing import Any, Optional
import logging

from core import config_schema as esq
from core.guild_config import actualizar_config, obtener_config_guild
from ui import embed as emb
from ui.panel import panel_por_guild

log = logging.getLogger("configuracion")

def _que_reviso(config: dict) -> str:
    """Primera línea del explicador, según lo que el servidor tenga activado."""
    if not config.get("auto_scan_enabled", True):
        return ("No estoy revisando los mensajes de este servidor por mi cuenta. "
                "Solo analizo cuando alguien usa `/scan`.")
    enlaces = "enlaces"
    if config.get("detectar_phishing", True):
        enlaces += " (también los que imitan a una marca conocida)"
    return (f"Estoy revisando cada mensaje de este servidor: {enlaces}, "
            "archivos adjuntos e imágenes.")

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
        await interaction.response.defer(ephemeral=True)
        if not interaction.guild:
            await self._safe_followup(
                interaction, f"{self.bot.EMOJI_INCORRECTO} Este comando solo funciona en servidores.",
                ephemeral=True)
            return

        elegida = seccion if seccion in esq.secciones() else esq.AVISO
        embed, vista = await panel_por_guild(interaction.guild, elegida)
        log.debug(f"SETTINGS → guild={interaction.guild.id} seccion={elegida}")
        await self._safe_followup(interaction, embed=embed, view=vista, ephemeral=True)

    @app_commands.command(
        name="setup",
        description="Qué hace el bot en este servidor y en qué estado está",
    )
    @app_commands.default_permissions(administrator=True)
    async def puesta_en_marcha(self, interaction: discord.Interaction) -> None:
        """Explica, en texto, qué está haciendo el bot aquí y ahora."""
        await interaction.response.defer(ephemeral=True)
        if not interaction.guild:
            await self._safe_followup(
                interaction, f"{self.bot.EMOJI_INCORRECTO} Este comando solo funciona en servidores.",
                ephemeral=True)
            return

        config = await obtener_config_guild(interaction.guild.id)
        revisa = config.get("auto_scan_enabled", True)

        if not revisa:
            borrado = ""
        elif config.get("strict_mode", False):
            borrado = (
                "**Ahora sí borro:** si detecto malware o NSFW confirmado, el mensaje "
                "se elimina y no se puede recuperar."
            )
        else:
            borrado = (
                "**Ahora no borro nada.** Si encuentro algo peligroso, aviso con un "
                "mensaje y una reacción; el mensaje sigue publicado. Para borrar "
                "malware y NSFW confirmados, activa el modo estricto en `/settings`."
            )

        partes = [_que_reviso(config)]
        if borrado:
            partes.append(borrado)
        if revisa:
            partes.append(f"No analizo los enlaces a {len(config.get('whitelist') or [])} dominios de tu lista de confianza.")
        partes.append("Lo demás ya funciona solo: no hace falta configurar nada más.")
        descripcion = "\n\n".join(partes)

        campos = [
            (etiqueta, valor, True)
            for seccion in (esq.GENERAL, esq.MODERACION)
            for etiqueta, valor in esq.resumen_seccion(config, seccion)
        ]

        embed = emb.aviso(
            "Threat · estado del bot",
            descripcion,
            campos,
            icono=self.bot.EMOJI_SHIELD,
            pie_texto="Puedes cambiar cualquier ajuste en /settings",
        )
        log.debug(f"SETUP → guild={interaction.guild.id}")
        await self._safe_followup(interaction, embed=embed, ephemeral=True)

async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(ConfiguracionCog(bot))
