import logging
import time

import discord
from discord import app_commands
from discord.ext import commands

from ui import embed as emb

log = logging.getLogger("about")

class InfoCog(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot
        self.start_time: float = time.time()

    @app_commands.command(name="uptime", description="Muestra el tiempo que lleva el bot en línea")
    async def uptime(self, interaction: discord.Interaction) -> None:
        log.debug(f"UPTIME → usuario={interaction.user.id}")
        await interaction.response.defer(ephemeral=True)

        delta = time.time() - self.start_time
        days, rem = divmod(int(delta), 86400)
        hours, rem = divmod(rem, 3600)
        minutes, seconds = divmod(rem, 60)

        parts: list[str] = []
        if days:
            parts.append(f"{days}d")
        if hours:
            parts.append(f"{hours}h")
        parts.append(f"{minutes}m")
        parts.append(f"{seconds}s")

        embed = emb.aviso("Tiempo en línea", f"El bot lleva **{' '.join(parts)}** funcionando.")
        try:
            await interaction.edit_original_response(embed=embed)
        except discord.errors.NotFound:
            pass

    @app_commands.command(name="ping", description="Muestra la latencia del bot")
    async def ping(self, interaction: discord.Interaction) -> None:
        log.debug(f"PING → usuario={interaction.user.id}")
        await interaction.response.defer(ephemeral=True)

        ws_latency = round(self.bot.latency * 1000)
        embed = emb.aviso("Latencia", f"Tiempo de respuesta del bot: **{ws_latency} ms**.")
        try:
            await interaction.edit_original_response(embed=embed)
        except discord.errors.NotFound:
            pass

    @app_commands.command(name="about", description="Sobre Threat")
    async def about(self, interaction: discord.Interaction) -> None:
        log.debug(f"ABOUT → usuario={interaction.user.id} guild={interaction.guild.id if interaction.guild else None}")
        await interaction.response.defer()

        embed = emb.aviso(
            "Acerca de Threat",
            "Threat es un bot de seguridad para Discord. Revisa automáticamente los enlaces, "
            "archivos e imágenes que se envían en tu servidor y te avisa en el canal si "
            "encuentra algo peligroso. Funciona nada más invitarlo: no hace falta configurar nada.",
            campos=[
                ("Qué detecta", (
                    "• **Malware** en enlaces, archivos e imágenes\n"
                    f"• **{self.bot.EMOJI_NSFW} Contenido NSFW**: desnudez, gore y contenido ofensivo\n"
                    f"• **{self.bot.EMOJI_RESTRINGIDO} Contenido restringido**: alcohol y armas (solo avisa)\n"
                    f"• **{self.bot.EMOJI_PHISHING} Suplantación de marca**: dominios que imitan a marcas reales\n"
                    "• **Nombres engañosos**: doble extensión o extensión que no coincide con el contenido"
                ), False),
                ("Si algo falla", "Si no puede comprobar un elemento, lo dice; nunca lo da por seguro.", False),
                ("Licencia", "AGPL-3.0 · el código está en GitHub.", False),
            ],
        )

        view = discord.ui.View()
        view.add_item(discord.ui.Button(
            style=discord.ButtonStyle.link,
            url="https://threatbot.pages.dev",
            label="Sitio web",
            emoji=self.bot.EMOJI_LINK,
        ))
        view.add_item(discord.ui.Button(
            style=discord.ButtonStyle.link,
            url="https://github.com/xkbm/Threat-bot",
            label="GitHub",
            emoji=self.bot.EMOJI_GITHUB,
        ))

        try:
            await interaction.edit_original_response(embed=embed, view=view)
        except discord.errors.NotFound:
            pass

async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(InfoCog(bot))
