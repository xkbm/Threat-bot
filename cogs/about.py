import logging
import time

import discord
from discord import app_commands
from discord.ext import commands

from core.i18n import idioma_de_interaccion, t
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
        lang = await idioma_de_interaccion(interaction)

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

        embed = emb.aviso(
            t("about.uptime_title", lang),
            t("about.uptime_desc", lang, tiempo=" ".join(parts)),
        )
        try:
            await interaction.edit_original_response(embed=embed)
        except discord.errors.NotFound:
            pass

    @app_commands.command(name="ping", description="Muestra la latencia del bot")
    async def ping(self, interaction: discord.Interaction) -> None:
        log.debug(f"PING → usuario={interaction.user.id}")
        await interaction.response.defer(ephemeral=True)
        lang = await idioma_de_interaccion(interaction)

        ws_latency = round(self.bot.latency * 1000)
        embed = emb.aviso(
            t("about.ping_title", lang),
            t("about.ping_desc", lang, ms=ws_latency),
        )
        try:
            await interaction.edit_original_response(embed=embed)
        except discord.errors.NotFound:
            pass

    @app_commands.command(name="about", description="Sobre Threat")
    async def about(self, interaction: discord.Interaction) -> None:
        log.debug(f"ABOUT → usuario={interaction.user.id} guild={interaction.guild.id if interaction.guild else None}")
        await interaction.response.defer()
        lang = await idioma_de_interaccion(interaction)

        embed = emb.aviso(
            t("about.title", lang),
            t("about.desc", lang),
            campos=[
                (t("about.detects_name", lang), t(
                    "about.detects_value", lang,
                    nsfw=self.bot.EMOJI_NSFW,
                    flag=self.bot.EMOJI_RESTRINGIDO,
                    phish=self.bot.EMOJI_PHISHING,
                ), False),
                (t("about.fail_name", lang), t("about.fail_value", lang), False),
                (t("about.license_name", lang), t("about.license_value", lang), False),
            ],
        )

        view = discord.ui.View()
        view.add_item(discord.ui.Button(
            style=discord.ButtonStyle.link,
            url="https://threatbot.pages.dev",
            label=t("common.website", lang),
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
