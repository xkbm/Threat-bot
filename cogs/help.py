import logging

import discord
from discord import app_commands
from discord.ext import commands

from ui import embed as emb

log = logging.getLogger("help")

class HelpCog(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    @app_commands.command(name="help", description="Todos los comandos de Threat")
    async def help_command(self, interaction: discord.Interaction) -> None:
        log.debug(f"HELP → usuario={interaction.user.id} guild={interaction.guild.id if interaction.guild else None}")
        await interaction.response.defer()

        embed = emb.aviso(
            "Comandos de Threat",
            "Escribe `/` en Discord para usar cualquier comando.",
            con_pie=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_LUPA} Análisis",
            value=(
                "`/scan` · analiza una URL, un archivo, un hash o una IP.\n"
                "También puedes hacer clic derecho en un mensaje → **Analizar con Threat**."
            ),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_STATS} Utilidades",
            value=(
                "`/stats` · estadísticas de uso\n"
                "`/about` · qué hace el bot\n"
                "`/uptime` · tiempo en línea\n"
                "`/ping` · latencia\n"
                "`/help` · esta ayuda"
            ),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_GUARDIAN} Moderación",
            value=(
                "Requiere permisos de moderador o administrador.\n"
                "`/setup` · qué hace el bot en este servidor y cómo está configurado\n"
                "`/settings` · panel de configuración del servidor\n"
                "`/history` · últimos análisis de un canal\n"
                "`/usercheck` · infracciones registradas de un usuario"
            ),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_LOADING} Reacciones",
            value=(
                "Cada mensaje recibe una sola reacción, la de su resultado más grave.\n"
                f"{self.bot.EMOJI_CORRECTO} Seguro · {self.bot.EMOJI_GUARDIAN} Sospechoso · "
                f"{self.bot.EMOJI_RESTRINGIDO} Restringido · {self.bot.EMOJI_NSFW} NSFW\n"
                f"{self.bot.EMOJI_WARNING} Amenaza · {self.bot.EMOJI_PHISHING} Suplantación · "
                f"{self.bot.EMOJI_ERROR} Sin comprobar · {self.bot.EMOJI_COOLDOWN} Límite · "
                f"{self.bot.EMOJI_LOADING} Analizando"
            ),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_GUARDIAN} Veredictos",
            value=(
                "**Restringido** (alcohol o armas) solo avisa y queda registrado; no borra.\n"
                "En modo estricto solo se borran **Amenaza** y **NSFW**.\n"
                "**Sin comprobar** significa que el análisis falló o faltó cuota: nunca se muestra como seguro."
            ),
            inline=False,
        )

        emb.pie(embed, "Comandos")

        view = discord.ui.View()
        view.add_item(discord.ui.Button(
            style=discord.ButtonStyle.link,
            url="https://threatbot.pages.dev",
            label="Sitio web",
            emoji=self.bot.EMOJI_LINK,
        ))

        try:
            await interaction.edit_original_response(embed=embed, view=view)
        except discord.errors.NotFound:
            pass

async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(HelpCog(bot))
