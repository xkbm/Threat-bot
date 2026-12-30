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
            "Ayuda de Threat",
            "No tienes que configurar nada para empezar: Threat ya revisa los mensajes "
            "del servidor por su cuenta. Escribe `/` en Discord para usar cualquier comando.",
            con_pie=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_LUPA} Analizar algo a mano",
            value=(
                "`/scan` · analiza una URL, un archivo, un hash o una IP cuando quieras.\n"
                "También puedes hacer clic derecho en un mensaje → **Analizar con Threat**."
            ),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_GUARDIAN} Configurar el servidor",
            value=(
                "Requiere permisos de administrador.\n"
                "`/setup` · ver qué está haciendo Threat ahora mismo y si todo está listo\n"
                "`/settings` · cambiar los avisos, el contenido que revisa o los dominios de confianza"
            ),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_STATS} Para moderadores",
            value=(
                "Requiere permiso para gestionar mensajes.\n"
                "`/history` · últimos análisis de un canal\n"
                "`/usercheck` · historial de infracciones de un usuario"
            ),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_LOADING} Qué significa cada emoji",
            value=(
                f"{self.bot.EMOJI_CORRECTO} Seguro · {self.bot.EMOJI_GUARDIAN} Sospechoso · "
                f"{self.bot.EMOJI_RESTRINGIDO} Restringido · {self.bot.EMOJI_NSFW} NSFW\n"
                f"{self.bot.EMOJI_WARNING} Amenaza · {self.bot.EMOJI_PHISHING} Suplantación · "
                f"{self.bot.EMOJI_ERROR} Sin comprobar · {self.bot.EMOJI_COOLDOWN} Límite · "
                f"{self.bot.EMOJI_LOADING} Analizando"
            ),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_GUARDIAN} Cómo actuar ante cada aviso",
            value=(
                "Por defecto Threat avisa y pone un emoji, pero **no borra nada**.\n"
                "**Restringido** (alcohol o armas) solo avisa; nunca se borra.\n"
                "Si activas el modo estricto en `/settings`, solo se borran los mensajes "
                "con **Amenaza** o **NSFW** confirmados.\n"
                "**Sin comprobar** significa que el análisis falló o faltó cuota: nunca se muestra como seguro."
            ),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_STATS} Información",
            value=(
                "`/about` · qué hace Threat\n"
                "`/stats` · estadísticas de uso\n"
                "`/uptime` · tiempo en línea\n"
                "`/ping` · latencia\n"
                "`/help` · esta ayuda"
            ),
            inline=False,
        )

        emb.pie(embed, "Ayuda")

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
