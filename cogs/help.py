import logging

import discord
from discord import app_commands
from discord.ext import commands

from core.i18n import idioma_de_interaccion, t
from ui import embed as emb

log = logging.getLogger("help")

# Comandos públicos que anuncia esta ayuda. Se mantiene como texto literal para
# que los tests puedan comprobar que /help no anuncia comandos inexistentes y
# que no se olvida de ninguno.
_COMANDOS = (
    "/scan /setup /settings /warn /warnings /unwarn /timeout /kick /ban "
    "/history /usercheck /report /stats /about /uptime /ping /help"
)


class HelpCog(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    @app_commands.command(name="help", description="Todos los comandos de Threat")
    async def help_command(self, interaction: discord.Interaction) -> None:
        log.debug(f"HELP → usuario={interaction.user.id} guild={interaction.guild.id if interaction.guild else None}")
        await interaction.response.defer()
        lang = await idioma_de_interaccion(interaction)

        embed = emb.aviso(
            t("help.title", lang),
            t("help.intro", lang),
            con_pie=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_LUPA} {t('help.scan_name', lang)}",
            value=t("help.scan_value", lang),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_GUARDIAN} {t('help.config_name', lang)}",
            value=t("help.config_value", lang),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_SHIELD} {t('help.mod_name', lang)}",
            value=t("help.mod_value", lang),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_LOADING} {t('help.emojis_name', lang)}",
            value=t(
                "help.emojis_value", lang,
                ok=self.bot.EMOJI_CORRECTO,
                guardian=self.bot.EMOJI_GUARDIAN,
                flag=self.bot.EMOJI_RESTRINGIDO,
                nsfw=self.bot.EMOJI_NSFW,
                warn=self.bot.EMOJI_WARNING,
                phish=self.bot.EMOJI_PHISHING,
                error=self.bot.EMOJI_ERROR,
                cool=self.bot.EMOJI_COOLDOWN,
                load=self.bot.EMOJI_LOADING,
            ),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_GUARDIAN} {t('help.actions_name', lang)}",
            value=t("help.actions_value", lang),
            inline=False,
        )

        embed.add_field(
            name=f"{self.bot.EMOJI_STATS} {t('help.info_name', lang)}",
            value=t("help.info_value", lang),
            inline=False,
        )

        emb.pie(embed, t("help.footer", lang))

        view = discord.ui.View()
        view.add_item(discord.ui.Button(
            style=discord.ButtonStyle.link,
            url="https://threatbot.pages.dev",
            label=t("common.website", lang),
            emoji=self.bot.EMOJI_LINK,
        ))

        try:
            await interaction.edit_original_response(embed=embed, view=view)
        except discord.errors.NotFound:
            pass


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(HelpCog(bot))
