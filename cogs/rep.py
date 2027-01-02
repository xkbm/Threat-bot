import discord
from discord.ext import commands
from discord import app_commands
import logging
from core.i18n import idioma_de_interaccion, t
from ui import embed as emb

log = logging.getLogger("rep")


class ReputacionCog(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    @app_commands.command(name="usercheck", description="Muestra las infracciones de seguridad de un usuario")
    @app_commands.describe(usuario="Usuario a consultar")
    @app_commands.default_permissions(manage_messages=True)
    @app_commands.guild_only()
    async def usercheck(self, interaction: discord.Interaction, usuario: discord.Member) -> None:
        lang = await idioma_de_interaccion(interaction)
        if interaction.guild is None:
            await interaction.response.send_message(
                f"{self.bot.EMOJI_INCORRECTO} {t('common.server_only', lang)}", ephemeral=True)
            return

        if not interaction.permissions.manage_messages:
            await interaction.response.send_message(t("usercheck.need_mod", lang), ephemeral=True)
            return

        await interaction.response.defer(ephemeral=True)

        guild_id = interaction.guild.id
        from core.guild_config import contar_infracciones
        count = await contar_infracciones(guild_id, usuario.id)

        if count > 0:
            color = emb.COLOR_MALICIOSO
            estado = f"{self.bot.EMOJI_WARNING} {t('usercheck.status_many', lang, count=count)}"
        else:
            color = emb.COLOR_SEGURO
            estado = f"{self.bot.EMOJI_CORRECTO} {t('usercheck.status_none', lang)}"

        embed = emb.aviso(
            t("usercheck.title", lang),
            f"**{t('usercheck.user', lang)}:** {usuario.mention}\n"
            f"**{t('usercheck.id', lang)}:** `{usuario.id}`\n\n{estado}",
            campos=[
                (f"{self.bot.EMOJI_LINK} {t('usercheck.server', lang)}", interaction.guild.name, False),
                (f"{self.bot.EMOJI_KEY} {t('usercheck.command', lang)}",
                 t("usercheck.command_value", lang), False),
            ],
            color=color,
            icono=self.bot.EMOJI_GUARDIAN,
        )

        log.debug(f"USERCHECK → guild={guild_id} usuario_consultado={usuario.id} infracciones={count} moderador={interaction.user.id}")
        try:
            await interaction.edit_original_response(embed=embed)
        except discord.errors.NotFound:
            pass


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(ReputacionCog(bot))
