"""Comandos de moderación: avisos, timeout, expulsión y baneo."""

from __future__ import annotations

import logging
import time

import discord
from discord import app_commands
from discord.ext import commands

from core.config import COLOR_ERROR, COLOR_NEUTRAL, COLOR_SOSPECHOSO, EMOJI_CORRECTO, EMOJI_ERROR
from core.database import (
    agregar_warn_db, borrar_warn_db, contar_warns_db, listar_warns_db,
)
from core.guild_config import obtener_config_guild
from core.i18n import idioma_de_interaccion, t
from ui import embed as emb

log = logging.getLogger("moderacion")


def _tiempo_relativo(epoch: float, lang: str) -> str:
    delta = max(0, int(time.time() - epoch))
    if delta < 60:
        return t("history.ago_now", lang)
    if delta < 3600:
        return t("history.ago_min", lang, n=delta // 60)
    if delta < 86400:
        return t("history.ago_hour", lang, n=delta // 3600)
    return t("history.ago_day", lang, n=delta // 86400)


class ModeracionCog(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    async def _responder(self, interaction: discord.Interaction, **kwargs) -> None:
        try:
            await interaction.followup.send(**kwargs)
        except discord.errors.NotFound:
            pass

    async def _error(self, interaction: discord.Interaction, texto: str) -> None:
        await self._responder(interaction, content=texto, ephemeral=True)

    async def _log(self, interaction: discord.Interaction, titulo: str, color: int,
                   campos: list[tuple[str, str, bool]]) -> None:
        if interaction.guild is None:
            return
        try:
            config = await obtener_config_guild(interaction.guild.id)
        except Exception:
            return
        canal_id = config.get("log_channel_id")
        if not canal_id:
            return
        canal = interaction.guild.get_channel(canal_id)
        if canal is None:
            return
        embed = emb.aviso(titulo, campos=campos, color=color, con_pie=False)
        emb.pie(embed, titulo)
        try:
            await canal.send(embed=embed)
        except (discord.errors.Forbidden, discord.errors.HTTPException):
            pass

    def _comprobar_jerarquia(
        self, interaction: discord.Interaction, usuario: discord.Member, lang: str,
        permitir_owner: bool = False,
    ) -> str | None:
        guild = interaction.guild
        if usuario.id == interaction.user.id:
            return t("mod.error_self", lang, error=EMOJI_ERROR)
        bot_user = getattr(self.bot, "user", None)
        if getattr(usuario, "bot", False) or (bot_user and usuario.id == bot_user.id):
            return t("mod.error_bot", lang, error=EMOJI_ERROR)
        if guild is not None and guild.owner_id == usuario.id:
            if not permitir_owner:
                return t("mod.error_owner", lang, error=EMOJI_ERROR)
            return None
        actor = interaction.user
        try:
            if guild is not None and guild.owner_id != getattr(actor, "id", None):
                if getattr(usuario, "top_role", None) and getattr(actor, "top_role", None):
                    if usuario.top_role >= actor.top_role:
                        return t("mod.error_hierarchy", lang, error=EMOJI_ERROR, user=usuario.mention)
            me = guild.me if guild is not None else None
            if me is not None and getattr(usuario, "top_role", None) and getattr(me, "top_role", None):
                if usuario.top_role >= me.top_role:
                    return t("mod.error_hierarchy", lang, error=EMOJI_ERROR, user=usuario.mention)
        except Exception:
            pass
        return None

    async def _dm(self, usuario: discord.Member, texto: str, lang: str) -> bool:
        try:
            await usuario.send(texto)
            return True
        except (discord.errors.Forbidden, discord.errors.HTTPException):
            return False

    # ------------------------------------------------------------------
    # /warn
    # ------------------------------------------------------------------
    @app_commands.command(name="warn", description="Añade un aviso a un usuario")
    @app_commands.default_permissions(manage_messages=True)
    @app_commands.describe(usuario="Usuario al que avisar", motivo="Motivo del aviso")
    @app_commands.guild_only()
    async def warn(
        self, interaction: discord.Interaction, usuario: discord.Member,
        motivo: str | None = None,
    ) -> None:
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.defer(ephemeral=True)
        if interaction.guild is None:
            await self._error(interaction, f"{EMOJI_ERROR} {t('common.server_only', lang)}")
            return
        error = self._comprobar_jerarquia(interaction, usuario, lang, permitir_owner=True)
        if error:
            await self._error(interaction, error)
            return
        razon = (motivo or "").strip() or t("mod.warn.default_reason", lang)
        try:
            await agregar_warn_db(interaction.guild.id, usuario.id, interaction.user.id, razon)
            count = await contar_warns_db(interaction.guild.id, usuario.id)
        except Exception as e:
            log.error(f"WARN → error guardando aviso: {e}")
            await self._error(interaction, f"{EMOJI_ERROR} {t('common.error_generic', lang)}")
            return

        dm_ok = await self._dm(
            usuario,
            f"**{t('mod.warn.dm_title', lang, guild=interaction.guild.name)}**\n"
            + t("mod.warn.dm_desc", lang, reason=razon, count=count),
            lang,
        )
        if not dm_ok:
            log.debug(f"WARN → no se pudo avisar por DM a {usuario.id}")

        try:
            config = await obtener_config_guild(interaction.guild.id)
        except Exception:
            config = {}
        try:
            umbral = int(config.get("warns_para_kick", 5) or 0)
        except (TypeError, ValueError):
            umbral = 5
        auto_kick: tuple[bool, str] | None = None
        if umbral > 0 and count >= umbral:
            auto_kick = await self._auto_kick(interaction, usuario, count, lang)

        campos = [
            (t("mod.warn.desc_target", lang), usuario.mention, True),
            (t("mod.warn.desc_mod", lang), interaction.user.mention, True),
            (t("mod.warn.desc_count", lang), f"**{count}**", True),
            (t("mod.warn.desc_reason", lang), razon, False),
        ]
        if not dm_ok:
            campos.append((t("mod.dm_field", lang), t("mod.dm_failed", lang), False))
        if auto_kick is not None:
            campos.append((t("mod.warn.auto_kick_field", lang), auto_kick[1], False))

        embed = emb.aviso(
            t("mod.warn.title", lang),
            t("mod.warn.desc", lang, user=usuario.mention),
            campos=campos,
            color=COLOR_SOSPECHOSO,
            icono=self.bot.EMOJI_WARNING,
        )
        emb.pie(embed, t("mod.warn.title", lang))
        await self._responder(interaction, embed=embed, ephemeral=True)

        await self._log(
            interaction, t("mod.log.warn", lang), COLOR_SOSPECHOSO,
            [
                (t("mod.log.mod", lang), interaction.user.mention, True),
                (t("mod.log.target", lang), usuario.mention, True),
                (t("mod.log.reason", lang), razon, False),
            ],
        )
        if auto_kick is not None and auto_kick[0]:
            await self._log(
                interaction, t("mod.log.auto_kick", lang), COLOR_ERROR,
                [
                    (t("mod.log.mod", lang), interaction.user.mention, True),
                    (t("mod.log.target", lang), f"{usuario.mention} (`{usuario.id}`)", True),
                    (t("mod.log.reason", lang),
                     t("mod.auto_kick.reason", lang, count=count), False),
                ],
            )

    async def _auto_kick(
        self, interaction: discord.Interaction, usuario: discord.Member,
        count: int, lang: str,
    ) -> tuple[bool, str]:
        """Expulsa al usuario tras alcanzar los avisos configurados."""
        guild = interaction.guild
        fallo = t("mod.warn.auto_kick_failed", lang, count=count)
        bot_user = getattr(self.bot, "user", None)
        if getattr(usuario, "bot", False) or (bot_user and usuario.id == bot_user.id):
            return False, fallo
        if guild is None or guild.owner_id == usuario.id:
            return False, fallo
        try:
            me = guild.me
            if (me is not None and getattr(usuario, "top_role", None) is not None
                    and getattr(me, "top_role", None) is not None
                    and usuario.top_role >= me.top_role):
                return False, fallo
        except Exception:
            pass
        razon = t("mod.auto_kick.reason", lang, count=count)
        try:
            await usuario.kick(reason=razon)
        except (discord.errors.Forbidden, discord.errors.HTTPException) as e:
            log.error(f"WARN → no se pudo expulsar automáticamente a {usuario.id}: {e}")
            return False, fallo
        except Exception as e:
            log.error(f"WARN → error inesperado expulsando a {usuario.id}: {e}")
            return False, fallo
        await self._dm(
            usuario, t("mod.dm_auto_kick", lang, guild=guild.name, reason=razon), lang)
        return True, t("mod.warn.auto_kick_ok", lang, count=count)

    # ------------------------------------------------------------------
    # /warnings
    # ------------------------------------------------------------------
    @app_commands.command(name="warnings", description="Muestra los avisos de un usuario")
    @app_commands.default_permissions(manage_messages=True)
    @app_commands.describe(usuario="Usuario a consultar")
    @app_commands.guild_only()
    async def warnings(
        self, interaction: discord.Interaction, usuario: discord.Member,
    ) -> None:
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.defer(ephemeral=True)
        if interaction.guild is None:
            await self._error(interaction, f"{EMOJI_ERROR} {t('common.server_only', lang)}")
            return
        try:
            filas = await listar_warns_db(interaction.guild.id, usuario.id)
            count = await contar_warns_db(interaction.guild.id, usuario.id)
        except Exception as e:
            log.error(f"WARNINGS → error leyendo avisos: {e}")
            await self._error(interaction, f"{EMOJI_ERROR} {t('common.error_generic', lang)}")
            return
        if count == 0:
            embed = emb.aviso(
                t("mod.warnings.title", lang, user=usuario.mention),
                t("mod.warnings.empty", lang, ok=EMOJI_CORRECTO, user=usuario.mention),
                color=COLOR_NEUTRAL,
            )
            await self._responder(interaction, embed=embed, ephemeral=True)
            return
        lineas = []
        for fila in filas:
            cuando = _tiempo_relativo(fila["created_at"], lang)
            linea = t("mod.warnings.entry", lang,
                      n=fila["id"], when=cuando, reason=fila["reason"] or t("mod.reason_none", lang))
            mod = interaction.guild.get_member(int(fila["moderator_id"])) if fila.get("moderator_id") else None
            if mod is not None:
                linea += t("mod.warnings.entry_mod", lang, mod=mod.mention)
            lineas.append(linea)
        if count > len(filas):
            lineas.append(t("mod.warnings.more", lang, n=count - len(filas)))
        embed = emb.aviso(
            t("mod.warnings.title", lang, user=usuario.mention),
            t("mod.warnings.desc", lang, user=usuario.mention, count=count),
            campos=[(usuario.mention, "\n".join(lineas)[:1024], False)],
            color=COLOR_SOSPECHOSO,
            icono=self.bot.EMOJI_WARNING,
        )
        emb.pie(embed, t("mod.warnings.title", lang, user=usuario.mention))
        await self._responder(interaction, embed=embed, ephemeral=True)

    # ------------------------------------------------------------------
    # /unwarn
    # ------------------------------------------------------------------
    @app_commands.command(name="unwarn", description="Quita el último aviso a un usuario")
    @app_commands.default_permissions(manage_messages=True)
    @app_commands.describe(usuario="Usuario al que quitar un aviso")
    @app_commands.guild_only()
    async def unwarn(
        self, interaction: discord.Interaction, usuario: discord.Member,
    ) -> None:
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.defer(ephemeral=True)
        if interaction.guild is None:
            await self._error(interaction, f"{EMOJI_ERROR} {t('common.server_only', lang)}")
            return
        error = self._comprobar_jerarquia(interaction, usuario, lang, permitir_owner=True)
        if error:
            await self._error(interaction, error)
            return
        try:
            antes = await contar_warns_db(interaction.guild.id, usuario.id)
            if antes == 0:
                await self._error(
                    interaction,
                    t("mod.unwarn.none", lang, error=EMOJI_ERROR, user=usuario.mention),
                )
                return
            restantes = await borrar_warn_db(interaction.guild.id, usuario.id)
        except Exception as e:
            log.error(f"UNWARN → error borrando aviso: {e}")
            await self._error(interaction, f"{EMOJI_ERROR} {t('common.error_generic', lang)}")
            return
        await self._responder(
            interaction,
            content=t("mod.unwarn.success", lang, ok=EMOJI_CORRECTO, user=usuario.mention, count=restantes),
            ephemeral=True,
        )
        await self._log(
            interaction, t("mod.log.unwarn", lang), COLOR_NEUTRAL,
            [
                (t("mod.log.mod", lang), interaction.user.mention, True),
                (t("mod.log.target", lang), usuario.mention, True),
            ],
        )

    # ------------------------------------------------------------------
    # /timeout
    # ------------------------------------------------------------------
    @app_commands.command(name="timeout", description="Silencia temporalmente a un usuario")
    @app_commands.default_permissions(manage_messages=True)
    @app_commands.describe(
        usuario="Usuario a silenciar",
        minutos="Duración en minutos (1-40320)",
        motivo="Motivo del timeout",
    )
    @app_commands.guild_only()
    async def timeout(
        self, interaction: discord.Interaction, usuario: discord.Member,
        minutos: int, motivo: str | None = None,
    ) -> None:
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.defer(ephemeral=True)
        if interaction.guild is None:
            await self._error(interaction, f"{EMOJI_ERROR} {t('common.server_only', lang)}")
            return
        if not (1 <= minutos <= 40320):
            await self._error(
                interaction, t("mod.timeout.invalid_duration", lang, error=EMOJI_ERROR))
            return
        error = self._comprobar_jerarquia(interaction, usuario, lang)
        if error:
            await self._error(interaction, error)
            return
        razon = (motivo or "").strip() or t("mod.reason_none", lang)
        try:
            await usuario.timeout(
                discord.utils.utcnow() + __import__("datetime").timedelta(minutes=minutos),
                reason=f"{interaction.user}: {razon}",
            )
        except discord.errors.Forbidden:
            await self._error(
                interaction, t("mod.error_missing_perms", lang, error=EMOJI_ERROR))
            return
        except discord.errors.HTTPException as e:
            await self._error(
                interaction, t("mod.error_discord", lang, error=EMOJI_ERROR, detail=e.text or str(e)))
            return

        dm_ok = await self._dm(
            usuario, t("mod.dm_timeout", lang, guild=interaction.guild.name,
                       minutes=minutos, reason=razon), lang,
        )
        if not dm_ok:
            log.debug(f"TIMEOUT → no se pudo avisar por DM a {usuario.id}")
        texto = t("mod.timeout.success", lang, ok=EMOJI_CORRECTO,
                  user=usuario.mention, minutes=minutos)
        if not dm_ok:
            texto += f"\n{EMOJI_ERROR} {t('mod.dm_failed', lang)}"
        await self._responder(interaction, content=texto, ephemeral=True)
        await self._log(
            interaction, t("mod.log.timeout", lang), COLOR_SOSPECHOSO,
            [
                (t("mod.log.mod", lang), interaction.user.mention, True),
                (t("mod.log.target", lang), usuario.mention, True),
                (t("mod.log.duration", lang), f"{minutos} min", True),
                (t("mod.log.reason", lang), razon, False),
            ],
        )

    # ------------------------------------------------------------------
    # /untimeout
    # ------------------------------------------------------------------
    @app_commands.command(name="untimeout", description="Quita el silencio temporal (timeout) a un usuario")
    @app_commands.default_permissions(manage_messages=True)
    @app_commands.describe(usuario="Usuario al que quitar el timeout", motivo="Motivo")
    @app_commands.guild_only()
    async def untimeout(
        self, interaction: discord.Interaction, usuario: discord.Member,
        motivo: str | None = None,
    ) -> None:
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.defer(ephemeral=True)
        if interaction.guild is None:
            await self._error(interaction, f"{EMOJI_ERROR} {t('common.server_only', lang)}")
            return
        error = self._comprobar_jerarquia(interaction, usuario, lang)
        if error:
            await self._error(interaction, error)
            return
        if getattr(usuario, "timed_out_until", None) is None:
            await self._error(
                interaction,
                t("mod.untimeout.not_timed_out", lang, error=EMOJI_ERROR,
                  user=usuario.mention),
            )
            return
        razon = (motivo or "").strip() or t("mod.reason_none", lang)
        try:
            await usuario.timeout(None, reason=f"{interaction.user}: {razon}")
        except discord.errors.Forbidden:
            await self._error(
                interaction, t("mod.error_missing_perms", lang, error=EMOJI_ERROR))
            return
        except discord.errors.HTTPException as e:
            await self._error(
                interaction, t("mod.error_discord", lang, error=EMOJI_ERROR, detail=e.text or str(e)))
            return

        dm_ok = await self._dm(
            usuario,
            t("mod.dm_untimeout", lang, guild=interaction.guild.name, reason=razon),
            lang,
        )
        if not dm_ok:
            log.debug(f"UNTIMEOUT → no se pudo avisar por DM a {usuario.id}")
        texto = t("mod.untimeout.success", lang, ok=EMOJI_CORRECTO,
                  user=usuario.mention)
        if not dm_ok:
            texto += f"\n{EMOJI_ERROR} {t('mod.dm_failed', lang)}"
        await self._responder(interaction, content=texto, ephemeral=True)
        await self._log(
            interaction, t("mod.log.untimeout", lang), COLOR_NEUTRAL,
            [
                (t("mod.log.mod", lang), interaction.user.mention, True),
                (t("mod.log.target", lang), usuario.mention, True),
                (t("mod.log.reason", lang), razon, False),
            ],
        )

    # ------------------------------------------------------------------
    # /kick y /ban
    # ------------------------------------------------------------------
    async def _sancion(
        self, interaction: discord.Interaction, usuario: discord.Member,
        motivo: str | None, accion: str, lang: str,
    ) -> None:
        error = self._comprobar_jerarquia(interaction, usuario, lang)
        if error:
            await self._error(interaction, error)
            return
        razon = (motivo or "").strip() or t("mod.reason_none", lang)
        try:
            if accion == "kick":
                await usuario.kick(reason=f"{interaction.user}: {razon}")
            else:
                await usuario.ban(reason=f"{interaction.user}: {razon}", delete_message_seconds=0)
        except discord.errors.Forbidden:
            await self._error(
                interaction, t("mod.error_missing_perms", lang, error=EMOJI_ERROR))
            return
        except discord.errors.HTTPException as e:
            await self._error(
                interaction, t("mod.error_discord", lang, error=EMOJI_ERROR, detail=e.text or str(e)))
            return

        dm_ok = await self._dm(
            usuario,
            t(f"mod.dm_{accion}", lang, guild=interaction.guild.name, reason=razon),
            lang,
        )
        if not dm_ok:
            log.debug(f"{accion.upper()} → no se pudo avisar por DM a {usuario.id}")
        texto = t(f"mod.{accion}.success", lang, ok=EMOJI_CORRECTO, user=usuario.mention)
        if not dm_ok:
            texto += f"\n{EMOJI_ERROR} {t('mod.dm_failed', lang)}"
        await self._responder(interaction, content=texto, ephemeral=True)
        await self._log(
            interaction, t(f"mod.log.{accion}", lang), COLOR_ERROR,
            [
                (t("mod.log.mod", lang), interaction.user.mention, True),
                (t("mod.log.target", lang), f"{usuario.mention} (`{usuario.id}`)", True),
                (t("mod.log.reason", lang), razon, False),
            ],
        )

    @app_commands.command(name="kick", description="Expulsa a un usuario del servidor")
    @app_commands.default_permissions(manage_messages=True)
    @app_commands.describe(usuario="Usuario a expulsar", motivo="Motivo de la expulsión")
    @app_commands.guild_only()
    async def kick(
        self, interaction: discord.Interaction, usuario: discord.Member,
        motivo: str | None = None,
    ) -> None:
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.defer(ephemeral=True)
        if interaction.guild is None:
            await self._error(interaction, f"{EMOJI_ERROR} {t('common.server_only', lang)}")
            return
        await self._sancion(interaction, usuario, motivo, "kick", lang)

    @app_commands.command(name="ban", description="Banea a un usuario del servidor")
    @app_commands.default_permissions(manage_messages=True)
    @app_commands.describe(usuario="Usuario a banear", motivo="Motivo del baneo")
    @app_commands.guild_only()
    async def ban(
        self, interaction: discord.Interaction, usuario: discord.Member,
        motivo: str | None = None,
    ) -> None:
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.defer(ephemeral=True)
        if interaction.guild is None:
            await self._error(interaction, f"{EMOJI_ERROR} {t('common.server_only', lang)}")
            return
        await self._sancion(interaction, usuario, motivo, "ban", lang)


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(ModeracionCog(bot))
