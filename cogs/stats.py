import logging
import time
import traceback
from typing import Optional

import discord
from discord import app_commands
from discord.ext import commands

from core.config import (
    SE_MAX_OPS_PER_DAY, SE_OPS_PER_CALL, VT_MAX_ANALYSES_PER_DAY,
    VT_MAX_ANALYSES_PER_MINUTE,
)
from core.i18n import formatear_porcentaje, idioma_de_interaccion, t
from core.utils import maybe_send_review_prompt
from core.veredictos import Veredicto
from ui import embed as emb

log = logging.getLogger("stats")


class EstadisticasCog(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    def _barra_uso(self, total: int, limite: int, sin_claves: str,
                   decimales: int = 1, lang: str = "es") -> str:
        if limite == 0:
            return sin_claves
        porcentaje = (total / limite) * 100
        barra = self.bot.barra_porcentaje(porcentaje, longitud=10)
        pct = formatear_porcentaje(porcentaje, lang, decimales)
        return f"{barra} **{pct}** ({total}/{limite})"

    def get_vt_combined_minute(self, lang: str = "es") -> str:
        ahora = time.time()
        total = sum(
            len([t for t in self.bot.vt_key_usage.get(key, []) if ahora - t <= 60])
            for key in self.bot.vt_key_total_requests
        )
        limite = self.bot.vt_key_count * VT_MAX_ANALYSES_PER_MINUTE
        return self._barra_uso(total, limite, t("stats.no_vt_keys", lang), decimales=0, lang=lang)

    def get_vt_combined_daily(self, lang: str = "es") -> str:
        hoy = time.strftime("%Y-%m-%d", time.gmtime())
        total = sum(
            self.bot.vt_key_daily_usage.get(key, {"count": 0, "date": ""})["count"]
            for key in self.bot.vt_key_daily_usage
            if self.bot.vt_key_daily_usage.get(key, {}).get("date") == hoy
        )
        limite = self.bot.vt_key_count * VT_MAX_ANALYSES_PER_DAY
        return self._barra_uso(total, limite, t("stats.no_vt_keys", lang), lang=lang)

    def get_se_combined_daily(self, lang: str = "es") -> str:
        hoy = time.strftime("%Y-%m-%d", time.gmtime())
        total = sum(
            self.bot.se_key_daily_usage.get(key, {"count": 0, "date": ""})["count"]
            for key in self.bot.se_key_daily_usage
            if self.bot.se_key_daily_usage.get(key, {}).get("date") == hoy
        )
        limite = self.bot.se_key_count * SE_MAX_OPS_PER_DAY
        return self._barra_uso(total, limite, t("stats.no_se_keys", lang), lang=lang)

    def _filas_de_stats(self, stats: dict) -> list[tuple[str, int]]:
        return [
            ("stats.total", stats["total_analisis"]),
            ("stats.safe", stats["seguros"]),
            ("stats.suspicious", stats.get("sospechosos", 0)),
            ("stats.malicious", stats["maliciosos"]),
            ("stats.nsfw", stats.get("nsfw", 0)),
            ("stats.restricted", stats.get("restringidos", 0)),
            ("stats.phishing", stats.get("phishing", 0)),
            ("stats.errors", stats["errores"]),
            ("stats.allowed", stats.get("ignorados", 0)),
        ]

    _EMOJI_POR_FILA = {
        "stats.total": "EMOJI_LUPA",
        "stats.safe": "EMOJI_CORRECTO",
        "stats.suspicious": "EMOJI_GUARDIAN",
        "stats.malicious": "EMOJI_WARNING",
        "stats.nsfw": "EMOJI_NSFW",
        "stats.restricted": "EMOJI_RESTRINGIDO",
        "stats.phishing": "EMOJI_PHISHING",
        "stats.errors": "EMOJI_INCORRECTO",
        "stats.allowed": "EMOJI_WHITELIST",
    }

    @app_commands.command(name="stats", description="Muestra estadísticas globales y uso de API")
    async def stats_command(self, interaction: discord.Interaction) -> None:
        log.debug(f"STATS → usuario={interaction.user.id} guild={interaction.guild.id if interaction.guild else None}")
        lang = await idioma_de_interaccion(interaction)
        try:
            await interaction.response.defer()
            stats = self.bot.obtener_stats_globales()
            total = stats["total_analisis"]
            porcentaje_maliciosos = (stats["maliciosos"] / total * 100) if total > 0 else 0
            amenazas = (
                stats["maliciosos"] + stats.get("sospechosos", 0) + stats.get("nsfw", 0)
                + stats.get("restringidos", 0) + stats.get("phishing", 0)
            )
            porcentaje_amenazas = (amenazas / total * 100) if total > 0 else 0

            embed = emb.aviso(
                t("stats.title", lang),
                t("stats.intro", lang),
                icono=self.bot.EMOJI_STATS,
                con_pie=False,
            )

            for clave, valor in self._filas_de_stats(stats):
                emoji = getattr(self.bot, self._EMOJI_POR_FILA[clave], "")
                embed.add_field(name=f"{emoji} {t(clave, lang)}", value=f"**{valor}**", inline=True)

            embed.add_field(
                name=f"{self.bot.EMOJI_STATS} {t('stats.detections_name', lang)}",
                value=t("stats.detections_value", lang,
                        bar=self.bot.barra_porcentaje(porcentaje_amenazas),
                        pct=formatear_porcentaje(porcentaje_amenazas, lang, 1)),
                inline=False,
            )
            embed.add_field(
                name=f"{self.bot.EMOJI_WARNING} {t('stats.malware_name', lang)}",
                value=t("stats.malware_value", lang,
                        bar=self.bot.barra_porcentaje(porcentaje_maliciosos),
                        pct=formatear_porcentaje(porcentaje_maliciosos, lang, 1)),
                inline=False,
            )

            uso_apis = (
                f"**{t('stats.vt_minute', lang)}:** {self.get_vt_combined_minute(lang)}\n"
                f"**{t('stats.vt_day', lang)}:** {self.get_vt_combined_daily(lang)}\n"
                f"**{t('stats.se_day', lang)}:** {self.get_se_combined_daily(lang)} "
                f"{t('stats.se_ops', lang, ops=SE_OPS_PER_CALL)}"
            )
            embed.add_field(name=f"{self.bot.EMOJI_KEY} {t('stats.api_name', lang)}", value=uso_apis, inline=False)

            guild_stats = None
            if interaction.guild is not None:
                try:
                    from core.database import obtener_stats_guild_db
                    guild_stats = await obtener_stats_guild_db(interaction.guild.id)
                except Exception:
                    guild_stats = None
            if guild_stats and guild_stats.get("total_analisis", 0) > 0:
                gt = guild_stats.get("total_analisis", 0)
                hallazgos = sum(guild_stats.get(k, 0) for k in (
                    "sospechosos", "maliciosos", "nsfw", "restringidos", "phishing"))
                pct_g = (hallazgos / gt * 100) if gt else 0.0
                embed.add_field(
                    name=f"{self.bot.EMOJI_SHIELD} {t('stats.server_title', lang)}",
                    value=t(
                        "report.summary_value", lang,
                        total=gt, threats=hallazgos,
                        pct=formatear_porcentaje(pct_g, lang, 1),
                    ),
                    inline=False,
                )

            emb.pie(embed, t("stats.footer", lang, total=total))
            await interaction.followup.send(embed=embed)
            await maybe_send_review_prompt(self.bot, interaction.channel)
        except Exception as e:
            log.error(f"Error en comando stats: {e}\n{traceback.format_exc()}")
            texto = t("stats.error", lang)
            if interaction.response.is_done():
                await interaction.followup.send(texto, ephemeral=True)
            else:
                await interaction.response.send_message(texto, ephemeral=True)

    @app_commands.command(name="report", description="Resumen de amenazas de los últimos días")
    @app_commands.guild_only()
    @app_commands.default_permissions(manage_messages=True)
    @app_commands.describe(dias="Periodo del reporte en días")
    @app_commands.choices(dias=[
        app_commands.Choice(name="7 días", value=7),
        app_commands.Choice(name="30 días", value=30),
        app_commands.Choice(name="90 días", value=90),
    ])
    async def report_command(
        self, interaction: discord.Interaction, dias: Optional[app_commands.Choice[int]] = None
    ) -> None:
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.defer(ephemeral=True)
        if interaction.guild is None:
            await interaction.followup.send(
                f"{self.bot.EMOJI_INCORRECTO} {t('common.server_only', lang)}", ephemeral=True)
            return
        periodo = dias.value if dias is not None else 7
        try:
            from core.database import resumen_eventos_db
            resumen = await resumen_eventos_db(interaction.guild.id, periodo)
        except Exception as e:
            log.error(f"Error generando reporte: {e}")
            await interaction.followup.send(t("report.error", lang), ephemeral=True)
            return

        total = resumen["total"]
        por_veredicto = resumen.get("por_veredicto", {})
        amenazas = sum(
            n for v, n in por_veredicto.items()
            if v in ("malicioso", "nsfw", "restringido", "phishing", "sospechoso")
        )
        pct = (amenazas / total * 100) if total else 0.0
        embed = emb.aviso(
            t("report.title", lang),
            t("report.intro", lang, guild=interaction.guild.name, days=periodo),
            icono=self.bot.EMOJI_STATS,
            con_pie=False,
        )
        if total == 0:
            embed.add_field(
                name=f"{self.bot.EMOJI_STATS} {t('report.summary_name', lang)}",
                value=t("report.no_data", lang, days=periodo),
                inline=False,
            )
        else:
            embed.add_field(
                name=f"{self.bot.EMOJI_STATS} {t('report.summary_name', lang)}",
                value=t("report.summary_value", lang, total=total, threats=amenazas,
                        pct=formatear_porcentaje(pct, lang, 1)),
                inline=False,
            )
            lineas = []
            for valor_v, n in sorted(por_veredicto.items(), key=lambda x: -x[1]):
                v = Veredicto.desde(valor_v)
                lineas.append(f"{v.emoji} {t(f'verdict.{v.value}.counter', lang)}: **{n}**")
            if lineas:
                embed.add_field(
                    name=f"{self.bot.EMOJI_WARNING} {t('report.by_verdict_name', lang)}",
                    value="\n".join(lineas)[:1024],
                    inline=False,
                )
            usuarios = resumen.get("top_usuarios") or []
            if usuarios:
                embed.add_field(
                    name=f"{self.bot.EMOJI_GUARDIAN} {t('report.top_users_name', lang)}",
                    value="\n".join(
                        t("report.user_line", lang, uid=uid, n=n) for uid, n in usuarios
                    )[:1024],
                    inline=False,
                )
            canales = resumen.get("top_canales") or []
            if canales:
                embed.add_field(
                    name=f"{self.bot.EMOJI_LINK} {t('report.top_channels_name', lang)}",
                    value="\n".join(
                        t("report.channel_line", lang, cid=cid, n=n) for cid, n in canales
                    )[:1024],
                    inline=False,
                )
        emb.pie(embed, t("report.footer", lang, days=periodo))
        await interaction.followup.send(embed=embed, ephemeral=True)


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(EstadisticasCog(bot))
