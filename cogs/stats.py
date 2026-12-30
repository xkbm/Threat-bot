import logging
import time
import traceback

import discord
from discord import app_commands
from discord.ext import commands

from core.config import (
    SE_MAX_OPS_PER_DAY, SE_OPS_PER_CALL, VT_MAX_ANALYSES_PER_DAY,
    VT_MAX_ANALYSES_PER_MINUTE,
)
from core.utils import maybe_send_review_prompt
from ui import embed as emb

log = logging.getLogger("stats")

class EstadisticasCog(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    def _barra_uso(self, total: int, limite: int, sin_claves: str, decimales: int = 1) -> str:
        if limite == 0:
            return sin_claves
        porcentaje = (total / limite) * 100
        barra = self.bot.barra_porcentaje(porcentaje, longitud=10)
        return f"{barra} **{porcentaje:.{decimales}f}%** ({total}/{limite})"

    def get_vt_combined_minute(self) -> str:
        ahora = time.time()
        total = sum(
            len([t for t in self.bot.vt_key_usage.get(key, []) if ahora - t <= 60])
            for key in self.bot.vt_key_total_requests
        )
        limite = self.bot.vt_key_count * VT_MAX_ANALYSES_PER_MINUTE
        return self._barra_uso(total, limite, "Sin claves de VirusTotal configuradas", decimales=0)

    def get_vt_combined_daily(self) -> str:
        hoy = time.strftime("%Y-%m-%d", time.gmtime())
        total = sum(
            self.bot.vt_key_daily_usage.get(key, {"count": 0, "date": ""})["count"]
            for key in self.bot.vt_key_daily_usage
            if self.bot.vt_key_daily_usage.get(key, {}).get("date") == hoy
        )
        limite = self.bot.vt_key_count * VT_MAX_ANALYSES_PER_DAY
        return self._barra_uso(total, limite, "Sin claves de VirusTotal configuradas")

    def get_se_combined_daily(self) -> str:
        hoy = time.strftime("%Y-%m-%d", time.gmtime())
        total = sum(
            self.bot.se_key_daily_usage.get(key, {"count": 0, "date": ""})["count"]
            for key in self.bot.se_key_daily_usage
            if self.bot.se_key_daily_usage.get(key, {}).get("date") == hoy
        )
        limite = self.bot.se_key_count * SE_MAX_OPS_PER_DAY
        return self._barra_uso(total, limite, "Sin claves de SightEngine configuradas")

    @app_commands.command(name="stats", description="Muestra estadísticas globales y uso de API")
    async def stats_command(self, interaction: discord.Interaction) -> None:
        log.debug(f"STATS → usuario={interaction.user.id} guild={interaction.guild.id if interaction.guild else None}")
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
                "Estadísticas globales",
                "Resumen de todos los análisis realizados.",
                icono=self.bot.EMOJI_STATS,
                con_pie=False,
            )

            resumen = [
                (f"{self.bot.EMOJI_LUPA} Total análisis", total),
                (f"{self.bot.EMOJI_CORRECTO} Seguros", stats["seguros"]),
                (f"{self.bot.EMOJI_GUARDIAN} Sospechosos", stats.get("sospechosos", 0)),
                (f"{self.bot.EMOJI_WARNING} Maliciosos", stats["maliciosos"]),
                (f"{self.bot.EMOJI_NSFW} NSFW", stats.get("nsfw", 0)),
                (f"{self.bot.EMOJI_RESTRINGIDO} Restringidos", stats.get("restringidos", 0)),
                (f"{self.bot.EMOJI_PHISHING} Suplantaciones", stats.get("phishing", 0)),
                (f"{self.bot.EMOJI_INCORRECTO} Errores", stats["errores"]),
                (f"{self.bot.EMOJI_WHITELIST} Permitidos", stats.get("ignorados", 0)),
            ]
            for nombre, valor in resumen:
                embed.add_field(name=nombre, value=f"**{valor}**", inline=True)

            embed.add_field(
                name=f"{self.bot.EMOJI_STATS} Detecciones totales",
                value=f"`{self.bot.barra_porcentaje(porcentaje_amenazas)}` **{porcentaje_amenazas:.1f}%** de los análisis",
                inline=False,
            )
            embed.add_field(
                name=f"{self.bot.EMOJI_WARNING} Solo malware",
                value=f"`{self.bot.barra_porcentaje(porcentaje_maliciosos)}` **{porcentaje_maliciosos:.1f}%**",
                inline=False,
            )

            uso_apis = (
                f"**VirusTotal · minuto:** {self.get_vt_combined_minute()}\n"
                f"**VirusTotal · día:** {self.get_vt_combined_daily()}\n"
                f"**SightEngine · día:** {self.get_se_combined_daily()} "
                f"({SE_OPS_PER_CALL} operaciones por análisis)"
            )
            embed.add_field(name=f"{self.bot.EMOJI_KEY} Uso de APIs", value=uso_apis, inline=False)

            emb.pie(embed, f"Estadísticas · {total} análisis")
            await interaction.followup.send(embed=embed)
            await maybe_send_review_prompt(self.bot, interaction.channel)
        except Exception as e:
            log.error(f"Error en comando stats: {e}\n{traceback.format_exc()}")
            texto = "No se pudieron cargar las estadísticas. Inténtalo de nuevo."
            if interaction.response.is_done():
                await interaction.followup.send(texto, ephemeral=True)
            else:
                await interaction.response.send_message(texto, ephemeral=True)

async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(EstadisticasCog(bot))
