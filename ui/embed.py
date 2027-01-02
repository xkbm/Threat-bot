"""Constructor único de embeds de Threat."""

import time
from typing import Optional

import discord

from core.config import (
    COLOR_NEUTRAL, COLOR_SEGURO, COLOR_MALICIOSO, COLOR_SOSPECHOSO, COLOR_ERROR, COLOR_NSFW, COLOR_TOPGG,
    SEVERIDAD_COLOR,
    EMOJI_SHIELD, EMOJI_FILE, EMOJI_FINGERPRINT, EMOJI_GUARDIAN, EMOJI_LINK, EMOJI_NSFW,
)
from core.i18n import t

MARCA = "Threat"

TITULOS: dict[str, str] = {
    "url_maliciosa": "URL maliciosa detectada",
    "url_sospechosa": "URL sospechosa",
    "url_segura": "URL segura",
    "hash_malicioso": "Hash malicioso detectado",
    "hash_sospechoso": "Hash sospechoso",
    "hash_seguro": "Hash seguro",
    "ip_maliciosa": "IP maliciosa detectada",
    "ip_sospechosa": "IP sospechosa",
    "ip_segura": "IP segura",
    "archivo_malicioso": "Archivo malicioso detectado",
    "archivo_sospechoso": "Archivo sospechoso",
    "archivo_seguro": "Archivo seguro",
    "error_analisis": "Error de análisis",
    "error_conexion": "Error de conexión",
    "error_cuota": "Límite de API alcanzado",
    "nsfw": "Contenido NSFW detectado",
    "amenaza": "Amenaza detectada",
}

ACRONIMOS: frozenset[str] = frozenset({"URL", "IP", "NSFW", "API", "AGPL"})

TITULOS_PROHIBIDOS: tuple[str, ...] = (
    "URL Maliciosa Detectada",
    "URL Segura",
    "Hash Malicioso Detectado",
    "Hash Seguro",
    "IP Maliciosa Detectada",
    "IP Segura",
    "Archivo Malicioso Detectado",
    "Archivo Seguro",
    "Amenaza Detectada",
    "Contenido NSFW Detectado",
    "Sin cuota de API",
    "Hash no encontrado",
    "IP no encontrada",
    "Archivo demasiado grande",
)

def _truncar(texto: str, limite: int = 60) -> str:
    texto = " ".join(str(texto).split())
    return texto if len(texto) <= limite else texto[: limite - 1] + "…"

def pie(embed: discord.Embed, contexto: str, avatar_url: Optional[str] = None) -> discord.Embed:
    """Añade el pie de marca. Siempre es el último paso al construir un embed."""
    stamp = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    partes = [MARCA]
    if contexto:
        partes.append(_truncar(contexto))
    partes.append(stamp)
    embed.set_footer(text=" · ".join(partes))
    if avatar_url:
        embed.set_thumbnail(url=avatar_url)
    return embed

def titulo(texto: str) -> str:
    """Prefija el título con la marca. Todo título de Threat pasa por aquí."""
    return f"{EMOJI_SHIELD} {texto}"

ETIQUETA_INFORME = "Informe"

def enlace_informe(url: Optional[str], con_emoji: bool = True) -> str:
    """Enlace al informe de VirusTotal, siempre con la misma etiqueta."""
    if not url:
        return ""
    icono = f"{EMOJI_LINK} " if con_emoji else ""
    return f"{icono}[{ETIQUETA_INFORME}]({url})"

def _nuevo(texto_titulo: str, color: int, descripcion: str = "") -> discord.Embed:
    return discord.Embed(title=titulo(texto_titulo), description=descripcion or None, color=discord.Color(color))

_ETIQUETA_ELEMENTO = {"url": "URL", "hash": "Hash", "ip": "IP", "file": "Archivo"}

_TITULO_RESULTADO = {
    ("url", "malicioso"): TITULOS["url_maliciosa"],
    ("url", "sospechoso"): TITULOS["url_sospechosa"],
    ("url", "seguro"): TITULOS["url_segura"],
    ("hash", "malicioso"): TITULOS["hash_malicioso"],
    ("hash", "sospechoso"): TITULOS["hash_sospechoso"],
    ("hash", "seguro"): TITULOS["hash_seguro"],
    ("ip", "malicioso"): TITULOS["ip_maliciosa"],
    ("ip", "sospechoso"): TITULOS["ip_sospechosa"],
    ("ip", "seguro"): TITULOS["ip_segura"],
    ("file", "malicioso"): TITULOS["archivo_malicioso"],
    ("file", "sospechoso"): TITULOS["archivo_sospechoso"],
    ("file", "seguro"): TITULOS["archivo_seguro"],
}

def _veredicto_de(datos: dict, mal: int) -> str:
    """Veredicto del análisis, tal y como se guarda en caché."""
    from core.veredictos import Veredicto

    guardado = datos.get("veredicto")
    if guardado:
        try:
            return Veredicto(str(guardado)).value
        except ValueError:
            pass
    if "error" in datos:
        return "error"
    return "malicioso" if mal > 0 else "seguro"

def resultado(tipo: str, datos: dict, mal: int) -> discord.Embed:
    """Embed de resultado de análisis."""
    veredicto = _veredicto_de(datos, mal)
    texto = _TITULO_RESULTADO.get((tipo, veredicto), "Resultado del análisis")
    embed = _nuevo(texto, SEVERIDAD_COLOR.get(veredicto, COLOR_NEUTRAL))
    if veredicto == "malicioso":
        plural = "detección" if mal == 1 else "detecciones"
        embed.description = f"**{mal}** {plural}"
    elif veredicto == "sospechoso":
        n = datos.get("susp", 0)
        motor = "motor" if n == 1 else "motores"
        embed.description = f"**{n}** {motor} lo marca{'n' if n != 1 else ''} como sospechoso"
    else:
        embed.description = "Sin detecciones"

    valor = str(datos.get("valor", ""))
    etiqueta = _ETIQUETA_ELEMENTO.get(tipo, "Elemento")
    icono_elemento = EMOJI_FILE if tipo == "file" else EMOJI_FINGERPRINT
    embed.add_field(name=f"{icono_elemento} {etiqueta}", value=f"`{valor}`", inline=False)

    if datos.get("top_text"):
        embed.add_field(name=f"{EMOJI_GUARDIAN} Detectado por", value=f"`{datos['top_text']}`", inline=False)

    if datos.get("vt_link"):
        embed.add_field(name=f"{EMOJI_LINK} VirusTotal", value=enlace_informe(datos["vt_link"], con_emoji=False), inline=False)

    return pie(embed, f"{etiqueta} · {veredicto}")

def error(texto: str, descripcion: str, detalle: Optional[str] = None, icono: str = EMOJI_SHIELD) -> discord.Embed:
    """Error con el vocabulario cerrado."""
    embed = discord.Embed(
        title=f"{icono} {texto}",
        description=descripcion,
        color=discord.Color(COLOR_ERROR),
    )
    if detalle:
        embed.add_field(name="Detalle", value=_truncar(detalle, 200), inline=False)
    return pie(embed, texto)

def error_analisis(descripcion: str, detalle: Optional[str] = None) -> discord.Embed:
    return error(TITULOS["error_analisis"], descripcion, detalle)

def error_conexion(descripcion: str, detalle: Optional[str] = None) -> discord.Embed:
    return error(TITULOS["error_conexion"], descripcion, detalle)

def error_cuota(espera: Optional[int] = None) -> discord.Embed:
    detalle = None
    if espera:
        minutos, segs = divmod(max(0, int(espera)), 60)
        detalle = f"Disponible en {minutos}m {segs}s" if minutos else f"Disponible en {segs}s"
    return error(
        TITULOS["error_cuota"],
        "Se alcanzó el límite de peticiones de la API de análisis.",
        detalle,
    )

def aviso(texto: str, descripcion: str = "", campos: Optional[list[tuple[str, str, bool]]] = None,
          color: int = COLOR_NEUTRAL, icono: str = EMOJI_SHIELD, con_pie: bool = True,
          avatar_url: Optional[str] = None, pie_texto: Optional[str] = None) -> discord.Embed:
    """Embed informativo. `campos` es una lista de (nombre, valor, inline)."""
    embed = discord.Embed(
        title=f"{icono} {texto}",
        description=descripcion or None,
        color=discord.Color(color),
    )
    for nombre, valor, inline in (campos or []):
        embed.add_field(name=nombre, value=valor, inline=inline)
    if pie_texto is not None:
        return pie(embed, pie_texto, avatar_url)
    return pie(embed, texto, avatar_url) if con_pie else embed

def enlace_mensaje(guild_id: Optional[int], channel_id: Optional[int],
                   message_id: Optional[int]) -> str:
    """Enlace al mensaje original, o "" si no hay mensaje al que ir."""
    if not guild_id or not channel_id or not message_id:
        return ""
    return (f"{EMOJI_LINK} "
            f"[Mensaje](https://discord.com/channels/{guild_id}/{channel_id}/{message_id})")

def nsfw(tipo: str, valor: str, detalles: str, usuario: discord.abc.User,
         mensaje: str = "", lang: str = "es") -> discord.Embed:
    """Log de contenido NSFW o restringido."""
    embed = _nuevo(t("log.nsfw_title", lang), COLOR_NSFW,
                   t("log.nsfw_desc", lang, tipo=tipo))
    embed.add_field(name=f"{EMOJI_NSFW} {t('log.field.element', lang)}",
                    value=f"```{valor}```", inline=False)
    embed.add_field(name=f"{EMOJI_GUARDIAN} {t('log.field.user', lang)}",
                    value=usuario.mention, inline=True)
    if detalles:
        embed.add_field(name=f"{EMOJI_SHIELD} {t('log.field.detected_by', lang)}",
                        value=detalles, inline=True)
    embed.add_field(name=t("log.field.id", lang), value=f"`{usuario.id}`", inline=True)
    if mensaje:
        embed.add_field(name=t("log.field.origin", lang), value=mensaje, inline=False)
    return pie(embed, t("log.footer_nsfw", lang, tipo=tipo))

_HEADLINE = {
    "malicioso": "log.headline.malicioso",
    "restringido": "log.headline.restringido",
    "sospechoso": "log.headline.sospechoso",
}
_COLOR_POR_VEREDICTO = {
    "malicioso": COLOR_MALICIOSO,
    "restringido": COLOR_SOSPECHOSO,
    "sospechoso": COLOR_SOSPECHOSO,
}

def amenaza(tipo: str, valor: str, detalles: str, usuario: discord.abc.User,
            vt_link: Optional[str] = None, veredicto: str = "malicioso",
            mensaje: str = "", lang: str = "es") -> discord.Embed:
    """Log de amenaza enviado al canal del servidor."""
    clave_headline = _HEADLINE.get(veredicto, _HEADLINE["malicioso"])
    headline = t(clave_headline, lang)
    color = _COLOR_POR_VEREDICTO.get(veredicto, COLOR_MALICIOSO)
    embed = _nuevo(t("log.threat_title", lang), color, f"**{tipo.upper()}** {headline}")
    embed.add_field(name=f"{EMOJI_FINGERPRINT} {t('log.field.value', lang)}",
                    value=f"```{valor}```", inline=False)
    embed.add_field(name=f"{EMOJI_GUARDIAN} {t('log.field.user', lang)}",
                    value=usuario.mention, inline=True)
    embed.add_field(name=f"{EMOJI_SHIELD} {t('log.field.details', lang)}",
                    value=detalles, inline=True)
    embed.add_field(name=t("log.field.id", lang), value=f"`{usuario.id}`", inline=True)
    if vt_link:
        embed.add_field(name=f"{EMOJI_LINK} VirusTotal", value=enlace_informe(vt_link, con_emoji=False), inline=False)
    if mensaje:
        embed.add_field(name=t("log.field.origin", lang), value=mensaje, inline=False)
    return pie(embed, t("log.footer_threat", lang, tipo=tipo))

def topgg(mensaje: str) -> discord.Embed:
    return aviso("Eres parte de la comunidad", mensaje, color=COLOR_TOPGG)

def resultado_barra(porcentaje: float, total: int, limite: int) -> str:
    """Barra de progreso compartida entre /stats y los avisos de cuota."""
    largo = 10
    llenos = int(largo * min(100.0, max(0.0, porcentaje)) / 100)
    return f"{'█' * llenos}{'░' * (largo - llenos)} **{porcentaje:.0f}%** ({total}/{limite})"

__all__ = [
    "MARCA", "TITULOS", "TITULOS_PROHIBIDOS", "ACRONIMOS", "ETIQUETA_INFORME",
    "pie", "titulo", "resultado", "error", "error_analisis", "error_conexion",
    "error_cuota", "aviso", "nsfw", "amenaza", "topgg", "resultado_barra", "enlace_informe",
    "COLOR_NEUTRAL", "COLOR_SEGURO", "COLOR_MALICIOSO", "COLOR_SOSPECHOSO", "COLOR_ERROR", "COLOR_NSFW",
    "COLOR_TOPGG", "SEVERIDAD_COLOR",
]

def amenaza_agrupada(detecciones: list[tuple[str, str, str, Optional[str]]],
                     usuario: discord.abc.User,
                     mensaje: str = "", lang: str = "es") -> discord.Embed:
    """Un solo log con TODAS las detecciones de un mismo mensaje."""
    total = len(detecciones)
    titulo_base = t("log.threat_title", lang)
    clave_titulo = "log.grouped.title_one" if total == 1 else "log.grouped.title_many"
    clave_pie = "log.grouped.footer_one" if total == 1 else "log.grouped.footer_many"
    embed = discord.Embed(
        title=t(clave_titulo, lang, title=titulo_base, n=total),
        description=t("log.grouped.desc_one" if total == 1 else "log.grouped.desc_many", lang),
        color=discord.Color(COLOR_MALICIOSO),
    )

    MAX_CAMPOS = 10

    detalles = []
    for etiqueta, valor, detalle, _eid in detecciones[:MAX_CAMPOS]:
        embed.add_field(name=etiqueta, value=f"```{valor}```", inline=False)
        if detalle:
            detalles.append(f"**{etiqueta}** — {detalle}")
    if detalles:
        embed.add_field(
            name=f"{EMOJI_SHIELD} {t('log.field.details', lang)}",
            value="\n".join(detalles)[:1024], inline=False
        )
    if total > MAX_CAMPOS:
        embed.add_field(
            name=t("log.grouped.more_title", lang, n=total - MAX_CAMPOS),
            value=t("log.grouped.more_value", lang),
            inline=False,
        )

    embed.add_field(name=f"{EMOJI_GUARDIAN} {t('log.field.user', lang)}",
                    value=usuario.mention, inline=True)
    embed.add_field(name=t("log.field.id", lang), value=f"`{usuario.id}`", inline=True)
    if mensaje:
        embed.add_field(name=t("log.field.origin", lang), value=mensaje, inline=False)
    return pie(embed, t(clave_pie, lang, n=total))
