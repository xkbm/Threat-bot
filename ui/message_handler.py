import aiohttp
import time
import asyncio
import hashlib
import json
import urllib.parse
import base64
from collections import Counter, OrderedDict
from typing import NamedTuple, Optional
import logging
import discord
from discord.ext import commands
from core.config import (
    MAX_IMAGE_SIZE, MAX_FILE_SIZE, VT_API_KEYS, EMOJI_WHITELIST, EMOJI_LOADING,
    EMOJI_LINK, EMOJI_FILE, EMOJI_COOLDOWN, EMOJI_REPLY, EMOJI_NSFW,
    EMOJI_NOMBRE_SOSPECHOSO, EMOJI_WARNING, EMOJI_LUPA,
)
from core.utils import safe_remove_loading, safe_add_reaction, safe_send, dominio_en_whitelist, url_es_imagen, es_imagen, verificar_nombre, expandir_url, tiene_doble_extension, descargar_url_segura, clave_analisis, vuelo, SIN_RESPUESTA, formatear_espera, PATRON_URL_D, limpiar_url
from core.rate_limit import iniciar_analisis, reservar_vt
from core import state
from core import filetypes as F
from core import veredictos
from core.filetypes import CABECERA_BYTES
from core.phishing import (
    detectar as detectar_phishing, nombre_marca, traducir_razon as traducir_razon_phishing,
)
from core.cache import get_from_cache_mem, set_cache_mem
from core.database import (
    obtener_analisis_db, obtener_datos_analisis, guardar_analisis_db,
    guardar_metadatos_hash,
    obtener_hash_desde_metadatos, registrar_evento,
)
from api.virustotal import (
    analizar_url, analizar_archivo, reputacion_hash, enviar_log_agrupado,
)
from api.sightengine import analizar_imagen_multimodelo, evaluar_contenido
from core.veredictos import ORDEN_CONTADORES, Veredicto
from core.state import ANALYSIS_SEMAPHORE
from core.guild_config import (
    obtener_config_guild, registrar_infraccion, update_stats,
)
from core.senales import Elemento, Senales, desde_tuplas
from core.aviso import debe_enviar_embed, reacciones_activas
from core.reacciones import ReactionController, resolver_reaccion
from core.i18n import t, idioma_de_config
from core.analisis_extra import analizar_url_extra, analizar_archivo_extra
from ui import embed as emb

log = logging.getLogger("handler")

PATRON_URL = PATRON_URL_D

MAX_ADJUNTOS_POR_MENSAJE = 5
MAX_URLS_POR_MENSAJE = 5

TIPO_HASH_DESCONOCIDO: str = "imgmal_desconocido"

_procesados: OrderedDict[int, tuple[float, str]] = OrderedDict()
_HUELLA_TTL: float = 3600.0
_HUELLA_MAX: int = 5000

def _huella_mensaje(message: discord.Message) -> str:
    """Huella del contenido analizable de un mensaje."""
    partes = [message.content[:5000]]
    partes.extend(f"{a.id}:{a.size}" for a in sorted(message.attachments, key=lambda x: x.id))
    return hashlib.sha256("\x1f".join(partes).encode("utf-8", "replace")).hexdigest()

def _marcar_procesado(message: discord.Message) -> bool:
    """True si el mensaje es nuevo o cambió (debe analizarse). False si ya se procesó igual."""
    ahora = time.time()
    huella = _huella_mensaje(message)
    previo = _procesados.get(message.id)
    _procesados[message.id] = (ahora, huella)
    _procesados.move_to_end(message.id)
    while len(_procesados) > _HUELLA_MAX:
        _procesados.popitem(last=False)
    return previo is None or previo[1] != huella or ahora - previo[0] >= _HUELLA_TTL

_generaciones: dict[int, int] = {}

def _abrir_generacion(message_id: int) -> int:
    """Registra que empieza un análisis de este mensaje y devuelve su número."""
    n = _generaciones.get(message_id, 0) + 1
    _generaciones[message_id] = n
    if len(_generaciones) > _HUELLA_MAX:
        for viejo in sorted(_generaciones)[: len(_generaciones) - _HUELLA_MAX]:
            _generaciones.pop(viejo, None)
    return n

def _sigue_siendo_el_actual(message_id: int, generacion: int) -> bool:
    """Si ningún análisis más reciente del mismo mensaje ha empezado mientras este."""
    return _generaciones.get(message_id) == generacion

def limpiar_cache_procesados() -> int:
    """Purga las huellas expiradas. Devuelve cuántas quitó."""
    ahora = time.time()
    expiradas = [k for k, v in _procesados.items() if ahora - v[0] >= _HUELLA_TTL]
    for k in expiradas:
        del _procesados[k]
    return len(expiradas)

class UrlResult(NamedTuple):
    """Resultado del análisis de una URL del mensaje."""
    url: str
    tipo: str
    mal: int
    vt_link: Optional[str]
    elemento_id: str
    ya_logueado: bool
    redireccion: Optional[str] = None
    detalle: Optional[str] = None
    marca: Optional[str] = None

    @property
    def es_redireccion(self) -> bool:
        return bool(self.redireccion)

class ImgUrlResult(NamedTuple):
    """Análisis de una URL que resultó ser una imagen (NSFW vía SightEngine)."""
    url: str
    tipo: str
    detalles: str
    elemento_id: str = ""

def _motivo_de_borrado_fallido(message: discord.Message) -> str:
    """Por qué no se pudo borrar, según lo que el propio Discord dice de sus permisos."""
    guild = message.guild
    me = getattr(guild, "me", None)
    perms = None
    try:
        perms = message.channel.permissions_for(me) if me is not None else None
    except Exception:
        perms = None

    if perms is not None and not perms.manage_messages:
        return (f"al bot le falta `Manage Messages` en #{message.channel} "
                f"(canal #{message.channel.id})")
    if perms is not None and not perms.read_message_history:
        return (f"al bot le falta `Read Message History` en #{message.channel} "
                f"(canal #{message.channel.id})")

    if isinstance(message.channel, discord.Thread):
        return (f"el mensaje está en el hilo #{message.channel} y no se puede borrar "
                "(archivado, sin permiso en el canal padre, o primer mensaje de un foro)")

    return ("el bot sí tiene `Manage Messages` en ese canal, así que el rechazo es otro: "
            "mensaje no borrable por Discord, o una sobrescritura de permisos. El detalle "
            "exacto está en el log")

async def _construir_embed_unificado(
    message: discord.Message,
    senales: Senales,
    idioma: str = "es",
) -> discord.Embed:
    """Construye UN embed con toda la información disponible."""
    elementos = senales.elementos
    total = len(elementos)
    lang = idioma

    veredictos_efectivos = senales.veredictos
    if not veredictos_efectivos and senales.whitelist_omitidos:
        veredictos_efectivos = [Veredicto.IGNORADO]
    peor = veredictos.peor(veredictos_efectivos)
    color = peor.color
    titulo_texto = t(f"verdict.{peor.value}.title", lang)
    if titulo_texto.startswith("verdict."):
        titulo_texto = peor.titulo

    conteo = Counter(e.veredicto for e in elementos)

    clave_cuenta = "live.count_one" if total == 1 else "live.count_many"
    contadores = []
    for v in ORDEN_CONTADORES:
        n = conteo.get(v, 0)
        if n or v is Veredicto.SEGURO:
            contador = t(f"verdict.{v.value}.counter", lang)
            if contador.startswith("verdict."):
                contador = v.contador
            contadores.append(f"{v.emoji} {contador}: **{n}**")
    desc = t(clave_cuenta, lang, total=total, author=message.author.mention) + "\n"
    if contadores:
        desc += " · ".join(contadores) + "\n"
    if senales.omitidos:
        desc += t("live.omitted", lang, emoji=EMOJI_COOLDOWN, n=senales.omitidos,
                  max=MAX_ADJUNTOS_POR_MENSAJE) + "\n"
    if senales.cooldown:
        desc += t("live.cooldown", lang, emoji=EMOJI_COOLDOWN)
        if senales.cooldown_espera:
            desc += " " + t(
                "live.cooldown_wait", lang,
                wait=formatear_espera(senales.cooldown_espera),
            )
        desc += "\n"
    if senales.whitelist_omitidos:
        desc += t("live.whitelist", lang, emoji=EMOJI_WHITELIST, n=senales.whitelist_omitidos)

    embed = emb.aviso(titulo_texto, desc.rstrip("\n"), color=color,
                  icono=emb.EMOJI_SHIELD, con_pie=False)

    def _linea(elemento: Elemento, extra: str = "") -> str:
        linea = f"{elemento.veredicto.emoji} `{elemento.nombre}`"
        if extra:
            linea += f" — {extra}"
        return linea

    def _extra_url(e: Elemento) -> str:
        if e.veredicto is Veredicto.MALICIOSO:
            clave = "live.detections_one" if e.mal == 1 else "live.detections_many"
            return t(clave, lang, n=e.mal)
        if e.veredicto is Veredicto.SOSPECHOSO:
            return t("live.suspicious", lang)
        if e.veredicto is Veredicto.PHISHING:
            marca = (e.modelos or {}).get("marca")
            if marca:
                texto = t("live.phishing_brand", lang, marca=nombre_marca(marca))
                if e.detalle_contenido:
                    texto += f" — {e.detalle_contenido}"
                return texto
            return e.detalle_contenido or t("live.phishing_generic", lang)
        if e.veredicto is Veredicto.ERROR:
            return _motivo_de_error(e.modelos, lang)
        return ""

    urls = [e for e in elementos if e.tipo == "url"]
    if urls:
        lineas = []
        for e in urls:
            extra = _extra_url(e)
            if e.vt_link:
                etiqueta = emb.enlace_informe(e.vt_link)
                extra = f"{extra} · {etiqueta}" if extra else etiqueta
            lineas.append(_linea(e, extra))
        embed.add_field(name=f"{EMOJI_LINK} {t('live.field.urls', lang)}",
                        value="\n".join(lineas)[:1024], inline=False)

    imgs_url = [e for e in elementos if e.tipo == "image_url"]
    if imgs_url:
        lineas = [_linea(e, _extra_img_url(e, lang)) for e in imgs_url]
        embed.add_field(name=f"{EMOJI_NSFW} {t('live.field.images_url', lang)}",
                        value="\n".join(lineas)[:1024], inline=False)

    imgs = [e for e in elementos if e.tipo == "image"]
    if imgs:
        lineas = []
        for e in imgs:
            if e.veredicto in (Veredicto.NSFW, Veredicto.RESTRINGIDO):
                extra = e.detalle_contenido or t(f"verdict.{e.veredicto.value}.title", lang)
                if extra.startswith("verdict."):
                    extra = e.veredicto.titulo
            elif e.veredicto is Veredicto.MALICIOSO:
                clave = "live.malware_one" if e.mal == 1 else "live.malware_many"
                extra = t(clave, lang, n=e.mal)
            elif e.veredicto is Veredicto.SOSPECHOSO:
                extra = t("live.suspicious", lang)
            elif e.veredicto is Veredicto.ERROR:
                extra = _motivo_de_error(e.modelos, lang)
            else:
                extra = t("live.image", lang)

            vt_link = e.modelos.get("vt_link")
            if vt_link and e.veredicto in (Veredicto.MALICIOSO, Veredicto.SOSPECHOSO):
                extra = f"{extra} · {emb.enlace_informe(vt_link)}"

            linea = _linea(e, extra)
            if e.modelos.get("vt_omitido"):
                linea += f"\n   {EMOJI_REPLY} {t('live.vt_unchecked', lang)}"
            if e.hay_senal_de_nombre:
                linea += _avisos_de_nombre(e, lang)
            lineas.append(linea)
        embed.add_field(name=f"{EMOJI_FILE} {t('live.field.images_attached', lang)}",
                        value="\n".join(lineas)[:1024], inline=False)

    archivos = [e for e in elementos if e.tipo == "file"]
    if archivos:
        lineas = []
        for e in archivos:
            if e.veredicto is Veredicto.MALICIOSO:
                clave = "live.detections_one" if e.mal == 1 else "live.detections_many"
                extra = t(clave, lang, n=e.mal)
            elif e.veredicto is Veredicto.SOSPECHOSO:
                extra = t("live.suspicious", lang)
            elif e.veredicto is Veredicto.ERROR:
                extra = _motivo_de_error(e.modelos, lang)
            else:
                extra = t("live.clean", lang)
            linea = _linea(e, extra)
            if e.hay_senal_de_nombre:
                linea += _avisos_de_nombre(e, lang)
            lineas.append(linea)
        embed.add_field(name=f"{EMOJI_FILE} {t('live.field.files', lang)}",
                        value="\n".join(lineas)[:1024], inline=False)

    redirecciones = [e for e in urls if e.redireccion]
    if redirecciones:
        lineas = [f"`{e.nombre}`\n→ `{e.redireccion}`" for e in redirecciones]
        clave = "live.field.redirection_one" if len(redirecciones) == 1 else "live.field.redirection_many"
        embed.add_field(name=f"{EMOJI_REPLY} {t(clave, lang)}",
                        value="\n".join(lineas)[:1024], inline=False)

    senales_extra = _lineas_de_senales(elementos, lang)
    if senales_extra:
        embed.add_field(
            name=f"{EMOJI_LUPA} {t('live.field.signals', lang)}",
            value="\n".join(senales_extra)[:1024],
            inline=False,
        )

    clave_pie = "live.footer_one" if total == 1 else "live.footer_many"
    return emb.pie(embed, t(clave_pie, lang, n=total))


def _extra_img_url(e: Elemento, lang: str) -> str:
    if e.veredicto is Veredicto.ERROR:
        if e.detalle_contenido == "too_large":
            return t("reason.too_large", lang, max=MAX_IMAGE_SIZE / 1_048_576)
        return e.detalle_contenido or _motivo_de_error({}, lang)
    if e.veredicto is Veredicto.NSFW or e.veredicto is Veredicto.RESTRINGIDO:
        return e.detalle_contenido or t(f"verdict.{e.veredicto.value}.title", lang)
    return e.detalle_contenido or ""


def _lineas_de_senales(elementos: list[Elemento], lang: str) -> list[str]:
    """Señales adicionales (acortadores, estafas, extensiones peligrosas…)."""
    lineas: list[str] = []
    vistos: set[str] = set()
    for e in elementos:
        if e.tipo in ("url", "image_url"):
            codigos = analizar_url_extra(e.nombre)
        elif e.tipo == "file":
            codigos = analizar_archivo_extra(e.nombre)
        else:
            codigos = analizar_archivo_extra(e.nombre) if e.tipo == "image" else []
        for codigo in codigos:
            clave = f"extra.signal.{codigo}"
            nombre = t(clave, lang)
            if nombre == clave:
                continue
            marca = (e.nombre, nombre)
            if marca in vistos:
                continue
            vistos.add(marca)
            texto = t(f"live.signal.{codigo}", lang)
            lineas.append(t("live.signals_value", lang, emoji=e.veredicto.emoji,
                            nombre=nombre, texto=texto))
    return lineas

def _veredicto_de_contenido(config: dict, models: dict, lang: str = "es") -> tuple[Veredicto, float, str]:
    """Veredicto de contenido de una imagen, con los umbrales de SU servidor."""
    return evaluar_contenido(models, config.get("_umbrales"), lang=lang)

def _motivo_de_error(modelos: Optional[dict], idioma: str = "es") -> str:
    """Texto legible para un elemento que no se pudo comprobar."""
    if not modelos:
        return t("reason.unknown", idioma)
    motivo = modelos.get("error")
    if not motivo:
        return t("reason.unknown", idioma)
    max_mb = MAX_IMAGE_SIZE / 1_048_576
    clave = f"reason.{motivo}"
    legible = t(clave, idioma)
    if legible == clave:
        legible = str(motivo)
    elif motivo == "too_large":
        if modelos.get("tamano"):
            legible = t("reason.too_large_size", idioma,
                        mb=modelos["tamano"] / 1_048_576, max=max_mb)
        else:
            legible = t("reason.too_large", idioma, max=max_mb)
    detalle = modelos.get("detalle")
    return f"{legible} ({detalle})" if detalle else legible

def _avisos_de_nombre(elemento: Elemento, idioma: str = "es") -> str:
    """Líneas de aviso sobre el nombre del archivo."""
    texto = ""
    if elemento.doble_extension:
        texto += f"\n   {EMOJI_NOMBRE_SOSPECHOSO} {t('live.double_extension', idioma)}"
    if elemento.aviso_mime:
        texto += f"\n   {EMOJI_NOMBRE_SOSPECHOSO} {elemento.aviso_mime}"
    return texto

def _resumen_breve(senales: Senales) -> str:
    """Una línea con lo esencial, para que `/history` se lea de un vistazo."""
    partes = []
    if senales.malicious:
        partes.append("malicioso")
    if senales.nsfw:
        partes.append("nsfw")
    if senales.restringido:
        partes.append("restringido")
    if senales.phishing:
        partes.append("phishing")
    if senales.suspicious:
        partes.append("sospechoso")
    if senales.error:
        partes.append("sin comprobar")
    if senales.cooldown:
        partes.append("límite alcanzado")
    if senales.whitelist_omitidos:
        partes.append(f"{senales.whitelist_omitidos} permitidos")
    return ", ".join(partes)

async def _reputacion_de_imagen(
    bot: commands.Bot, content_hash: str, guild_id: int, user_id: int
) -> tuple[str, int, Optional[str], Optional[str]]:
    """Consulta la reputación de malware de una imagen por hash, con caché y antispam."""
    if not VT_API_KEYS:
        return "no_consultado", 0, None, None

    clave = clave_analisis("imgmal", content_hash)
    tipo, _embed, mal = await obtener_analisis_db(clave)
    if tipo is not None:
        bruto = await obtener_datos_analisis(clave) or {}
        return tipo, mal or 0, bruto.get("vt_link"), bruto.get("top")

    if not reservar_vt(bot, guild_id, user_id).permitido:
        return "no_consultado", 0, None, None

    async def _consultar() -> tuple[str, int, Optional[str], Optional[str]]:
        v, d, link, top = await reputacion_hash(content_hash)

        if v == "desconocido":
            await guardar_analisis_db(clave, TIPO_HASH_DESCONOCIDO, "no_consultado")
            return "no_consultado", 0, None, None

        if v in ("sin_cuota", "error"):
            return "no_consultado", 0, None, None

        await guardar_analisis_db(
            clave, v, v, mal=d,
            datos={"tipo": v, "mal": d, "vt_link": link, "top": top},
        )
        await set_cache_mem(clave, v, mal=d)
        if v == "malicioso":
            await registrar_infraccion(guild_id, user_id, f"filehash:{content_hash}")
        return v, d, link, top

    return await vuelo(f"imgmal:{content_hash}", _consultar)

async def _procesar_imagen(
    bot: commands.Bot,
    message: discord.Message,
    img: discord.Attachment,
    guild_id: int,
) -> tuple[str, str, dict, str]:
    log.debug(f"Imagen: {img.filename} ({img.size} bytes)")
    config = await obtener_config_guild(guild_id)
    doble_ext, aviso_mime = verificar_nombre(
        img.filename, getattr(img, "content_type", None), _deteccion_de(img)
    )
    if img.size > MAX_IMAGE_SIZE:
        return (img.filename, "error", {"error": "too_large", "tamano": img.size, "doble_extension": doble_ext, "aviso_mime": aviso_mime}, "")
    try:
        async with bot._download_sem:
            async with bot.session.get(img.url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                if resp.status != 200:
                    return (img.filename, "error", {"doble_extension": doble_ext, "aviso_mime": aviso_mime}, "")
                img_data = await resp.read()
            if len(img_data) > MAX_IMAGE_SIZE:
                return (img.filename, "error", {"error": "too_large", "tamano": img.size, "doble_extension": doble_ext, "aviso_mime": aviso_mime}, "")
            det = _deteccion_de(img)
            if det is None:
                det = F.detectar(img_data)
                _cachear_deteccion(img, det)
                doble_ext, aviso_mime = verificar_nombre(img.filename, getattr(img, "content_type", None), det)
            content_hash = hashlib.sha256(img_data).hexdigest()
            async with ANALYSIS_SEMAPHORE:
                is_nsfw, confidence, models, from_cache = await analizar_imagen_multimodelo(
                    content_hash, img_data, config.get("_umbrales"))
            veredicto, confianza, detalle = _veredicto_de_contenido(
                config, models, idioma_de_config(config))

            vt_veredicto, vt_mal, vt_link, vt_top = await _reputacion_de_imagen(
                bot, content_hash, guild_id, message.author.id,
            )

            models = dict(models or {})
            if detalle:
                models["detalle"] = detalle
            if vt_veredicto in ("malicioso", "sospechoso"):
                models["vt_mal"] = vt_mal
                models["vt_link"] = vt_link
                models["vt_top"] = vt_top
                if vt_veredicto == "malicioso":
                    veredicto = Veredicto.MALICIOSO
                elif veredicto is Veredicto.SEGURO:
                    veredicto = Veredicto.SOSPECHOSO
            elif vt_veredicto == "no_consultado":
                models["vt_omitido"] = True

            if not from_cache:
                await update_stats(guild_id, veredicto.value)
            if veredicto in (Veredicto.NSFW, Veredicto.RESTRINGIDO) and guild_id:
                await registrar_infraccion(guild_id, message.author.id, f"nsfw:{content_hash}")
            if doble_ext or aviso_mime:
                models["doble_extension"] = doble_ext
                models["aviso_mime"] = aviso_mime
            return (img.filename, veredicto.value, models, content_hash)
    except Exception as e:
        log.exception(f"Fallo analyzing imagen {img.filename}: {e}")
        return (img.filename, "error", {"doble_extension": doble_ext, "aviso_mime": aviso_mime}, "")

async def _procesar_archivo(
    bot: commands.Bot,
    message: discord.Message,
    archivo: discord.Attachment,
    guild_id: int,
) -> tuple[str, str, int, str, str, bool]:
    """Analiza un adjunto que no es imagen."""
    log.debug(f"Archivo: {archivo.filename} ({archivo.size} bytes)")
    doble_ext = tiene_doble_extension(archivo.filename)
    wm = ""
    if archivo.size > MAX_FILE_SIZE:
        return (archivo.filename, "error", 0, "", "", doble_ext)
    try:
        async with bot._download_sem:
            async with bot.session.get(archivo.url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                if resp.status != 200:
                    return (archivo.filename, "error", 0, "", "", doble_ext)
                file_data = await resp.read()
                if len(file_data) > MAX_FILE_SIZE:
                    return (archivo.filename, "error", 0, "", "", doble_ext)
                content_type = resp.headers.get('Content-Type', '')
            file_hash = hashlib.sha256(file_data).hexdigest()
            det = _deteccion_de(archivo)
            if det is None:
                det = F.detectar(file_data)
                _cachear_deteccion(archivo, det)
            doble_ext, wm = verificar_nombre(archivo.filename, content_type, det)
    except Exception as e:
        log.exception(f"Fallo analizando archivo {archivo.filename}: {e}")
        return (archivo.filename, "error", 0, "", wm, doble_ext)
    clave = clave_analisis("file", file_hash)

    async def _resolver() -> tuple[str, discord.Embed, int]:
        tipo, e, m = await get_from_cache_mem(clave)
        if e is None:
            tipo, e, m = await obtener_analisis_db(clave)
            if e is not None:
                await set_cache_mem(clave, tipo, e, m)
        if e is not None:
            return tipo, e, m
        return await analizar_archivo(archivo, file_bytes=file_data, file_hash=file_hash, guild_id=guild_id, mensaje_original=message, guardar_cache=True)

    tipo, embed, mal = await vuelo(clave, _resolver)
    if tipo == "malicioso":
        await registrar_infraccion(guild_id, message.author.id, f"filehash:{file_hash}")
    return (archivo.filename, tipo, mal, file_hash, wm, doble_ext)

_detecciones: dict[int, "F.Deteccion"] = {}

def _cachear_deteccion(archivo: discord.Attachment, det) -> None:
    """Guarda la detección por bytes para que los analizadores no la repitan."""
    clave = getattr(archivo, "id", None)
    if det is not None and clave is not None:
        _detecciones[clave] = det

def _deteccion_de(archivo: discord.Attachment):
    return _detecciones.get(getattr(archivo, "id", None))

def _liberar_detecciones(adjuntos) -> None:
    for a in adjuntos:
        clave = getattr(a, "id", None)
        if clave is not None:
            _detecciones.pop(clave, None)

async def _detectar_adjunto(bot: commands.Bot, archivo: discord.Attachment):
    """Lee los primeros bytes del adjunto para clasificarlo de verdad."""
    try:
        async with bot._download_sem:
            async with bot.session.get(
                archivo.url,
                headers={"Range": "bytes=0-4095"},
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                if resp.status not in (200, 206):
                    return None
                cabecera = await resp.content.read(CABECERA_BYTES)
        if not cabecera:
            return None
        return F.detectar(cabecera)
    except Exception as e:
        log.debug(f"No se pudo detectar el tipo de {archivo.filename}: {type(e).__name__}")
        return None

async def _analizar_adjuntos(
    bot: commands.Bot,
    message: discord.Message,
    guild_id: int,
    config: Optional[dict] = None,
) -> tuple[list, list, int]:
    """Analiza adjuntos y retorna (img_results, arch_results, omitidos) sin enviar nada."""
    adjuntos = message.attachments[:MAX_ADJUNTOS_POR_MENSAJE]
    omitidos = max(0, len(message.attachments) - MAX_ADJUNTOS_POR_MENSAJE)

    unicos: list[discord.Attachment] = []
    vistos: set[tuple[str, int]] = set()
    repetidos = 0
    for a in adjuntos:
        marca = (a.filename.lower(), a.size)
        if marca in vistos:
            repetidos += 1
            continue
        vistos.add(marca)
        unicos.append(a)
    if repetidos:
        log.info(
            f"Mensaje {message.id}: {repetidos} adjunto(s) duplicado(s) no se analizan "
            f"otra vez ({len(adjuntos)} -> {len(unicos)})"
        )
    adjuntos = unicos

    detecciones = await asyncio.gather(
        *[_detectar_adjunto(bot, a) for a in adjuntos], return_exceptions=True
    )

    imagenes: list[discord.Attachment] = []
    otros: list[discord.Attachment] = []
    for archivo, det in zip(adjuntos, detecciones):
        det = det if isinstance(det, F.Deteccion) else None
        _cachear_deteccion(archivo, det)
        es_img = det.es_imagen if det is not None else es_imagen(archivo)
        (imagenes if es_img else otros).append(archivo)

    omit_msg = f", {omitidos} omitidos" if omitidos else ""
    log.debug(f"Adjuntos: {len(imagenes)} imágenes, {len(otros)} archivos{omit_msg}")

    await _controlador_para(bot, message).loading()
    try:
        if imagenes:
            tareas_img = [_procesar_imagen(bot, message, img, guild_id) for img in imagenes]
            resultados_img = await asyncio.gather(*tareas_img, return_exceptions=True)
        else:
            resultados_img = []

        if otros:
            tareas_arch = [_procesar_archivo(bot, message, archivo, guild_id) for archivo in otros]
            resultados_arch = await asyncio.gather(*tareas_arch, return_exceptions=True)
        else:
            resultados_arch = []
    finally:
        await safe_remove_loading(bot, message)
        _liberar_detecciones(adjuntos)

    resultados_img = _separar_adjuntos(resultados_img, "una imagen")
    resultados_arch = _separar_adjuntos(resultados_arch, "un archivo")
    return resultados_img, resultados_arch, omitidos

def _separar_adjuntos(resultados, que: str) -> list:
    """Deja solo los adjuntos que se analizaron bien, y **loguea** los que reventaron."""
    bien = []
    for r in resultados:
        if isinstance(r, tuple):
            bien.append(r)
        elif isinstance(r, BaseException):
            log.exception(f"Fallo analizando {que}: {type(r).__name__}: {r}", exc_info=r)
        else:
            log.error(f"Fallo analizando {que}: devolvió {type(r).__name__}, que no es un resultado")
    return bien

async def _analizar_adjuntos_si_hay(
    bot: commands.Bot,
    message: discord.Message,
    guild_id: int,
    config: Optional[dict] = None,
) -> tuple[list, list, int]:
    if message.attachments:
        return await _analizar_adjuntos(bot, message, guild_id, config)
    return [], [], 0

_limpiar_url = limpiar_url

def _controlador_para(bot: commands.Bot, message: discord.Message) -> ReactionController:
    """Devuelve el ReactionController del mensaje, creándolo si no existe."""
    cache = getattr(bot, "_reaction_controllers", None)
    if cache is None:
        cache = {}
        bot._reaction_controllers = cache
    ctrl = cache.get(message.id)
    if ctrl is None:
        ctrl = ReactionController(message)
        cache[message.id] = ctrl
    return ctrl

def _liberar_controlador(bot: commands.Bot, message: discord.Message) -> None:
    """Saca el controlador del cache cuando el análisis ya terminó."""
    cache = getattr(bot, "_reaction_controllers", None)
    if cache is not None:
        cache.pop(message.id, None)

def debe_borrar(has_threat: bool, has_doble_ext: bool, has_mime_mismatch: bool, strict_mode: bool) -> bool:
    """Si el modo estricto debe eliminar el mensaje."""
    return strict_mode and (has_threat or has_doble_ext or has_mime_mismatch)

async def procesar_analisis(bot: commands.Bot, message: discord.Message) -> None:
    if message.guild is None:
        return
    guild_id = message.guild.id
    config = await obtener_config_guild(guild_id)
    if not config.get("auto_scan_enabled", True):
        return

    if not _marcar_procesado(message):
        log.debug(f"Mensaje {message.id} sin cambios, se omite el re-análisis")
        return

    generacion = _abrir_generacion(message.id)

    if len(message.content) > 5000:
        message.content = message.content[:5000]

    strict_mode = config["strict_mode"]
    log_channel_id = config["log_channel_id"]
    whitelist = config.get("whitelist", [])

    urls = [_limpiar_url(u) for u in PATRON_URL.findall(message.content)]
    log.debug(
        f"Mensaje {message.id} de {message.author} en guild={guild_id}: "
        f"{len(urls)} URLs, {len(message.attachments)} adjuntos"
    )

    url_results: list[UrlResult] = []
    img_url_results: list[ImgUrlResult] = []
    img_results: list[tuple[str, str, dict, str]] = []
    arch_results: list[tuple[str, str, int, str, str, bool]] = []
    omitidos = 0
    _cooldown_activado = False
    _cooldown_espera = 0
    _whitelist_omitidos = 0

    url_fue_expandida = False
    url_original_str = ""
    url_expandida_str = ""

    if urls:
        todas_urls: list[str] = []
        for url in urls:
            parsed = urllib.parse.urlparse(url)
            dominio = parsed.netloc.lower()
            if dominio.startswith("www."):
                dominio = dominio[4:]
            if not dominio_en_whitelist(dominio, whitelist):
                todas_urls.append(url)
            else:
                _whitelist_omitidos += 1

        urls_sospechosas: list[UrlResult] = []
        if todas_urls and config.get("detectar_phishing", True):
            urls_limpias: list[str] = []
            for url in todas_urls:
                veredicto = detectar_phishing(url)
                if veredicto.es_phishing:
                    log.info(f"PHISHING → {url} :: {veredicto.razon}")
                    urls_sospechosas.append(UrlResult(
                        url, "phishing", 0, None, f"phish:{url}", True, None,
                        traducir_razon_phishing(veredicto, idioma_de_config(config)),
                        getattr(veredicto, "marca", None),
                    ))
                else:
                    urls_limpias.append(url)
            todas_urls = urls_limpias

        if not todas_urls:
            url_results = urls_sospechosas
            if message.attachments:
                limite = iniciar_analisis(bot, guild_id, message.author.id)
                if not limite.permitido:
                    _cooldown_activado = True
                    _cooldown_espera = limite.espera
                    log.debug(
                        f"LÍMITE → guild={guild_id} user={message.author.id} "
                        f"motivo={limite.motivo} espera={limite.espera}s"
                    )
                else:
                    img_results, arch_results, omitidos = await _analizar_adjuntos_si_hay(bot, message, guild_id, config)
        else:
            url_results = urls_sospechosas
            log.debug(f"URLs tras whitelist: {len(todas_urls)} de {len(urls)}")

            va_a_consumir_api = bool(message.attachments)
            if not va_a_consumir_api:
                for url in todas_urls:
                    clave_check = clave_analisis("url", url)
                    _, embed_check, _ = await get_from_cache_mem(clave_check)
                    if embed_check is None:
                        _, embed_check, _ = await obtener_analisis_db(clave_check)
                    if embed_check is None:
                        va_a_consumir_api = True
                        break

            permitido = True
            espera = 0
            if va_a_consumir_api:
                limite = iniciar_analisis(bot, guild_id, message.author.id)
                permitido = limite.permitido
                espera = limite.espera
                if not permitido:
                    log.debug(
                        f"LÍMITE → guild={guild_id} user={message.author.id} "
                        f"motivo={limite.motivo} espera={limite.espera}s"
                    )

            if not permitido:
                _cooldown_activado = True
                _cooldown_espera = espera
            else:
                if len(todas_urls) == 1:
                    url = todas_urls[0]
                    log.debug(f"URL única: {url}")

                    if await url_es_imagen(url, bot):
                        log.debug("URL es imagen → SSRF check + Sightengine")
                        url_hash_key = hashlib.sha256(url.encode()).hexdigest()
                        clave_meta_url = f"nsfw_url:{url_hash_key}"
                        tipo_meta, embed_meta, _ = await get_from_cache_mem(clave_meta_url)
                        cached_hash = None
                        if tipo_meta is not None:
                            try:
                                cached_hash = json.loads(tipo_meta).get("hash")
                            except Exception:
                                pass
                        if not cached_hash:
                            cached_hash = await obtener_hash_desde_metadatos(clave_meta_url)

                        if cached_hash:
                            is_nsfw, confidence, models, from_cache = await analizar_imagen_multimodelo(
                                cached_hash, b"", config.get("_umbrales"))
                            if from_cache:
                                _v, _conf, detalles_str = _veredicto_de_contenido(
                                    config, models, idioma_de_config(config))
                                img_url_results.append(ImgUrlResult(
                                    url, _v.value, detalles_str, f"nsfw:{cached_hash}"))
                                if _v in (Veredicto.NSFW, Veredicto.RESTRINGIDO) and guild_id:
                                    await registrar_infraccion(
                                        guild_id, message.author.id, f"nsfw:{cached_hash}")
                                img_results, arch_results, omitidos = await _analizar_adjuntos_si_hay(
                                    bot, message, guild_id)
                            else:
                                pass
                        else:
                            pass

                        if not cached_hash or (cached_hash and not from_cache):
                            await safe_add_reaction(message, EMOJI_LOADING)
                            try:
                                async with bot._download_sem:
                                    img_data, error = await descargar_url_segura(bot, url, max_size=MAX_IMAGE_SIZE)
                                if error:
                                    if error == "too_large":
                                        img_url_results.append(ImgUrlResult(url, "error", "too_large"))
                                    else:
                                        img_url_results.append(ImgUrlResult(url, "error", error))
                                else:
                                    content_hash = hashlib.sha256(img_data).hexdigest()
                                    is_nsfw, confidence, models, from_cache = await analizar_imagen_multimodelo(
                                        content_hash, img_data, config.get("_umbrales"))
                                    if not from_cache and not models.get("error"):
                                        await update_stats(guild_id, "nsfw" if is_nsfw else "seguro")
                                    await set_cache_mem(clave_meta_url, json.dumps({"hash": content_hash}), datos={"hash": content_hash})
                                    await guardar_metadatos_hash(clave_meta_url, content_hash)

                                    if models.get("error") == "too_large":
                                        img_url_results.append(ImgUrlResult(url, "error", "Supera el límite de Sightengine"))
                                    else:
                                        _v, _conf, detalles_str = _veredicto_de_contenido(
                                            config, models, idioma_de_config(config))
                                        img_url_results.append(ImgUrlResult(
                                            url, _v.value, detalles_str, f"nsfw:{content_hash}"))
                                        if _v in (Veredicto.NSFW, Veredicto.RESTRINGIDO) and guild_id:
                                            await registrar_infraccion(
                                                guild_id, message.author.id, f"nsfw:{content_hash}")
                            finally:
                                await safe_remove_loading(bot, message)
                            img_results, arch_results, omitidos = await _analizar_adjuntos_si_hay(bot, message, guild_id, config)

                    else:
                        url_original_str = url
                        url = await expandir_url(bot, url)
                        url_fue_expandida = url != url_original_str
                        url_saltar_por_whitelist = False
                        if url_fue_expandida:
                            url_expandida_str = url
                            parsed_exp = urllib.parse.urlparse(url)
                            dominio_exp = parsed_exp.netloc.lower()
                            if dominio_exp.startswith("www."):
                                dominio_exp = dominio_exp[4:]
                            if dominio_en_whitelist(dominio_exp, whitelist):
                                log.debug(f"URL expandida redirige a dominio en whitelist: {dominio_exp}")
                                url_saltar_por_whitelist = True
                            else:
                                log.debug(f"URL expandida: {url_original_str} → {url}")

                        if not url_saltar_por_whitelist:
                            clave = clave_analisis("url", url)

                            async def _resolver_url() -> Optional[tuple[str, discord.Embed, int, bool]]:
                                """Mira caché y, si no hay, llama a VT. Solo esto va en el vuelo: registrar la infracción o reaccionar depende del mensaje de cada uno, no del análisis."""
                                nonlocal _cooldown_activado, _cooldown_espera
                                t, e, m = await get_from_cache_mem(clave)
                                if e is not None:
                                    log.debug(f"Cache HIT (RAM) para URL → resultado={t}")
                                    return t, e, m, False
                                t, e, m = await obtener_analisis_db(clave)
                                if e is not None:
                                    log.debug(f"Cache HIT (SQLite) para URL → resultado={t}")
                                    await set_cache_mem(clave, t, e, m)
                                    return t, e, m, False
                                log.debug("Cache MISS para URL → llamando VT")
                                limite_vt = reservar_vt(bot, guild_id, message.author.id)
                                if not limite_vt.permitido:
                                    _cooldown_activado = True
                                    _cooldown_espera = max(_cooldown_espera, limite_vt.espera)
                                    log.debug(
                                        f"LÍMITE VT → guild={guild_id} user={message.author.id} "
                                        f"espera={limite_vt.espera}s"
                                    )
                                    return SIN_RESPUESTA
                                await safe_add_reaction(message, EMOJI_LOADING)
                                try:
                                    t, e, m = await analizar_url(url, guild_id=guild_id, mensaje_original=message, guardar_cache=True)
                                    return t, e, m, True
                                finally:
                                    await safe_remove_loading(bot, message)

                            resolucion = await vuelo(clave, _resolver_url)
                            if resolucion is None or resolucion is SIN_RESPUESTA:
                                url_results.append(UrlResult(
                                    url_original_str, "error", 0, None, f"url:{url}", False,
                                    url_expandida_str if url_fue_expandida else None,
                                ))
                            else:
                                tipo, embed, mal, ya_logueado = resolucion
                                elemento_id = f"url:{url}"
                                url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
                                con_informe = tipo in ("malicioso", "sospechoso")
                                vt_link = f"https://www.virustotal.com/gui/url/{url_id}" if con_informe else None
                                url_results.append(UrlResult(
                                    url_original_str, tipo, mal, vt_link, elemento_id, ya_logueado,
                                    url_expandida_str if url_fue_expandida else None,
                                ))

                        img_results, arch_results, omitidos = await _analizar_adjuntos_si_hay(bot, message, guild_id, config)

                else:
                    await safe_add_reaction(message, EMOJI_LOADING)
                    try:
                        todas_urls = list(dict.fromkeys(todas_urls))[:MAX_URLS_POR_MENSAJE]

                        async def _expandir_y_cache(url: str) -> Optional[tuple[str, str, str, discord.Embed, int, bool]]:
                            url_original = url

                            clave_directa = clave_analisis("url", url_original)
                            tipo_d, embed_d, mal_d = await get_from_cache_mem(clave_directa)
                            if embed_d is None:
                                tipo_d, embed_d, mal_d = await obtener_analisis_db(clave_directa)
                                if embed_d is not None:
                                    await set_cache_mem(clave_directa, tipo_d, embed_d, mal_d)
                            if embed_d is not None:
                                return (url_original, url_original, tipo_d, embed_d, mal_d, False)

                            url_exp = await expandir_url(bot, url)
                            fue_exp = url_exp != url_original
                            if fue_exp:
                                parsed_exp = urllib.parse.urlparse(url_exp)
                                dominio_exp = parsed_exp.netloc.lower()
                                if dominio_exp.startswith("www."):
                                    dominio_exp = dominio_exp[4:]
                                if dominio_en_whitelist(dominio_exp, whitelist):
                                    return SIN_RESPUESTA
                            clave = clave_analisis("url", url_exp)

                            async def _leer_cache():
                                tipo, e, m = await get_from_cache_mem(clave)
                                if e is None:
                                    tipo, e, m = await obtener_analisis_db(clave)
                                    if e is not None:
                                        await set_cache_mem(clave, tipo, e, m)
                                return tipo, e, m

                            tipo, embed, mal = await vuelo(clave, _leer_cache)
                            if embed is not None and fue_exp:
                                await set_cache_mem(clave_directa, tipo, embed, mal)
                            return (url_original, url_exp, tipo, embed, mal, fue_exp)

                        expandidos = await asyncio.gather(*[_expandir_y_cache(url) for url in todas_urls], return_exceptions=True)
                        expandidos = [r for r in expandidos if isinstance(r, tuple)]

                        pendientes: list[tuple[str, str, Optional[str]]] = []
                        for url_orig, url_exp, tipo, embed, mal, fue_exp in expandidos:
                            redireccion = url_exp if fue_exp else None
                            if embed is not None:
                                elemento_id = f"url:{url_exp}"
                                url_id = base64.urlsafe_b64encode(url_exp.encode()).decode().rstrip("=")
                                vt_link = f"https://www.virustotal.com/gui/url/{url_id}" if tipo in ("malicioso", "sospechoso") else None
                                url_results.append(UrlResult(
                                    url_orig, tipo, mal, vt_link, elemento_id, False, redireccion,
                                ))
                            else:
                                pendientes.append((url_orig, url_exp, redireccion))

                        if pendientes:
                            async def _api_url(url_orig: str, url_exp: str, redireccion: Optional[str]) -> Optional[UrlResult]:
                                clave_api = clave_analisis("url", url_exp)

                                async def _llamar_vt() -> Optional[tuple[str, discord.Embed, int, bool]]:
                                    nonlocal _cooldown_activado, _cooldown_espera
                                    limite_vt = reservar_vt(bot, guild_id, message.author.id)
                                    if not limite_vt.permitido:
                                        _cooldown_activado = True
                                        _cooldown_espera = max(_cooldown_espera, limite_vt.espera)
                                        log.debug(
                                            f"LÍMITE VT → guild={guild_id} user={message.author.id} "
                                            f"espera={limite_vt.espera}s"
                                        )
                                        return SIN_RESPUESTA
                                    t, e, m = await analizar_url(url_exp, guild_id=guild_id, mensaje_original=message, guardar_cache=True)
                                    return t, e, m, True

                                resolucion = await vuelo(clave_api, _llamar_vt)
                                if resolucion is None or resolucion is SIN_RESPUESTA:
                                    return UrlResult(url_orig, "error", 0, None, f"url:{url_exp}", False, redireccion)
                                tipo, embed, mal, ya_logueado = resolucion
                                url_id = base64.urlsafe_b64encode(url_exp.encode()).decode().rstrip("=")
                                vt_link = f"https://www.virustotal.com/gui/url/{url_id}" if tipo in ("malicioso", "sospechoso") else None
                                return UrlResult(url_orig, tipo, mal, vt_link, f"url:{url_exp}", ya_logueado, redireccion)

                            api_resultados = await asyncio.gather(*[_api_url(uo, ue, rd) for uo, ue, rd in pendientes], return_exceptions=True)
                            for r in api_resultados:
                                if isinstance(r, UrlResult):
                                    url_results.append(r)
                    finally:
                        await safe_remove_loading(bot, message)

                    img_results, arch_results, omitidos = await _analizar_adjuntos_si_hay(bot, message, guild_id, config)

    else:
        if message.attachments:
            limite = iniciar_analisis(bot, guild_id, message.author.id)
            if not limite.permitido:
                _cooldown_activado = True
                _cooldown_espera = limite.espera
                log.debug(
                    f"LÍMITE → guild={guild_id} user={message.author.id} "
                    f"motivo={limite.motivo} espera={limite.espera}s"
                )
            else:
                img_results, arch_results, omitidos = await _analizar_adjuntos_si_hay(bot, message, guild_id, config)

    total_elementos = len(url_results) + len(img_url_results) + len(img_results) + len(arch_results)
    if total_elementos == 0 and not _whitelist_omitidos and not _cooldown_activado:
        _liberar_controlador(bot, message)
        return

    senales = desde_tuplas(url_results, img_url_results, img_results, arch_results)
    senales.cooldown = _cooldown_activado
    senales.cooldown_espera = _cooldown_espera
    senales.omitidos = omitidos
    senales.whitelist_omitidos = _whitelist_omitidos

    has_threat = senales.hay_amenaza
    has_doble_ext = senales.doble_ext
    has_mime_mismatch = senales.mime_mismatch

    borrado = False
    motivo_borrado = ""
    if not _sigue_siendo_el_actual(message.id, generacion):
        log.debug(
            f"Mensaje {message.id}: hubo un análisis más reciente mientras este, "
            f"se descartan sus acciones"
        )
        _liberar_controlador(bot, message)
        return

    if debe_borrar(has_threat, has_doble_ext, has_mime_mismatch, strict_mode):
        try:
            await message.delete()
            borrado = True
            log.debug(f"Mensaje {message.id} borrado por modo estricto")
        except discord.errors.NotFound:
            borrado = False
        except discord.errors.Forbidden as e:
            borrado = False
            motivo_borrado = _motivo_de_borrado_fallido(message)
            log.warning(
                f"No se pudo borrar el mensaje {message.id} en modo estricto: "
                f"{motivo_borrado} ({type(e).__name__}: {e})"
            )

    embed = await _construir_embed_unificado(message, senales, idioma_de_config(config))

    if debe_enviar_embed(senales, config):
        await safe_send(message, embed, reference=message)

    if total_elementos:
        try:
            await registrar_evento(
                guild_id, message.channel.id, message.id, message.author.id,
                total_elementos, veredictos.peor(senales.veredictos).value,
                _resumen_breve(senales),
            )
        except Exception as e:
            log.debug(f"No se registró el evento de /history: {type(e).__name__}")

    if borrado:
        pass
    elif reacciones_activas(config):
        await _controlador_para(bot, message).set(resolver_reaccion(senales))
    else:
        await safe_remove_loading(bot, message)
    _liberar_controlador(bot, message)

    if log_channel_id:
        idioma_guild = idioma_de_config(config)
        origen = "" if borrado else emb.enlace_mensaje(
            guild_id, message.channel.id, message.id
        )
        if motivo_borrado:
            canal_log = state.bot.get_channel(log_channel_id) if state.bot else None
            if canal_log is not None:
                aviso = emb.aviso(
                    t("live.delete_fail_title", idioma_guild),
                    motivo_borrado,
                    icono=EMOJI_WARNING,
                    con_pie=False,
                )
                if origen:
                    aviso.add_field(name=t("live.origin", idioma_guild), value=origen, inline=False)
                try:
                    await canal_log.send(embed=aviso)
                except discord.errors.Forbidden:
                    pass
        detecciones: list[tuple[str, str, str, str]] = []
        for r in url_results:
            if r.tipo == "malicioso":
                if r.elemento_id:
                    await registrar_infraccion(guild_id, message.author.id, r.elemento_id)
                clave_det = "live.detections_one" if r.mal == 1 else "live.detections_many"
                detalle = t(clave_det, idioma_guild, n=r.mal)
                if r.vt_link:
                    detalle += f"\n{emb.enlace_informe(r.vt_link, con_emoji=False)}"
                detecciones.append(("URL", r.url, detalle, r.elemento_id or ""))
        for r in img_url_results:
            if r.tipo in ("nsfw", "restringido"):
                etiqueta = t(
                    "log.kind.image_nsfw" if r.tipo == "nsfw" else "log.kind.restricted",
                    idioma_guild,
                )
                detecciones.append((
                    etiqueta, r.url, r.detalles, r.elemento_id or "",
                ))
        for filename, tipo, models, content_hash in img_results:
            if tipo in ("nsfw", "restringido") and content_hash:
                etiqueta = t(
                    "log.kind.image_nsfw" if tipo == "nsfw" else "log.kind.restricted",
                    idioma_guild,
                )
                detecciones.append((
                    etiqueta, filename,
                    models.get("detalle") or t("log.detected_multi", idioma_guild),
                    f"nsfw:{content_hash}",
                ))
        for filename, tipo, mal, file_hash, _wm, _doble_ext in arch_results:
            if tipo == "malicioso":
                clave_det = "live.detections_one" if mal == 1 else "live.detections_many"
                detecciones.append((
                    t("log.kind.file_multi", idioma_guild), filename,
                    t(clave_det, idioma_guild, n=mal),
                    f"filehash:{file_hash}" if file_hash else "",
                ))

        if detecciones:
            await enviar_log_agrupado(guild_id, detecciones, message.author, origen)
