"""SightEngine: análisis de contenido de imágenes."""

import json
import logging
from typing import Any, Dict, Optional, Tuple

import aiohttp

from core import state
from core.cache import get_from_cache_mem, set_cache_mem
from core.config import (
    SE_API_KEYS_PAIRS,
    SIGHTENGINE_API_URL,
    SIGHTENGINE_MODELS,
    UMBRALES_CONTENIDO,
)
from core.database import guardar_analisis_db, obtener_analisis_db, guardar_datos
from core.i18n import t
from core.veredictos import Veredicto
from api.virustotal import esperar_turno_se, obtener_siguiente_se_key, reservar_se_key, liberar_se_key

SE_TIMEOUT: aiohttp.ClientTimeout = aiohttp.ClientTimeout(total=30)

log = logging.getLogger("sightengine")

CLAVE_NUDITY_RAW = "nudity_raw"
CLAVE_NUDITY_PARTIAL = "nudity_partial"
CLAVE_GORE = "gore"
CLAVE_WEAPON = "weapon"
CLAVE_OFFENSIVE = "offensive"

CLAVES_CONTENIDO = (
    CLAVE_NUDITY_RAW,
    CLAVE_NUDITY_PARTIAL,
    CLAVE_GORE,
    CLAVE_WEAPON,
    CLAVE_OFFENSIVE,
)

CLASES_WEAPON_IGNORADAS = frozenset({"firearm_toy", "firearm_gesture"})

ERROR_SIN_CLAVES = "sin_claves"
ERROR_SIN_CUOTA = "sin_cuota"
ERROR_SIN_BYTES = "sin_bytes"
ERROR_DEMASIADO_GRANDE = "too_large"
ERROR_HTTP = "error_http"
ERROR_EXCEPCION = "error_excepcion"
ERROR_SIN_MODELOS = "sin_modelos"
ERROR_MODELO_NO_DISPONIBLE = "modelo_no_disponible"

MODELOS_CON_FALLBACK = (
    SIGHTENGINE_MODELS,
    "nudity-2.1,weapon,offensive",
    "nudity-2.1,offensive",
    "offensive",
)

def _texto_de_error(cuerpo) -> str:
    """Aplana el objeto `error` de SightEngine a texto buscable."""
    if not isinstance(cuerpo, dict):
        return str(cuerpo or "").lower()
    err = cuerpo.get("error")
    if isinstance(err, dict):
        return f"{err.get('type', '')} {err.get('message', '')}".lower()
    if isinstance(err, str):
        return err.lower()
    return ""

def _es_cuota_agotada(cuerpo, status: int) -> bool:
    """¿La API está diciendo que se acabó el plan, y no que falló la red?"""
    if status in (402, 403):
        return True
    texto = _texto_de_error(cuerpo)
    return any(
        palabra in texto
        for palabra in ("quota", "credit", "plan", "billing", "payment required",
                        "exceeded", "upgrade", "insufficient")
    )

def _operaciones_de_respuesta(result) -> Optional[int]:
    """Operaciones que cobró de verdad la petición, según `request.operations`.

    La documentación de SightEngine marca ese campo como la fuente de verdad;
    según el modelo o el plan puede no coincidir con el número de modelos pedidos.
    """
    if not isinstance(result, dict):
        return None
    request = result.get("request")
    fuentes = (request if isinstance(request, dict) else {}, result)
    for fuente in fuentes:
        valor = fuente.get("operations")
        if isinstance(valor, bool):
            continue
        if isinstance(valor, (int, float)) and valor >= 0:
            return int(valor)
    return None


def _clasificar_400(cuerpo: Optional[dict]) -> tuple[str, str]:
    """Un 400 de SightEngine puede ser tamaño, modelo no disponible o parámetro inválido."""
    texto = _texto_de_error(cuerpo)
    if not texto:
        return ERROR_DEMASIADO_GRANDE, "SightEngine rechazó la imagen (HTTP 400)"

    if "model" in texto or "unsupported" in texto or "not available" in texto:
        return ERROR_MODELO_NO_DISPONIBLE, f"SightEngine no admite algún modelo: {texto.strip()}"
    if "large" in texto or "size" in texto or "dimension" in texto:
        return ERROR_DEMASIADO_GRANDE, f"La imagen supera lo admitido por SightEngine: {texto.strip()}"
    return ERROR_HTTP, f"SightEngine rechazó el análisis: {texto.strip()}"

_TIPO_CACHEADO = {
    ERROR_SIN_MODELOS: "se_sin_modelos",
    ERROR_SIN_CUOTA: "se_sin_cuota",
    ERROR_HTTP: "se_transitorio",
    ERROR_EXCEPCION: "se_transitorio",
}

TRANSITORIOS = (ERROR_HTTP, ERROR_EXCEPCION, ERROR_SIN_CUOTA)
COSTOSOS = (ERROR_SIN_MODELOS,)

async def _cachear_fallo(cache_key: str, motivo: str, detalle: str) -> None:
    """Guarda un fallo para no repetir la llamada."""
    tipo = _TIPO_CACHEADO.get(motivo)
    if not tipo:
        return
    try:
        await guardar_analisis_db(
            cache_key, tipo, motivo, datos={"tipo": motivo, "error": motivo, "detalle": detalle},
        )
    except Exception as e:
        log.debug(f"No se pudo cachear el fallo de SightEngine: {type(e).__name__}")

def _fallo(motivo: str, detalle: str = "") -> Tuple[bool, float, Dict[str, Any], bool]:
    """Construye una salida de fallo."""
    models: Dict[str, Any] = {"error": motivo}
    if detalle:
        models["detalle"] = detalle
    return False, 0.0, models, False

def es_error(models: Optional[Dict[str, Any]]) -> bool:
    """¿Este resultado es un fallo y no un análisis? Única fuente de verdad."""
    return bool(models) and "error" in models

def _bloque_crudo(result: dict, nombre: str):
    """El bloque del modelo tal cual vino, sin exigir que sea un dict."""
    bloque = result.get(nombre)
    if bloque is not None:
        return bloque
    return result.get(nombre.split("-")[0])

def _dato_modelo(result: dict, nombre: str) -> dict:
    """Busca el bloque del modelo tolerando el cambio de nombre."""
    bloque = _bloque_crudo(result, nombre)
    return bloque if isinstance(bloque, dict) else {}

CLASES_NUDITY_EXPLICITAS: Tuple[str, ...] = ("sexual_activity", "sexual_display")
CLASES_NUDITY_SUGERIDAS: Tuple[str, ...] = (
    "erotica", "sextoy", "suggestive", "very_suggestive", "mildly_suggestive",
)

def _escalares(bloque) -> list:
    """Los valores escalares de un dict, **sin entrar** en los sub-dicts."""
    if not isinstance(bloque, dict):
        return []
    return [_a_float(v) for v in bloque.values() if not isinstance(v, (dict, list))]

def _nudity(nudity) -> Optional[tuple]:
    """(explícito, sugerido) del bloque `nudity`, o `None` si el esquema no se reconoce."""
    if not isinstance(nudity, dict) or not nudity:
        return None
    if "raw" in nudity or "partial" in nudity:
        return _a_float(nudity.get("raw")), _a_float(nudity.get("partial"))
    if any(c in nudity for c in CLASES_NUDITY_EXPLICITAS) or "suggestive_classes" in nudity:
        explicito = max(
            (_a_float(nudity.get(c)) for c in CLASES_NUDITY_EXPLICITAS), default=0.0
        )
        sugerido = max(
            [_a_float(nudity.get(c)) for c in CLASES_NUDITY_SUGERIDAS]
            + _escalares(nudity.get("suggestive_classes")),
            default=0.0,
        )
        return explicito, sugerido
    return None

def parsear_modelos(result: dict) -> Dict[str, float]:
    """Convierte la respuesta de SightEngine en un dict plano de probabilidades."""
    modelos: Dict[str, float] = {}

    nudity = _nudity(_dato_modelo(result, "nudity-2.1")) or (0.0, 0.0)
    modelos[CLAVE_NUDITY_RAW] = nudity[0]
    modelos[CLAVE_NUDITY_PARTIAL] = nudity[1]

    gore = _dato_modelo(result, "gore-2.0")
    modelos[CLAVE_GORE] = _a_float(gore.get("prob"))

    weapon = _dato_modelo(result, "weapon")
    clases = {
        nombre: valor
        for nombre, valor in (weapon.get("classes") or {}).items()
        if nombre not in CLASES_WEAPON_IGNORADAS
    }
    modelos[CLAVE_WEAPON] = max((_a_float(v) for v in clases.values()), default=0.0)

    offensive = _dato_modelo(result, "offensive")
    modelos[CLAVE_OFFENSIVE] = _a_float(offensive.get("prob"))

    return modelos

def _a_float(valor) -> float:
    try:
        return float(valor)
    except (TypeError, ValueError):
        return 0.0

def _modelos_ilegibles(result: dict, pedidos) -> list:
    """De los modelos pedidos, los que la respuesta no trajo en forma utilizable."""
    ilegibles = []
    for nombre in pedidos:
        bloque = _bloque_crudo(result, nombre)
        if bloque is None:
            ilegibles.append(nombre)
        elif nombre.startswith("nudity") and _nudity(bloque) is None:
            ilegibles.append(nombre)
    return ilegibles

def evaluar_contenido(
    models: Dict[str, Any],
    umbrales: Optional[Dict[str, float]] = None,
    lang: str = "es",
) -> Tuple[Veredicto, float, str]:
    """Traduce probabilidades a veredicto."""
    if models is None:
        return Veredicto.ERROR, 0.0, "sin datos de análisis"
    if es_error(models):
        return Veredicto.ERROR, 0.0, str(models.get("detalle") or models.get("error"))

    lim = dict(UMBRALES_CONTENIDO)
    if umbrales:
        lim.update({k: v for k, v in umbrales.items() if v is not None})

    detectados: list[Tuple[str, float, bool]] = []

    for clave, clave_i18n, es_nsfw in (
        (CLAVE_NUDITY_RAW, "content.nudity_raw", True),
        (CLAVE_NUDITY_PARTIAL, "content.nudity_partial", True),
        (CLAVE_GORE, "content.gore", True),
        (CLAVE_OFFENSIVE, "content.offensive", True),
    ):
        umbral = lim.get(clave, 1.0)
        if umbral == 0.0:
            continue
        valor = _a_float(models.get(clave))
        if valor >= umbral:
            detectados.append((t(clave_i18n, lang), valor, es_nsfw))

    for clave, clave_i18n in (
        (CLAVE_WEAPON, "content.weapon"),
    ):
        umbral = lim.get(clave, 1.0)
        if umbral == 0.0:
            continue
        valor = _a_float(models.get(clave))
        if valor >= umbral:
            detectados.append((t(clave_i18n, lang), valor, False))

    if not detectados:
        return Veredicto.SEGURO, 0.0, ""

    confianza = max(valor for _, valor, _ in detectados)
    detalle = ", ".join(f"{etiqueta} {valor * 100:.0f}%" for etiqueta, valor, _ in detectados)

    ns_fw = any(es_nsfw for _, _, es_nsfw in detectados)
    return (Veredicto.NSFW if ns_fw else Veredicto.RESTRINGIDO), confianza, detalle

async def analizar_imagen_multimodelo(
    image_content_hash: str,
    image_bytes: bytes,
    umbrales: Optional[Dict[str, float]] = None,
) -> Tuple[bool, float, Dict[str, Any], bool]:
    """Analiza una imagen. Ver el contrato en el docstring del módulo."""
    clave = f"nsfw3:{image_content_hash}"
    log.debug(f"SE check → hash={image_content_hash[:16]}... clave={clave}")

    tipo, _embed_cache, mal = await get_from_cache_mem(clave)
    if tipo is not None:
        try:
            details = json.loads(tipo) if isinstance(tipo, str) else tipo
            log.debug(f"SE HIT (RAM) → {clave} is_nsfw={details['is_nsfw']}")
            return details["is_nsfw"], details["max_confidence"], details["models"], True
        except Exception:
            pass

    tipo_db, _embed_db, mal_db = await obtener_analisis_db(clave)
    if tipo_db is not None:
        try:
            details = json.loads(tipo_db)
            log.debug(f"SE HIT (SQLite) → {clave} is_nsfw={details['is_nsfw']}")
            await set_cache_mem(clave, tipo_db, mal=mal_db, datos=details)
            return details["is_nsfw"], details["max_confidence"], details["models"], True
        except Exception:
            pass

    log.debug(f"SE MISS → llamando API Sightengine para {clave}")

    if not image_bytes:
        log.debug("SE SKIP → image_bytes vacío, no se puede llamar a la API")
        return _fallo(ERROR_SIN_BYTES, "no hay bytes de la imagen")
    if not SE_API_KEYS_PAIRS:
        log.error("Sightengine no configurado: faltan las claves.")
        return _fallo(ERROR_SIN_CLAVES, "SightEngine no está configurado")

    pair = await obtener_siguiente_se_key()
    if not pair:
        log.warning("Sin cuota de Sightengine disponible.")
        return _fallo(ERROR_SIN_CUOTA, "cuota de SightEngine agotada")

    api_user, api_key = pair

    cuerpo: Optional[dict] = None
    for intento, modelos in enumerate(MODELOS_CON_FALLBACK):
        try:
            await esperar_turno_se()
            reservadas = await reservar_se_key(pair, len(modelos.split(",")))

            data = aiohttp.FormData()
            data.add_field("media", image_bytes, filename="image.jpg")
            data.add_field("models", modelos)
            data.add_field("api_user", api_user)
            data.add_field("api_secret", api_key)
            async with state.bot.session.post(SIGHTENGINE_API_URL, data=data, timeout=SE_TIMEOUT) as resp:
                if resp.status == 200:
                    result = await resp.json()
                    break

                cuerpo = None
                try:
                    cuerpo = await resp.json(content_type=None)
                except Exception:
                    pass

                await liberar_se_key(pair, reservadas)

                if _es_cuota_agotada(cuerpo, resp.status):
                    detalle = (
                        "Se agotó la cuota del plan de SightEngine ("
                        f"{_texto_de_error(cuerpo).strip() or f'HTTP {resp.status}'})"
                    )
                    log.warning(f"SE CUOTA AGOTADA → {detalle}")
                    await _cachear_fallo(clave, ERROR_SIN_CUOTA, detalle)
                    return _fallo(ERROR_SIN_CUOTA, detalle)

                if resp.status != 400:
                    detalle = f"HTTP {resp.status}"
                    log.warning(f"SE API ERROR → {detalle} models={modelos}")
                    await _cachear_fallo(clave, ERROR_HTTP, detalle)
                    return _fallo(ERROR_HTTP, detalle)

                motivo, detalle = _clasificar_400(cuerpo)
                if motivo != ERROR_MODELO_NO_DISPONIBLE:
                    await _cachear_fallo(clave, motivo, detalle)
                    return _fallo(motivo, detalle)

                log.warning(
                    f"SE: modelos no disponibles en esta cuenta ({modelos}) → "
                    f"reintentando con {MODELOS_CON_FALLBACK[intento + 1] if intento + 1 < len(MODELOS_CON_FALLBACK) else 'ninguno'}"
                )
        except Exception as e:
            log.error(f"Excepción en análisis multimodelo: {e}")
            await _cachear_fallo(clave, ERROR_EXCEPCION, str(e))
            return _fallo(ERROR_EXCEPCION, str(e))
    else:
        detalle = "ninguna combinación de modelos fue aceptada"
        await _cachear_fallo(clave, ERROR_MODELO_NO_DISPONIBLE, detalle)
        return _fallo(ERROR_MODELO_NO_DISPONIBLE, detalle)

    # La reserva fue por modelos pedidos; ajustar a las operaciones reales.
    operaciones_reales = _operaciones_de_respuesta(result)
    if operaciones_reales is not None and operaciones_reales != reservadas:
        if operaciones_reales < reservadas:
            await liberar_se_key(pair, reservadas - operaciones_reales)
        else:
            await reservar_se_key(pair, operaciones_reales - reservadas)
            reservadas = operaciones_reales

    pedidos = [m.strip() for m in str(modelos).split(",") if m.strip()]
    ilegibles = _modelos_ilegibles(result, pedidos)
    if ilegibles:
        log.warning(
            f"SE API 200 con modelos ilegibles → pedidos={pedidos} "
            f"ilegibles={ilegibles} claves={sorted(result)}"
        )
        detalle = f"la respuesta no trae datos usables de: {', '.join(ilegibles)}"
        await _cachear_fallo(clave, ERROR_SIN_MODELOS, detalle)
        return _fallo(ERROR_SIN_MODELOS, detalle)

    models = parsear_modelos(result)

    veredicto, confianza, detalle = evaluar_contenido(models, umbrales)
    is_nsfw = veredicto is Veredicto.NSFW
    max_confidence = max((_a_float(models.get(c)) for c in CLAVES_CONTENIDO), default=0.0)

    log.debug(
        f"SE API OK → veredicto={veredicto.value} max_confidence={max_confidence:.2f} "
        f"models={models} detalle={detalle}"
    )

    cache_details = {
        "is_nsfw": is_nsfw,
        "max_confidence": max_confidence,
        "models": models,
        "veredicto": veredicto.value,
        "detalle": detalle,
    }
    cache_json = json.dumps(cache_details)
    await guardar_analisis_db(clave, "nsfw", cache_json, mal=1 if is_nsfw else 0, datos=cache_details)
    await set_cache_mem(clave, cache_json, mal=1 if is_nsfw else 0, datos=cache_details)
    await guardar_datos()
    return is_nsfw, max_confidence, models, False