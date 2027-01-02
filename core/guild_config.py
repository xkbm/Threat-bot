import asyncio
from typing import Optional, Any
import logging
from core import state
from core.config import DOMINIOS_PROTEGIDOS
from core.config import stats_vacias as _stats_vacias
from core.aviso import config_aviso_por_defecto, migrar_aviso
from core.config_schema import validar
from core.database import (
    guardar_datos, guardar_config_db, registrar_infraccion_db,
    contar_infracciones_db, infracciones_de_db,
)

log = logging.getLogger("guild_config")
_guild_locks: dict[int, asyncio.Lock] = {}
_guild_locks_lock = asyncio.Lock()
_global_lock = asyncio.Lock()
_infracciones_memoria: dict[int, dict[str, list[str]]] = {}

async def _get_guild_lock(guild_id: int) -> asyncio.Lock:
    async with _guild_locks_lock:
        if guild_id not in _guild_locks:
            _guild_locks[guild_id] = asyncio.Lock()
        return _guild_locks[guild_id]

async def remove_guild_lock(guild_id: int) -> None:
    async with _guild_locks_lock:
        _guild_locks.pop(guild_id, None)

def _config_por_defecto() -> dict[str, Any]:
    cfg: dict[str, Any] = {
        "strict_mode": False,
        "auto_scan_enabled": True,
        "log_channel_id": None,
        "whitelist": list(DOMINIOS_PROTEGIDOS),
        "infracciones": {},
        "infracciones_registradas": {},
    }
    cfg.update(config_aviso_por_defecto())
    return cfg

def _asegurar_guild(guild_id: int) -> dict[str, Any]:
    """Devuelve la config del guild creándola con los defaults si no existe."""
    if guild_id not in state.bot.guilds_data:
        state.bot.guilds_data[guild_id] = _config_por_defecto()
    config = state.bot.guilds_data[guild_id]
    migrar_aviso(config)

    for clave, valor in config_aviso_por_defecto().items():
        config.setdefault(clave, valor)

    from core.config_schema import ESQUEMA

    for clave in ESQUEMA:
        if clave.nombre not in config:
            config[clave.nombre] = _default_de(clave)

    for key, default_val in _config_por_defecto().items():
        config.setdefault(key, default_val)

    return config

def _default_de(clave) -> Any:
    """El default declarado en el esquema para una `Clave`."""
    valor = clave.default
    return list(valor) if isinstance(valor, list) else valor

def _con_umbrales(config: dict[str, Any]) -> dict[str, Any]:
    """Añade `_umbrales`: los del guild traducidos al formato que espera SightEngine."""
    from core.config_schema import aplicar_config

    config["_umbrales"] = aplicar_config(config)
    return config

async def obtener_config_guild(guild_id: int) -> dict[str, Any]:
    """Devuelve la config del guild. **El dict es la referencia viva**, no una copia."""
    async with await _get_guild_lock(guild_id):
        return _con_umbrales(_asegurar_guild(guild_id))

async def actualizar_config(
    guild_id: int,
    inmediato: bool = False,
    **campos: Any,
) -> dict[str, Any]:
    """Escribe campos de configuración bajo el lock del guild y persiste."""
    async with await _get_guild_lock(guild_id):
        config = _asegurar_guild(guild_id)
        config.update(validar(campos))
    await _persistir_config(guild_id, config, inmediato)
    log.debug(f"CONFIG UPDATE → guild={guild_id} claves={sorted(campos)}")
    return config

async def _persistir_config(guild_id: int, config: dict[str, Any], inmediato: bool) -> None:
    """Guarda la configuración de un guild en SQLite."""
    try:
        await guardar_config_db(guild_id, config)
    except Exception as e:
        log.warning(
            f"No se pudo guardar la config de {guild_id} en SQLite ({type(e).__name__}). "
            f"Se hace copia de emergencia en data.json para no perderla."
        )
        await guardar_datos(inmediato=True, incluir_guilds=True)

def _es_protegido(dominio: str) -> bool:
    """Si el dominio viene de serie y no se puede quitar de la whitelist."""
    try:
        from core.utils import normalizar_dominio
        return normalizar_dominio(dominio) in set(DOMINIOS_PROTEGIDOS)
    except Exception:
        return str(dominio).lower() in set(DOMINIOS_PROTEGIDOS)

async def agregar_dominio(guild_id: int, dominio: str) -> bool:
    """Añade un dominio a la whitelist del guild. Devuelve True si se añadió."""
    async with await _get_guild_lock(guild_id):
        config = _asegurar_guild(guild_id)
        if dominio in config["whitelist"]:
            return False
        config["whitelist"].append(dominio)
    await _persistir_config(guild_id, config, True)
    log.debug(f"WHITELIST ADD → guild={guild_id} dominio={dominio}")
    return True

async def quitar_dominio(guild_id: int, dominio: str) -> bool:
    """Quita un dominio de la whitelist del guild. Devuelve True si se quitó."""
    if _es_protegido(dominio):
        log.info(
            f"WHITELIST REMOVE RECHAZADO (protegido) → guild={guild_id} dominio={dominio}"
        )
        return False
    async with await _get_guild_lock(guild_id):
        config = _asegurar_guild(guild_id)
        if dominio not in config["whitelist"]:
            return False
        config["whitelist"].remove(dominio)
    await _persistir_config(guild_id, config, True)
    log.debug(f"WHITELIST REMOVE → guild={guild_id} dominio={dominio}")
    return True

def obtener_stats_globales() -> dict[str, int]:
    if "__global__" not in state.bot.guilds_data:
        state.bot.guilds_data["__global__"] = _stats_vacias()
    return state.bot.guilds_data["__global__"]

async def update_stats(guild_id: Optional[int], tipo: str) -> None:
    async with _global_lock:
        if "__global__" not in state.bot.guilds_data:
            state.bot.guilds_data["__global__"] = _stats_vacias()
        global_stats = state.bot.guilds_data["__global__"]
        for key, valor in _stats_vacias().items():
            global_stats.setdefault(key, valor)
        global_stats["total_analisis"] += 1
        if tipo == "seguro":
            global_stats["seguros"] += 1
        elif tipo == "sospechoso":
            global_stats["sospechosos"] += 1
        elif tipo == "malicioso":
            global_stats["maliciosos"] += 1
        elif tipo == "nsfw":
            global_stats["nsfw"] += 1
        elif tipo == "restringido":
            global_stats["restringidos"] += 1
        elif tipo == "phishing":
            global_stats["phishing"] += 1
        elif tipo == "ignorado":
            global_stats["ignorados"] += 1
        elif tipo == "error":
            global_stats["errores"] += 1
        else:
            log.warning(f"Tipo de análisis desconocido en update_stats: {tipo!r}")
            global_stats["errores"] += 1
    if guild_id is not None:
        from core.database import incrementar_stat_guild_db
        clave_guild = {
            "seguro": "seguros", "sospechoso": "sospechosos", "malicioso": "maliciosos",
            "nsfw": "nsfw", "restringido": "restringidos", "phishing": "phishing",
            "ignorado": "ignorados", "error": "errores",
        }.get(tipo, "errores")
        await incrementar_stat_guild_db(guild_id, "total_analisis")
        await incrementar_stat_guild_db(guild_id, clave_guild)
    log.debug(f"STATS UPDATE → guild={guild_id} tipo={tipo} total={global_stats['total_analisis']}")

async def registrar_infraccion(guild_id: int, user_id: int, elemento_id: str) -> int:
    """Suma una infracción y devuelve el total del usuario."""
    async with await _get_guild_lock(guild_id):
        _asegurar_guild(guild_id)
        try:
            if elemento_id in await infracciones_de_db(guild_id, user_id):
                return await contar_infracciones_db(guild_id, user_id)
            await registrar_infraccion_db(guild_id, user_id, elemento_id)
            total = await contar_infracciones_db(guild_id, user_id)
        except Exception as e:
            log.warning(
                f"Infracciones en memoria para el guild {guild_id} (SQLite no disponible: "
                f"{type(e).__name__}). No se persistirán hasta el próximo reinicio."
            )
            elementos = _infracciones_memoria.setdefault(guild_id, {}).setdefault(str(user_id), [])
            if elemento_id in elementos:
                return len(elementos)
            elementos.append(elemento_id)
            return len(elementos)
    log.debug(f"INFRACCION → guild={guild_id} user={user_id} elemento={elemento_id} total={total}")
    return total

async def contar_infracciones(guild_id: int, user_id: int) -> int:
    """Total de infracciones de un usuario. Lo que usa `/usercheck`."""
    try:
        return await contar_infracciones_db(guild_id, user_id)
    except Exception:
        return len(_infracciones_memoria.get(guild_id, {}).get(str(user_id), []))

async def tiene_infraccion(guild_id: int, user_id: int, elemento_id: str) -> bool:
    """¿Está ESTE elemento registrado para este usuario?"""
    try:
        return elemento_id in await infracciones_de_db(guild_id, user_id)
    except Exception:
        elementos = _infracciones_memoria.get(guild_id, {}).get(str(user_id), [])
        return elemento_id in elementos

async def ignorar_infraccion(guild_id: int, user_id: int, elemento_id: str) -> int:
    """Descuenta una infracción. Es lo que hace el botón "Ignorar" del log."""
    from core.database import borrar_infraccion_db

    async with await _get_guild_lock(guild_id):
        await borrar_infraccion_db(guild_id, user_id, elemento_id)
        return await contar_infracciones(guild_id, user_id)

async def olvidar_guild(guild_id: int) -> None:
    """Limpia lo que queda en RAM de un servidor del que el bot salió."""
    _infracciones_memoria.pop(guild_id, None)
