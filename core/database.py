import json
import os
import time
import tempfile
from typing import Optional
import aiosqlite
import discord
import asyncio
import logging
from core import state
from core.cache import set_cache_mem
from core.config import DB_FILE, DATA_FILE, EXPIRACION, DOMINIOS_PROTEGIDOS, stats_vacias
from core.rate_limit import restaurar_limites, serializar_limites

log = logging.getLogger("db")

POOL_SIZE = 4

class DatabasePool:
    def __init__(self, path: str, size: int = POOL_SIZE) -> None:
        self._path = path
        self._size = size
        self._conns: list[aiosqlite.Connection] = []
        self._write_lock = asyncio.Lock()
        self._rr = 0

    async def start(self) -> None:
        for _ in range(self._size):
            conn = await aiosqlite.connect(self._path)
            await conn.execute('PRAGMA journal_mode=WAL')
            await conn.execute('''CREATE TABLE IF NOT EXISTS analisis (
                clave TEXT PRIMARY KEY, tipo TEXT, resultado TEXT, embed_json TEXT, timestamp REAL, expira REAL, datos TEXT
            )''')
            await conn.execute('CREATE INDEX IF NOT EXISTS idx_expira ON analisis(expira)')
            await self._asegurar_columna_datos(conn)
            await self._asegurar_tablas_config(conn)
            await conn.commit()
            self._conns.append(conn)

    async def _asegurar_tablas_config(self, conn: aiosqlite.Connection) -> None:
        """Crea las tablas de configuración, infracciones y eventos, y migra `data.json`."""
        try:
            await conn.execute('''CREATE TABLE IF NOT EXISTS guild_config (
                guild_id INTEGER PRIMARY KEY, data TEXT NOT NULL, updated_at REAL
            )''')
            await conn.execute('''CREATE TABLE IF NOT EXISTS infracciones (
                guild_id INTEGER, user_id TEXT, elemento_id TEXT, created_at REAL,
                PRIMARY KEY (guild_id, user_id, elemento_id)
            )''')
            await conn.execute('''CREATE TABLE IF NOT EXISTS runtime (
                key TEXT PRIMARY KEY, value TEXT
            )''')
            await conn.execute('''CREATE TABLE IF NOT EXISTS global_stats (
                key TEXT PRIMARY KEY, value TEXT, updated_at REAL
            )''')
            await conn.execute('''CREATE TABLE IF NOT EXISTS eventos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id INTEGER, channel_id INTEGER, message_id INTEGER,
                author_id INTEGER, total INTEGER, peor_veredicto TEXT,
                detalle TEXT, created_at REAL
            )''')
            await conn.execute('CREATE INDEX IF NOT EXISTS idx_infrac_fecha ON infracciones(created_at)')
            await conn.execute('''CREATE INDEX IF NOT EXISTS idx_eventos_canal
                ON eventos(guild_id, channel_id, created_at)''')
            await conn.execute('''CREATE TABLE IF NOT EXISTS warns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                guild_id INTEGER, user_id TEXT, moderator_id TEXT,
                reason TEXT, created_at REAL
            )''')
            await conn.execute('''CREATE INDEX IF NOT EXISTS idx_warns_guild_user
                ON warns(guild_id, user_id, created_at)''')
            await conn.execute('''CREATE TABLE IF NOT EXISTS guild_stats (
                guild_id INTEGER, key TEXT, value INTEGER NOT NULL DEFAULT 0,
                updated_at REAL, PRIMARY KEY (guild_id, key)
            )''')
        except Exception as e:
            log.error(f"No se pudieron crear las tablas de configuración: {e}. "
                      f"Se seguirá usando data.json.")
            self.config_migrada = False
            return

        await self._migrar_data_json(conn)

    async def _migrar_data_json(self, conn: aiosqlite.Connection) -> None:
        """Importa `data.json` una sola vez. Idempotente por diseño."""
        if getattr(self, "config_migrada", False):
            return
        try:
            async with conn.execute('SELECT COUNT(*) FROM guild_config') as cur:
                fila = await cur.fetchone()
            if fila and fila[0] > 0:
                self.config_migrada = True
                return

            if not os.path.exists(DATA_FILE):
                self.config_migrada = True
                return

            with open(DATA_FILE, "r", encoding="utf-8") as f:
                datos = json.loads(f.read())

            guilds = infrac = runtime = 0
            ahora = time.time()
            for gid, val in datos.items():
                if gid in ("__api_usage__", "__antispam__", "__limites__", "__global__"):
                    continue
                try:
                    guild_id = int(gid)
                except ValueError:
                    continue
                if not isinstance(val, dict):
                    continue
                registros = val.pop("infracciones_registradas", {}) or {}
                await conn.execute(
                    'INSERT OR REPLACE INTO guild_config (guild_id, data, updated_at) VALUES (?, ?, ?)',
                    (guild_id, json.dumps(val, ensure_ascii=False), ahora),
                )
                guilds += 1
                for uid, elementos in registros.items():
                    for elemento in elementos or []:
                        await conn.execute(
                            'INSERT OR IGNORE INTO infracciones '
                            '(guild_id, user_id, elemento_id, created_at) VALUES (?, ?, ?, ?)',
                            (guild_id, str(uid), elemento, ahora),
                        )
                        infrac += 1

            for clave in ("__api_usage__", "__antispam__", "__limites__"):
                if clave in datos:
                    await conn.execute(
                        'INSERT OR REPLACE INTO runtime (key, value) VALUES (?, ?)',
                        (clave, json.dumps(datos[clave], ensure_ascii=False)),
                    )
                    runtime += 1

            await conn.commit()
            self.config_migrada = True
            log.info(
                f"Migración data.json → SQLite: {guilds} servidores, {infrac} infracciones, "
                f"{runtime} bloques de estado. data.json se conserva como respaldo."
            )
        except Exception as e:
            try:
                await conn.rollback()
            except Exception:
                pass
            self.config_migrada = False
            log.error(f"La migración de data.json falló ({e}). "
                      f"El bot seguirá funcionando con data.json.")

    async def _asegurar_columna_datos(self, conn: aiosqlite.Connection) -> None:
        """Añade la columna `datos` a una base creada antes del sistema de embeds."""
        try:
            async with conn.execute('PRAGMA table_info(analisis)') as cur:
                columnas = {fila[1] for fila in await cur.fetchall()}
            if 'datos' not in columnas:
                await conn.execute('ALTER TABLE analisis ADD COLUMN datos TEXT')
                log.info("Migración aplicada: columna 'datos' añadida a la tabla analisis")
        except Exception as e:
            log.error(f"No se pudo añadir la columna 'datos' a analisis: {e}. "
                      f"Los embeds en caché pueden conservar el diseño anterior.")

    async def stop(self) -> None:
        for conn in self._conns:
            await conn.close()
        self._conns.clear()

    def _read_conn(self) -> aiosqlite.Connection:
        """Una conexión para leer, round-robin."""
        if not self._conns:
            raise RuntimeError("el pool de base de datos no está inicializado")
        conn = self._conns[self._rr % len(self._conns)]
        self._rr += 1
        return conn

    async def fetchone(self, sql: str, params: tuple = ()) -> Optional[tuple]:
        conn = self._read_conn()
        async with conn.execute(sql, params) as cursor:
            return await cursor.fetchone()

    async def execute(self, sql: str, params: tuple = ()) -> None:
        if not self._conns:
            raise RuntimeError("el pool de base de datos no está inicializado")
        async with self._write_lock:
            await self._conns[0].execute(sql, params)
            await self._conns[0].commit()

POOL = DatabasePool(DB_FILE)

async def init_db() -> None:
    await POOL.start()
    state.bot.db_pool = POOL

async def guardar_analisis_db(clave: str, tipo_analisis: str, resultado: str, *, embed: Optional[discord.Embed] = None, mal: int = 0, datos: Optional[dict] = None) -> None:
    """Guarda un análisis en SQLite."""
    now = time.time()
    expira = now + EXPIRACION.get(tipo_analisis, 7 * 24 * 3600)
    resultado_json = json.dumps({"tipo": resultado, "mal": mal})
    datos_json = json.dumps(datos, ensure_ascii=False) if datos is not None else None
    if datos is None and embed is not None:
        embed_json = json.dumps(embed.to_dict(), ensure_ascii=False)
    else:
        embed_json = None
    await POOL.execute(
        'INSERT OR REPLACE INTO analisis (clave, tipo, resultado, embed_json, timestamp, expira, datos) VALUES (?, ?, ?, ?, ?, ?, ?)',
        (clave, tipo_analisis, resultado_json, embed_json, now, expira, datos_json)
    )
    log.debug(f"SQLITE SAVE → clave={clave} tipo={tipo_analisis} resultado={resultado} mal={mal} "
              f"render={'datos' if datos is not None else 'embed'} expira={expira-now:.0f}s")

async def obtener_analisis_db(clave: str) -> tuple[Optional[str], Optional[discord.Embed], int]:
    """Lee un análisis. El embed se RENDERIZA AL LEER desde `datos`, de modo que siempre sale con el diseño actual aunque el análisis se cacheara hace meses."""
    now = time.time()
    row = await POOL.fetchone(
        'SELECT tipo, resultado, embed_json, expira, datos FROM analisis WHERE clave = ?', (clave,)
    )
    if not row:
        log.debug(f"SQLITE MISS → clave={clave}")
        return None, None, 0

    tipo_analisis, resultado_json, embed_json, expira, datos_json = row
    if now >= expira:
        log.debug(f"SQLITE EXPIRED → clave={clave}")
        return None, None, 0

    tipo: Optional[str] = None
    mal = 0
    try:
        parsed = json.loads(resultado_json)
        tipo = parsed.get("tipo")
        mal = parsed.get("mal", 0)
    except Exception:
        tipo = resultado_json

    embed: Optional[discord.Embed] = None
    origen = "legacy"
    if datos_json:
        try:
            embed = renderizar_embed(tipo_analisis, json.loads(datos_json), mal)
            origen = "render"
        except Exception as e:
            log.error(f"Error renderizando el embed de {clave}: {e}")
    if embed is None and embed_json:
        try:
            embed = discord.Embed.from_dict(json.loads(embed_json))
        except Exception:
            pass
    log.debug(f"SQLITE HIT → clave={clave} tipo={tipo} mal={mal} origen={origen}")
    return tipo, embed, mal

async def obtener_datos_analisis(clave: str) -> Optional[dict]:
    """El `datos` crudo de una entrada, sin renderizar."""
    row = await POOL.fetchone(
        'SELECT expira, datos FROM analisis WHERE clave = ?', (clave,)
    )
    if not row:
        return None
    expira, datos_json = row
    if time.time() >= expira or not datos_json:
        return None
    try:
        return json.loads(datos_json)
    except (TypeError, ValueError):
        return None

def renderizar_embed(tipo_analisis: str, datos: dict, mal: int) -> Optional[discord.Embed]:
    """Construye el embed de un análisis cacheado."""
    from ui.embed import resultado
    return resultado(tipo_analisis, datos, mal)

async def limpiar_db_expirados() -> None:
    ahora = time.time()
    while True:
        await POOL.execute(
            'DELETE FROM analisis WHERE clave IN (SELECT clave FROM analisis WHERE expira < ? LIMIT 1000)',
            (ahora,)
        )
        row = await POOL.fetchone(
            'SELECT COUNT(*) FROM analisis WHERE expira < ?', (ahora,)
        )
        if not row or row[0] == 0:
            break

async def obtener_hash_desde_metadatos(clave_metadatos: str) -> Optional[str]:
    now = time.time()
    row = await POOL.fetchone(
        'SELECT resultado, expira FROM analisis WHERE clave = ?', (clave_metadatos,)
    )
    if row:
        resultado, expira = row
        if now < expira:
            try:
                data = json.loads(resultado)
                hash_val = data.get("hash")
                if hash_val:
                    await set_cache_mem(clave_metadatos, json.dumps({"hash": hash_val}), datos={"hash": hash_val})
                    return hash_val
            except Exception:
                pass
    return None

async def guardar_metadatos_hash(clave_metadatos: str, file_hash: str) -> None:
    data = json.dumps({"hash": file_hash})
    now = time.time()
    expira = now + EXPIRACION.get("file", 30 * 24 * 3600)
    await POOL.execute(
        'INSERT OR REPLACE INTO analisis (clave, tipo, resultado, embed_json, timestamp, expira, datos) VALUES (?, ?, ?, ?, ?, ?, ?)',
        (clave_metadatos, "metadata", data, None, now, expira, data)
    )

DATA_LOCK = asyncio.Lock()
_guardar_datos_pendiente: bool = False
_guardar_datos_task: Optional[asyncio.Task] = None
_GUARDAR_DEBOUNCE: float = 3.0

def _clave_limites(k: str) -> object:
    try:
        if k.startswith("["):
            partes = json.loads(k)
            return tuple(partes) if isinstance(partes, list) else partes
        return int(k)
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


def _limites_del_formato_viejo(datos: dict) -> dict:
    """Convierte el `__antispam__` anterior (dos diccionarios) al formato actual."""
    if not isinstance(datos, dict):
        return {}
    resultado: dict = {}
    historial = datos.get("user_scan_history", {}) or {}
    for clave_str, marcas in historial.items():
        if not isinstance(marcas, list):
            continue
        clave = _clave_limites(clave_str)
        if clave is None:
            continue
        valores = [float(x) for x in marcas if isinstance(x, (int, float))]
        resultado[clave] = {
            "ultimo": max(valores) if valores else 0.0,
            "historial": valores,
            "vt": [],
        }
    return resultado

async def _flush_datos(incluir_guilds: bool = False) -> None:
    """Vuelca a `data.json`."""
    async with DATA_LOCK:
        data_to_save: dict = {}
        global_stats = state.bot.guilds_data.get("__global__")
        if isinstance(global_stats, dict):
            data_to_save["__global__"] = global_stats
        if incluir_guilds:
            for gid, val in state.bot.guilds_data.items():
                if gid == "__global__" or gid in ("__api_usage__", "__antispam__", "__limites__"):
                    continue
                data_to_save[str(gid)] = val
        data_to_save["__api_usage__"] = {
            "total_requests": state.bot.vt_key_total_requests,
            "daily_usage": state.bot.vt_key_daily_usage,
            "sightengine": {
                "total_requests": state.bot.se_key_total_requests,
                "daily_usage": state.bot.se_key_daily_usage,
                "monthly_usage": state.bot.se_key_monthly_usage,
            }
        }
        data_to_save["__limites__"] = serializar_limites(
            getattr(state.bot, "limites_uso", {}) or {}
        )
        try:
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(DATA_FILE) or ".")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data_to_save, f, indent=4)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.replace(tmp, DATA_FILE)
            except OSError:
                if os.path.exists(DATA_FILE):
                    os.remove(DATA_FILE)
                os.rename(tmp, DATA_FILE)
        except Exception as e:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            log.error(f"Error al guardar datos: {e}")

        if global_stats is not None:
            await _escribir_stats_sqlite(global_stats)

async def guardar_datos(inmediato: bool = False, incluir_guilds: bool = False) -> None:
    global _guardar_datos_pendiente, _guardar_datos_task
    if inmediato:
        if _guardar_datos_task and not _guardar_datos_task.done():
            _guardar_datos_task.cancel()
            try:
                await _guardar_datos_task
            except asyncio.CancelledError:
                pass
        _guardar_datos_pendiente = False
        await _flush_datos(incluir_guilds=incluir_guilds)
        return
    if not _guardar_datos_pendiente:
        _guardar_datos_pendiente = True
        async def _debounced() -> None:
            global _guardar_datos_pendiente, _guardar_datos_task
            await asyncio.sleep(_GUARDAR_DEBOUNCE)
            if _guardar_datos_pendiente:
                _guardar_datos_pendiente = False
                await _flush_datos(incluir_guilds=incluir_guilds)
        _guardar_datos_task = asyncio.create_task(_debounced())

async def sincronizar_config_sqlite() -> int:
    """Vuelca en SQLite los guilds que solo estaban en `data.json`."""
    volcados = 0
    try:
        existentes = set(await listar_guilds_db())
    except Exception:
        return 0
    for guild_id, config in list(state.bot.guilds_data.items()):
        if guild_id in existentes or guild_id == "__global__" or not isinstance(config, dict):
            continue
        try:
            await guardar_config_db(guild_id, config)
            volcados += 1
        except Exception as e:
            log.debug(f"No se pudo volcar el guild {guild_id} a SQLite: {type(e).__name__}")
    if volcados:
        log.info(f"{volcados} configuracion(es) volcadas de data.json a SQLite")
    return volcados

async def cargar_datos() -> None:
    def _read_json():
        if not os.path.exists(DATA_FILE):
            return {}
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            return json.loads(f.read())
    try:
        data = await asyncio.to_thread(_read_json)
        api_usage = data.get("__api_usage__", {})
        state.bot.guilds_data = {}
        limites_data = data.get("__limites__")
        if not isinstance(limites_data, dict):
            limites_data = _limites_del_formato_viejo(data.get("__antispam__", {}))

        desde_sqlite = await _cargar_guilds_desde_sqlite()
        origen = "SQLite" if desde_sqlite else "data.json"
        if not desde_sqlite:
            log.info("Sin configuración en SQLite; se usa data.json como origen.")
        for gid, val in data.items():
            if gid == "__global__":
                state.bot.guilds_data["__global__"] = val
            elif gid in ("__api_usage__", "__antispam__", "__limites__"):
                continue
            else:
                try:
                    guild_id = int(gid)
                except ValueError:
                    continue
                if isinstance(val, dict):
                    defaults = {
                        "silent_mode": True,
                        "strict_mode": True,
                        "auto_scan_enabled": True,
                        "log_channel_id": None,
                        "whitelist": list(DOMINIOS_PROTEGIDOS),
                        "infracciones": {},
                        "infracciones_registradas": {},
                    }
                    for key, default_val in defaults.items():
                        val.setdefault(key, default_val)
                    val.pop("stats", None)
                    state.bot.guilds_data[guild_id] = val
        state.bot.vt_key_total_requests = api_usage.get("total_requests", {})
        state.bot.vt_key_daily_usage = api_usage.get("daily_usage", {})
        if not hasattr(state.bot, 'vt_key_usage') or not state.bot.vt_key_usage:
            state.bot.vt_key_usage = {}
        se_data = api_usage.get("sightengine", {})
        state.bot.se_key_total_requests = se_data.get("total_requests", {})
        state.bot.se_key_daily_usage = se_data.get("daily_usage", {})
        state.bot.se_key_monthly_usage = se_data.get("monthly_usage", {})
        if not hasattr(state.bot, 'se_key_usage') or not state.bot.se_key_usage:
            state.bot.se_key_usage = {}
        if isinstance(data.get("__limites__"), dict):
            state.bot.limites_uso = restaurar_limites(data["__limites__"])
        else:
            state.bot.limites_uso = limites_data

        stats_sqlite = await _leer_stats_sqlite()
        if stats_sqlite is not None:
            state.bot.guilds_data["__global__"] = stats_sqlite
            if "__global__" not in data:
                log.info("Estadísticas recuperadas de SQLite (data.json no las tenía).")
        elif "__global__" not in state.bot.guilds_data:
            hay_json = "__global__" in data
            if hay_json:
                log.info("Estadísticas tomadas de data.json; SQLite aún no tiene copia.")
            else:
                log.warning(
                    "No se encontraron estadísticas en SQLite ni en data.json: se empiezan "
                    "en cero. Si esperabas datos, revisa que `core/analisis.db` y "
                    "`core/data.json` sigan ahí y que estén en el .gitignore, porque el "
                    "despliegue ejecuta `git clean -fd`."
                )
            state.bot.guilds_data["__global__"] = stats_vacias()
            await guardar_datos(inmediato=True)
        if not desde_sqlite:
            await sincronizar_config_sqlite()
        log.info(f"Configuración de {len(state.bot.guilds_data) - 1} servidor(es) desde {origen}.")
    except Exception as e:
        log.error(f"Error al cargar datos: {e}")

async def guardar_config_db(guild_id: int, config: dict) -> None:
    """Persiste la configuración de un guild. Lanza si falla: aquí sí es crítico."""
    limpio = {k: v for k, v in config.items() if k != "infracciones_registradas"}
    await POOL.execute(
        'INSERT OR REPLACE INTO guild_config (guild_id, data, updated_at) VALUES (?, ?, ?)',
        (guild_id, json.dumps(limpio, ensure_ascii=False), time.time()),
    )

async def obtener_config_db(guild_id: int) -> Optional[dict]:
    """Config de un guild, o None si no está en SQLite (aún no migrada, o no existe)."""
    row = await POOL.fetchone('SELECT data FROM guild_config WHERE guild_id = ?', (guild_id,))
    if not row:
        return None
    try:
        return json.loads(row[0])
    except (TypeError, ValueError):
        log.error(f"Config ilegible en SQLite para el guild {guild_id}; se ignora.")
        return None

async def listar_guilds_db() -> list[int]:
    try:
        async with POOL._read_conn().execute('SELECT guild_id FROM guild_config') as cur:
            return [f[0] for f in await cur.fetchall()]
    except Exception as e:
        log.debug(f"No se pudieron listar los guilds: {type(e).__name__}")
        return []

async def registrar_infraccion_db(
    guild_id: int, user_id: int, elemento_id: str, creada: Optional[float] = None
) -> bool:
    """Registra una infracción. Devuelve True si es nueva, False si ya estaba."""
    try:
        async with POOL._write_lock:
            cur = await POOL._conns[0].execute(
                'INSERT OR IGNORE INTO infracciones (guild_id, user_id, elemento_id, created_at) '
                'VALUES (?, ?, ?, ?)',
                (guild_id, str(user_id), elemento_id, creada or time.time()),
            )
            await POOL._conns[0].commit()
            return bool(cur.rowcount)
    except Exception as e:
        log.error(f"No se pudo registrar la infracción: {e}")
        raise

async def contar_infracciones_db(guild_id: int, user_id: int) -> int:
    row = await POOL.fetchone(
        'SELECT COUNT(*) FROM infracciones WHERE guild_id = ? AND user_id = ?',
        (guild_id, str(user_id)),
    )
    return int(row[0]) if row else 0

async def infracciones_de_db(guild_id: int, user_id: int) -> list[str]:
    """Elementos ya registrados por un usuario. Sirve para no volver a contar."""
    try:
        async with POOL._read_conn().execute(
            'SELECT elemento_id FROM infracciones WHERE guild_id = ? AND user_id = ?',
            (guild_id, str(user_id)),
        ) as cur:
            return [f[0] for f in await cur.fetchall()]
    except Exception as e:
        log.debug(f"No se pudieron leer las infracciones: {type(e).__name__}")
        return []

async def borrar_infraccion_db(guild_id: int, user_id: int, elemento_id: str) -> bool:
    """Descuenta una infracción. Es lo que hace el botón "Ignorar" del log de amenazas."""
    try:
        async with POOL._write_lock:
            await POOL._conns[0].execute(
                'DELETE FROM infracciones WHERE guild_id = ? AND user_id = ? AND elemento_id = ?',
                (guild_id, str(user_id), elemento_id),
            )
            await POOL._conns[0].commit()
        return True
    except Exception as e:
        log.error(f"No se pudo borrar la infracción: {e}")
        return False

async def purgar_infracciones(dias: int = 90) -> int:
    """Borra infracciones más antiguas que `dias`. Lo llama el cron de limpieza."""
    try:
        async with POOL._write_lock:
            cur = await POOL._conns[0].execute(
                'DELETE FROM infracciones WHERE created_at < ?', (time.time() - dias * 86400,)
            )
            await POOL._conns[0].commit()
            borradas = cur.rowcount or 0
        if borradas:
            log.info(f"Purgadas {borradas} infracciones de más de {dias} días")
        return borradas
    except Exception as e:
        log.debug(f"No se pudieron purgar las infracciones: {type(e).__name__}")
        return 0

async def registrar_evento(
    guild_id: int,
    channel_id: int,
    message_id: int,
    author_id: int,
    total: int,
    peor_veredicto: str,
    detalle: str = "",
) -> None:
    """Guarda un análisis para `/history`. Nunca lanza."""
    try:
        await POOL.execute(
            """INSERT INTO eventos
               (guild_id, channel_id, message_id, author_id, total, peor_veredicto, detalle, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (guild_id, channel_id, message_id, author_id, total, peor_veredicto, detalle, time.time()),
        )
    except Exception as e:
        log.debug(f"No se pudo registrar el evento para /history: {type(e).__name__}")

async def obtener_eventos(
    guild_id: int,
    channel_id: Optional[int] = None,
    author_id: Optional[int] = None,
    limite: int = 10,
) -> list[dict]:
    """Últimos análisis de un canal (o de todo el servidor). Para `/history`."""
    condiciones = ["guild_id = ?"]
    params: list = [guild_id]
    if channel_id:
        condiciones.append("channel_id = ?")
        params.append(channel_id)
    if author_id:
        condiciones.append("author_id = ?")
        params.append(author_id)
    params.append(max(1, min(limite, 25)))
    try:
        async with POOL._read_conn().execute(
            f"""SELECT channel_id, message_id, author_id, total, peor_veredicto, detalle, created_at
                FROM eventos WHERE {" AND ".join(condiciones)}
                ORDER BY created_at DESC LIMIT ?""",
            tuple(params),
        ) as cur:
            filas = await cur.fetchall()
    except Exception as e:
        log.debug(f"No se pudieron leer los eventos: {type(e).__name__}")
        return []
    return [
        {
            "channel_id": f[0], "message_id": f[1], "author_id": f[2], "total": f[3],
            "veredicto": f[4], "detalle": f[5] or "", "created_at": f[6],
        }
        for f in filas
    ]

async def purgar_eventos(dias: int = 30) -> int:
    """Borra eventos más antiguos que `dias`. Lo llama el cron de limpieza."""
    try:
        async with POOL._write_lock:
            cur = await POOL._conns[0].execute(
                'DELETE FROM eventos WHERE created_at < ?', (time.time() - dias * 86400,)
            )
            await POOL._conns[0].commit()
            return cur.rowcount or 0
    except Exception as e:
        log.debug(f"No se pudieron purgar los eventos: {type(e).__name__}")
        return 0

async def borrar_guild_db(guild_id: int) -> None:
    """Borra todo lo que SQLite guardaba de un servidor del que el bot salió."""
    try:
        async with POOL._write_lock:
            for tabla in ("guild_config", "infracciones", "eventos", "warns", "guild_stats"):
                await POOL._conns[0].execute(f"DELETE FROM {tabla} WHERE guild_id = ?", (guild_id,))
            await POOL._conns[0].commit()
    except Exception as e:
        log.debug(f"No se pudo limpiar SQLite del guild {guild_id}: {type(e).__name__}")

async def agregar_warn_db(
    guild_id: int, user_id: int, moderator_id: int, reason: str
) -> int:
    """Registra un aviso de moderación y devuelve su id."""
    ahora = time.time()
    try:
        async with POOL._write_lock:
            cur = await POOL._conns[0].execute(
                'INSERT INTO warns (guild_id, user_id, moderator_id, reason, created_at) '
                'VALUES (?, ?, ?, ?, ?)',
                (guild_id, str(user_id), str(moderator_id), reason, ahora),
            )
            await POOL._conns[0].commit()
            return int(cur.lastrowid or 0)
    except Exception as e:
        log.error(f"No se pudo guardar el aviso: {e}")
        raise

async def listar_warns_db(guild_id: int, user_id: int, limite: int = 10) -> list[dict]:
    """Últimos avisos de un usuario en un servidor, del más reciente al más antiguo."""
    try:
        async with POOL._read_conn().execute(
            'SELECT id, moderator_id, reason, created_at FROM warns '
            'WHERE guild_id = ? AND user_id = ? ORDER BY created_at DESC LIMIT ?',
            (guild_id, str(user_id), max(1, min(int(limite), 25))),
        ) as cur:
            filas = await cur.fetchall()
    except Exception as e:
        log.debug(f"No se pudieron leer los avisos: {type(e).__name__}")
        return []
    return [
        {"id": f[0], "moderator_id": f[1], "reason": f[2] or "", "created_at": f[3]}
        for f in filas
    ]

async def contar_warns_db(guild_id: int, user_id: int) -> int:
    row = await POOL.fetchone(
        'SELECT COUNT(*) FROM warns WHERE guild_id = ? AND user_id = ?',
        (guild_id, str(user_id)),
    )
    return int(row[0]) if row else 0

async def borrar_warn_db(
    guild_id: int, user_id: int, warn_id: Optional[int] = None
) -> int:
    """Borra un aviso concreto o el más reciente. Devuelve cuántos avisos quedan."""
    try:
        async with POOL._write_lock:
            if warn_id is None:
                await POOL._conns[0].execute(
                    'DELETE FROM warns WHERE id = ('
                    'SELECT id FROM warns WHERE guild_id = ? AND user_id = ? '
                    'ORDER BY created_at DESC, id DESC LIMIT 1)',
                    (guild_id, str(user_id)),
                )
            else:
                await POOL._conns[0].execute(
                    'DELETE FROM warns WHERE guild_id = ? AND user_id = ? AND id = ?',
                    (guild_id, str(user_id), int(warn_id)),
                )
            await POOL._conns[0].commit()
        return await contar_warns_db(guild_id, user_id)
    except Exception as e:
        log.error(f"No se pudo borrar el aviso: {e}")
        raise

async def purgar_warns(dias: int = 90) -> int:
    """Borra avisos más antiguos que `dias`. Lo llama el cron de limpieza."""
    try:
        async with POOL._write_lock:
            cur = await POOL._conns[0].execute(
                'DELETE FROM warns WHERE created_at < ?', (time.time() - dias * 86400,)
            )
            await POOL._conns[0].commit()
            return cur.rowcount or 0
    except Exception as e:
        log.debug(f"No se pudieron purgar los avisos: {type(e).__name__}")
        return 0

async def incrementar_stat_guild_db(guild_id: int, key: str) -> None:
    """Suma uno a un contador de estadísticas del servidor. Nunca lanza."""
    try:
        await POOL.execute(
            'INSERT INTO guild_stats (guild_id, key, value, updated_at) VALUES (?, ?, 1, ?) '
            'ON CONFLICT(guild_id, key) DO UPDATE SET value = value + 1, updated_at = excluded.updated_at',
            (guild_id, key, time.time()),
        )
    except Exception as e:
        log.debug(f"No se pudo actualizar guild_stats: {type(e).__name__}")

async def obtener_stats_guild_db(guild_id: int) -> dict[str, int]:
    """Contadores acumulados del servidor (mismas claves que las globales)."""
    resultado = stats_vacias()
    try:
        async with POOL._read_conn().execute(
            'SELECT key, value FROM guild_stats WHERE guild_id = ?', (guild_id,)
        ) as cur:
            filas = await cur.fetchall()
    except Exception as e:
        log.debug(f"No se pudieron leer las estadísticas del guild: {type(e).__name__}")
        return resultado
    for clave, valor in filas:
        if clave in resultado:
            resultado[clave] = int(valor or 0)
    return resultado

async def resumen_eventos_db(guild_id: int, dias: int = 7, limite: int = 5) -> dict:
    """Resumen de los eventos de los últimos `dias` para `/report`."""
    desde = time.time() - dias * 86400
    vacio = {
        "total": 0, "por_veredicto": {}, "top_usuarios": [], "top_canales": [],
        "eventos": 0,
    }
    try:
        async with POOL._read_conn().execute(
            'SELECT peor_veredicto, COUNT(*) FROM eventos '
            'WHERE guild_id = ? AND created_at >= ? GROUP BY peor_veredicto',
            (guild_id, desde),
        ) as cur:
            por_veredicto = {str(f[0] or "error"): int(f[1]) for f in await cur.fetchall()}
        async with POOL._read_conn().execute(
            'SELECT author_id, COUNT(*) AS n FROM eventos '
            "WHERE guild_id = ? AND created_at >= ? "
            "AND peor_veredicto NOT IN ('seguro', 'limpio', 'ignorado') "
            'GROUP BY author_id ORDER BY n DESC LIMIT ?',
            (guild_id, desde, limite),
        ) as cur:
            top_usuarios = [(str(f[0]), int(f[1])) for f in await cur.fetchall()]
        async with POOL._read_conn().execute(
            'SELECT channel_id, COUNT(*) AS n FROM eventos '
            "WHERE guild_id = ? AND created_at >= ? "
            "AND peor_veredicto NOT IN ('seguro', 'limpio', 'ignorado') "
            'GROUP BY channel_id ORDER BY n DESC LIMIT ?',
            (guild_id, desde, limite),
        ) as cur:
            top_canales = [(str(f[0]), int(f[1])) for f in await cur.fetchall()]
    except Exception as e:
        log.debug(f"No se pudo leer el resumen de eventos: {type(e).__name__}")
        return vacio
    vacio["por_veredicto"] = por_veredicto
    vacio["top_usuarios"] = top_usuarios
    vacio["top_canales"] = top_canales
    vacio["eventos"] = sum(por_veredicto.values())
    vacio["total"] = int(sum(por_veredicto.values()))
    return vacio

async def _cargar_guilds_desde_sqlite() -> int:
    """Rellena `state.bot.guilds_data` con la tabla `guild_config`. Devuelve cuántos."""
    try:
        async with POOL._read_conn().execute('SELECT guild_id, data FROM guild_config') as cur:
            filas = await cur.fetchall()
    except Exception as e:
        log.warning(
            f"No se pudo leer la configuración de SQLite ({type(e).__name__}: {e}). "
            f"Se usará data.json como respaldo."
        )
        return 0

    cargados = 0
    for guild_id, bruto in filas:
        try:
            val = json.loads(bruto)
        except (TypeError, ValueError):
            log.error(f"Config ilegible en SQLite para el guild {guild_id}; se omite.")
            continue
        if isinstance(val, dict):
            state.bot.guilds_data[guild_id] = val
            cargados += 1
    return cargados

async def _leer_stats_sqlite() -> Optional[dict]:
    """Las estadísticas globales desde SQLite, o None si no hay o no se puede leer."""
    try:
        async with POOL._read_conn().execute(
            "SELECT value FROM global_stats WHERE key = 'stats'"
        ) as cur:
            fila = await cur.fetchone()
    except Exception as e:
        log.warning(
            f"No se pudieron leer las estadísticas de SQLite ({type(e).__name__}: {e}). "
            "Se usará data.json como respaldo."
        )
        return None
    if not fila or not fila[0]:
        return None
    try:
        val = json.loads(fila[0])
    except (TypeError, ValueError):
        log.error("Estadísticas ilegibles en SQLite; se usará data.json como respaldo.")
        return None
    return val if isinstance(val, dict) else None

async def _escribir_stats_sqlite(stats: dict) -> bool:
    """Copia las estadísticas globales a SQLite. Devuelve si se pudo."""
    try:
        async with POOL._write_lock:
            await POOL._conns[0].execute(
                "INSERT OR REPLACE INTO global_stats (key, value, updated_at) VALUES (?, ?, ?)",
                ("stats", json.dumps(stats, ensure_ascii=False), time.time()),
            )
            await POOL._conns[0].commit()
        return True
    except Exception as e:
        log.warning(
            f"No se pudieron guardar las estadísticas en SQLite ({type(e).__name__}: {e}). "
            "Siguen a salvo en data.json."
        )
        return False
