"""Persistencia de estado: que un guardado no borre lo que otro escribió."""

import asyncio
import inspect
import json
import os
import pathlib
import types

import pytest
import pytest_asyncio

from core import database as db
from core import state

def tmpdir_of(path) -> str:
    return str(pathlib.Path(str(path)).parent)

class TestElParametroNoPuedeVolver:
    def test_guardar_datos_no_tiene_include_runtime(self):
        """Guarda estática: es la causa raíz, no un síntoma."""
        firma = inspect.signature(db.guardar_datos)
        assert "include_runtime" not in firma.parameters

    def test_flush_datos_no_tiene_include_runtime(self):
        firma = inspect.signature(db._flush_datos)
        assert "include_runtime" not in firma.parameters

    def test_ningun_llamante_lo_pasa(self):
        """Aunque alguien lo reintrodujera, nadie debe pasar la bandera."""
        import pathlib

        raiz = pathlib.Path(__file__).resolve().parent.parent
        modulos = [
            "bot.py", "core/database.py", "core/guild_config.py", "core/utils.py",
            "api/sightengine.py", "api/virustotal.py", "ui/message_handler.py",
            "cogs/configuracion.py", "cogs/analisis.py", "cogs/stats.py",
        ]
        for nombre in modulos:
            fuente = (raiz / nombre).read_text(encoding="utf-8")
            llamadas = [
                linea for linea in fuente.splitlines()
                if "include_runtime" in linea and not linea.lstrip().startswith("#")
            ]
            reales = [
                linea for linea in llamadas
                if "include_runtime=" in linea and "Antes tenía" not in linea
            ]
            assert not reales, f"{nombre}: {reales}"

@pytest.fixture
def bot_de_prueba(tmp_path):
    """Un `state.bot` mínimo con los atributos que toca `_flush_datos`."""
    data_file = tmp_path / "data.json"
    bot = types.SimpleNamespace(
        guilds_data={1: {"silent_mode": True, "whitelist": []}},
        vt_key_total_requests={"k1": 7},
        vt_key_daily_usage={"k1": {"count": 7, "date": "2026-01-01"}},
        se_key_total_requests={"u1": 5},
        se_key_daily_usage={"u1": {"count": 5, "date": "2026-01-01"}},
        se_key_monthly_usage={"u1": {"count": 120, "month": "2026-01"}},
        limites_uso={(1, 42): {"ultimo": 3.0, "historial": [1.0, 2.0], "vt": []}},
    )
    anterior = state.bot
    state.bot = bot
    db.DATA_FILE = str(data_file)
    db._guardar_datos_task = None
    db._guardar_datos_pendiente = False
    yield bot, data_file
    state.bot = anterior

class TestLasEstadisticasNoSePierden:
    """Regresión grave: `/stats` volvía a cero solo, cada hora."""

    @pytest.mark.asyncio
    async def test_un_guardado_normal_no_borra_las_estadisticas(self, bot_de_prueba):
        bot, data_file = bot_de_prueba
        bot.guilds_data["__global__"] = {"total_analisis": 4321, "maliciosos": 7}

        await db.guardar_datos(inmediato=True)

        guardado = json.loads(data_file.read_text(encoding="utf-8"))
        assert "__global__" in guardado, (
            "un guardado sin incluir_guilds se está llevándose las estadísticas"
        )
        assert guardado["__global__"]["total_analisis"] == 4321

    @pytest.mark.asyncio
    async def test_sobreviven_a_un_guardado_repetido(self, bot_de_prueba):
        """El fallo no era el primero, era cada uno de los siguientes."""
        bot, data_file = bot_de_prueba
        bot.guilds_data["__global__"] = {"total_analisis": 10}

        for _ in range(3):
            await db.guardar_datos(inmediato=True)

        guardado = json.loads(data_file.read_text(encoding="utf-8"))
        assert guardado["__global__"]["total_analisis"] == 10

    @pytest.mark.asyncio
    async def test_incluir_el_global_no_trae_la_config_de_guild(self, bot_de_prueba):
        """Arreglar esto no puede reintroducir el volcado completo por mensaje."""
        bot, data_file = bot_de_prueba
        bot.guilds_data["__global__"] = {"total_analisis": 5}

        await db.guardar_datos(inmediato=True)

        guardado = json.loads(data_file.read_text(encoding="utf-8"))
        assert "__global__" in guardado
        assert "1" not in guardado, "el global no debe arrastrar la config de los servidores"

    @pytest.mark.asyncio
    async def test_sin_stats_todavia_no_hay_global(self, bot_de_prueba):
        """Sin stats todavía no hay global que guardar, y no se crea uno vacío."""
        bot, data_file = bot_de_prueba
        await db.guardar_datos(inmediato=True)
        guardado = json.loads(data_file.read_text(encoding="utf-8"))
        assert guardado.get("__global__", {}) == {}

class TestElVolcadoEsCompleto:
    @pytest.mark.asyncio
    async def test_cuota_y_antispam_siempre_en_el_archivo(self, bot_de_prueba):
        bot, data_file = bot_de_prueba
        await db.guardar_datos(inmediato=True)

        guardado = json.loads(data_file.read_text(encoding="utf-8"))
        assert "__api_usage__" in guardado
        assert "__limites__" in guardado
        assert guardado["__api_usage__"]["total_requests"]["k1"] == 7
        usuario = guardado["__limites__"]["usuarios"]["[1, 42]"]
        assert usuario["historial"] == [1.0, 2.0]
        assert usuario["ultimo"] == 3.0

    @pytest.mark.asyncio
    async def test_el_json_ya_no_lleva_la_config_de_guild(self, bot_de_prueba):
        """SQLite es la fuente de verdad; el JSON solo lleva estado de ejecución."""
        bot, data_file = bot_de_prueba
        await db.guardar_datos(inmediato=True)
        guardado = json.loads(data_file.read_text(encoding="utf-8"))
        assert "1" not in guardado
        assert "__api_usage__" in guardado
        assert "__limites__" in guardado

    @pytest.mark.asyncio
    async def test_incluir_guilds_es_optimo(self, bot_de_prueba):
        """El volcado de emergencia existe para cuando la base no está."""
        bot, data_file = bot_de_prueba
        await db.guardar_datos(inmediato=True, incluir_guilds=True)
        guardado = json.loads(data_file.read_text(encoding="utf-8"))
        assert guardado["1"]["silent_mode"] is True

    @pytest.mark.asyncio
    async def test_un_guardado_repetido_no_borra_nada(self, bot_de_prueba):
        """El bug en su forma más directa: un análisis no puede dejar el archivo vacío."""
        bot, data_file = bot_de_prueba
        await db.guardar_datos(inmediato=True)
        await db.guardar_datos(inmediato=True)

        guardado = json.loads(data_file.read_text(encoding="utf-8"))
        assert "__api_usage__" in guardado, "un segundo guardado borró los contadores"
        assert "__limites__" in guardado, "un segundo guardado borró los límites"
        assert guardado["__api_usage__"]["total_requests"]["k1"] == 7

    @pytest.mark.asyncio
    async def test_varios_guardados_seguidos_conservan_el_estado(self, bot_de_prueba):
        bot, data_file = bot_de_prueba
        for _ in range(5):
            bot.vt_key_total_requests["k1"] += 1
            await db.guardar_datos(inmediato=True)
        guardado = json.loads(data_file.read_text(encoding="utf-8"))
        assert guardado["__api_usage__"]["total_requests"]["k1"] == 12

    @pytest.mark.asyncio
    async def test_el_debounce_tambien_guarda_todo(self, bot_de_prueba):
        """La ruta sin `inmediato` tenía su propia llamada a `_flush_datos()`."""
        bot, data_file = bot_de_prueba
        db._guardar_datos_pendiente = False
        await db.guardar_datos()
        await asyncio.sleep(db._GUARDAR_DEBOUNCE + 0.2)

        guardado = json.loads(data_file.read_text(encoding="utf-8"))
        assert "__api_usage__" in guardado
        assert "__limites__" in guardado

    @pytest.mark.asyncio
    async def test_el_flujo_real_de_update_stats_no_borra_la_cuota(self, bot_de_prueba):
        """El escenario completo: el cron escribe, llega un análisis, y este es el que lo borraba en el código antiguo."""
        bot, data_file = bot_de_prueba
        await db.guardar_datos(inmediato=True)
        primero = json.loads(data_file.read_text(encoding="utf-8"))["__api_usage__"]

        await db.guardar_datos()

        segundo = json.loads(data_file.read_text(encoding="utf-8"))
        assert "__api_usage__" in segundo
        assert segundo["__api_usage__"]["total_requests"] == primero["total_requests"]

    @pytest.mark.asyncio
    async def test_la_escritura_es_atomica(self, bot_de_prueba):
        """Se escribe a un temporal y se renombra: nunca queda un archivo a medias."""
        bot, data_file = bot_de_prueba
        await db.guardar_datos(inmediato=True)

        assert data_file.exists()
        assert json.loads(data_file.read_text(encoding="utf-8"))
        sobrantes = [n for n in os.listdir(tmpdir_of(data_file)) if n != "data.json"]
        assert sobrantes == [], f"temporales sin limpiar: {sobrantes}"

@pytest_asyncio.fixture
async def pool_real(tmp_path):
    """Un `DatabasePool` de verdad sobre una base temporal, con la tabla ya creada."""
    db.POOL = db.DatabasePool(str(tmp_path / "stats.db"))
    await db.POOL.start()
    yield db.POOL
    for conn in db.POOL._conns:
        try:
            await conn.close()
        except Exception:
            pass

class TestLasEstadisticasTambienEnSqlite:
    """Las estadísticas tenían un único sitio: el JSON."""

    @pytest.mark.asyncio
    async def test_se_guarda_en_la_base(self, pool_real, bot_de_prueba):
        bot, _ = bot_de_prueba
        bot.guilds_data["__global__"] = {"total_analisis": 1234, "phishing": 9}
        await db.guardar_datos(inmediato=True)

        assert await db._leer_stats_sqlite() == {"total_analisis": 1234, "phishing": 9}

    @pytest.mark.asyncio
    async def test_no_hay_stats_devuelve_none_y_no_ceros(self, pool_real):
        """None es "no hay nada"; `{}` sería "está en cero", que son cosas distintas."""
        assert await db._leer_stats_sqlite() is None

    @pytest.mark.asyncio
    async def test_sobrevive_a_perderse_el_json(self, pool_real, bot_de_prueba):
        """El caso que motiva todo: el fichero desaparece y las cifras siguen ahí."""
        bot, data_file = bot_de_prueba
        bot.guilds_data["__global__"] = {"total_analisis": 999, "maliciosos": 61}
        await db.guardar_datos(inmediato=True)

        data_file.unlink()

        assert await db._leer_stats_sqlite() == {"total_analisis": 999, "maliciosos": 61}

    @pytest.mark.asyncio
    async def test_el_json_sigue_escribiendose(self, pool_real, bot_de_prueba):
        """Las dos copias. La base no sustituye al JSON: lo cubre."""
        bot, data_file = bot_de_prueba
        bot.guilds_data["__global__"] = {"total_analisis": 7}
        await db.guardar_datos(inmediato=True)

        guardado = json.loads(data_file.read_text(encoding="utf-8"))
        assert guardado["__global__"]["total_analisis"] == 7

    @pytest.mark.asyncio
    async def test_la_escritura_a_la_base_es_lo_ultimo(self):
        """Si la base falla, el JSON ya está escrito. Nunca al revés."""
        import inspect

        fuente = inspect.getsource(db._flush_datos)
        assert fuente.index("json.dump") < fuente.index("_escribir_stats_sqlite"), (
            "la copia en SQLite tiene que escribirse DESPUÉS del volcado del JSON, para "
            "que un fallo de la base no deje al bot sin nada"
        )

    @pytest.mark.asyncio
    async def test_si_la_base_falla_el_json_sigue_saliendo(self, pool_real, bot_de_prueba):
        """Un fallo de SQLite no puede tumbar el guardado: el JSON ya está a salvo."""
        bot, data_file = bot_de_prueba
        bot.guilds_data["__global__"] = {"total_analisis": 5}

        conexiones = list(pool_real._conns)
        pool_real._conns.clear()
        try:
            await db.guardar_datos(inmediato=True)
        finally:
            pool_real._conns.extend(conexiones)

        assert json.loads(data_file.read_text(encoding="utf-8"))["__global__"]["total_analisis"] == 5

    @pytest.mark.asyncio
    async def test_escribir_devuelve_false_si_falla(self, pool_real):
        """Que el que escribe sepa si le ha ido bien, para poder avisar."""
        conexiones = list(pool_real._conns)
        pool_real._conns.clear()
        try:
            assert await db._escribir_stats_sqlite({"total_analisis": 1}) is False
        finally:
            pool_real._conns.extend(conexiones)
