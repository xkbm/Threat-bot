"""Integración de los límites de uso con `/scan`, la caché y el autoescaneo."""

from types import SimpleNamespace

import pytest

from cogs import analisis as cog_analisis
from core.config import LIMITE_USUARIO_COOLDOWN


class _Interaccion:
    def __init__(self, guild_id=1, user_id=2):
        self.guild = SimpleNamespace(id=guild_id)
        self.guild_id = guild_id
        self.user = SimpleNamespace(id=user_id)
        self.respuestas = []

        async def _defer(**kwargs):
            return None

        async def _editar(**kwargs):
            self.respuestas.append(kwargs)

        self.response = SimpleNamespace(defer=_defer)
        self.edit_original_response = _editar


class _BotScan:
    EMOJI_COOLDOWN = "⏳"
    EMOJI_INCORRECTO = "❌"
    EMOJI_WARNING = "⚠️"
    MAX_FILE_SIZE = 1024 * 1024
    limite = (1, 2)

    def __init__(self, embed_cache=None):
        self._embed_cache = embed_cache
        self.limites_uso = {}
        self.llamadas_api = []

    async def get_from_cache_mem(self, clave):
        if self._embed_cache is not None:
            return "seguro", self._embed_cache, 0
        return None, None, 0

    async def obtener_analisis_db(self, clave):
        return None, None, 0

    async def set_cache_mem(self, *a, **k):
        return None

    async def analizar_ip(self, valor, **kwargs):
        self.llamadas_api.append(valor)
        return "seguro", self._embed_cache or SimpleNamespace(), 0


@pytest.mark.asyncio
async def test_scan_cache_hit_no_gasta_cupo(monkeypatch):
    embed = SimpleNamespace(copy=lambda: SimpleNamespace(add_field=lambda **k: None))
    bot = _BotScan(embed_cache=embed)
    interaccion = _Interaccion()

    async def _idioma(_i):
        return "es"

    monkeypatch.setattr(cog_analisis, "idioma_de_interaccion", _idioma)
    cog = cog_analisis.AnalisisCog(bot)
    tipo = SimpleNamespace(value="ip", name="IP")

    await cog.scan.callback(cog, interaccion, tipo=tipo, valor="8.8.8.8")
    await cog.scan.callback(cog, interaccion, tipo=tipo, valor="8.8.8.8")

    assert bot.llamadas_api == []
    assert bot.limites_uso == {}


@pytest.mark.asyncio
async def test_scan_cache_miss_aplica_el_cooldown(monkeypatch):
    bot = _BotScan()
    interaccion = _Interaccion()

    async def _idioma(_i):
        return "es"

    monkeypatch.setattr(cog_analisis, "idioma_de_interaccion", _idioma)
    cog = cog_analisis.AnalisisCog(bot)
    tipo = SimpleNamespace(value="ip", name="IP")

    await cog.scan.callback(cog, interaccion, tipo=tipo, valor="8.8.8.8")
    await cog.scan.callback(cog, interaccion, tipo=tipo, valor="1.1.1.1")

    assert bot.llamadas_api == ["8.8.8.8"]
    assert LIMITE_USUARIO_COOLDOWN > 0
    ultima = interaccion.respuestas[-1]["content"]
    assert "espera" in ultima.lower() and "analizar de nuevo" in ultima.lower()
