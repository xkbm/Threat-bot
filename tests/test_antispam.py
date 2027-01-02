"""Límites de uso por usuario (antiabuso): cooldown, tope por hora y VT."""

import json

import pytest
from unittest.mock import patch

from core import state
from core.config import (
    LIMITE_USUARIO_COOLDOWN, LIMITE_USUARIO_POR_HORA, LIMITE_USUARIO_VT_POR_MINUTO,
    VENTANA_HORA, VENTANA_MINUTO,
)
from core.rate_limit import (
    Limite, iniciar_analisis, limpiar_limites, mensaje_limite, reservar_vt,
    restaurar_limites, serializar_limites,
)
from core.utils import formatear_espera


class FakeBot:
    """Sustituto mínimo del Bot para probar los límites sin Discord."""

    def __init__(self) -> None:
        self.limites_uso = {}


@pytest.fixture
def bot() -> FakeBot:
    return FakeBot()


@pytest.fixture(autouse=True)
def sin_estado_real():
    """Evita que un test toque el state.bot de verdad."""
    original = state.bot
    state.bot = None
    yield
    state.bot = original


def _entrada(bot, guild_id, user_id):
    clave = (guild_id, user_id) if guild_id else user_id
    return bot.limites_uso[clave]


class TestIniciarAnalisis:
    def test_primer_analisis_permitido(self, bot):
        limite = iniciar_analisis(bot, 1, 2)
        assert limite.permitido is True
        assert limite.espera == 0
        assert limite.motivo == ""

    def test_registra_el_consumo(self, bot):
        iniciar_analisis(bot, 1, 2)
        entrada = _entrada(bot, 1, 2)
        assert len(entrada["historial"]) == 1
        assert entrada["ultimo"] > 0

    def test_cooldown_bloquea_el_segundo(self, bot):
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.return_value = 1_000_000.0
            iniciar_analisis(bot, 1, 2)
            mock_time.time.return_value = (
                1_000_000.0 + LIMITE_USUARIO_COOLDOWN - 1
            )
            limite = iniciar_analisis(bot, 1, 2)
        assert limite.permitido is False
        assert limite.espera == 1
        assert limite.motivo == "cooldown"

    def test_cooldown_expira(self, bot):
        base = 1_000_000.0
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.return_value = base
            iniciar_analisis(bot, 1, 2)
            mock_time.time.return_value = base + LIMITE_USUARIO_COOLDOWN + 1
            assert iniciar_analisis(bot, 1, 2).permitido is True

    def test_limite_por_hora(self, bot):
        base = 1_000_000.0
        reloj = {"t": base}
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.side_effect = lambda: reloj["t"]
            for _ in range(LIMITE_USUARIO_POR_HORA):
                reloj["t"] += LIMITE_USUARIO_COOLDOWN + 1
                assert iniciar_analisis(bot, 1, 2).permitido is True
            reloj["t"] += LIMITE_USUARIO_COOLDOWN + 1
            limite = iniciar_analisis(bot, 1, 2)
        assert limite.permitido is False
        assert limite.motivo == "hora"
        assert limite.espera > 0

    def test_limite_horario_poda_la_ventana(self, bot):
        base = 1_000_000.0
        reloj = {"t": base}
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.side_effect = lambda: reloj["t"]
            for _ in range(LIMITE_USUARIO_POR_HORA):
                reloj["t"] += LIMITE_USUARIO_COOLDOWN + 1
                iniciar_analisis(bot, 1, 2)
            reloj["t"] += VENTANA_HORA + 1
            assert iniciar_analisis(bot, 1, 2).permitido is True
        assert len(_entrada(bot, 1, 2)["historial"]) == 1

    def test_guilds_distintos_no_se_bloquean(self, bot):
        """Un usuario en varios servidores tiene cupo independiente en cada uno."""
        for guild_id in (1, 2, 3):
            assert iniciar_analisis(bot, guild_id, 2).permitido is True

    def test_usuarios_distintos_no_se_bloquean(self, bot):
        base = 1_000_000.0
        reloj = {"t": base}
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.side_effect = lambda: reloj["t"]
            for i in range(LIMITE_USUARIO_POR_HORA + 5):
                reloj["t"] += LIMITE_USUARIO_COOLDOWN + 1
                assert iniciar_analisis(bot, 1, 100 + i).permitido is True

    def test_bloqueado_no_gasta_cuota(self, bot):
        """Un intento rechazado no debe restar cupo ni mover el cooldown."""
        base = 1_000_000.0
        reloj = {"t": base}
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.side_effect = lambda: reloj["t"]
            for _ in range(LIMITE_USUARIO_POR_HORA):
                reloj["t"] += LIMITE_USUARIO_COOLDOWN + 1
                iniciar_analisis(bot, 1, 2)
            reloj["t"] += 1
            antes = len(_entrada(bot, 1, 2)["historial"])
            assert iniciar_analisis(bot, 1, 2).permitido is False
        assert len(_entrada(bot, 1, 2)["historial"]) == antes

    def test_sin_guild_usa_clave_plana(self, bot):
        iniciar_analisis(bot, None, 2)
        assert 2 in bot.limites_uso

class TestReservarVt:
    def test_permite_hasta_el_tope(self, bot):
        base = 1_000_000.0
        reloj = {"t": base}
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.side_effect = lambda: reloj["t"]
            for _ in range(LIMITE_USUARIO_VT_POR_MINUTO):
                reloj["t"] += 1
                assert reservar_vt(bot, 1, 2).permitido is True
            reloj["t"] += 1
            limite = reservar_vt(bot, 1, 2)
        assert limite.permitido is False
        assert limite.motivo == "vt_minuto"
        assert limite.espera > 0

    def test_ventana_de_un_minuto_expira(self, bot):
        base = 1_000_000.0
        reloj = {"t": base}
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.side_effect = lambda: reloj["t"]
            for _ in range(LIMITE_USUARIO_VT_POR_MINUTO):
                reloj["t"] += 1
                reservar_vt(bot, 1, 2)
            reloj["t"] += VENTANA_MINUTO + 1
            assert reservar_vt(bot, 1, 2).permitido is True

    def test_guilds_distintos_no_se_bloquean(self, bot):
        for guild_id in (1, 2, 3, 4, 5):
            assert reservar_vt(bot, guild_id, 2).permitido is True

    def test_iniciar_con_vt_cuenta_en_ambos_topes(self, bot):
        base = 1_000_000.0
        reloj = {"t": base}
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.side_effect = lambda: reloj["t"]
            for _ in range(LIMITE_USUARIO_VT_POR_MINUTO):
                reloj["t"] += LIMITE_USUARIO_COOLDOWN + 1
                assert iniciar_analisis(bot, 1, 2, virus_total=True).permitido is True
            reloj["t"] += LIMITE_USUARIO_COOLDOWN + 1
            limite = iniciar_analisis(bot, 1, 2, virus_total=True)
        assert limite.permitido is False
        assert limite.motivo == "vt_minuto"
        assert len(_entrada(bot, 1, 2)["historial"]) == LIMITE_USUARIO_VT_POR_MINUTO

    def test_si_vt_bloquea_no_se_gasta_cupo_general(self, bot):
        base = 1_000_000.0
        reloj = {"t": base}
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.side_effect = lambda: reloj["t"]
            for _ in range(LIMITE_USUARIO_VT_POR_MINUTO):
                reloj["t"] += 1
                reservar_vt(bot, 1, 2)
            antes = len(_entrada(bot, 1, 2)["historial"])
            reloj["t"] += LIMITE_USUARIO_COOLDOWN + 1
            assert iniciar_analisis(bot, 1, 2, virus_total=True).permitido is False
        assert len(_entrada(bot, 1, 2)["historial"]) == antes
        assert _entrada(bot, 1, 2)["ultimo"] == 0.0


class TestMensajeLimite:
    def test_usa_el_idioma_configurado(self):
        limite = Limite(False, 42, "cooldown")
        assert "42s" in mensaje_limite(limite, "es")
        assert "42s" in mensaje_limite(limite, "en")
        assert "30" in mensaje_limite(Limite(False, 60, "hora"), "es")
        assert "1m 0s" in mensaje_limite(Limite(False, 60, "vt_minuto"), "en")


class TestFormatearEspera:
    def test_solo_segundos(self):
        assert formatear_espera(12) == "12s"

    def test_minutos_y_segundos(self):
        assert formatear_espera(252) == "4m 12s"

    def test_minutos_exactos(self):
        assert formatear_espera(120) == "2m 0s"

    def test_negativo_se_trunca_a_cero(self):
        assert formatear_espera(-5) == "0s"


class TestLimpiarLimites:
    def test_borra_entradas_caducadas(self, bot):
        base = 1_000_000.0
        bot.limites_uso[(1, 2)] = {
            "ultimo": base, "historial": [base], "vt": [base],
        }
        bot.limites_uso[(1, 3)] = {
            "ultimo": base - VENTANA_HORA - 1,
            "historial": [base - VENTANA_HORA - 1],
            "vt": [],
        }
        assert limpiar_limites(bot, ahora=base + 10) == 1
        assert (1, 2) in bot.limites_uso
        assert (1, 3) not in bot.limites_uso


class TestPersistencia:
    def test_roundtrip_del_estado(self, bot):
        base = 1_000_000.0
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.side_effect = lambda: base
            iniciar_analisis(bot, 1, 2)
            reservar_vt(bot, 1, 2)
        volcado = json.loads(json.dumps(serializar_limites(bot.limites_uso)))
        assert json.loads(list(volcado["usuarios"])[0]) == [1, 2]
        restaurado = restaurar_limites(volcado)
        assert restaurado == bot.limites_uso

    def test_roundtrip_de_clave_plana(self, bot):
        iniciar_analisis(bot, None, 77)
        restaurado = restaurar_limites(serializar_limites(bot.limites_uso))
        assert 77 in restaurado

    def test_ignora_entradas_corruptas(self):
        datos = {
            "usuarios": {
                "[roto": {"historial": []},
                "abc": {"historial": []},
                "5": {"ultimo": 1.0, "historial": [1.0], "vt": []},
                "6": "no es un dict",
            }
        }
        assert restaurar_limites(datos) == {
            5: {"ultimo": 1.0, "historial": [1.0], "vt": []},
        }

    def test_el_limite_sobrevive_al_reinicio(self, bot):
        base = 1_000_000.0
        reloj = {"t": base}
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.side_effect = lambda: reloj["t"]
            for _ in range(LIMITE_USUARIO_POR_HORA):
                reloj["t"] += LIMITE_USUARIO_COOLDOWN + 1
                iniciar_analisis(bot, 1, 2)

        reiniciado = FakeBot()
        reiniciado.limites_uso = restaurar_limites(
            serializar_limites(bot.limites_uso)
        )
        assert len(_entrada(reiniciado, 1, 2)["historial"]) == LIMITE_USUARIO_POR_HORA

        reloj["t"] += LIMITE_USUARIO_COOLDOWN + 1
        with patch("core.rate_limit.time") as mock_time:
            mock_time.time.side_effect = lambda: reloj["t"]
            limite = iniciar_analisis(reiniciado, 1, 2)
        assert limite.permitido is False
        assert limite.espera > 0
