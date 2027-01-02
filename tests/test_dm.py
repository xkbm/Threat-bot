"""Uso de los comandos en mensajes directos (DM)."""

from __future__ import annotations

import types

import pytest

from tests.test_i18n_moderacion_extra import _Interaction, _Miembro, _texto


def _comando(cog, nombre):
    return getattr(cog, nombre)


class TestRestriccionDeServidor:
    def test_comandos_de_servidor_solo_se_ofrecen_en_servidores(self):
        import cogs.configuracion as configuracion
        import cogs.historial as historial
        import cogs.moderacion as moderacion
        import cogs.rep as rep
        import cogs.stats as stats

        comandos = [
            _comando(moderacion.ModeracionCog, n)
            for n in ("warn", "warnings", "unwarn", "timeout", "untimeout", "kick", "ban")
        ] + [
            configuracion.ConfiguracionCog.settings,
            configuracion.ConfiguracionCog.puesta_en_marcha,
            stats.EstadisticasCog.report_command,
            rep.ReputacionCog.usercheck,
            historial.HistorialCog.history,
        ]
        for cmd in comandos:
            assert cmd.guild_only, cmd.name
            assert cmd.allowed_contexts is not None, cmd.name
            assert cmd.allowed_contexts.guild, cmd.name
            assert not cmd.allowed_contexts.dm_channel, cmd.name
            assert not cmd.allowed_contexts.private_channel, cmd.name

    def test_comandos_utiles_en_dm_siguen_disponibles(self):
        import cogs.about as about
        import cogs.analisis as analisis
        import cogs.help as help_cog
        import cogs.stats as stats

        comandos = [
            analisis.AnalisisCog.scan,
            help_cog.HelpCog.help_command,
            stats.EstadisticasCog.stats_command,
            about.InfoCog.about,
            about.InfoCog.uptime,
            about.InfoCog.ping,
        ]
        for cmd in comandos:
            assert not cmd.guild_only, cmd.name


class TestMensajeEnDm:
    @pytest.mark.asyncio
    async def test_warn_en_dm_avisa_sin_tocar_la_base(self):
        import cogs.moderacion as mod

        cog = mod.ModeracionCog(types.SimpleNamespace(EMOJI_WARNING="!", user=None))
        inter = _Interaction(guild=False)
        await cog.warn.callback(cog, inter, _Miembro(), "spam")

        assert "solo funciona en servidores" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_todos_los_comandos_de_moderacion_avisan_en_dm(self):
        import cogs.moderacion as mod

        cog = mod.ModeracionCog(types.SimpleNamespace(EMOJI_WARNING="!", user=None))
        llamadas = [
            ("warn", (None,)),
            ("warnings", ()),
            ("unwarn", ()),
            ("timeout", (10, None)),
            ("untimeout", (None,)),
            ("kick", (None,)),
            ("ban", (None,)),
        ]
        for nombre, extra in llamadas:
            inter = _Interaction(guild=False)
            await getattr(cog, nombre).callback(cog, inter, _Miembro(), *extra)
            assert "solo funciona en servidores" in _texto(inter.enviados[0]), nombre

    @pytest.mark.asyncio
    async def test_settings_en_dm_avisa(self):
        import cogs.configuracion as mod

        cog = mod.ConfiguracionCog(types.SimpleNamespace(EMOJI_INCORRECTO="x"))
        inter = _Interaction(guild=False)
        await cog.settings.callback(cog, inter, None)
        assert "solo funciona en servidores" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_status_en_dm_avisa(self):
        import cogs.configuracion as mod

        cog = mod.ConfiguracionCog(types.SimpleNamespace(EMOJI_INCORRECTO="x"))
        inter = _Interaction(guild=False)
        await cog.puesta_en_marcha.callback(cog, inter)
        assert "solo funciona en servidores" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_report_en_dm_avisa(self):
        import cogs.stats as mod

        cog = mod.EstadisticasCog(types.SimpleNamespace(EMOJI_INCORRECTO="x"))
        inter = _Interaction(guild=False)
        await cog.report_command.callback(cog, inter, None)
        assert "solo funciona en servidores" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_history_en_dm_avisa(self):
        import cogs.historial as mod

        cog = mod.HistorialCog(types.SimpleNamespace(EMOJI_INCORRECTO="x"))
        inter = _Interaction(guild=False)
        await cog.history.callback(cog, inter, None, None, 10)
        assert "solo funciona en servidores" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_usercheck_en_dm_avisa(self):
        import cogs.rep as mod

        cog = mod.ReputacionCog(types.SimpleNamespace(EMOJI_INCORRECTO="x"))
        inter = _Interaction(guild=False)
        await cog.usercheck.callback(cog, inter, _Miembro())
        args, kwargs = inter.response.enviados[0]
        assert "solo funciona en servidores" in kwargs.get("content", args[0] if args else "")
