"""`/untimeout`, expulsión automática por avisos y su configuración."""

from __future__ import annotations

import types
from unittest.mock import AsyncMock

import pytest

from tests.test_i18n_moderacion_extra import _Interaction, _Miembro, _texto


def _cog():
    import cogs.moderacion as mod

    return mod.ModeracionCog(types.SimpleNamespace(EMOJI_WARNING="!", user=None))


def _usuario(**extra):
    usuario = _Miembro(id=7)
    for k, v in extra.items():
        setattr(usuario, k, v)
    return usuario


class TestEsquema:
    def test_existe_el_umbral_con_default_decente(self):
        from core.config_schema import POR_NOMBRE

        clave = POR_NOMBRE["warns_para_kick"]
        assert clave.default == 5
        assert clave.seccion == "moderacion"
        assert clave.valida(0) == 0
        assert clave.valida(-3) == 0
        assert clave.valida(99) == 20


class TestUntimeout:
    @pytest.mark.asyncio
    async def test_quita_el_timeout(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "obtener_config_guild", AsyncMock(return_value={}))
        usuario = _usuario(timed_out_until=object(), timeout=AsyncMock())
        inter = _Interaction()
        cog = _cog()
        await cog.untimeout.callback(cog, inter, usuario, "ya calmado")

        usuario.timeout.assert_awaited_once()
        args, kwargs = usuario.timeout.call_args
        assert args == (None,)
        assert "ya calmado" in kwargs["reason"]
        assert "volver a escribir" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_avisa_si_no_esta_en_timeout(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        usuario = _usuario(timed_out_until=None, timeout=AsyncMock())
        inter = _Interaction()
        cog = _cog()
        await cog.untimeout.callback(cog, inter, usuario, None)

        usuario.timeout.assert_not_awaited()
        assert "no está en silencio" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_responde_en_el_idioma_del_servidor(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="en"))
        monkeypatch.setattr(mod, "obtener_config_guild", AsyncMock(return_value={}))
        usuario = _usuario(timed_out_until=object(), timeout=AsyncMock())
        inter = _Interaction()
        cog = _cog()
        await cog.untimeout.callback(cog, inter, usuario, "done")

        assert "can write again" in _texto(inter.enviados[0])
        assert usuario.dms and "timeout" in usuario.dms[0].lower()
        assert "removed" in usuario.dms[0].lower()


class TestAutoKick:
    @pytest.mark.asyncio
    async def test_expulsa_al_alcanzar_el_umbral(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="en"))
        monkeypatch.setattr(mod, "agregar_warn_db", AsyncMock(return_value=1))
        monkeypatch.setattr(mod, "contar_warns_db", AsyncMock(return_value=3))
        monkeypatch.setattr(
            mod, "obtener_config_guild",
            AsyncMock(return_value={"language": "en", "warns_para_kick": 3,
                                    "log_channel_id": None}),
        )
        usuario = _usuario(kick=AsyncMock())
        inter = _Interaction()
        cog = _cog()
        await cog.warn.callback(cog, inter, usuario, "spam")

        usuario.kick.assert_awaited_once()
        embed = inter.enviados[0][1]["embed"]
        assert "automatically kicked" in embed.fields[-1].value
        assert any("Reached 3 warnings" in dm for dm in usuario.dms)
        assert any("kicked" in dm for dm in usuario.dms)

    @pytest.mark.asyncio
    async def test_no_expulsa_antes_del_umbral(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "agregar_warn_db", AsyncMock(return_value=1))
        monkeypatch.setattr(mod, "contar_warns_db", AsyncMock(return_value=2))
        monkeypatch.setattr(
            mod, "obtener_config_guild",
            AsyncMock(return_value={"warns_para_kick": 5, "log_channel_id": None}),
        )
        usuario = _usuario(kick=AsyncMock())
        inter = _Interaction()
        cog = _cog()
        await cog.warn.callback(cog, inter, usuario, "spam")

        usuario.kick.assert_not_awaited()
        assert "Expulsión automática" not in str(inter.enviados[0][1]["embed"].fields)

    @pytest.mark.asyncio
    async def test_cero_desactiva_la_expulsion(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "agregar_warn_db", AsyncMock(return_value=1))
        monkeypatch.setattr(mod, "contar_warns_db", AsyncMock(return_value=50))
        monkeypatch.setattr(
            mod, "obtener_config_guild",
            AsyncMock(return_value={"warns_para_kick": 0, "log_channel_id": None}),
        )
        usuario = _usuario(kick=AsyncMock())
        inter = _Interaction()
        cog = _cog()
        await cog.warn.callback(cog, inter, usuario, "spam")

        usuario.kick.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_si_no_puede_expulsar_lo_dice(self, monkeypatch):
        import discord

        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "agregar_warn_db", AsyncMock(return_value=1))
        monkeypatch.setattr(mod, "contar_warns_db", AsyncMock(return_value=5))
        monkeypatch.setattr(
            mod, "obtener_config_guild",
            AsyncMock(return_value={"warns_para_kick": 5, "log_channel_id": None}),
        )
        usuario = _usuario(kick=AsyncMock(side_effect=discord.errors.Forbidden(
            types.SimpleNamespace(status=403, reason="Forbidden"), "sin permiso")))
        inter = _Interaction()
        cog = _cog()
        await cog.warn.callback(cog, inter, usuario, "spam")

        embed = inter.enviados[0][1]["embed"]
        assert "no se pudo expulsar automáticamente" in embed.fields[-1].value


class TestCasosLimite:
    @pytest.mark.asyncio
    async def test_no_se_puede_warnear_a_un_bot(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "agregar_warn_db", AsyncMock(return_value=1))
        usuario = _usuario(bot=True, kick=AsyncMock())
        inter = _Interaction()
        cog = _cog()
        await cog.warn.callback(cog, inter, usuario, "spam")

        assert "bot" in _texto(inter.enviados[0])
        mod.agregar_warn_db.assert_not_awaited()
        usuario.kick.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_no_se_puede_warnearse_a_si_mismo(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "agregar_warn_db", AsyncMock(return_value=1))
        usuario = _usuario(id=5)
        inter = _Interaction()
        cog = _cog()
        await cog.warn.callback(cog, inter, usuario, "spam")

        assert "ti mismo" in _texto(inter.enviados[0])
        mod.agregar_warn_db.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_unwarn_comprueba_jerarquia(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "contar_warns_db", AsyncMock(return_value=1))
        monkeypatch.setattr(mod, "borrar_warn_db", AsyncMock(return_value=0))
        inter = _Interaction()
        cog = _cog()
        await cog.unwarn.callback(cog, inter, _usuario(id=5))

        assert "ti mismo" in _texto(inter.enviados[0])
        mod.borrar_warn_db.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_timeout_a_otro_bot_se_rechaza(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        usuario = _usuario(bot=True, timeout=AsyncMock())
        inter = _Interaction()
        cog = _cog()
        await cog.timeout.callback(cog, inter, usuario, 10, "spam")

        assert "bot" in _texto(inter.enviados[0])
        usuario.timeout.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_auto_kick_no_expulsa_al_owner(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "agregar_warn_db", AsyncMock(return_value=1))
        monkeypatch.setattr(mod, "contar_warns_db", AsyncMock(return_value=5))
        monkeypatch.setattr(
            mod, "obtener_config_guild",
            AsyncMock(return_value={"warns_para_kick": 5, "log_channel_id": None}),
        )
        inter = _Interaction()
        usuario = _usuario(id=inter.guild.owner_id, kick=AsyncMock())
        cog = _cog()
        await cog.warn.callback(cog, inter, usuario, "spam")

        usuario.kick.assert_not_awaited()
        embed = inter.enviados[0][1]["embed"]
        assert "no se pudo expulsar automáticamente" in embed.fields[-1].value

    @pytest.mark.asyncio
    async def test_auto_kick_no_expulsa_al_propio_bot(self):
        import cogs.moderacion as mod

        bot = types.SimpleNamespace(EMOJI_WARNING="!", user=types.SimpleNamespace(id=7))
        cog = mod.ModeracionCog(bot)
        usuario = _usuario(bot=True, kick=AsyncMock())
        inter = _Interaction()
        ok, _texto_fallo = await cog._auto_kick(inter, usuario, 5, "es")

        assert ok is False
        usuario.kick.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_warn_avisa_si_el_dm_falla(self, monkeypatch):
        import discord

        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "agregar_warn_db", AsyncMock(return_value=1))
        monkeypatch.setattr(mod, "contar_warns_db", AsyncMock(return_value=1))
        monkeypatch.setattr(
            mod, "obtener_config_guild",
            AsyncMock(return_value={"warns_para_kick": 5, "log_channel_id": None}),
        )
        fallo = discord.errors.Forbidden(
            types.SimpleNamespace(status=403, reason="Forbidden"), "cerrado")
        usuario = _usuario(send=AsyncMock(side_effect=fallo))
        inter = _Interaction()
        cog = _cog()
        await cog.warn.callback(cog, inter, usuario, "spam")

        embed = inter.enviados[0][1]["embed"]
        campo = next(f for f in embed.fields if f.name == "DM")
        assert "No se pudo avisar" in campo.value

    @pytest.mark.asyncio
    async def test_kick_avisa_si_el_dm_falla(self, monkeypatch):
        import discord

        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "obtener_config_guild", AsyncMock(return_value={}))
        fallo = discord.errors.Forbidden(
            types.SimpleNamespace(status=403, reason="Forbidden"), "cerrado")
        usuario = _usuario(send=AsyncMock(side_effect=fallo), kick=AsyncMock())
        inter = _Interaction()
        cog = _cog()
        await cog.kick.callback(cog, inter, usuario, "motivo")

        usuario.kick.assert_awaited_once()
        assert "expulsado" in _texto(inter.enviados[0])
        assert "No se pudo avisar" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_si_falla_el_kick_no_avisa_por_dm(self, monkeypatch):
        import discord

        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "obtener_config_guild", AsyncMock(return_value={}))
        fallo = discord.errors.Forbidden(
            types.SimpleNamespace(status=403, reason="Forbidden"), "sin permiso")
        usuario = _usuario(kick=AsyncMock(side_effect=fallo))
        inter = _Interaction()
        cog = _cog()
        await cog.kick.callback(cog, inter, usuario, "motivo")

        assert usuario.dms == []
        assert "Me faltan permisos" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_si_falla_el_auto_kick_no_avisa_por_dm(self, monkeypatch):
        import discord

        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(mod, "agregar_warn_db", AsyncMock(return_value=1))
        monkeypatch.setattr(mod, "contar_warns_db", AsyncMock(return_value=5))
        monkeypatch.setattr(
            mod, "obtener_config_guild",
            AsyncMock(return_value={"warns_para_kick": 5, "log_channel_id": None}),
        )
        fallo = discord.errors.Forbidden(
            types.SimpleNamespace(status=403, reason="Forbidden"), "sin permiso")
        usuario = _usuario(kick=AsyncMock(side_effect=fallo))
        inter = _Interaction()
        cog = _cog()
        await cog.warn.callback(cog, inter, usuario, "spam")

        assert not any("expulsado" in dm for dm in usuario.dms)


class TestPanel:
    @pytest.mark.asyncio
    async def test_el_panel_de_moderacion_ofrece_el_umbral(self, monkeypatch):
        import ui.panel as pan
        from core import config_schema as esq

        config = dict(esq.defaults())
        monkeypatch.setattr(pan, "obtener_config_guild", AsyncMock(return_value=config))
        guild = types.SimpleNamespace(id=1, get_channel=lambda cid: None)
        panel = await pan.PanelConfig.crear("moderacion", guild)

        selector = next(
            c for c in panel.children
            if getattr(c, "custom_id", "").endswith("warns_para_kick")
        )
        valores = [o.value for o in selector.options]
        assert "0" in valores and "5" in valores
        assert any(o.default and o.value == "5" for o in selector.options)

    @pytest.mark.asyncio
    async def test_el_valor_se_lee_legible(self):
        import ui.panel as pan
        from core import config_schema as esq

        clave = esq.POR_NOMBRE["warns_para_kick"]
        assert pan._legible(clave, 5, "es") == "5 avisos"
        assert pan._legible(clave, 1, "es") == "1 aviso"
        assert pan._legible(clave, 1, "en") == "1 warning"
        assert pan._legible(clave, 0, "en") == "Disabled"
