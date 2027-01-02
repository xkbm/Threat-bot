"""Pruebas de las funciones nuevas: i18n, moderación, análisis extra y reportes."""

from __future__ import annotations

import pathlib
import re
import string
import types
from unittest.mock import AsyncMock

import pytest

from core import i18n
from core.analisis_extra import analizar_archivo_extra, analizar_url_extra
from core.config_schema import ESQUEMA, POR_NOMBRE


class TestI18n:
    def test_idiomas_soportados(self):
        assert set(i18n.IDIOMAS) == {"es", "en", "pt", "fr", "de", "it"}

    @pytest.mark.parametrize("codigo,esperado", [
        ("es-ES", "es"), ("en-US", "en"), ("pt-BR", "pt"), ("fr", "fr"),
        ("de-DE", "de"), ("it-IT", "it"), ("ja", "es"), (None, "es"),
    ])
    def test_normalizar(self, codigo, esperado):
        assert i18n.normalizar(codigo) == esperado

    def test_traduce_y_cae_a_es(self):
        assert i18n.t("help.title", "en") == "Threat Help"
        assert i18n.t("help.title", "xx") == "Ayuda de Threat"
        assert i18n.t("clave.inexistente", "en") == "clave.inexistente"

    @staticmethod
    def _campos(texto: str):
        """Campos y especificadores de formato de una plantilla."""
        return {
            (campo, spec, conv)
            for _, campo, spec, conv in string.Formatter().parse(texto)
            if campo is not None
        }

    def test_cada_idioma_tiene_todas_las_claves_y_placeholders(self):
        base = set(i18n._TRADUCCIONES["es"])
        for lang in ("en", "pt", "fr", "de", "it"):
            traducido = i18n._TRADUCCIONES.get(lang)
            assert traducido, f"falta el idioma {lang}"
            assert set(traducido) == base, f"claves distintas en {lang}"
            for clave in base:
                es = i18n._TRADUCCIONES["es"][clave]
                valor = traducido[clave]
                assert isinstance(valor, str) and valor.strip(), f"vacía en {lang}:{clave}"
                assert self._campos(es) == self._campos(valor), (
                    f"placeholders o formato distinto en {lang}:{clave}"
                )
                assert i18n.t(clave, lang) != clave, f"clave sin traducir en {lang}:{clave}"

    def test_no_hay_claves_t_literales_sin_definir(self):
        """Toda llamada literal `t("clave")` del código existe en el diccionario."""
        patron = re.compile(r"""\bt\(\s*['"]([a-zA-Z0-9_.]+)['"]""")
        usadas: set[str] = set()
        raiz = pathlib.Path(__file__).resolve().parent.parent
        rutas = [raiz / "bot.py"]
        for carpeta in ("cogs", "core", "ui"):
            rutas.extend((raiz / carpeta).glob("*.py"))
        for ruta in rutas:
            if ruta.name.startswith("i18n"):
                continue
            usadas.update(patron.findall(ruta.read_text("utf-8", errors="ignore")))
        faltan = sorted(usadas - set(i18n._TRADUCCIONES["es"]))
        assert not faltan, f"claves usadas en t() sin traducir: {faltan}"

    def test_idioma_de_config(self):
        assert i18n.idioma_de_config({"language": "fr"}) == "fr"
        assert i18n.idioma_de_config({}) == "es"
        assert i18n.idioma_de_config(None) == "es"

    @pytest.mark.parametrize("lang,esperado", [
        ("es", "20,3 %"), ("pt", "20,3 %"), ("fr", "47,6 %"),
        ("de", "5,0 %"), ("it", "20,3 %"), ("en", "20.3%"),
    ])
    def test_porcentajes_localizados(self, lang, esperado):
        valor = 47.6 if lang == "fr" else (5.0 if lang == "de" else 20.3)
        assert i18n.formatear_porcentaje(valor, lang, 1) == esperado

    def test_nombre_de_marca_visible(self):
        from core.phishing import nombre_marca

        assert nombre_marca("discord") == "Discord"
        assert nombre_marca("epicgames") == "Epic Games"
        assert nombre_marca("Discord") == "Discord"

    def test_el_esquema_tiene_idioma(self):
        clave = POR_NOMBRE["language"]
        assert clave.default == "es"
        assert set(clave.opciones) == set(i18n.IDIOMAS)


class TestPanelIdioma:
    @pytest.mark.asyncio
    async def test_general_muestra_selector_de_idioma(self, monkeypatch):
        import ui.panel as panel_mod

        async def _config(_gid):
            return {"language": "es", "log_channel_id": None}

        monkeypatch.setattr(panel_mod, "obtener_config_guild", _config)
        guild = types.SimpleNamespace(id=123, text_channels=[], me=None)
        panel = await panel_mod.PanelConfig.crear("general", guild)
        SelectorIdioma = panel_mod.SelectorIdioma
        selectores = [h for h in panel.children if isinstance(h, SelectorIdioma)]
        assert selectores, "falta el selector de idioma en la sección general"
        valores = {o.value for o in selectores[0].options}
        assert valores == set(i18n.IDIOMAS)


class TestAnalisisExtra:
    def test_acortador(self):
        assert "acortador" in analizar_url_extra("https://bit.ly/abc")

    def test_ip_publica(self):
        assert "ip_publica" in analizar_url_extra("http://8.8.8.8/login")

    def test_ip_privada_no_es_senal(self):
        assert "ip_publica" not in analizar_url_extra("http://192.168.1.1/")

    def test_estafa_nitro(self):
        assert "estafa_nitro" in analizar_url_extra("https://free-nitro.example/claim")

    def test_ruta_login(self):
        assert "ruta_login" in analizar_url_extra("https://example.com/login")

    def test_url_normal_sin_senales(self):
        assert analizar_url_extra("https://example.com/") == []

    @pytest.mark.parametrize("nombre,senal", [
        ("factura.exe", "extension_peligrosa"),
        ("documento.docm", "macro"),
        ("foto.jpg.exe", "extension_peligrosa"),
        ("foto.jpg.exe", "doble_extension_extra"),
        ("foto.png", None),
    ])
    def test_archivos(self, nombre, senal):
        senales = analizar_archivo_extra(nombre)
        if senal is None:
            assert senales == []
        else:
            assert senal in senales

    def test_los_textos_de_senal_estan_traducidos(self):
        for codigo in ("acortador", "estafa_nitro", "extension_peligrosa"):
            for lang in i18n.IDIOMAS:
                texto = i18n.t(f"extra.signal.{codigo}", lang)
                assert texto != f"extra.signal.{codigo}"
                assert texto


class TestAvisoPhishing:
    @pytest.mark.asyncio
    async def test_el_aviso_dice_la_marca_suplantada(self):
        from core.senales import Elemento, Senales
        from core.veredictos import Veredicto
        from ui.message_handler import _construir_embed_unificado

        senales = Senales()
        senales.anadir(Elemento(
            nombre="https://dlscord-gift.com/login",
            tipo="url",
            veredicto=Veredicto.PHISHING,
            detalle_contenido="**Discord** aparece incrustado en `dlscord-gift`",
            modelos={"marca": "Discord"},
        ))
        mensaje = types.SimpleNamespace(author=types.SimpleNamespace(mention="<@42>"))
        embed = await _construir_embed_unificado(mensaje, senales)
        urls = next(f for f in embed.fields if "URLs" in f.name)
        assert "Discord" in urls.value
        assert "suplanta" in urls.value.lower()

        embed_en = await _construir_embed_unificado(mensaje, senales, "en")
        urls_en = next(f for f in embed_en.fields if "URLs" in f.name)
        assert "impersonates **Discord**" in urls_en.value

    def test_la_razon_del_phishing_se_traduce(self):
        from core.phishing import detectar, traducir_razon

        resultado = detectar("https://dlscord-gift.com/login")
        assert resultado.es_phishing and resultado.clave
        esperado_fragmento = {
            "es": "El dominio",
            "en": "The domain",
            "pt": "O domínio",
            "fr": "Le domaine",
            "de": "Die Domain",
            "it": "Il dominio",
        }
        for lang, fragmento in esperado_fragmento.items():
            texto = traducir_razon(resultado, lang)
            assert texto.startswith(fragmento), (lang, texto)
            assert "dlscord-gift" in texto
            assert "discord" in texto.lower()

    @pytest.mark.asyncio
    async def test_setup_traduce_los_valores(self, monkeypatch):
        import cogs.configuracion as mod

        config = {"language": "en", "strict_mode": False, "auto_scan_enabled": True,
                  "detectar_phishing": True, "whitelist": [], "log_channel_id": None}
        monkeypatch.setattr(mod, "idioma_de_interaccion", AsyncMock(return_value="en"))
        monkeypatch.setattr(mod, "obtener_config_guild", AsyncMock(return_value=config))
        cog = mod.ConfiguracionCog(types.SimpleNamespace(EMOJI_SHIELD="s", EMOJI_INCORRECTO="x"))
        inter = _Interaction()
        await cog.puesta_en_marcha.callback(cog, inter)
        embed = inter.enviados[0][1]["embed"]
        texto = " | ".join(f"{f.name}: {f.value}" for f in embed.fields)
        assert "Enabled" in texto
        assert "Activado" not in texto and "No configurado" not in texto


class _Resp:
    def __init__(self):
        self.enviados = []

    async def defer(self, **kwargs):
        return None

    async def send_message(self, *args, **kwargs):
        self.enviados.append((args, kwargs))


class _Followup:
    def __init__(self, sink):
        self.sink = sink

    async def send(self, *args, **kwargs):
        self.sink.append((args, kwargs))


class _Interaction:
    def __init__(self, guild=True):
        self.guild = types.SimpleNamespace(
            id=99, name="Servidor", owner_id=1, get_channel=lambda _id: None,
            get_member=lambda _id: None, me=None,
        ) if guild else None
        self.guild_id = 99 if guild else None
        self.user = types.SimpleNamespace(id=5, mention="<@5>")
        self.locale = "es-ES"
        self.response = _Resp()
        self.enviados = []
        self.followup = _Followup(self.enviados)


class _Miembro:
    def __init__(self, id=7):
        self.id = id
        self.mention = f"<@{id}>"
        self.top_role = 0
        self.dms = []

    async def send(self, texto):
        self.dms.append(texto)

    async def timeout(self, *args, **kwargs):
        return None

    async def kick(self, **kwargs):
        return None

    async def ban(self, **kwargs):
        return None


def _texto(enviado):
    args, kwargs = enviado
    return kwargs.get("content") or (args[0] if args else "")


class TestModeracion:
    @pytest.mark.asyncio
    async def test_warn_guarda_y_responde(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "agregar_warn_db", AsyncMock(return_value=1))
        monkeypatch.setattr(mod, "contar_warns_db", AsyncMock(return_value=2))
        monkeypatch.setattr(mod, "obtener_config_guild", AsyncMock(return_value={}))

        cog = mod.ModeracionCog(types.SimpleNamespace(EMOJI_WARNING="!", user=None))
        inter = _Interaction()
        usuario = _Miembro()
        await cog.warn.callback(cog, inter, usuario, "spam")

        assert inter.enviados, "no respondió"
        assert "Aviso" in inter.enviados[0][1]["embed"].title
        assert usuario.dms

    @pytest.mark.asyncio
    async def test_warnings_sin_avisos(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "listar_warns_db", AsyncMock(return_value=[]))
        monkeypatch.setattr(mod, "contar_warns_db", AsyncMock(return_value=0))
        cog = mod.ModeracionCog(types.SimpleNamespace(EMOJI_WARNING="!"))
        inter = _Interaction()
        await cog.warnings.callback(cog, inter, _Miembro())
        assert "no tiene avisos" in inter.enviados[0][1]["embed"].description

    @pytest.mark.asyncio
    async def test_unwarn_sin_avisos(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "contar_warns_db", AsyncMock(return_value=0))
        cog = mod.ModeracionCog(types.SimpleNamespace(EMOJI_WARNING="!"))
        inter = _Interaction()
        await cog.unwarn.callback(cog, inter, _Miembro())
        assert "no tiene avisos" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_timeout_duracion_invalida(self, monkeypatch):
        import cogs.moderacion as mod

        cog = mod.ModeracionCog(types.SimpleNamespace(EMOJI_WARNING="!"))
        inter = _Interaction()
        await cog.timeout.callback(cog, inter, _Miembro(), 0)
        assert "40320" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_kick_llama_a_discord(self, monkeypatch):
        import cogs.moderacion as mod

        monkeypatch.setattr(mod, "obtener_config_guild", AsyncMock(return_value={}))
        usuario = _Miembro()
        usuario.kick = AsyncMock()
        cog = mod.ModeracionCog(types.SimpleNamespace(EMOJI_WARNING="!", user=None))
        inter = _Interaction()
        inter.guild.owner_id = 1
        await cog.kick.callback(cog, inter, usuario, "motivo")
        usuario.kick.assert_awaited_once()
        assert "expulsado" in _texto(inter.enviados[0])

    @pytest.mark.asyncio
    async def test_no_puede_sancionarse_a_si_mismo(self, monkeypatch):
        import cogs.moderacion as mod

        cog = mod.ModeracionCog(types.SimpleNamespace(EMOJI_WARNING="!", user=None))
        inter = _Interaction()
        usuario = _Miembro(id=5)
        await cog.kick.callback(cog, inter, usuario, None)
        assert "ti mismo" in _texto(inter.enviados[0])

    def test_comandos_exigen_manage_messages(self):
        import cogs.moderacion as mod

        for nombre in ("warn", "unwarn", "warnings", "kick", "ban", "timeout",
                       "untimeout"):
            comando = getattr(mod.ModeracionCog, nombre)
            assert comando.default_permissions is not None
            assert comando.default_permissions.manage_messages


class TestStatsYReport:
    @pytest.mark.asyncio
    async def test_report_sin_datos(self, monkeypatch):
        import cogs.stats as stats_mod

        monkeypatch.setattr(stats_mod, "idioma_de_interaccion", AsyncMock(return_value="es"))
        monkeypatch.setattr(
            "core.database.resumen_eventos_db",
            AsyncMock(return_value={"total": 0, "por_veredicto": {}, "top_usuarios": [], "top_canales": []}),
        )
        bot = types.SimpleNamespace(EMOJI_STATS="s", EMOJI_WARNING="w", EMOJI_GUARDIAN="g", EMOJI_LINK="l")
        cog = stats_mod.EstadisticasCog(bot)
        inter = _Interaction()
        await cog.report_command.callback(cog, inter, None)
        assert inter.enviados
        embed = inter.enviados[0][1]["embed"]
        assert "No hay actividad" in embed.fields[0].value

    @pytest.mark.asyncio
    async def test_update_stats_por_guild(self, monkeypatch):
        from core import guild_config, database, state

        llamadas = []

        async def _falso(guild_id, key):
            llamadas.append((guild_id, key))

        monkeypatch.setattr(database, "incrementar_stat_guild_db", _falso)
        state.bot = types.SimpleNamespace(guilds_data={})
        await guild_config.update_stats(42, "malicioso")
        assert (42, "total_analisis") in llamadas
        assert (42, "maliciosos") in llamadas
