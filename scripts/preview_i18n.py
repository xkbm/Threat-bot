"""Genera una vista previa HTML de los textos y embeds del bot en los 6 idiomas.

Uso:
    uv run --no-project python scripts/preview_i18n.py
    uv run --no-project python scripts/preview_i18n.py --out ruta/preview.html

No necesita token, red ni base de datos: usa dobles ligeros de Discord y
construye los embeds con el mismo código que ejecuta el bot. Sirve para que
una persona revise de un vistazo la redacción de cada idioma.
"""

from __future__ import annotations

import argparse
import asyncio
import html
import re
import sys
import tempfile
import types
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

from core import config_schema as esq  # noqa: E402
from core import state  # noqa: E402
from core.analisis_extra import analizar_archivo_extra  # noqa: E402
from core.i18n import IDIOMAS, t  # noqa: E402
from core.senales import Elemento, Senales  # noqa: E402
from core.veredictos import Veredicto  # noqa: E402


class _Respuesta:
    def __init__(self, inter):
        self.inter = inter
        self.done = False

    async def defer(self, **kwargs):
        self.done = True
        return None

    def is_done(self):
        return self.done

    async def send_message(self, *args, **kwargs):
        self.done = True
        self.inter.salida.append(("send_message", args, kwargs))


class _Followup:
    def __init__(self, inter):
        self.inter = inter

    async def send(self, *args, **kwargs):
        self.inter.salida.append(("followup", args, kwargs))


class Interaccion:
    def __init__(self, lang: str, guild=None):
        self.guild = guild
        self.guild_id = getattr(guild, "id", None)
        self.channel = types.SimpleNamespace(id=10)
        self.user = types.SimpleNamespace(id=5, mention="<@5>", top_role=0)
        self.locale = lang
        self.salida: list[tuple] = []
        self.response = _Respuesta(self)
        self.followup = _Followup(self)

    async def edit_original_response(self, **kwargs):
        self.salida.append(("edit", (), kwargs))


def _bot():
    from core import config as cfg
    nombres = [
        "CORRECTO", "INCORRECTO", "ERROR", "WARNING", "LINK", "LUPA", "STATS",
        "WHITELIST", "SHIELD", "FINGERPRINT", "GUARDIAN", "NSFW", "RESTRINGIDO",
        "PHISHING", "KEY", "LOADING", "FILE", "REPLY", "CLEAN", "BAN", "KICK",
        "GITHUB", "COOLDOWN",
    ]
    bot = types.SimpleNamespace(guilds_data={}, user=types.SimpleNamespace(id=999))
    for nombre in nombres:
        setattr(bot, f"EMOJI_{nombre}", getattr(cfg, f"EMOJI_{nombre}", ""))
    bot.EMOJI_CORRECTO = getattr(cfg, "EMOJI_CORRECTO", "")
    bot.barra_porcentaje = lambda pct, longitud=20: "█" * max(1, int(pct / 5)) + "░" * max(0, 19 - int(pct / 5))
    bot.vt_key_count = 1
    bot.se_key_count = 1
    bot.vt_key_total_requests = {"k": 0}
    bot.vt_key_usage = {"k": []}
    bot.vt_key_daily_usage = {"k": {"count": 120, "date": __import__("time").strftime("%Y-%m-%d", __import__("time").gmtime())}}
    bot.se_key_total_requests = {"k": 0}
    bot.se_key_daily_usage = {"k": {"count": 45, "date": __import__("time").strftime("%Y-%m-%d", __import__("time").gmtime())}}
    bot.obtener_stats_globales = lambda: {
        "total_analisis": 1240, "seguros": 980, "sospechosos": 85,
        "maliciosos": 62, "nsfw": 48, "restringidos": 30, "phishing": 27,
        "errores": 8, "ignorados": 120,
    }
    return bot


async def _embed_help(lang: str, bot):
    import cogs.help as mod
    cog = mod.HelpCog(bot)
    inter = Interaccion(lang, guild=types.SimpleNamespace(id=101, name="Comunidad"))
    state.bot = types.SimpleNamespace(guilds_data={101: {"language": lang}})
    await cog.help_command.callback(cog, inter)
    return _ultimo_embed(inter)


async def _embed_setup(lang: str, bot):
    import cogs.configuracion as mod
    config = esq.defaults()
    config["language"] = lang
    config["strict_mode"] = False
    config["whitelist"] = ["ejemplo.com", "midominio.org"]

    async def _config(_gid):
        return config

    original = mod.obtener_config_guild
    mod.obtener_config_guild = _config
    try:
        cog = mod.ConfiguracionCog(bot)
        inter = Interaccion(lang, guild=types.SimpleNamespace(id=101, name="Comunidad"))
        await cog.puesta_en_marcha.callback(cog, inter)
        return _ultimo_embed(inter)
    finally:
        mod.obtener_config_guild = original


async def _embed_stats(lang: str, bot):
    import cogs.stats as mod
    import core.database as db

    async def _stats_guild(_gid):
        return {
            "total_analisis": 310, "seguros": 240, "sospechosos": 22,
            "maliciosos": 18, "nsfw": 12, "restringidos": 7, "phishing": 9,
            "errores": 2, "ignorados": 30,
        }

    async def _noop(*args, **kwargs):
        return None

    original_guild = db.obtener_stats_guild_db
    original_prompt = mod.maybe_send_review_prompt
    db.obtener_stats_guild_db = _stats_guild
    mod.maybe_send_review_prompt = _noop
    state.bot = types.SimpleNamespace(guilds_data={101: {"language": lang}})
    try:
        cog = mod.EstadisticasCog(bot)
        inter = Interaccion(lang, guild=types.SimpleNamespace(id=101, name="Comunidad"))
        await cog.stats_command.callback(cog, inter)
        return _ultimo_embed(inter)
    finally:
        db.obtener_stats_guild_db = original_guild
        mod.maybe_send_review_prompt = original_prompt


async def _embed_report(lang: str, bot):
    import cogs.stats as mod
    import core.database as db

    async def _resumen(_gid, _dias=7):
        return {
            "total": 42,
            "por_veredicto": {"malicioso": 6, "phishing": 4, "nsfw": 3,
                              "restringido": 2, "sospechoso": 5, "seguro": 22},
            "top_usuarios": [("123456789012345678", 7), ("234567890123456789", 4)],
            "top_canales": [("345678901234567890", 9), ("456789012345678901", 5)],
            "eventos": 42,
        }

    original = db.resumen_eventos_db
    db.resumen_eventos_db = _resumen
    state.bot = types.SimpleNamespace(guilds_data={101: {"language": lang}})
    try:
        cog = mod.EstadisticasCog(bot)
        guild = types.SimpleNamespace(id=101, name=NOMBRE_GUILD[lang])
        inter = Interaccion(lang, guild=guild)
        await cog.report_command.callback(cog, inter, None)
        return _ultimo_embed(inter)
    finally:
        db.resumen_eventos_db = original


async def _embed_phishing(lang: str):
    from core.phishing import detectar, traducir_razon
    from ui.message_handler import _construir_embed_unificado

    url = "https://dlscord-gift.com/login"
    resultado = detectar(url)
    senales = Senales()
    senales.anadir(Elemento(
        nombre=url,
        tipo="url",
        veredicto=Veredicto.PHISHING,
        detalle_contenido=traducir_razon(resultado, lang),
        modelos={"marca": resultado.marca},
    ))
    mensaje = types.SimpleNamespace(author=types.SimpleNamespace(mention="<@42>"))
    return await _construir_embed_unificado(mensaje, senales, lang)


async def _embed_analisis(lang: str):
    from ui.message_handler import _construir_embed_unificado

    senales = Senales()
    senales.anadir(Elemento(
        nombre="https://bit.ly/oferta-free-nitro",
        tipo="url",
        veredicto=Veredicto.SOSPECHOSO,
        mal=0,
        modelos={},
    ))
    senales.anadir(Elemento(
        nombre="factura.pdf.exe",
        tipo="file",
        veredicto=Veredicto.MALICIOSO,
        mal=12,
        detalle_contenido="",
        modelos={},
    ))
    mensaje = types.SimpleNamespace(author=types.SimpleNamespace(mention="<@42>"))
    return await _construir_embed_unificado(mensaje, senales, lang)


async def _embed_warn(lang: str, bot):
    import cogs.moderacion as mod

    async def _agregar(*args, **kwargs):
        return 1

    async def _contar(*args, **kwargs):
        return 2

    async def _config(_gid):
        return {"language": lang, "log_channel_id": None}

    originales = (
        mod.agregar_warn_db, mod.contar_warns_db, mod.obtener_config_guild,
    )
    mod.agregar_warn_db = _agregar
    mod.contar_warns_db = _contar
    mod.obtener_config_guild = _config
    try:
        cog = mod.ModeracionCog(bot)
        guild = types.SimpleNamespace(id=101, name="Comunidad", owner_id=1, me=None,
                                      get_channel=lambda _id: None, get_member=lambda _id: None)
        inter = Interaccion(lang, guild=guild)
        usuario = types.SimpleNamespace(
            id=77, mention="<@77>", top_role=0,
            send=types.SimpleNamespace(__call__=None),
        )

        async def _dm(_texto):
            return None

        usuario.send = _dm
        await cog.warn.callback(cog, inter, usuario, MOTIVOS[lang])
        return _ultimo_embed(inter)
    finally:
        mod.agregar_warn_db, mod.contar_warns_db, mod.obtener_config_guild = originales


async def _embed_panel(lang: str):
    import ui.panel as mod

    config = esq.defaults()
    config["language"] = lang

    async def _config(_gid):
        return config

    original = mod.obtener_config_guild
    mod.obtener_config_guild = _config
    try:
        guild = types.SimpleNamespace(id=101, text_channels=[], me=None)
        panel = await mod.PanelConfig.crear("general", guild)
        return await panel.embed()
    finally:
        mod.obtener_config_guild = original


ETIQUETAS: dict[str, list[str]] = {
    "es": [
        "Ayuda (/help)", "Estado (/setup)", "Estadísticas (/stats)",
        "Reporte (/report)", "Aviso de suplantación de marca",
        "Análisis de mensaje con señales extra", "Moderación (/warn)",
        "Panel (/settings · General)",
    ],
    "en": [
        "Help (/help)", "Status (/setup)", "Statistics (/stats)",
        "Report (/report)", "Brand impersonation notice",
        "Message analysis with extra signals", "Moderation (/warn)",
        "Panel (/settings · General)",
    ],
    "pt": [
        "Ajuda (/help)", "Estado (/setup)", "Estatísticas (/stats)",
        "Relatório (/report)", "Aviso de falsificação de marca",
        "Análise de mensagem com sinais extra", "Moderação (/warn)",
        "Painel (/settings · Geral)",
    ],
    "fr": [
        "Aide (/help)", "État (/setup)", "Statistiques (/stats)",
        "Rapport (/report)", "Alerte d'usurpation de marque",
        "Analyse de message avec signaux supplémentaires", "Modération (/warn)",
        "Panneau (/settings · Général)",
    ],
    "de": [
        "Hilfe (/help)", "Status (/setup)", "Statistiken (/stats)",
        "Bericht (/report)", "Hinweis auf Marken-Imitation",
        "Nachrichtenanalyse mit zusätzlichen Signalen", "Moderation (/warn)",
        "Panel (/settings · Allgemein)",
    ],
    "it": [
        "Guida (/help)", "Stato (/setup)", "Statistiche (/stats)",
        "Report (/report)", "Avviso di impersonificazione di marca",
        "Analisi del messaggio con segnali extra", "Moderazione (/warn)",
        "Pannello (/settings · Generale)",
    ],
}

NOMBRE_GUILD: dict[str, str] = {
    "es": "Comunidad de Prueba",
    "en": "Test Community",
    "pt": "Comunidade de Teste",
    "fr": "Communauté de test",
    "de": "Test-Community",
    "it": "Community di test",
}

MOTIVOS: dict[str, str] = {
    "es": "Spam repetido en el canal",
    "en": "Repeated spam in the channel",
    "pt": "Spam repetido no canal",
    "fr": "Spam répété dans le salon",
    "de": "Wiederholter Spam im Kanal",
    "it": "Spam ripetuto nel canale",
}


async def construir(lang: str):
    bot = _bot()
    embeds = [
        await _embed_help(lang, bot),
        await _embed_setup(lang, bot),
        await _embed_stats(lang, bot),
        await _embed_report(lang, bot),
        await _embed_phishing(lang),
        await _embed_analisis(lang),
        await _embed_warn(lang, bot),
        await _embed_panel(lang),
    ]
    return list(zip(ETIQUETAS[lang], embeds))


def _ultimo_embed(inter):
    for origen, args, kwargs in reversed(inter.salida):
        if "embed" in kwargs and kwargs["embed"] is not None:
            return kwargs["embed"]
        if origen == "send_message" and args and hasattr(args[0], "title"):
            return args[0]
    raise RuntimeError("la interacción no devolvió ningún embed")


def _md(texto: str) -> str:
    """Markdown mínimo de Discord para que la vista previa se lea cómoda."""
    texto = html.escape(texto or "")
    texto = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", texto, flags=re.S)
    texto = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", texto)
    texto = re.sub(r"`([^`\n]+)`", r"<code>\1</code>", texto)
    texto = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r'<a href="\2">\1</a>', texto)
    return texto.replace("\n", "<br>")


def _embed_html(embed) -> str:
    partes = [f'<div class="titulo">{_md(embed.title or "")}</div>']
    if embed.description:
        partes.append(f'<div class="descripcion">{_md(embed.description)}</div>')
    if embed.fields:
        partes.append('<div class="campos">')
        for campo in embed.fields:
            inline = " inline" if campo.inline else ""
            partes.append(
                f'<div class="campo{inline}"><div class="campo-nombre">{_md(campo.name)}</div>'
                f'<div class="campo-valor">{_md(campo.value)}</div></div>'
            )
        partes.append("</div>")
    if embed.footer and embed.footer.text:
        partes.append(f'<div class="pie">{_md(embed.footer.text)}</div>')
    color = embed.color.value if embed.color else 0x2B2B31
    borde = f"#{color:06x}"
    return f'<div class="embed" style="border-left-color:{borde}">' + "".join(partes) + "</div>"


def generar_html(datos_por_idioma, titulo="Threat · vista previa de idiomas") -> str:
    nav = " ".join(
        f'<a href="#{codigo}">{html.escape(nombre)}</a>'
        for codigo, nombre in IDIOMAS.items()
    )
    secciones = []
    for codigo, nombre in IDIOMAS.items():
        tarjetas = []
        for nombre_muestra, embed in datos_por_idioma[codigo]:
            tarjetas.append(
                f'<article class="muestra"><h3>{html.escape(nombre_muestra)}</h3>'
                f'{_embed_html(embed)}</article>'
            )
        secciones.append(
            f'<section id="{codigo}"><h2>{html.escape(nombre)} <span>{codigo}</span></h2>'
            f'<div class="rejilla">{"".join(tarjetas)}</div></section>'
        )
    return f"""<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(titulo)}</title>
<style>
  :root {{ color-scheme: dark; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; background: #0b0b0d; color: #ffffff;
         font-family: "gg sans", "Segoe UI", system-ui, sans-serif; }}
  header {{ padding: 28px 32px 12px; border-bottom: 1px solid #222228; }}
  h1 {{ margin: 0 0 12px; font-size: 24px; }}
  nav a {{ color: #bdb29c; text-decoration: none; margin-right: 16px; font-size: 14px; }}
  nav a:hover {{ color: #34d399; }}
  main {{ padding: 20px 32px 32px; }}
  footer {{ padding: 18px 32px 40px; color: #9a9aa4; font-size: 12px;
            border-top: 1px solid #222228; }}
  section {{ margin-top: 34px; }}
  h2 {{ font-size: 21px; margin: 0 0 14px; }}
  h2 span {{ color: #bdb29c; font-weight: 400; font-size: 14px; margin-left: 6px; }}
  .rejilla {{ display: grid; grid-template-columns: repeat(auto-fit,minmax(360px,1fr)); gap: 18px; }}
  .muestra {{ background: #121216; border: 1px solid #222228; border-radius: 10px; padding: 14px; }}
  .muestra h3 {{ margin: 0 0 10px; font-size: 13px; font-weight: 500; color: #bdb29c; }}
  .embed {{ background: #1e1e24; border-left: 4px solid #2b2b31; border-radius: 6px;
            padding: 14px 16px; font-size: 13px; line-height: 1.45; }}
  .titulo {{ font-weight: 700; font-size: 15px; margin-bottom: 6px; }}
  .descripcion {{ color: #e8e8ec; margin-bottom: 10px; }}
  .campos {{ display: flex; flex-wrap: wrap; gap: 8px 18px; margin-top: 8px; }}
  .campo {{ flex: 1 1 100%; min-width: 0; }}
  .campo.inline {{ flex: 0 1 calc(33% - 18px); }}
  .campo-nombre {{ font-weight: 600; margin-bottom: 2px; }}
  .campo-valor {{ color: #d7d7dd; }}
  code {{ background: #111116; padding: 1px 4px; border-radius: 3px; font-size: 12px; }}
  a {{ color: #34d399; }}
  .pie {{ color: #9a9aa4; font-size: 11px; margin-top: 10px; border-top: 1px solid #2c2c34; padding-top: 6px; }}
</style>
</head>
<body>
<header>
  <h1>{html.escape(titulo)}</h1>
  <nav>{nav}</nav>
</header>
<main>{"".join(secciones)}</main>
<footer>Threat · i18n preview · 6 languages · 48 embeds · end</footer>
</body>
</html>
"""


async def main() -> None:
    parser = argparse.ArgumentParser(description="Vista previa de embeds del bot por idioma")
    parser.add_argument("--out", default=None, help="Ruta del HTML de salida")
    args = parser.parse_args()
    out = Path(args.out) if args.out else Path(tempfile.gettempdir()) / "opencode" / "preview_i18n.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    datos = {}
    for codigo in IDIOMAS:
        datos[codigo] = await construir(codigo)
    out.write_text(generar_html(datos), "utf-8")
    print(f"Vista previa generada: {out}")
    total = sum(len(v) for v in datos.values())
    print(f"{len(datos)} idiomas · {total} embeds de ejemplo")


if __name__ == "__main__":
    asyncio.run(main())
