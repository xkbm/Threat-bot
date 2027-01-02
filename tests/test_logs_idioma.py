"""Los logs de amenaza salen en el idioma del servidor."""

from __future__ import annotations

import types

import pytest

from ui import embed as emb
from ui.views import LogActionView


def _usuario():
    return types.SimpleNamespace(id=42, mention="<@42>")


def test_embed_de_amenaza_en_ingles():
    e = emb.amenaza("URL", "http://x", "3 detections", _usuario(),
                    veredicto="malicioso", lang="en")
    assert e.title.endswith("Threat detected")
    assert "malicious" in (e.description or "").lower()
    nombres = [f.name for f in e.fields]
    assert any("User" in n for n in nombres)
    assert any("Details" in n for n in nombres)
    assert "Threat · URL" in (e.footer.text or "")


def test_embed_nsfw_en_frances():
    e = emb.nsfw("Image NSFW", "foto.png", "Nudité 90%", _usuario(), lang="fr")
    assert e.title.endswith("Contenu NSFW détecté")
    assert any("Utilisateur" in f.name for f in e.fields)
    assert "NSFW · Image NSFW" in (e.footer.text or "")


def test_embed_agrupado_en_aleman():
    detecciones = [
        ("URL", "https://a.test/1", "3 Erkennungen", "url:1"),
        ("URL", "https://a.test/2", "4 Erkennungen", "url:2"),
    ]
    e = emb.amenaza_agrupada(detecciones, _usuario(), lang="de")
    assert "2 Erkennungen" in e.title
    assert any("Nutzer" in f.name for f in e.fields)
    assert any("Details" in f.name for f in e.fields)
    assert "Bedrohung · 2 Erkennungen" in (e.footer.text or "")


def test_botones_del_log_en_ingles():
    v = LogActionView(1, 42, "url:x", lang="en")
    assert v.banear_btn.label == "Ban user"
    assert v.kick_btn.label == "Kick user"
    assert v.ignorar_btn.label == "Ignore (remove infraction)"


@pytest.mark.asyncio
async def test_enviar_log_guild_usa_el_idioma_del_servidor():
    import api.virustotal as vt
    from core import state

    enviados = []

    class _Canal:
        id = 777

        async def send(self, embed=None, view=None, **k):
            enviados.append((embed, view))
            return types.SimpleNamespace(id=1)

    original = state.bot
    state.bot = types.SimpleNamespace(
        guilds_data={1: {"log_channel_id": 777, "avisar_amenazas": True,
                         "language": "en"}},
        get_channel=lambda cid: _Canal(),
    )
    try:
        await vt.enviar_log_guild(
            1, "URL", "http://x", "3 detections",
            types.SimpleNamespace(id=42, mention="<@42>"),
            veredicto="malicioso",
        )
    finally:
        state.bot = original

    assert enviados, "no se envió el log"
    embed, view = enviados[0]
    assert embed.title.endswith("Threat detected")
    assert any("User" in f.name for f in embed.fields)
    assert not any("Usuario" in f.name for f in embed.fields)
    assert view is not None and view.banear_btn.label == "Ban user"
