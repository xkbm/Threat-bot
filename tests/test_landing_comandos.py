"""La landing no puede anunciar un comando que no exista."""

import os
import pathlib
import re

import pytest

RAIZ = pathlib.Path(__file__).resolve().parent.parent
PAGINAS = ["index", "thanks", "terminos", "privacidad", "404"]

NO_COMANDOS = {
    "thanks",
    "404",
    "terminos",
    "privacidad",
}

MENCION = re.compile(r"(?<![\w./])/([a-z][a-z0-9_-]{1,40})(?![-\w]|\.[a-z0-9]{1,4}\b)")

COMANDOS_MUERTOS_CONOCIDOS = {
    "setlogchannel", "strictmode", "silentmode", "autoscan",
    "whitelist", "disablelogchannel",
}

def _mencionados(pagina: str) -> set[str]:
    texto = (RAIZ / "landing" / "src" / "pages" / f"{pagina}.astro").read_text("utf-8")
    texto = re.sub(r"https?://\S+", " ", texto)
    texto = re.sub(r"</?[a-zA-Z][\w-]*", " ", texto)
    return {m for m in MENCION.findall(texto)} - NO_COMANDOS

def _bot():
    """El bot de `bot.py` con los cogs cargados, que es lo que puebla el árbol."""
    import sys

    from tests import test_arranque

    cargar = getattr(test_arranque._bot_cargado, "__wrapped__", test_arranque._bot_cargado)
    bot = cargar()
    return bot

async def _comandos_existentes() -> set[str]:
    bot = _bot()
    for archivo in sorted(os.listdir(RAIZ / "cogs")):
        if archivo.endswith(".py") and not archivo.startswith("_"):
            nombre = f"cogs.{archivo[:-3]}"
            if nombre not in bot.extensions:
                await bot.load_extension(nombre)
    return {c.name for c in bot.tree.get_commands()}

@pytest.mark.parametrize("pagina", PAGINAS)
@pytest.mark.asyncio
async def test_la_pagina_no_anuncia_comandos_muertos(pagina):
    existen = await _comandos_existentes()

    for nombre in sorted(_mencionados(pagina)):
        assert nombre in existen, (
            f"{pagina}.astro anuncia /{nombre}, que ya no existe. "
            f"Comandos reales: {sorted(existen)}. "
            f"Si es una ruta de la landing, va en NO_COMANDOS con su motivo."
        )

def test_el_guard_encuentra_de_verdad():
    """Un guard que no encuentra nada no es un guard."""
    assert _mencionados("thanks"), "el regex dejó de encontrar comandos"

def test_los_comandos_muertos_conocidos_siguen_muertos():
    """Que la lista de comandos muertos documentada siga siendo cierta."""
    texto = (RAIZ / "cogs" / "help.py").read_text("utf-8")
    for muerto in COMANDOS_MUERTOS_CONOCIDOS:
        assert f"/{muerto}" not in texto, f"/help volvió a anunciar /{muerto}"