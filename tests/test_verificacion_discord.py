"""El archivo de verificación por HTTP de Discord (/.well-known/discord) existe con el token."""

from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
ARCHIVO = RAIZ / "landing" / "public" / ".well-known" / "discord"

TOKEN = "dh=2a4f5f4657bfaca4753e3f2268c3673cc9f2b2eb"


def test_existe_y_coincide():
    assert ARCHIVO.is_file(), f"falta {ARCHIVO}"
    assert ARCHIVO.read_text("utf-8").strip() == TOKEN
