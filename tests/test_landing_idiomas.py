"""La landing tiene versiones en inglés, portugués, francés, alemán e italiano."""

from __future__ import annotations

import html
import pathlib
import re

import pytest

RAIZ = pathlib.Path(__file__).resolve().parent.parent
LANDING = RAIZ / "landing"
PAGES = LANDING / "src" / "pages"
DIST = LANDING / "dist"

IDIOMAS = ["en", "pt", "fr", "de", "it"]

TEXTOS_CLAVE = {
    "en": [
        "Nobody",
        "Four possible alerts in the channel",
        "Add to Discord",
        "Privacy policy",
        "Terms of service",
    ],
    "pt": [
        "Ninguém",
        "Quatro avisos possíveis no canal",
        "Adicionar ao Discord",
        "Política de privacidade",
        "Termos de serviço",
    ],
    "fr": [
        "Personne ne",
        "Quatre alertes possibles dans le salon",
        "Ajouter à Discord",
        "Politique de confidentialité",
        "Conditions d'utilisation",
    ],
    "de": [
        "Niemand",
        "Vier mögliche Warnungen im Kanal",
        "Zu Discord hinzufügen",
        "Datenschutzerklärung",
        "Nutzungsbedingungen",
    ],
    "it": [
        "Nessuno",
        "Quattro avvisi possibili nel canale",
        "Aggiungi a Discord",
        "Informativa sulla privacy",
        "Termini di servizio",
    ],
}


@pytest.mark.parametrize("idioma", IDIOMAS)
def test_existen_las_paginas_de_cada_idioma(idioma: str) -> None:
    for pagina in ("index.astro", "privacidad.astro", "terminos.astro"):
        ruta = PAGES / idioma / pagina
        assert ruta.is_file(), f"falta la página {ruta.relative_to(RAIZ)}"


def test_el_layout_tiene_hreflang_canonical_y_locales() -> None:
    layout = (LANDING / "src" / "layouts" / "BaseLayout.astro").read_text("utf-8")
    assert 'rel="canonical"' in layout
    assert 'rel="alternate"' in layout
    assert 'hreflang="x-default"' in layout
    assert "hreflang={alt.lang}" in layout
    assert 'property="og:locale"' in layout
    assert 'property="og:locale:alternate"' in layout
    assert "inLanguage" in layout
    assert "<html lang={lang}>" in layout


def test_el_selector_de_idioma_esta_en_la_navegacion() -> None:
    nav = (LANDING / "src" / "components" / "Nav.astro").read_text("utf-8")
    assert "hreflang" in nav
    assert "langLinks" in nav
    assert "aria-label={ui.nav.langLabel}" in nav
    assert "lang-mobile" not in nav  # el selector móvil conserva su propia clase
    assert "nav-mobile-lang" in nav
    assert "localizedPath" in nav


def _contenido(idioma: str, pagina: str) -> str:
    """Lee la página construida si existe; si no, las fuentes i18n."""
    if DIST.is_dir():
        destino = {
            "index": DIST / idioma / "index.html",
            "privacidad": DIST / idioma / "privacidad" / "index.html",
            "terminos": DIST / idioma / "terminos" / "index.html",
        }[pagina]
        if destino.is_file():
            return html.unescape(destino.read_text("utf-8"))
    fuentes = [
        LANDING / "src" / "i18n" / "ui.ts",
        LANDING / "src" / "i18n" / "legal.ts",
    ]
    return html.unescape("\n".join(f.read_text("utf-8") for f in fuentes if f.is_file()))


@pytest.mark.parametrize("idioma", IDIOMAS)
def test_los_textos_traducidos_clave_estan_presentes(idioma: str) -> None:
    home = _contenido(idioma, "index")
    legal = _contenido(idioma, "privacidad") + _contenido(idioma, "terminos")
    textos = TEXTOS_CLAVE[idioma]
    for texto in textos[:3]:
        assert texto in home, f"falta «{texto}» en la home de {idioma}"
    for texto in textos[3:]:
        assert texto in legal, f"falta «{texto}» en las páginas legales de {idioma}"


def test_el_layout_tiene_las_alternancias_de_idioma_en_el_html() -> None:
    if not DIST.is_dir():
        pytest.skip("dist no existe; se comprueba en el build")
    for idioma in ["es", *IDIOMAS]:
        page = DIST / ("index.html" if idioma == "es" else f"{idioma}/index.html")
        if not page.is_file():
            pytest.skip(f"dist/{idioma} no está construido")
        contenido = page.read_text("utf-8")
        assert f'<html lang="{idioma}">' in contenido
        for hreflang in ["es", "en", "pt", "fr", "de", "it", "x-default"]:
            assert f'hreflang="{hreflang}"' in contenido, (
                f"falta hreflang={hreflang} en {page.relative_to(RAIZ)}"
            )
        canonical = "https://threatbot.pages.dev/" if idioma == "es" else f"https://threatbot.pages.dev/{idioma}/"
        assert f'rel="canonical" href="{canonical}"' in contenido


def test_el_sitemap_incluye_los_idiomas_y_excluye_thanks() -> None:
    config = (LANDING / "astro.config.mjs").read_text("utf-8")
    assert "/thanks" in config
    sitemap = DIST / "sitemap-0.xml"
    if not sitemap.is_file():
        pytest.skip("dist no existe; se comprueba en el build")
    xml = sitemap.read_text("utf-8")
    assert "/thanks" not in xml
    for idioma in IDIOMAS:
        for ruta in (f"/{idioma}/", f"/{idioma}/privacidad/", f"/{idioma}/terminos/"):
            assert ruta in xml, f"{ruta} no está en el sitemap"


def test_el_texto_legal_no_usa_palabras_prohibidas() -> None:
    fuentes = (LANDING / "src" / "i18n").glob("*.ts")
    for fuente in fuentes:
        texto = fuente.read_text("utf-8").lower()
        assert " exento" not in texto
        assert re.search(r"#ffd|#facc15|yellow", texto) is None
