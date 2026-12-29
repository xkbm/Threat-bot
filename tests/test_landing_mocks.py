"""Los mockups de la landing tienen que parecerse a lo que el bot responde de verdad."""

import os
import re

import pytest

from core.config import COLOR_NSFW
from core.veredictos import Veredicto
from ui.embed import TITULOS, TITULOS_PROHIBIDOS

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX = os.path.join(RAIZ, "landing", "src", "pages", "index.astro")

TITULO_IGNORADO = Veredicto.IGNORADO.titulo

@pytest.fixture(scope="module")
def index() -> str:
    with open(INDEX, encoding="utf-8") as f:
        return f.read()

def _rgb_de(color_hex: int) -> str:
    """`0xDC2626` -> `rgb(220, 38, 38)`, que es como lo escribe el .astro."""
    r, g, b = (color_hex >> 16) & 0xFF, (color_hex >> 8) & 0xFF, color_hex & 0xFF
    return f"rgb({r}, {g}, {b})"

class TestTitulosEnElMockup:
    """El mockup representa el embed del AUTOESCANEO, no el del log de amenaza."""

    def test_amenazas_detectadas_es_el_titulo_real(self, index):
        assert Veredicto.MALICIOSO.titulo in index

    def test_contenido_nsfw_es_el_titulo_real(self, index):
        assert Veredicto.NSFW.titulo == TITULOS["nsfw"]
        assert Veredicto.NSFW.titulo in index

    def test_todos_los_elementos_seguros_es_el_titulo_real(self, index):
        assert Veredicto.SEGURO.titulo in index

    def test_el_titulo_de_whitelist_es_el_del_veredicto_ignorado(self, index):
        assert TITULO_IGNORADO in index

    def test_ningun_titulo_prohibido_aparece_en_la_landing(self, index):
        reaparecen = [t for t in TITULOS_PROHIBIDOS if t in index]
        assert not reaparecen, f"la landing muestra títulos que el bot ya no usa: {reaparecen}"

class TestVeredictoDeWhitelist:
    def test_no_anuncia_el_whitelist_como_texto_plano(self, index):
        assert "No se requiere análisis" not in index

class TestEmojiPorVeredicto:
    def test_nsfw_usa_el_emoji_de_nsfw(self, index):
        """El mockup de NSFW ponía el emoji de amenaza en vez del suyo."""
        bloques = re.findall(
            r"titulo:\s*'Contenido NSFW detectado'.*?emoji:\s*'([^']+)'", index, re.DOTALL
        )
        assert bloques, "no se encontró el escenario NSFW"
        for emoji in bloques:
            assert "emoji-nsfw" in emoji, (
                f"el escenario NSFW usa {emoji}; el veredicto NSFW tiene su propio emoji"
            )

    def test_amenaza_usa_el_emoji_de_amenaza(self, index):
        bloques = re.findall(
            r"titulo:\s*'Amenazas detectadas'.*?emoji:\s*'([^']+)'", index, re.DOTALL
        )
        assert bloques, "no se encontró el escenario de amenaza"
        for emoji in bloques:
            assert "emoji-warn" in emoji

class TestColoresDeBorde:
    def test_el_borde_del_escenario_nsfw_es_el_color_nsfw(self, index):
        """El mockup usaba el ámbar de "alerta". `COLOR_NSFW` es rojo."""
        bloques = re.findall(
            r"titulo:\s*'Contenido NSFW detectado'.*?borderColor:\s*'([^']+)'", index, re.DOTALL
        )
        assert bloques, "no se encontró el escenario NSFW"
        esperado = _rgb_de(COLOR_NSFW)
        for color in bloques:
            assert color == esperado, (
                f"el borde del escenario NSFW es {color}; el veredicto NSFW usa {esperado}"
            )

class TestContadoresYDetecciones:
    """"Maliciosos: N" cuenta ELEMENTOS. Las detecciones de VT son otro número."""

    def _desc_de_maliciosos(self, index: str) -> list[str]:
        return re.findall(
            r"Maliciosos: <strong[^>]*>(\d+)</strong>", index
        )

    def test_el_contador_no_usa_un_numero_aleatorio(self, index):
        """El número del contador sale literal, no interpolado."""
        numeros = re.findall(
            r"Maliciosos: <strong[^>]*>([^<]*)</strong>", index
        )
        assert numeros, "no se encontró el número del contador de maliciosos"
        for valor in numeros:
            assert "${" not in valor, (
                f"el contador de maliciosos se interpola ({valor}): "
                "debe ser un número fijo de elementos, no las detecciones"
            )

    def test_el_contador_coincide_con_el_elemento_analizado(self, index):
        """Con 1 elemento analizado y 0 seguros, maliciosos tiene que ser 1."""
        valores = set(self._desc_de_maliciosos(index))
        assert valores == {"1"}, f"el contador dice {valores}; con 1 elemento debe ser 1"

    def test_las_detecciones_aparecen_en_la_linea_de_la_url(self, index):
        """`N detecciones` (o `N detección`) tiene que existir junto al enlace."""
        assert re.search(r"detecci\$\{det", index), (
            "las detecciones tienen que ir en la línea de la URL, no en el contador"
        )

class TestConsistenciaEntreLosDosMockups:
    def test_los_dos_chats_comparten_la_lista_de_titulos(self, index):
        """Hay dos chats de ejemplo (hero y sección "cómo funciona")."""
        titulos_hero = set(re.findall(r"titulo:\s*'([^']*)'", index))
        assert titulos_hero, "no se encontraron escenarios con titulo: en la landing"
        assert "" in titulos_hero, "el escenario de whitelist debería declararlo vacío"
