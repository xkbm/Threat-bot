"""Detección del tipo real de un archivo por sus bytes iniciales."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Dict, Optional, Tuple

CABECERA_BYTES = 4096

class TipoContenido(Enum):
    """Familia de contenido. Determina qué análisis se aplica."""

    IMAGEN = "imagen"
    EJECUTABLE = "ejecutable"
    DOCUMENTO = "documento"
    ARCHIVO = "archivo"
    DESCONOCIDO = "desconocido"

    @property
    def es_imagen(self) -> bool:
        return self is TipoContenido.IMAGEN

_MIME_IMAGEN: Dict[str, str] = {
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "jpe": "image/jpeg",
    "png": "image/png",
    "gif": "image/gif",
    "webp": "image/webp",
    "bmp": "image/bmp",
    "ico": "image/x-icon",
    "tif": "image/tiff",
    "tiff": "image/tiff",
    "heic": "image/heic",
    "heif": "image/heif",
    "avif": "image/avif",
    "svg": "image/svg+xml",
}

_MIME_EJECUTABLE: Dict[str, str] = {
    "pe": "application/vnd.microsoft.portable-executable",
    "elf": "application/x-executable",
    "macho": "application/x-mach-binary",
    "script": "text/x-script",
}

_MIME_DOCUMENTO: Dict[str, str] = {
    "pdf": "application/pdf",
    "zip": "application/zip",
    "ooxml": "application/vnd.openxmlformats-officedocument",
    "ole": "application/msword",
    "rar": "application/vnd.rar",
    "sevenzip": "application/x-7z-compressed",
}

@dataclass(frozen=True)
class Deteccion:
    """Resultado de clasificar unos bytes."""

    tipo: TipoContenido
    formato: Optional[str]
    mime_esperado: Optional[str]

    @property
    def es_imagen(self) -> bool:
        return self.tipo is TipoContenido.IMAGEN

    def __str__(self) -> str:
        return self.formato or self.tipo.value

DESCONOCIDA = Deteccion(TipoContenido.DESCONOCIDO, None, None)

def _empieza(datos: bytes, firma: bytes) -> bool:
    return datos[: len(firma)] == firma

def _formato_imagen(datos: bytes) -> Optional[Tuple[str, str]]:
    """Devuelve (formato, mime) si los bytes son una imagen."""
    if _empieza(datos, b"\xff\xd8\xff"):
        return "jpeg", "image/jpeg"
    if _empieza(datos, b"\x89PNG\r\n\x1a\n"):
        return "png", "image/png"
    if _empieza(datos, b"GIF87a") or _empieza(datos, b"GIF89a"):
        return "gif", "image/gif"
    if _empieza(datos, b"RIFF") and datos[8:12] == b"WEBP":
        return "webp", "image/webp"
    if _empieza(datos, b"BM"):
        return "bmp", "image/bmp"
    if _empieza(datos, b"\x00\x00\x01\x00"):
        return "ico", "image/x-icon"
    if _empieza(datos, b"II*\x00") or _empieza(datos, b"MM\x00*"):
        return "tiff", "image/tiff"
    if datos[4:8] == b"ftyp":
        marca = datos[8:12]
        if marca in (b"heic", b"heix", b"hevc", b"hevx"):
            return "heic", "image/heic"
        if marca in (b"avif", b"avis"):
            return "avif", "image/avif"
        return None
    inicio = datos.lstrip()[:512].lower()
    if b"<svg" in inicio:
        return "svg", "image/svg+xml"
    return None

def _formato_ejecutable(datos: bytes) -> Optional[Tuple[str, str]]:
    """Devuelve (formato, mime) si los bytes son código ejecutable."""
    if _empieza(datos, b"MZ"):
        return "pe", "application/vnd.microsoft.portable-executable"
    if _empieza(datos, b"\x7fELF"):
        return "elf", "application/x-executable"
    if datos[:4] in (
        b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
    ):
        return "macho", "application/x-mach-binary"
    if _empieza(datos, b"#!"):
        return "script", "text/x-script"
    return None

def _formato_documento(datos: bytes) -> Optional[Tuple[str, str]]:
    """Devuelve (formato, mime) si los bytes son un documento o contenedor."""
    if _empieza(datos, b"%PDF"):
        return "pdf", "application/pdf"
    if _empieza(datos, b"PK\x03\x04"):
        if b"[Content_Types].xml" in datos[:2048]:
            return "ooxml", "application/vnd.openxmlformats-officedocument"
        return "zip", "application/zip"
    if _empieza(datos, b"Rar!"):
        return "rar", "application/vnd.rar"
    if _empieza(datos, b"7z\xbc\xaf\x27\x1c"):
        return "sevenzip", "application/x-7z-compressed"
    if _empieza(datos, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole", "application/msword"
    return None

def detectar(contenido: bytes) -> Deteccion:
    """Clasifica `contenido` leyendo solo sus primeros `CABECERA_BYTES`."""
    if not contenido:
        return DESCONOCIDA

    datos = contenido[:CABECERA_BYTES]

    ejecutable = _formato_ejecutable(datos)
    if ejecutable:
        return Deteccion(TipoContenido.EJECUTABLE, ejecutable[0], ejecutable[1])

    documento = _formato_documento(datos)
    if documento:
        return Deteccion(TipoContenido.DOCUMENTO, documento[0], documento[1])

    imagen = _formato_imagen(datos)
    if imagen:
        return Deteccion(TipoContenido.IMAGEN, imagen[0], imagen[1])

    return DESCONOCIDA

def es_imagen_por_bytes(contenido: bytes) -> bool:
    """Atajo para "¿son estos bytes una imagen?"."""
    return detectar(contenido).es_imagen

def mime_de_extension(nombre: str) -> Optional[str]:
    """MIME que Discord deduce del nombre del archivo, o None si no la conoce."""
    import os

    extension = os.path.splitext(nombre or "")[1].lower().lstrip(".")
    if not extension:
        return None
    return _MIME_IMAGEN.get(extension) or _MIME_DOCUMENTO.get(extension) or _MIME_EJECUTABLE.get(extension)

def hay_mismatch_mime(deteccion: Deteccion, mime_declarado: Optional[str]) -> Optional[str]:
    """Devuelve el MIME declarado si contradice al real, o None si concuerdan."""
    if not mime_declarado or not deteccion.mime_esperado:
        return None
    if mime_declarado.lower() == deteccion.mime_esperado:
        return None
    if mime_declarado.lower() in ("application/octet-stream", "binary/octet-stream"):
        return mime_declarado
    return mime_declarado