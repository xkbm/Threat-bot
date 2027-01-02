"""Señales adicionales de análisis de contenido, sin coste de cuota.

No cambian el veredicto por sí solas: añaden avisos y contexto al embed
(acortadores, palabras de estafa, extensiones peligrosas, etc.).
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from typing import Optional

EXTENSIONES_PELIGROSAS = frozenset({
    "exe", "scr", "bat", "cmd", "com", "pif", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "ps1", "psm1", "lnk", "hta", "msi", "msp", "cpl", "reg",
    "jar", "apk", "iso", "img", "dll", "sys", "elf", "sh", "bash", "py",
})

EXTENSIONES_MACRO = frozenset({"docm", "xlsm", "pptm", "dotm", "xlam", "xltm"})

ACORTADORES = frozenset({
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "shorturl.at", "rb.gy", "s.id", "rebrand.ly", "t.ly", "tiny.cc",
    "adf.ly", "shorte.st", "clck.ru", "v.gd", "soo.gd", "trib.al", "lnkd.in",
    "discord.gg", "dsc.gg", "linktr.ee", "bit.do", "mcaf.ee",
})

PALABRAS_ESTAFA = (
    "free-nitro", "free nitro", "freenitro", "nitro-gift", "nitro gift",
    "steam-gift", "steam gift", "gift-card", "giftcard", "free-robux",
    "free robux", "robux-generator", "crypto-giveaway", "airdrop",
    "seed-phrase", "seed phrase", "recover-wallet", "wallet-connect",
    "walletconnect", "claim-reward", "claim reward", "free-crypto",
    "giveaway", "claim-airdrop", "verify-account", "account-verify",
    "login-verify", "instagram-boost", "followers-free", "free-followers",
)

_PATRON_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_PATRON_TOKEN_ESTAFA = re.compile(
    r"(free|gratis|giveaway|claim|bonus|reward|gift|airdrop)[-_]?"
    r"(nitro|robux|steam|v-bucks|vbucks|robux|wallet|crypto|followers|gift)",
    re.IGNORECASE,
)


def _host(url: str) -> tuple[str, str]:
    """Devuelve (host, ruta+query) en minúsculas."""
    try:
        parsed = urllib.parse.urlparse(url.strip())
    except ValueError:
        return "", ""
    host = (parsed.hostname or "").lower().rstrip(".")
    resto = (parsed.path or "") + "?" + (parsed.query or "")
    return host, resto.lower()


def _dominio_registrable(host: str) -> str:
    partes = [p for p in host.split(".") if p]
    if len(partes) <= 2:
        return host
    return ".".join(partes[-2:])


def analizar_url_extra(url: str) -> list[str]:
    """Lista de códigos de señal sobre una URL (vacía si no hay nada raro).

    Códigos: acortador, ip_publica, credenciales_estafa, ruta_login,
    dominio_largo, muchos_subdominios, estafa_nitro.
    """
    host, resto = _host(url)
    if not host:
        return []
    señales: list[str] = []
    registrable = _dominio_registrable(host)

    if registrable in ACORTADORES or host in ACORTADORES:
        señales.append("acortador")

    if _PATRON_IP.match(host):
        try:
            ip = ipaddress.ip_address(host)
            if not ip.is_private and not ip.is_loopback:
                señales.append("ip_publica")
        except ValueError:
            pass

    if any(p in resto or p in host for p in PALABRAS_ESTAFA) or _PATRON_TOKEN_ESTAFA.search(resto):
        señales.append("estafa_nitro")

    if re.search(r"/(login|signin|verify|account|wallet|recover|auth)(/|$|\?)", resto):
        señales.append("ruta_login")

    if len(host) > 45:
        señales.append("dominio_largo")

    if host.count(".") >= 4:
        señales.append("muchos_subdominios")

    return señales


def analizar_archivo_extra(filename: str) -> list[str]:
    """Señales sobre el nombre de un archivo adjunto."""
    nombre = (filename or "").lower().strip()
    if "." not in nombre:
        return []
    extension = nombre.rsplit(".", 1)[-1]
    señales: list[str] = []
    if extension in EXTENSIONES_PELIGROSAS:
        señales.append("extension_peligrosa")
    if extension in EXTENSIONES_MACRO:
        señales.append("macro")
    if re.search(r"\.(pdf|docx?|xlsx?|pptx?|jpg|jpeg|png|txt)\.[a-z0-9]{2,4}$", nombre):
        señales.append("doble_extension_extra")
    return señales


def textos_de_senal(codigo: str, idioma: str = "es") -> Optional[str]:
    """Texto legible de una señal, ya traducido por `core.i18n`."""
    from core.i18n import t

    clave = f"extra.signal.{codigo}"
    texto = t(clave, idioma)
    return None if texto == clave else texto
