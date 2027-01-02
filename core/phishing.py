"""Detección local de suplantación de marca (phishing). Sin coste de cuota."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from typing import NamedTuple, Optional, Tuple

MARCAS: tuple[str, ...] = (
    "discord", "steam", "epicgames", "riotgames", "mojang", "minecraft",
    "roblox", "twitch", "youtube", "facebook", "instagram", "whatsapp",
    "telegram", "tiktok", "snapchat", "spotify", "netflix",
    "paypal", "binance", "coinbase", "metamask", "trustwallet",
    "microsoft", "apple", "amazon", "google", "dropbox", "icloud",
    "activision", "ubisoft", "gog", "origin", "battle",
)

_NOMBRES_MARCA: dict[str, str] = {
    "epicgames": "Epic Games",
    "riotgames": "Riot Games",
    "trustwallet": "Trust Wallet",
    "youtube": "YouTube",
    "tiktok": "TikTok",
    "whatsapp": "WhatsApp",
    "paypal": "PayPal",
    "metamask": "MetaMask",
    "icloud": "iCloud",
    "gog": "GOG",
    "gun": "Gun",
}

def nombre_marca(marca: Optional[str]) -> str:
    """Nombre visible de una marca (`discord` → `Discord`)."""
    if not marca:
        return ""
    if marca in _NOMBRES_MARCA:
        return _NOMBRES_MARCA[marca]
    if marca.islower() and marca.isalpha():
        return marca[0].upper() + marca[1:]
    return marca

CONFUSABLES: dict[str, str] = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "rn": "m", "vm": "m", "vv": "w", "cl": "d", "nn": "m",
    "ii": "n", "ij": "j",
}

TLDS_SOSPECHOSOS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "top", "xyz", "zip", "mov", "click",
    "link", "work", "rest", "quest", "monster", "cyou", "sbs", "buzz",
})

PALABRAS_SOSPECHOSAS = (
    "support", "verify", "login", "signin", "secure", "security", "account",
    "auth", "confirm", "recover", "recovery", "unlock", "update", "upgrade",
    "validate", "restore", "appeal", "suspend", "limited", "free", "gift",
    "giveaway", "nitro", "voucher", "reward", "bonus", "airdrop", "wallet",
    "steamcommunity", "steamcommunnity", "discordgifts", "discordnitro",
)

SUFIJOS_INFRAESTRUCTURA = (
    "discordapp.net", "discordapp.com", "discord.co", "discord.com", "discord.gg",
    "discordcdn.com", "discord.dev", "discordstatus.com",
    "amazonaws.com", "awsstatic.com", "cloudfront.net", "akamaized.net",
    "akamaihd.net", "cloudflare.com", "cloudflare.net", "cdn.cloudflare.net",
    "microsoftonline.com", "msauth.net", "msftauth.net", "azureedge.net",
    "windows.net", "live.com", "office.com", "office.net",
    "dropboxapi.com", "dropbox.com", "dropboxusercontent.com",
    "googleapis.com", "gstatic.com", "googleusercontent.com", "googlevideo.com",
    "ytimg.com", "ggpht.com", "google.com",
    "apple.com", "cdn-apple.com", "mzstatic.com", "icloud.com", "itunes.com",
    "fbcdn.net", "fbsbx.com", "facebook.com", "fb.com",
    "twimg.com", "x.com", "twitch.tv", "ttvnw.net",
    "steamstatic.com", "steamcommunity.com", "steampowered.com", "steam.tv",
    "roblox.com", "rbxcdn.com", "epicgames.com", "fortnite.com",
    "github.com", "githubusercontent.com", "gitlab.com", "githubassets.com",
    "mozilla.net", "wikipedia.org", "wikimedia.org", "wikimedia.org",
    "cloudflareinsights.com", "doubleclick.net", "gstatic.com", "cdninstagram.com",
)

DOMINIOS_LEGITIMOS = frozenset({
    "discord.com", "discord.gg", "discordapp.com", "discord.co",
    "steamcommunity.com", "steampowered.com", "steam.tv", "steamstatic.com",
    "paypal.com", "paypal.me", "binance.com", "coinbase.com",
    "epicgames.com", "fortnite.com", "riotgames.com", "roblox.com",
    "twitch.tv", "netflix.com", "dropbox.com", "icloud.com",
})

_URL_RE = re.compile(r"^https?://([^/?#]+)", re.IGNORECASE)
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

class ResultadoPhishing(NamedTuple):
    es_phishing: bool
    marca: Optional[str]
    razon: str
    clave: str = ""
    params: Optional[dict] = None


def traducir_razon(resultado: ResultadoPhishing, lang: str) -> str:
    """Devuelve la explicación en el idioma pedido (cae al español si no hay clave)."""
    if not resultado.clave:
        return resultado.razon
    from core.i18n import formatear_porcentaje, t
    params = dict(resultado.params or {})
    if "ratio" in params:
        params["pct"] = formatear_porcentaje(params.pop("ratio") * 100, lang, 0)
    return t(resultado.clave, lang, **params)

def _normalizar(texto: str) -> str:
    """Pasa a ASCII minúsculas y aplica los homoglifos más comunes."""
    texto = unicodedata.normalize("NFKD", texto)
    texto = "".join(c for c in texto if not unicodedata.combining(c))
    texto = texto.lower()
    for origen, destino in CONFUSABLES.items():
        texto = texto.replace(origen, destino)
    return re.sub(r"[^a-z0-9.]", "", texto)

def _distancia(a: str, b: str) -> int:
    """Distancia de Damerau-Levenshtein (alineación óptima): la transposición cuesta 1."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    la, lb = len(a), len(b)
    prev2: list[int] = []
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        actual = [i] + [0] * lb
        for j in range(1, lb + 1):
            coste = 0 if a[i - 1] == b[j - 1] else 1
            actual[j] = min(prev[j] + 1, actual[j - 1] + 1, prev[j - 1] + coste)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                actual[j] = min(actual[j], prev2[j - 2] + coste)
        prev2, prev = prev, actual
    return prev[lb]

def _similitud(a: str, b: str) -> float:
    """0 = nada parecido, 1 = idéntico."""
    if not a or not b:
        return 0.0
    return 1.0 - _distancia(a, b) / max(len(a), len(b))

def _host_de(url: str) -> str:
    m = _URL_RE.match(url.strip())
    if not m:
        return ""
    host = m.group(1).lower()
    if "@" in host:
        host = host.rsplit("@", 1)[1]
    if host.startswith("["):
        return host
    return host.split(":")[0]

def _dominio_registrable(host: str) -> Tuple[str, str]:
    """Devuelve (subdominio, dominio_registrable) sin depender de una lista pública."""
    partes = [p for p in host.split(".") if p]
    if len(partes) <= 2:
        return "", host
    return ".".join(partes[:-2]), ".".join(partes[-2:])

def _es_ip_privada(host: str) -> bool:
    """Una IP de la red local no es phishing: es el router de alguien."""
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False

def _es_infraestructura_real(registrable: str) -> bool:
    """¿El dominio pertenece a un servicio legítimo cuya marca aparece en el nombre?"""
    dominio = registrable.lower()
    return any(dominio == s or dominio.endswith("." + s) for s in SUFIJOS_INFRAESTRUCTURA)

def _imita_marca(etiqueta_cruda: str, marcas_norm: dict[str, str]):
    """Devuelve (marca, motivo, tipo, params) si `etiqueta_cruda` imita alguna marca."""
    cruda = re.sub(r"[^a-z0-9]", "", etiqueta_cruda.lower())
    for marca_norm, marca in marcas_norm.items():
        if cruda == marca_norm:
            return None

    norm = _normalizar(etiqueta_cruda)
    if not norm:
        return None

    candidatos = [norm] + [_normalizar(t) for t in re.split(r"[-_.]+", etiqueta_cruda) if t]

    if len(norm) > 32:
        candidatos = [c for c in candidatos if len(c) <= 32] or [norm[:32]]

    for marca_norm, marca in marcas_norm.items():
        visible = nombre_marca(marca)
        for candidato in candidatos:
            if candidato == marca_norm:
                motivo = f"`{etiqueta_cruda}` usa caracteres parecidos a **{visible}**"
                return marca, motivo, "characters", {
                    "domain": etiqueta_cruda, "brand": visible,
                }
            ratio = _similitud(candidato, marca_norm)
            if ratio >= 0.82:
                pct = f"{ratio:.0%}"
                motivo = f"`{etiqueta_cruda}` se parece un {pct} a **{visible}**"
                return marca, motivo, "similar", {
                    "domain": etiqueta_cruda, "brand": visible, "ratio": ratio,
                }
        if len(norm) >= 5 and marca_norm in norm:
            motivo = f"**{visible}** aparece incrustado en `{etiqueta_cruda}`"
            return marca, motivo, "embedded", {
                "domain": etiqueta_cruda, "brand": visible,
            }
    return None

def detectar(url: str) -> ResultadoPhishing:
    """Analiza una URL y decide si parece suplantar una marca."""
    host = _host_de(url)
    if not host:
        return ResultadoPhishing(
            False, None, "no se pudo extraer el dominio",
            "phishing.reason.no_domain",
        )

    subdominio, registrable = _dominio_registrable(host)

    if registrable in DOMINIOS_LEGITIMOS or host in DOMINIOS_LEGITIMOS:
        return ResultadoPhishing(
            False, None, f"`{registrable}` es un dominio oficial",
            "phishing.reason.official", {"domain": registrable},
        )

    if _es_infraestructura_real(registrable):
        return ResultadoPhishing(
            False, None, f"`{registrable}` es infraestructura legítima",
            "phishing.reason.infrastructure", {"domain": registrable},
        )

    marcas_norm = {_normalizar(m): m for m in MARCAS}

    if _IP_RE.match(host):
        if _es_ip_privada(host):
            return ResultadoPhishing(
                False, None, "apunta a una IP de la red local",
                "phishing.reason.local_ip",
            )
        return ResultadoPhishing(
            True, None, "el enlace apunta a una IP en vez de a un dominio",
            "phishing.reason.ip_url",
        )
    if "xn--" in host:
        return ResultadoPhishing(
            True, None, "el dominio usa punycode, que oculta el texto real",
            "phishing.reason.punycode",
        )

    etiqueta = registrable.split(".")[0] if registrable else ""
    if etiqueta:
        imita = _imita_marca(etiqueta, marcas_norm)
        if imita:
            marca, motivo, tipo, params = imita
            return ResultadoPhishing(
                True, marca, f"El dominio {motivo}",
                f"phishing.reason.domain_{tipo}", params,
            )

    if subdominio:
        imita = _imita_marca(subdominio.replace(".", ""), marcas_norm)
        if imita:
            marca, motivo, _, params = imita
            visible = nombre_marca(marca)
            return ResultadoPhishing(
                True, marca,
                f"**{visible}** aparece en el subdominio pero el dominio real es `{registrable}`",
                "phishing.reason.subdomain",
                {"brand": visible, "domain": registrable},
            )

    tld = registrable.rsplit(".", 1)[-1] if registrable else ""
    if tld in TLDS_SOSPECHOSOS and any(p in host for p in PALABRAS_SOSPECHOSAS):
        return ResultadoPhishing(
            True, None,
            f"Extensión .{tld} típica de phishing, con una palabra de fraude en el enlace",
            "phishing.reason.suspicious_tld", {"tld": tld},
        )

    return ResultadoPhishing(
        False, None, "el dominio no imita a ninguna marca conocida",
        "phishing.reason.clean",
    )

def es_phishing(url: str) -> bool:
    """Atajo para "¿esto es phishing?"."""
    return detectar(url).es_phishing
