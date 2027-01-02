import os
from typing import Optional
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

TOKEN: Optional[str] = os.getenv("DISCORD_TOKEN")

VT_KEYS_RAW: list[Optional[str]] = [
    os.getenv("VT_API_KEY"),
    os.getenv("VT_API_KEY_2"),
    os.getenv("VT_API_KEY_3")
]
VT_API_KEYS: list[str] = [k for k in VT_KEYS_RAW if k]

SE_VARS: list[tuple[Optional[str], Optional[str]]] = [
    (os.getenv("SIGHTENGINE_API_USER"), os.getenv("SIGHTENGINE_API_KEY")),
    (os.getenv("SIGHTENGINE_API_USER_2"), os.getenv("SIGHTENGINE_API_KEY_2")),
    (os.getenv("SIGHTENGINE_API_USER_3"), os.getenv("SIGHTENGINE_API_KEY_3")),
]
SE_API_KEYS_PAIRS: list[tuple[str, str]] = [(u, k) for u, k in SE_VARS if u and k]

MAX_FILE_SIZE: int = 32 * 1024 * 1024
MAX_IMAGE_SIZE: int = 10 * 1024 * 1024
CACHE_DURATION: int = 3600
DATA_FILE: str = os.path.join(BASE_DIR, "data.json")
DB_FILE: str = os.path.join(BASE_DIR, "analisis.db")

# Paleta de marca (noche cálida + ámbar). El neutro es el ámbar de Threat; los
# veredictos escalan de verde a amarillo, naranja y rojo para leerse de un vistazo.
COLOR_NEUTRAL: int = 0xFFFFFF
COLOR_SEGURO: int = 0x34D399
COLOR_SOSPECHOSO: int = 0xBDB29C
COLOR_MALICIOSO: int = 0xEA580C
COLOR_ERROR: int = 0xDC2626
COLOR_NSFW: int = 0xE11D48
COLOR_TOPGG: int = 0xFFFFFF

SEVERIDAD_COLOR: dict[str, int] = {
    "seguro": COLOR_SEGURO,
    "sospechoso": COLOR_SOSPECHOSO,
    "malicioso": COLOR_MALICIOSO,
    "error": COLOR_ERROR,
    "nsfw": COLOR_NSFW,
}

EXPIRACION: dict[str, int] = {
    "url": 7 * 24 * 3600,
    "hash": 30 * 24 * 3600,
    "ip": 7 * 24 * 3600,
    "file": 30 * 24 * 3600,
    "nsfw": 30 * 24 * 3600,
    "imgmal_desconocido": 24 * 3600,
    "se_sin_modelos": 24 * 3600,
    "se_sin_cuota": 6 * 3600,
    "se_transitorio": 15 * 60,
}

SIGHTENGINE_API_URL: str = "https://api.sightengine.com/1.0/check.json"
SIGHTENGINE_MODELS: str = "nudity-2.1,weapon,gore-2.0,offensive"
NSFW_CONFIDENCE_THRESHOLD: float = 0.5

UMBRALES_CONTENIDO: dict[str, float] = {
    "nudity_raw": 0.5,
    "nudity_partial": 0.45,
    "gore": 0.5,
    "offensive": 0.7,
    "weapon": 0.6,
}

EMOJI_CORRECTO: str = "<:SM_Correcto:1015080045410263051>"
EMOJI_INCORRECTO: str = "<:SM_Incorrecto:1015080005950259300>"
EMOJI_ERROR: str = "<:Error:1513757533008039956>"
EMOJI_WARNING: str = "<:SM_Warning:1016367428193767504>"
EMOJI_LINK: str = "<:SM_Link:1015452825834242088>"
EMOJI_LUPA: str = "<:SM_Lupa:1020191899258204160>"
EMOJI_LOADING: str = "<:Loading:1514474322721378304>"
EMOJI_LOADING_ERROR: str = "<:LoadingError:1513758425115394048>"
EMOJI_FILE: str = "<:SM_File:1495493423728427028>"
EMOJI_SHIELD: str = "<:SM_Shield:1495494358646915172>"
EMOJI_FINGERPRINT: str = "<:SM_Fingerprint:1495496674833862726>"
EMOJI_GUARDIAN: str = "<:SM_Guardian:1495497006825603263>"
EMOJI_STATS: str = "<:SM_Stats:1495498539059646605>"
EMOJI_WHITELIST: str = "<:SM_Whitelist:1496963945943269498>"
EMOJI_COOLDOWN: str = "<:Hourglass:1513756176704339978>"
EMOJI_REPLY: str = "<:SM_Reply:1042590456892104835>"
EMOJI_KEY: str = "<:SM_Key:1497274741160149153>"
EMOJI_KICK: str = "<:SM_Kick:1498412609484099626>"
EMOJI_BAN: str = "<:SM_Ban:1498412610704375848>"
EMOJI_CLEAN: str = "<:SM_Clean:1498412609056014336>"
EMOJI_GITHUB: str = "<:Github:1512615005588160562>"
EMOJI_NSFW: str = "<:NSFW:1513756541931753544>"
EMOJI_RESTRINGIDO: str = "<:Flag:1555092175547801670>"
EMOJI_PHISHING: str = "<:Phishing:1555091633865760808>"
EMOJI_NOMBRE_SOSPECHOSO: str = EMOJI_FINGERPRINT

ANTIVIRUS_CONOCIDOS: list[str] = [
    "Kaspersky", "McAfee", "Avast", "Norton", "BitDefender", "ESET", "Symantec",
    "Sophos", "TrendMicro", "AVG", "Panda", "F-Secure", "Malwarebytes", "Windows Defender",
]

DOMINIOS_PROTEGIDOS: list[str] = [
    "youtube.com", "youtu.be", "google.com", "wikipedia.org",
    "github.com", "stackoverflow.com", "reddit.com", "twitter.com",
    "x.com", "twitch.tv", "spotify.com", "microsoft.com",
    "apple.com", "amazon.com", "discord.com",
    "steampowered.com", "steamcommunity.com",
]

# Límites de uso por usuario (antiabuso). Ver core/rate_limit.py.
LIMITE_USUARIO_COOLDOWN: int = 10
LIMITE_USUARIO_POR_HORA: int = 30
LIMITE_USUARIO_VT_POR_MINUTO: int = 4
VENTANA_HORA: int = 3600
VENTANA_MINUTO: int = 60

VT_MAX_ANALYSES_PER_MINUTE: int = 4
VT_MAX_ANALYSES_PER_DAY: int = 500
VT_REQUESTS_POR_URL_MAX: int = 5

SE_MAX_OPS_PER_MONTH: int = 2000
SE_MAX_OPS_PER_DAY: int = 500
SE_MAX_REQUESTS_PER_SECOND: int = 1
SE_OPS_PER_CALL: int = len(SIGHTENGINE_MODELS.split(","))
SE_MAX_REQUESTS_PER_MINUTE: int = 4

IMAGE_EXTENSIONS: list[str] = ['.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp', '.ico', '.heic', '.heif']

OWNER_ID: Optional[str] = os.getenv("OWNER_ID")

_GUILD_LOG_RAW = os.getenv("GUILD_LOG_CHANNEL_ID", "").strip()
GUILD_LOG_CHANNEL_ID: Optional[int] = int(_GUILD_LOG_RAW) if _GUILD_LOG_RAW.isdigit() else None

BETA_MODE: bool = os.getenv("BETA_MODE", "").lower() in ("1", "true", "yes", "sí")
BETA_GUILD_IDS: list[int] = [
    int(g.strip())
    for g in os.getenv("BETA_GUILD_IDS", "").split(",")
    if g.strip().isdigit()
]

def stats_vacias() -> dict[str, int]:
    """La forma de las estadísticas globales, con todas las claves a cero."""
    return {
        "total_analisis": 0, "seguros": 0, "sospechosos": 0, "maliciosos": 0,
        "nsfw": 0, "restringidos": 0, "phishing": 0, "ignorados": 0, "errores": 0,
    }
