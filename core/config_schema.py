"""Esquema declarativo de la configuración por servidor."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from core.i18n import IDIOMAS

GENERAL = "general"
AVISO = "aviso"
CONTENIDO = "contenido"
MODERACION = "moderacion"
EXCLUSIONES = "exclusiones"

TITULOS_SECCION = {
    GENERAL: "General",
    AVISO: "Avisos",
    CONTENIDO: "Contenido",
    MODERACION: "Moderación",
    EXCLUSIONES: "Exclusiones",
}

DESCRIPCION_SECCION = {
    GENERAL: "Qué revisa Threat y dónde te avisa.",
    AVISO: "Qué avisos recibes y cómo te avisa.",
    CONTENIDO: "Qué imágenes considera peligrosas.",
    MODERACION: "Qué hace Threat cuando encuentra algo.",
    EXCLUSIONES: "Qué dominios de confianza no revisa Threat.",
}

ACCIONES = ("ignorar", "borrar", "timeout", "banear")

CATEGORIAS: dict[str, tuple[str, str]] = {
    "malicioso": ("Malware", "Archivos y enlaces confirmados como maliciosos"),
    "phishing": ("Suplantación de marca", "Dominios que imitan a una marca real"),
    "nsfw": ("NSFW", "Desnudez, gore y contenido ofensivo en imágenes"),
    "restringido": ("Restringido", "Armas; solo avisa, no borra"),
    "sospechoso": ("Sospechoso", "Señal débil de VirusTotal, sin confirmar"),
    "nombre_sospechoso": ("Nombre engañoso", "Doble extensión o extensión que no cuadra"),
    "sin_cuota": ("Cuota agotada", "Sin cuota en la API: el bot no puede analizar"),
    "sin_claves": ("Sin configurar", "Las APIs no están configuradas en el bot"),
    "red": ("Fallo de red", "La API no respondió"),
    "sin_resultados": ("Sin resultados", "La API respondió pero sin datos útiles"),
    "cooldown": ("Límite de escaneos", "El usuario alcanzó su límite por hora"),
    "tamano": ("No analizable por tamaño", "El archivo supera lo que admite la API"),
    "whitelist": ("Enlaces permitidos", "Había enlaces a dominios de tu lista de confianza, ignorados a propósito"),
    "omitidos": ("Demasiados adjuntos", "El mensaje traía más adjuntos de los que se analizan"),
    "limpio": ("Mensajes limpios", "No se encontró nada"),
}

CATEGORIAS_AVISO = tuple(CATEGORIAS)

CATEGORIAS_POR_DEFECTO = tuple(
    c for c in CATEGORIAS_AVISO if c not in ("limpio", "omitidos")
)

PRESET_TODO = "todo"
PRESET_CRITICOS = "criticos"
PRESET_NADA = "nada"
PRESETS_NOTIFICACION = {
    PRESET_TODO: "Todo",
    PRESET_CRITICOS: "Solo lo grave",
    PRESET_NADA: "Nada",
}
CATEGORIAS_CRITICAS = ("malicioso", "phishing", "nsfw", "sin_cuota", "sin_claves")

@dataclass(frozen=True)
class Clave:
    """Una opción de configuración."""

    nombre: str
    tipo: str
    seccion: str
    etiqueta: str
    default: Any
    minimo: Optional[float] = None
    maximo: Optional[float] = None
    opciones: Optional[List[str]] = None
    ayuda: str = ""
    afirmativa: bool = False

    def valida(self, valor: Any) -> Any:
        """Normaliza un valor o lanza `ValueError` si no se puede representar."""
        if self.tipo == "bool":
            if isinstance(valor, bool):
                return valor
            if isinstance(valor, str):
                bajo = valor.strip().lower()
                if bajo in ("true", "1", "si", "sí", "yes"):
                    return True
                if bajo in ("false", "0", "no"):
                    return False
            if isinstance(valor, (int, float)):
                return bool(valor)
            raise ValueError(f"{self.nombre}: se esperaba booleano, llegó {valor!r}")

        if self.tipo in ("int", "float"):
            try:
                numero = float(valor)
            except (TypeError, ValueError):
                raise ValueError(f"{self.nombre}: se esperaba un número, llegó {valor!r}")
            if self.minimo is not None and numero < self.minimo:
                numero = self.minimo
            if self.maximo is not None and numero > self.maximo:
                numero = self.maximo
            return int(numero) if self.tipo == "int" else float(numero)

        if self.tipo == "list":
            if isinstance(valor, str):
                valor = [v.strip() for v in valor.split(",") if v.strip()]
            if not isinstance(valor, list):
                raise ValueError(f"{self.nombre}: se esperaba una lista, llegó {valor!r}")
            items = [str(v) for v in valor]
            if self.opciones is not None:
                desconocidos = [i for i in items if i not in self.opciones]
                if desconocidos:
                    raise ValueError(
                        f"{self.nombre}: valor no válido: {', '.join(desconocidos)}. "
                        f"Vale: {', '.join(self.opciones)}"
                    )
            return items

        texto = str(valor)
        if self.opciones is not None and texto not in self.opciones:
            raise ValueError(
                f"{self.nombre}: '{texto}' no es válido. Vale: {', '.join(self.opciones)}"
            )
        if self.maximo is not None and len(texto) > self.maximo:
            texto = texto[: self.maximo]
        return texto

def _b(nombre, seccion, etiqueta, default, ayuda="") -> Clave:
    return Clave(nombre, "bool", seccion, etiqueta, default, ayuda=ayuda)

def _n(nombre, seccion, etiqueta, default, minimo=None, maximo=None, ayuda="") -> Clave:
    return Clave(nombre, "float", seccion, etiqueta, default, minimo, maximo, ayuda=ayuda)

def _e(nombre, seccion, etiqueta, default, opciones, ayuda="") -> Clave:
    return Clave(nombre, "str", seccion, etiqueta, default, opciones=opciones, ayuda=ayuda)

ESQUEMA: tuple[Clave, ...] = (
    _b("auto_scan_enabled", GENERAL, "Analizar los mensajes", True,
       "Apagado, solo analiza cuando alguien usa /scan."),
    _b("avisar_amenazas", GENERAL, "Avisar en el canal de registro", True,
       "Guarda una copia de cada hallazgo en el canal de registro. Aunque lo apagues, "
       "seguirás viendo los avisos en el canal donde se publicó el mensaje."),
    Clave("log_channel_id", "int", GENERAL, "Canal de registro", None,
          ayuda="Canal donde se guarda una copia de cada aviso. Déjalo vacío para no "
                "usar canal de registro."),
    _e("language", GENERAL, "Idioma del bot", "es", list(IDIOMAS),
       "Idioma de las respuestas y avisos del bot en este servidor."),
    Clave("avisar_todo", "bool", AVISO, "Avisar de todo", True,
          afirmativa=True,
          ayuda="Interruptor general. Desactivado, no envía ningún aviso, tampoco "
                "de amenazas: úsalo si está saturando un canal. Para silenciar solo una "
                "categoría, desmárcala abajo. Los emojis siguen funcionando."),
    _b("reacciones", AVISO, "Poner un emoji en el mensaje", True,
       "Añade un emoji al mensaje que resume el resultado. Es independiente de los "
       "avisos: puedes querer el emoji aunque no quieras mensajes largos."),
    Clave("notificar", "list", AVISO, "Avisar de",
          list(CATEGORIAS_POR_DEFECTO), opciones=CATEGORIAS_AVISO,
          ayuda="Marca los avisos que quieres recibir en el canal. Lo que no marques no se envía."),

    _n("umbral_nudity", CONTENIDO, "Desnudez explícita", 0.5, 0.0, 1.0,
       ayuda="Contenido sexual explícito. Al 50% solo marca lo muy claro."),
    _n("umbral_partial", CONTENIDO, "Desnudez parcial", 0.45, 0.0, 1.0,
       ayuda="Bikini, lencería o escote. Es lo que más llega a un servidor, así que "
             "suele querer un umbral más bajo que el de la desnudez explícita."),
    _n("umbral_gore", CONTENIDO, "Gore", 0.5, 0.0, 1.0,
       ayuda="Sangre, heridas o violencia gráfica. En servidores de juegos es habitual."),
    _n("umbral_offensive", CONTENIDO, "Ofensivo", 0.7, 0.0, 1.0,
       ayuda="Símbolos ofensivos y contenido de odio. Más alto que el resto porque "
             "casi nunca es intencionado."),
    _n("umbral_weapon", CONTENIDO, "Armas", 0.6, 0.0, 1.0,
       ayuda="También cuenta como 'restringido': avisa, pero no borra. Los juguetes y "
             "los gestos con las manos no cuentan como arma."),
    _b("detectar_phishing", CONTENIDO, "Buscar enlaces que imitan a una marca", True,
       "Detecta dominios como rnicrosoft.com sin llamar a ninguna API, así que no gasta "
       "cuota. Avisa, pero no borra el mensaje."),

    _b("strict_mode", MODERACION, "Borrar los mensajes peligrosos", False,
       "Apagado de serie: Threat avisa pero no borra hasta que lo actives. Solo borra "
       "ante malware y NSFW confirmados; las armas y los enlaces sospechosos "
       "nunca se borran."),
    Clave("warns_para_kick", "int", MODERACION, "Expulsión automática por avisos", 5,
          minimo=0, maximo=20,
          ayuda="Expulsa automáticamente al usuario al acumular este número de avisos. "
                "Con 0, nunca se expulsa por avisos."),

    Clave("whitelist", "list", EXCLUSIONES, "Dominios en los que no se mira", [],
          ayuda="Los enlaces a estos dominios no se analizan. Útil para sitios "
                "legítimos que dan avisos por error."),

)

POR_NOMBRE: Dict[str, Clave] = {c.nombre: c for c in ESQUEMA}

FUERA_DEL_ESQUEMA = (
    "infracciones",
    "infracciones_registradas",
    "log_channel_id",
)

def secciones() -> List[str]:
    """Secciones en el orden en que se muestran."""
    orden: List[str] = []
    for clave in ESQUEMA:
        if clave.seccion not in orden:
            orden.append(clave.seccion)
    return orden

def claves_de(seccion: str) -> List[Clave]:
    return [c for c in ESQUEMA if c.seccion == seccion]

def validar(config: dict) -> dict:
    """Copia de `config` con las claves del esquema ya normalizadas."""
    limpio = dict(config)
    for clave in ESQUEMA:
        if clave.nombre not in limpio:
            continue
        try:
            limpio[clave.nombre] = clave.valida(limpio[clave.nombre])
        except ValueError:
            limpio[clave.nombre] = clave.default
    return limpio

def defaults() -> Dict[str, Any]:
    """Defaults del esquema, con la lista de dominios de confianza real."""
    from core.config import DOMINIOS_PROTEGIDOS

    valores = {c.nombre: c.default for c in ESQUEMA}
    valores["whitelist"] = list(DOMINIOS_PROTEGIDOS)
    return valores

def aplicar_config(umbrales: Optional[dict] = None) -> dict:
    """Construye el diccionario de umbrales que espera `evaluar_contenido`."""
    from core.config import UMBRALES_CONTENIDO

    resultado = dict(UMBRALES_CONTENIDO)
    if not umbrales:
        return resultado
    equivalencia = {
        "umbral_nudity": "nudity_raw",
        "umbral_partial": "nudity_partial",
        "umbral_gore": "gore",
        "umbral_offensive": "offensive",
        "umbral_weapon": "weapon",
    }
    for clave_esquema, clave_se in equivalencia.items():
        if clave_esquema in umbrales:
            resultado[clave_se] = float(umbrales[clave_esquema])
    return resultado

def _legible_notificar(seleccion: List[str]) -> str:
    """Resumen de qué avisa, para el embed del panel."""
    activos = [c for c in CATEGORIAS if c in set(seleccion)]
    total = len(CATEGORIAS)
    if not activos:
        return "*Nada*. Solo quedará el emoji en los mensajes."
    if len(activos) == total:
        return f"*Todo* ({total})"
    return (f"**{len(activos)}** de {total} \u00b7 "
            + ", ".join(CATEGORIAS[c][0] for c in activos[:3])
            + (f" (+{len(activos) - 3})" if len(activos) > 3 else ""))

def resumen_seccion(config: dict, seccion: str) -> List[tuple[str, str]]:
    """[(etiqueta, valor legible)] de una sección, para mostrarla."""
    return [(c.etiqueta, _legible(c, config.get(c.nombre, c.default)))
            for c in claves_de(seccion)]

def _legible(clave: Clave, valor: Any) -> str:
    if clave.tipo == "bool":
        return "Activado" if valor else "Desactivado"
    if clave.tipo == "float":
        return f"{float(valor):.0%}"
    if clave.nombre == "notificar":
        return _legible_notificar(valor or [])
    if clave.tipo == "list":
        if not valor:
            return "*Ninguno*"
        texto = ", ".join(str(v) for v in valor[:3])
        extra = f" *+{len(valor) - 3}*" if len(valor) > 3 else ""
        return texto + extra
    return "*No configurado*" if valor is None else str(valor)

from core.config import DOMINIOS_PROTEGIDOS  # noqa: E402  (al final: evita ciclo

def es_protegido(dominio: str) -> bool:
    """¿Este dominio venía de serie en lugar de haberlo añadido un admin?"""
    return (dominio or "").lower() in DOMINIOS_PROTEGIDOS
