"""Internacionalización del bot: idiomas soportados y traducciones.

El idioma se guarda por servidor en la configuración (`language`, por defecto
`es`). Los mensajes que no dependen de un servidor (DM, comandos en privado)
usan el idioma del cliente de Discord si está soportado.

Uso:
    from core.i18n import t, normalizar, idioma_de_config
    texto = t("help.title", "en")
"""

from __future__ import annotations

from typing import Any, Optional

IDIOMAS: dict[str, str] = {
    "es": "Español",
    "en": "English",
    "pt": "Português",
    "fr": "Français",
    "de": "Deutsch",
    "it": "Italiano",
}

IDIOMA_POR_DEFECTO = "es"
IDIOMAS_SOPORTADOS = tuple(IDIOMAS)

# Códigos de locales de Discord/CLDR que no son exactamente el idioma base.
_ALIAS: dict[str, str] = {
    "spanish": "es", "español": "es",
    "english": "en",
    "portuguese": "pt", "português": "pt",
    "french": "fr", "français": "fr",
    "german": "de", "deutsch": "de",
    "italian": "it", "italiano": "it",
}


def normalizar(codigo: Any) -> str:
    """Devuelve un código de idioma soportado. Cualquier cosa rara cae a `es`."""
    if not codigo:
        return IDIOMA_POR_DEFECTO
    texto = str(codigo).strip().lower().replace("_", "-")
    if texto in _ALIAS:
        return _ALIAS[texto]
    base = texto.split("-", 1)[0]
    if base in IDIOMAS:
        return base
    return IDIOMA_POR_DEFECTO


def idioma_de_config(config: Optional[dict]) -> str:
    """Idioma configurado en un servidor (o `es` si no hay config)."""
    if not config:
        return IDIOMA_POR_DEFECTO
    return normalizar(config.get("language"))


def idioma_de_usuario(interaction: Any) -> str:
    """Idioma del cliente de Discord de la interacción (sin mirar el servidor)."""
    return normalizar(getattr(interaction, "locale", None))


async def idioma_de_interaccion(interaction: Any) -> str:
    """Idioma del servidor si existe y la config es legible; si no, el del usuario."""
    guild = getattr(interaction, "guild", None)
    if guild is not None:
        try:
            from core.guild_config import obtener_config_guild
            config = await obtener_config_guild(guild.id)
            return idioma_de_config(config)
        except Exception:
            pass
    return idioma_de_usuario(interaction)


def t(clave: str, idioma: str = IDIOMA_POR_DEFECTO, **kwargs: Any) -> str:
    """Traduce `clave`. Si falta en ese idioma cae a español; si tampoco, a la clave."""
    lang = normalizar(idioma)
    plantilla = (
        _TRADUCCIONES.get(lang, {}).get(clave)
        or _TRADUCCIONES[IDIOMA_POR_DEFECTO].get(clave)
        or clave
    )
    if kwargs:
        try:
            return plantilla.format(**kwargs)
        except (KeyError, IndexError, ValueError):
            return plantilla
    return plantilla

_IDIOMAS_COMA = frozenset({"es", "pt", "fr", "de", "it"})

def formatear_porcentaje(valor: float, idioma: str = IDIOMA_POR_DEFECTO,
                         decimales: int = 1) -> str:
    """Porcentaje con separador decimal y espacio antes de `%` según el idioma."""
    lang = normalizar(idioma)
    texto = f"{float(valor):.{decimales}f}"
    if lang in _IDIOMAS_COMA:
        texto = texto.replace(".", ",")
    if lang == "en":
        return f"{texto}%"
    return f"{texto} %"

# ---------------------------------------------------------------------------
# Traducciones
# ---------------------------------------------------------------------------

_TRADUCCIONES: dict[str, dict[str, str]] = {}

_TRADUCCIONES["es"] = {
    # Comunes
    "common.server_only": "Este comando solo funciona en servidores.",
    "common.error_generic": "Ocurrió un error inesperado.",
    "common.website": "Sitio web",
    "common.unknown_setting": "Ajuste desconocido: `{nombre}`.",

    # Ayuda
    # Ayuda
    "help.title": "Ayuda de Threat",
    "help.intro": (
        "Threat ya revisa los mensajes del servidor por su cuenta. "
        "Escribe `/` para ver los comandos."
    ),
    "help.scan_name": "Analizar a mano",
    "help.scan_value": (
        "`/scan` — analiza una URL, un archivo, un hash o una IP.\n"
        "Clic derecho en un mensaje → **Analizar con Threat**."
    ),
    "help.config_name": "Configurar el servidor",
    "help.config_value": (
        "Solo administradores.\n"
        "`/status` — estado actual del bot\n"
        "`/settings` — avisos, contenido, idioma y dominios de confianza"
    ),
    "help.mod_name": "Moderación",
    "help.mod_value": (
        "Requiere gestionar mensajes.\n"
        "`/warn` `/warnings` `/unwarn` `/timeout` `/untimeout` `/kick` `/ban`\n"
        "`/history` `/usercheck` `/report`"
    ),
    "help.emojis_name": "Qué significa cada emoji",
    "help.emojis_value": (
        "{ok} Seguro · {guardian} Sospechoso · {flag} Restringido · {nsfw} NSFW\n"
        "{warn} Amenaza · {phish} Suplantación · {error} Sin comprobar · {cool} Límite · {load} Analizando"
    ),
    "help.info_name": "Información",
    "help.info_value": (
        "`/about` `/stats` `/uptime` `/ping` `/help`\n"
        "Por defecto solo avisa, no borra: el modo estricto se activa en `/settings`."
    ),
    "help.footer": "Ayuda",

    # Acerca de / ping / uptime
    "about.title": "Acerca de Threat",
    "about.desc": (
        "Threat es un bot de seguridad para Discord. Revisa automáticamente los enlaces, "
        "archivos e imágenes que se envían en tu servidor y te avisa en el canal si "
        "encuentra algo peligroso. Funciona nada más invitarlo: no hace falta configurar nada."
    ),
    "about.detects_name": "Qué detecta",
    "about.detects_value": (
        "• **Malware** en enlaces, archivos e imágenes\n"
        "• **{nsfw} Contenido NSFW**: desnudez, gore y contenido ofensivo\n"
        "• **{flag} Contenido restringido**: armas (solo avisa)\n"
        "• **{phish} Suplantación de marca**: dominios que imitan marcas reales\n"
        "• **Nombres engañosos**: doble extensión o extensión que no coincide con el contenido"
    ),
    "about.fail_name": "Si algo falla",
    "about.fail_value": "Si no puede comprobar un elemento, lo dice; nunca lo da por seguro.",
    "about.license_name": "Licencia",
    "about.license_value": "AGPL-3.0 — el código está en GitHub.",
    "about.uptime_title": "Tiempo en línea",
    "about.uptime_desc": "El bot lleva **{tiempo}** funcionando.",
    "about.ping_title": "Latencia",
    "about.ping_desc": "Tiempo de respuesta del bot: **{ms} ms**.",

    # Estadísticas y reportes
    "stats.title": "Estadísticas",
    "stats.intro": "Resumen de todos los análisis realizados.",
    "stats.total": "Total análisis",
    "stats.safe": "Seguros",
    "stats.suspicious": "Sospechosos",
    "stats.malicious": "Maliciosos",
    "stats.nsfw": "NSFW",
    "stats.restricted": "Restringidos",
    "stats.phishing": "Suplantaciones",
    "stats.errors": "Errores",
    "stats.allowed": "Permitidos",
    "stats.detections_name": "Detecciones totales",
    "stats.detections_value": "`{bar}` **{pct}** de los análisis",
    "stats.malware_name": "Solo malware",
    "stats.malware_value": "`{bar}` **{pct}**",
    "stats.api_name": "Uso de APIs",
    "stats.vt_minute": "VirusTotal · minuto",
    "stats.vt_day": "VirusTotal · día",
    "stats.se_day": "SightEngine · día",
    "stats.se_ops": "({ops} operaciones por análisis)",
    "stats.footer": "Estadísticas · {total} análisis",
    "stats.error": "No se pudieron cargar las estadísticas. Inténtalo de nuevo.",
    "stats.no_vt_keys": "Sin claves de VirusTotal configuradas",
    "stats.no_se_keys": "Sin claves de SightEngine configuradas",
    "stats.server_title": "Estadísticas del servidor",
    "stats.server_intro": "Análisis realizados por Threat en este servidor.",
    "stats.server_footer": "Servidor · {total} análisis",
    "report.title": "Reporte de amenazas",
    "report.intro": "Resumen de la actividad de Threat en **{guild}** durante los últimos {days} días.",
    "report.summary_name": "Resumen",
    "report.summary_value": "**{total}** análisis registrados · **{threats}** hallazgos ({pct})",
    "report.by_verdict_name": "Hallazgos por tipo",
    "report.top_users_name": "Usuarios con más hallazgos",
    "report.top_channels_name": "Canales con más hallazgos",
    "report.none": "*Sin datos en este periodo.*",
    "report.no_data": "No hay actividad registrada en los últimos {days} días.",
    "report.footer": "Reporte · últimos {days} días",
    "report.error": "No se pudo generar el reporte. Inténtalo de nuevo.",
    "report.user_line": "<@{uid}> · **{n}**",
    "report.channel_line": "<#{cid}> · **{n}**",

    # Historial
    "history.title": "Historial · {channel}",
    "history.empty": "No hay análisis registrados en {channel}{user}.",
    "history.empty_user": " de {user}",
    "history.line": "{emoji} [{author}]({link}) · {time} · {count}{detail}",
    "history.count_one": "{n} elemento",
    "history.count_many": "{n} elementos",
    "history.detail": " · {detail}",
    "history.ago_now": "hace un momento",
    "history.ago_min": "hace {n} min",
    "history.ago_hour": "hace {n} h",
    "history.ago_day": "hace {n} d",
    "history.menu_name": "Analizar con Threat",
    "history.no_target": "Este mensaje no tiene ningún enlace que analizar.",
    "history.analyzing_file": "Analizando el adjunto…",
    "history.analyzing": "Analizando…",

    # Expediente de usuario
    "usercheck.title": "Reputación de seguridad",
    "usercheck.user": "Usuario",
    "usercheck.id": "ID",
    "usercheck.server": "Servidor",
    "usercheck.command": "Comando",
    "usercheck.command_value": "Usa `/help` para ver los demás comandos",
    "usercheck.status_many": "Tiene **{count}** infracciones registradas.",
    "usercheck.status_none": "No tiene infracciones registradas.",
    "usercheck.need_mod": "Necesitas ser moderador para usar este comando.",

    # /scan
    "rate_limit.cooldown": "Ve demasiado rápido: espera **{wait}** antes de analizar de nuevo.",
    "rate_limit.hora": "Has alcanzado el límite de {per_hour} análisis por hora. Podrás analizar de nuevo en **{wait}**.",
    "rate_limit.vt_minuto": "Has hecho demasiados análisis nuevos en poco tiempo. Podrás analizar de nuevo en **{wait}**.",
    "scan.need_file": "Adjunta un archivo para analizar.",
    "scan.need_value": "Introduce un valor para {tipo}.",
    "scan.too_large": "`{name}` supera el tamaño máximo que se puede analizar.",
    "scan.too_large_detail": "Límite de {mb} MB por archivo.",
    "scan.download_failed": "No se pudo descargar el archivo.",
    "scan.http_code": "`{name}` · el servidor respondió con el código {code}.",
    "scan.connection_failed": "No se pudo descargar el archivo.",
    "scan.double_extension_name": "Doble extensión",
    "scan.double_extension_value": "`{name}` podría ser peligroso.",
    "scan.mime_name": "Verificación MIME",
    "scan.mime_jpg": "El archivo tiene extensión .jpg pero su contenido es `{content_type}`.",
    "scan.mime_png": "El archivo tiene extensión .png pero su contenido es `{content_type}`.",
    "scan.file_analyze_failed": "No se pudo completar el análisis del archivo.",
    "scan.redirection_name": "Redirección",
    "scan.redirection_value": "Original: `{original}`\nExpandida: `{expanded}`",
    "scan.analysis_failed": "No se pudo completar el análisis.",
    "scan.file_type": "Tipo de archivo",

    # /status y /settings
    # /status y /settings
    "status.title": "Threat — estado",
    "status.no_scan": (
        "No estoy revisando los mensajes de este servidor por mi cuenta. "
        "Solo analizo cuando alguien usa `/scan`."
    ),
    "status.scan_links": "Reviso cada mensaje de este servidor: {enlaces}, archivos adjuntos e imágenes.",
    "status.scan_links_extra": "enlaces (también los que imitan a una marca conocida)",
    "status.scan_links_plain": "enlaces",
    "status.delete_now": (
        "**Ahora sí borro:** el malware y el NSFW confirmados se eliminan "
        "y no se pueden recuperar."
    ),
    "status.no_delete": (
        "**Ahora no borro nada:** aviso con un mensaje y una reacción; el mensaje "
        "sigue publicado. Para borrar malware y NSFW confirmados, activa el modo "
        "estricto en `/settings`."
    ),
    "status.footer": "Puedes cambiar cualquier ajuste en /settings",

    # Panel de configuración
    "panel.select_section": "Sección de los ajustes…",
    "panel.reset_done": "Sección {section} restablecida a los valores por defecto.",
    "panel.log_none": "Sin canal de registro",
    "panel.log_none_desc": "No se enviarán avisos a ningún canal de registro.",
    "panel.log_placeholder": "Canal de registro…",
    "panel.wl_modal_title": "Añadir dominio de confianza",
    "panel.wl_domain": "Dominio",
    "panel.wl_add_button": "Añadir dominio",
    "panel.wl_invalid": "Eso no parece un dominio: `{value}`",
    "panel.wl_exists": "`{domain}` ya está en tu lista de dominios de confianza.",
    "panel.wl_added": "`{domain}` añadido a tus dominios de confianza. Sus enlaces no se analizan.",
    "panel.wl_remove_placeholder": "Quitar un dominio…",
    "panel.wl_remove_desc": "Quitar de los dominios de confianza",
    "panel.wl_protected": (
        "`{domain}` está protegido y no se puede quitar. Estos dominios están aquí "
        "para no gastar peticiones."
    ),
    "panel.wl_removed": "`{domain}` quitado de tus dominios de confianza. Sus enlaces se analizarán con normalidad.",
    "panel.notify_placeholder": "Categorías que avisan…",
    "panel.preset_placeholder": "Atajo…",
    "panel.action_placeholder": "Acción…",
    "panel.reset_button": "Restablecer {section}",
    "panel.general_extra": (
        "\n\nDesde aquí controlas qué revisa Threat y dónde guarda el registro. "
        "En la sección **Avisos** eliges qué mensajes quieres recibir."
    ),
    "panel.exclusions_extra": (
        "\n\nEstos son tus dominios de confianza: Threat no analiza sus enlaces. "
        "Los {protected} dominios protegidos vienen de serie y **no se pueden quitar**, "
        "porque son sitios habituales y así ahorramos consultas para el resto. "
        "Solo se analizan los dominios que añadas tú."
    ),
    "panel.title": "Ajustes · {section}",
    "panel.footer": "Ajustes · generado a las {time}",
    "panel.nothing": "*Nada*. Solo quedará el emoji en los mensajes.",
    "panel.all": "*Todo* ({total})",
    "panel.x_of_y": "**{n}** de {total} · {labels}{extra}",
    "panel.none": "*Ninguno*",
    "panel.not_configured": "*No configurado*",
    "panel.enabled": "Activado",
    "panel.disabled": "Desactivado",
    "panel.on": "activado",
    "panel.off": "desactivado",
    "panel.yes": "sí",
    "panel.no": "no",
    "panel.toggle_positive": "{label}: {value}",
    "panel.toggle_bool": "{label}: {value}",
    "panel.lang_placeholder": "Idioma del bot…",
    "panel.lang_saved": "Idioma del servidor cambiado a {lang}.",

    # Secciones del esquema
    "section.general": "General",
    "section.aviso": "Avisos",
    "section.contenido": "Contenido",
    "section.moderacion": "Moderación",
    "section.exclusiones": "Exclusiones",
    "section.general.desc": "Qué revisa Threat y dónde te avisa.",
    "section.aviso.desc": "Qué avisos recibes y cómo te avisa.",
    "section.contenido.desc": "Qué imágenes considera peligrosas.",
    "section.moderacion.desc": "Qué hace Threat cuando encuentra algo.",
    "section.exclusiones.desc": "Qué dominios de confianza no revisa Threat.",

    # Etiquetas del esquema
    "schema.auto_scan_enabled.label": "Analizar los mensajes",
    "schema.avisar_amenazas.label": "Avisar en el canal de registro",
    "schema.log_channel_id.label": "Canal de registro",
    "schema.avisar_todo.label": "Avisar de todo",
    "schema.reacciones.label": "Poner un emoji en el mensaje",
    "schema.notificar.label": "Avisar de",
    "schema.umbral_nudity.label": "Desnudez explícita",
    "schema.umbral_partial.label": "Desnudez parcial",
    "schema.umbral_gore.label": "Gore",
    "schema.umbral_offensive.label": "Ofensivo",
    "schema.umbral_weapon.label": "Armas",
    "schema.detectar_phishing.label": "Buscar enlaces que imitan a una marca",
    "schema.strict_mode.label": "Borrar los mensajes peligrosos",
    "schema.whitelist.label": "Dominios en los que no se mira",
    "schema.language.label": "Idioma del bot",

    # Categorías
    "cat.malicioso.label": "Malware",
    "cat.malicioso.desc": "Archivos y enlaces confirmados como maliciosos",
    "cat.phishing.label": "Suplantación de marca",
    "cat.phishing.desc": "Dominios que imitan a una marca real",
    "cat.nsfw.label": "NSFW",
    "cat.nsfw.desc": "Desnudez, gore y contenido ofensivo en imágenes",
    "cat.restringido.label": "Restringido",
    "cat.restringido.desc": "Armas; solo avisa, no borra",
    "cat.sospechoso.label": "Sospechoso",
    "cat.sospechoso.desc": "Señal débil de VirusTotal, sin confirmar",
    "cat.nombre_sospechoso.label": "Nombre engañoso",
    "cat.nombre_sospechoso.desc": "Doble extensión o extensión que no cuadra",
    "cat.sin_cuota.label": "Cuota agotada",
    "cat.sin_cuota.desc": "Sin cuota en la API: el bot no puede analizar",
    "cat.sin_claves.label": "Sin configurar",
    "cat.sin_claves.desc": "Las APIs no están configuradas en el bot",
    "cat.red.label": "Fallo de red",
    "cat.red.desc": "La API no respondió",
    "cat.sin_resultados.label": "Sin resultados",
    "cat.sin_resultados.desc": "La API respondió pero sin datos útiles",
    "cat.cooldown.label": "Límite de escaneos",
    "cat.cooldown.desc": "El usuario alcanzó su límite por hora",
    "cat.tamano.label": "No analizable por tamaño",
    "cat.tamano.desc": "El archivo supera lo que admite la API",
    "cat.whitelist.label": "Enlaces permitidos",
    "cat.whitelist.desc": "Había enlaces a dominios de tu lista de confianza, ignorados a propósito",
    "cat.omitidos.label": "Demasiados adjuntos",
    "cat.omitidos.desc": "El mensaje traía más adjuntos de los que se analizan",
    "cat.limpio.label": "Mensajes limpios",
    "cat.limpio.desc": "No se encontró nada",
    "preset.todo": "Todo",
    "preset.criticos": "Solo lo grave",
    "preset.nada": "Nada",
    "action.ignorar": "Ignorar",
    "action.borrar": "Borrar",
    "action.timeout": "Timeout",
    "action.banear": "Banear",

    # Moderación
    "mod.warn.title": "Aviso registrado",
    "mod.warn.desc": "Se ha añadido un aviso a {user}.",
    "mod.warn.desc_target": "Usuario",
    "mod.warn.desc_reason": "Motivo",
    "mod.warn.desc_mod": "Moderador",
    "mod.warn.desc_count": "Avisos totales",
    "mod.warn.target": "Usuario al que avisar",
    "mod.warn.reason": "Motivo del aviso",
    "mod.warn.default_reason": "Sin motivo especificado",
    "mod.warn.success": "{ok} Aviso añadido a {user}. Total: **{count}**.",
    "mod.warn.dm_title": "Has recibido un aviso en {guild}",
    "mod.warn.dm_desc": "**Motivo:** {reason}\n**Avisos acumulados:** {count}",
    "mod.warn.dm_failed": "No se pudo enviar el DM al usuario (tiene los mensajes privados cerrados).",
    "mod.unwarn.success": "{ok} Aviso quitado a {user}. Quedan **{count}**.",
    "mod.unwarn.none": "{error} {user} no tiene avisos que quitar.",
    "mod.unwarn.desc": "Quitar el último aviso a un usuario",
    "mod.warnings.title": "Avisos de {user}",
    "mod.warnings.desc": "{user} tiene **{count}** aviso(s) en este servidor.",
    "mod.warnings.empty": "{ok} {user} no tiene avisos en este servidor.",
    "mod.warnings.entry": "**#{n}** · {when} · {reason}",
    "mod.warnings.entry_mod": " (por {mod})",
    "mod.warnings.desc_target": "Usuario a consultar",
    "mod.warnings.more": "Y {n} aviso(s) más.",
    "mod.kick.desc": "Expulsar a un usuario del servidor",
    "mod.kick.success": "{ok} {user} fue expulsado.",
    "mod.kick.title": "Usuario expulsado",
    "mod.ban.desc": "Banear a un usuario del servidor",
    "mod.ban.success": "{ok} {user} fue baneado.",
    "mod.ban.title": "Usuario baneado",
    "mod.timeout.desc": "Silenciar temporalmente a un usuario",
    "mod.timeout.success": "{ok} {user} quedó en silencio durante {minutes} min.",
    "mod.timeout.title": "Timeout aplicado",
    "mod.timeout.duration": "Duración en minutos (1-40320)",
    "mod.timeout.invalid_duration": "{error} La duración debe estar entre 1 y 40320 minutos.",
    "mod.reason": "Motivo",
    "mod.dm_field": "DM",
    "mod.dm_kick": "Fuiste expulsado de {guild}.\n**Motivo:** {reason}",
    "mod.dm_ban": "Fuiste baneado de {guild}.\n**Motivo:** {reason}",
    "mod.dm_timeout": "Has recibido un timeout en {guild} durante {minutes} min.\n**Motivo:** {reason}",
    "mod.dm_failed": "No se pudo avisar al usuario por DM.",
    "mod.error_hierarchy": "{error} No puedo sancionar a {user}: tiene un rol igual o superior al mío.",
    "mod.error_self": "{error} No puedes sancionarte a ti mismo.",
    "mod.error_bot": "{error} No puedo sancionar a un bot.",
    "mod.error_member": "{error} Ese usuario no está en el servidor.",
    "mod.error_owner": "{error} No puedo sancionar al propietario del servidor.",
    "mod.error_discord": "{error} Discord rechazó la acción: {detail}",
    "mod.error_missing_perms": (
        "{error} Me faltan permisos para hacer eso. Revisa que tenga el permiso "
        "necesario y que mi rol esté por encima del suyo."
    ),
    "mod.log.warn": "Aviso de moderación",
    "mod.log.unwarn": "Aviso retirado",
    "mod.log.kick": "Expulsión",
    "mod.log.ban": "Baneo",
    "mod.log.timeout": "Timeout",
    "mod.log.mod": "Moderador",
    "mod.log.target": "Usuario",
    "mod.log.reason": "Motivo",
    "mod.log.duration": "Duración",
    "mod.log.origin": "Origen",
    "mod.reason_none": "Sin motivo especificado",

    # Bienvenida al owner (DM)
    "welcome.title": "Gracias por añadirme a **{guild}**",
    "welcome.body": (
        "**Ya estoy listo para usar.** No tienes que configurar nada para empezar: "
        "reviso automáticamente los enlaces, los archivos adjuntos y las imágenes "
        "que se envían en el servidor.\n\n"
        "**Cómo funciono por defecto**\n"
        "• Si encuentro phishing, malware o contenido NSFW, aviso en el canal con "
        "un mensaje y una reacción.\n"
        "• **De momento no borro nada**: el mensaje sigue publicado. Si quieres que "
        "borre el malware y el NSFW confirmados, activa el modo estricto en "
        "`/settings` → Moderación.\n"
        "• Si no puedo comprobar algo, lo digo; nunca lo doy por seguro.\n\n"
        "**Atajos útiles**\n"
        "• `/status` — ver qué estoy haciendo ahora mismo en tu servidor.\n"
        "• `/settings` — cambiar qué aviso, los límites de contenido, el idioma o los dominios de confianza.\n"
        "• `/help` — ver todos los comandos."
    ),
    "welcome.footer": "Threat · Bienvenida",

    # Análisis en vivo (mensajes)
    "verdict.seguro.title": "Todos los elementos son seguros",
    "verdict.seguro.counter": "Seguros",
    "verdict.sospechoso.title": "Elementos sospechosos",
    "verdict.sospechoso.counter": "Sospechosos",
    "verdict.malicioso.title": "Amenazas detectadas",
    "verdict.malicioso.counter": "Maliciosos",
    "verdict.nsfw.title": "Contenido NSFW detectado",
    "verdict.nsfw.counter": "NSFW",
    "verdict.restringido.title": "Contenido restringido detectado",
    "verdict.restringido.counter": "Restringidos",
    "verdict.phishing.title": "Posible suplantación de marca",
    "verdict.phishing.counter": "Suplantaciones",
    "verdict.error.title": "Análisis completado con errores",
    "verdict.error.counter": "Errores",
    "verdict.ignorado.title": "Enlaces permitidos por tu lista de confianza",
    "verdict.ignorado.counter": "Permitidos",
    "live.count_one": "**{total}** elemento analizado en el mensaje de {author}:",
    "live.count_many": "**{total}** elementos analizados en el mensaje de {author}:",
    "live.omitted": "{emoji} **{n}** archivo(s) omitido(s) (límite {max} por mensaje)",
    "live.cooldown": "{emoji} No se revisó el mensaje: se alcanzó el límite de análisis.",
    "live.cooldown_wait": "Podrás analizar de nuevo en **{wait}**.",
    "live.whitelist": (
        "{emoji} **{n}** enlace(s) permitido(s) por tu lista de confianza, no analizados"
    ),
    "live.field.urls": "URLs",
    "live.field.images_url": "Imágenes (URL)",
    "live.field.images_attached": "Imágenes (adjuntas)",
    "live.field.files": "Archivos",
    "live.field.redirection_one": "Redirección",
    "live.field.redirection_many": "Redirecciones",
    "live.field.signals": "Señales adicionales",
    "live.detections_one": "{n} detección",
    "live.detections_many": "{n} detecciones",
    "live.malware_one": "{n} detección de malware",
    "live.malware_many": "{n} detecciones de malware",
    "live.suspicious": "sospechoso",
    "live.phishing_generic": "suplanta una marca",
    "live.phishing_brand": "suplanta a **{marca}**",
    "live.clean": "limpio",
    "live.file": "archivo",
    "live.image": "imagen",
    "live.vt_unchecked": "Sin comprobar en VirusTotal",
    "live.double_extension": "Doble extensión: el nombre del archivo esconde la real",
    "live.footer_one": "Análisis de mensaje · {n} elemento",
    "live.footer_many": "Análisis de mensaje · {n} elementos",
    "live.delete_fail_title": "El bot no ha podido cumplir el modo estricto",
    "live.origin": "Origen",
    "live.signal.acortador": "acortador de enlaces",
    "live.signal.ip_publica": "apunta a una IP pública",
    "live.signal.estafa_nitro": "palabras típicas de estafa (nitro/gratis/regalo)",
    "live.signal.ruta_login": "ruta de inicio de sesión o verificación",
    "live.signal.dominio_largo": "dominio inusualmente largo",
    "live.signal.muchos_subdominios": "demasiados subdominios",
    "live.signal.extension_peligrosa": "extensión ejecutable o peligrosa",
    "live.signal.macro": "documento con macros",
    "live.signal.doble_extension_extra": "doble extensión",
    "reason.unknown": "no se pudo comprobar",
    "reason.too_large": "demasiado grande para analizarlo (el máximo son {max} MB)",
    "reason.too_large_size": "demasiado grande para analizarlo ({mb:.1f} MB, el máximo son {max} MB)",
    "reason.sin_claves": "análisis de contenido no configurado",
    "reason.sin_cuota": "cuota de la API agotada",
    "reason.sin_bytes": "no se pudo leer el archivo",
    "reason.sin_modelos": "la API no devolvió resultados",
    "reason.modelo_no_disponible": "modelos no disponibles en la cuenta",
    "reason.error_http": "error de la API de análisis",
    "reason.error_excepcion": "error inesperado en el análisis",
    "extra.signal.acortador": "Acortador",
    "extra.signal.ip_publica": "IP pública",
    "extra.signal.estafa_nitro": "Posible estafa",
    "extra.signal.ruta_login": "Ruta de login",
    "extra.signal.dominio_largo": "Dominio largo",
    "extra.signal.muchos_subdominios": "Muchos subdominios",
    "extra.signal.extension_peligrosa": "Extensión peligrosa",
    "extra.signal.macro": "Macros",
    "extra.signal.doble_extension_extra": "Doble extensión",
    "live.signals_value": "{emoji} {nombre}: {texto}",
    "phishing.reason.no_domain": "no se pudo extraer el dominio",
    "phishing.reason.official": "`{domain}` es un dominio oficial",
    "phishing.reason.infrastructure": "`{domain}` es infraestructura legítima",
    "phishing.reason.local_ip": "apunta a una IP de la red local",
    "phishing.reason.ip_url": "el enlace apunta a una IP en vez de a un dominio",
    "phishing.reason.punycode": "el dominio usa punycode, que oculta el texto real",
    "phishing.reason.domain_characters": "El dominio `{domain}` usa caracteres parecidos a **{brand}**",
    "phishing.reason.domain_similar": "El dominio `{domain}` se parece en un {pct} a **{brand}**",
    "phishing.reason.domain_embedded": "El dominio **{brand}** aparece incrustado en `{domain}`",
    "phishing.reason.subdomain": "**{brand}** aparece en el subdominio pero el dominio real es `{domain}`",
    "phishing.reason.suspicious_tld": "Extensión .{tld} típica de phishing, con una palabra de fraude en el enlace",
    "phishing.reason.clean": "el dominio no imita a ninguna marca conocida",

    # Contenido (etiquetas del analizador)
    "schema.warns_para_kick.label": "Expulsión automática por avisos",
    "panel.warns_one": "1 aviso",
    "panel.warns_number": "{n} avisos",
    "panel.warns_placeholder": "Expulsar al acumular avisos.",
    "mod.untimeout.desc": "Quita el silencio temporal (timeout) a un usuario",
    "mod.untimeout.success": "{ok} {user} ya puede volver a escribir.",
    "mod.untimeout.not_timed_out": "{error} {user} no está en silencio.",
    "mod.dm_untimeout": "Se te ha quitado el silencio en {guild}.\n**Motivo:** {reason}",
    "mod.log.untimeout": "Timeout retirado",
    "mod.auto_kick.reason": "Alcanzó {count} avisos",
    "mod.dm_auto_kick": "Has sido expulsado de {guild}.\n**Motivo:** {reason}",
    "mod.log.auto_kick": "Expulsión automática",
    "mod.warn.auto_kick_field": "Expulsión automática",
    "mod.warn.auto_kick_ok": "{ok} Alcanzó {count} avisos y fue expulsado automáticamente.",
    "mod.warn.auto_kick_failed": "Alcanzó {count} avisos, pero no se pudo expulsar automáticamente (revisa permisos y jerarquía de roles).",

    # Contenido (etiquetas del analizador)
    "content.nudity_raw": "Desnudez explícita",
    "content.nudity_partial": "Desnudez parcial",
    "content.gore": "Gore",
    "content.offensive": "Ofensivo",
    "content.weapon": "Armas",

    # Logs de amenaza
    "log.nsfw_title": "Contenido NSFW detectado",
    "log.threat_title": "Amenaza detectada",
    "log.nsfw_desc": "**{tipo}** con contenido NSFW",
    "log.field.element": "Elemento",
    "log.field.value": "Valor",
    "log.field.user": "Usuario",
    "log.field.id": "ID",
    "log.field.detected_by": "Detectado por",
    "log.field.details": "Detalles",
    "log.field.origin": "Origen",
    "log.footer_nsfw": "NSFW · {tipo}",
    "log.footer_threat": "Amenaza · {tipo}",
    "log.headline.malicioso": "resultó **malicioso**",
    "log.headline.restringido": "es contenido **restringido**",
    "log.headline.sospechoso": "resultó **sospechoso**",
    "log.grouped.title_one": "{title} · {n} detección",
    "log.grouped.title_many": "{title} · {n} detecciones",
    "log.grouped.desc_one": "Encontrado en un mismo mensaje.",
    "log.grouped.desc_many": "Todo lo encontrado en **un mismo mensaje**.",
    "log.grouped.more_title": "y {n} más",
    "log.grouped.more_value": "El mensaje traía más detecciones de las que caben aquí.",
    "log.grouped.footer_one": "Amenaza · {n} detección",
    "log.grouped.footer_many": "Amenaza · {n} detecciones",
    "log.kind.image_nsfw": "Imagen NSFW",
    "log.kind.restricted": "Contenido restringido",
    "log.kind.file_multi": "Archivo (múltiples)",
    "log.detected_multi": "Detectado en análisis múltiple",

    # Acciones del log
    "log.modal.title": "Razón de la acción",
    "log.modal.reason_label": "Razón (opcional)",
    "log.modal.reason_placeholder": "Describe la razón de esta acción...",
    "log.reason_none": "Sin razón",
    "log.confirm_ban": "¿Estás seguro de banear a {user}?\n**Razón:** {reason}",
    "log.kicked": "{user} ha sido expulsado.\n**Razón:** {reason}",
    "log.no_perm_kick": "No tengo permisos para expulsar a ese usuario.",
    "log.no_perm_ban": "No tengo permisos para banear a ese usuario.",
    "log.action.ban": "Baneo",
    "log.action.kick": "Expulsión",
    "log.action.ignore": "Ignorar",
    "log.field.moderator": "Moderador",
    "log.field.action": "Acción",
    "log.field.reason": "Razón",
    "log.ignored": "Infracción eliminada.\n**Razón:** {reason}",
    "log.no_infraction": "No se pudo identificar la infracción.",
    "log.infraction_delete_fail": "No se pudo eliminar la infracción. Inténtalo de nuevo.",
    "log.unexpected_error": "Error inesperado: {error}",
    "log.error": "Error: {error}",
    "log.btn.ban": "Banear usuario",
    "log.btn.kick": "Expulsar usuario",
    "log.btn.ignore": "Ignorar (quitar infracción)",
    "log.no_perm_ban_user": "No tienes permisos para banear.",
    "log.no_perm_kick_user": "No tienes permisos para expulsar.",
    "log.need_admin_ignore": "Solo administradores pueden ignorar infracciones.",
    "log.user_gone": "El usuario ya no está en el servidor.",
    "log.infraction_gone": "Esa infracción ya no existe.",
    "log.confirm_timeout": "Tiempo de confirmación agotado.",
    "log.banned": "{user} ha sido baneado.\n**Razón:** {reason}",
    "log.ban_cancelled": "Ban cancelado.",
    "log.btn.confirm_ban": "Confirmar Ban",
    "log.btn.cancel": "Cancelar",
}

_TRADUCCIONES["en"] = {
    "common.server_only": "This command only works in servers.",
    "common.error_generic": "An unexpected error occurred.",
    "common.website": "Website",
    "common.unknown_setting": "Unknown setting: `{nombre}`.",
    "help.title": "Threat Help",
    "help.intro": (
        "Threat already checks your server's messages on its own. "
        "Type `/` to see the commands."
    ),
    "help.scan_name": "Scan manually",
    "help.scan_value": (
        "`/scan` — scan a URL, file, hash or IP.\n"
        "Right-click a message → **Scan with Threat**."
    ),
    "help.config_name": "Configure the server",
    "help.config_value": (
        "Administrators only.\n"
        "`/status` — current bot status\n"
        "`/settings` — alerts, content checks, language and trusted domains"
    ),
    "help.mod_name": "Moderation",
    "help.mod_value": (
        "Requires Manage Messages.\n"
        "`/warn` `/warnings` `/unwarn` `/timeout` `/untimeout` `/kick` `/ban`\n"
        "`/history` `/usercheck` `/report`"
    ),
    "help.emojis_name": "What each emoji means",
    "help.emojis_value": (
        "{ok} Safe · {guardian} Suspicious · {flag} Restricted · {nsfw} NSFW\n"
        "{warn} Threat · {phish} Impersonation · {error} Unchecked · {cool} Rate limit · {load} Scanning"
    ),
    "help.info_name": "Information",
    "help.info_value": (
        "`/about` `/stats` `/uptime` `/ping` `/help`\n"
        "By default it only alerts and never deletes; strict mode is enabled in `/settings`."
    ),
    "help.footer": "Help",
    "about.title": "About Threat",
    "about.desc": (
        "Threat is a security bot for Discord. It automatically checks links, files "
        "and images sent in your server and alerts the channel when it finds something "
        "dangerous. It works right after you invite it: no configuration needed."
    ),
    "about.detects_name": "What it detects",
    "about.detects_value": (
        "• **Malware** in links, files and images\n"
        "• **{nsfw} NSFW content**: nudity, gore and offensive content\n"
        "• **{flag} Restricted content**: weapons (alerts only)\n"
        "• **{phish} Brand impersonation**: domains imitating real brands\n"
        "• **Deceptive names**: double extension or extension that doesn't match the content"
    ),
    "about.fail_name": "If something fails",
    "about.fail_value": "If it can't check an item, it says so; it never treats it as safe.",
    "about.license_name": "License",
    "about.license_value": "AGPL-3.0 — the code is on GitHub.",
    "about.uptime_title": "Uptime",
    "about.uptime_desc": "The bot has been running for **{tiempo}**.",
    "about.ping_title": "Latency",
    "about.ping_desc": "Bot response time: **{ms} ms**.",
    "stats.title": "Statistics",
    "stats.intro": "Summary of all scans performed.",
    "stats.total": "Total scans",
    "stats.safe": "Safe",
    "stats.suspicious": "Suspicious",
    "stats.malicious": "Malicious",
    "stats.nsfw": "NSFW",
    "stats.restricted": "Restricted",
    "stats.phishing": "Impersonations",
    "stats.errors": "Errors",
    "stats.allowed": "Allowlisted",
    "stats.detections_name": "Total detections",
    "stats.detections_value": "`{bar}` **{pct}** of scans",
    "stats.malware_name": "Malware only",
    "stats.malware_value": "`{bar}` **{pct}**",
    "stats.api_name": "API usage",
    "stats.vt_minute": "VirusTotal · minute",
    "stats.vt_day": "VirusTotal · day",
    "stats.se_day": "SightEngine · day",
    "stats.se_ops": "({ops} operations per scan)",
    "stats.footer": "Statistics · {total} scans",
    "stats.error": "Could not load statistics. Try again.",
    "stats.no_vt_keys": "No VirusTotal keys configured",
    "stats.no_se_keys": "No SightEngine keys configured",
    "stats.server_title": "Server statistics",
    "stats.server_intro": "Scans performed by Threat on this server.",
    "stats.server_footer": "Server · {total} scans",
    "report.title": "Threat report",
    "report.intro": "Summary of Threat activity in **{guild}** over the last {days} days.",
    "report.summary_name": "Summary",
    "report.summary_value": "**{total}** scans recorded · **{threats}** findings ({pct})",
    "report.by_verdict_name": "Findings by type",
    "report.top_users_name": "Users with most findings",
    "report.top_channels_name": "Channels with most findings",
    "report.none": "*No data for this period.*",
    "report.no_data": "No activity recorded in the last {days} days.",
    "report.footer": "Report · last {days} days",
    "report.error": "Could not generate the report. Try again.",
    "report.user_line": "<@{uid}> · **{n}**",
    "report.channel_line": "<#{cid}> · **{n}**",
    "history.title": "History · {channel}",
    "history.empty": "No scans recorded in {channel}{user}.",
    "history.empty_user": " by {user}",
    "history.line": "{emoji} [{author}]({link}) · {time} · {count}{detail}",
    "history.count_one": "{n} item",
    "history.count_many": "{n} items",
    "history.detail": " · {detail}",
    "history.ago_now": "just now",
    "history.ago_min": "{n} min ago",
    "history.ago_hour": "{n} h ago",
    "history.ago_day": "{n} d ago",
    "history.menu_name": "Scan with Threat",
    "history.no_target": "This message has no link to scan.",
    "history.analyzing_file": "Scanning attachment…",
    "history.analyzing": "Scanning…",
    "usercheck.title": "Security reputation",
    "usercheck.user": "User",
    "usercheck.id": "ID",
    "usercheck.server": "Server",
    "usercheck.command": "Command",
    "usercheck.command_value": "Use `/help` to see the other commands",
    "usercheck.status_many": "Has **{count}** recorded infractions.",
    "usercheck.status_none": "No recorded infractions.",
    "usercheck.need_mod": "You need to be a moderator to use this command.",
    "rate_limit.cooldown": "You are going too fast: wait **{wait}** before scanning again.",
    "rate_limit.hora": "You have reached the limit of {per_hour} scans per hour. You can scan again in **{wait}**.",
    "rate_limit.vt_minuto": "Too many new scans in a short time. You can scan again in **{wait}**.",
    "scan.need_file": "Attach a file to scan.",
    "scan.need_value": "Enter a value for {tipo}.",
    "scan.too_large": "`{name}` exceeds the maximum size that can be scanned.",
    "scan.too_large_detail": "Limit of {mb} MB per file.",
    "scan.download_failed": "Could not download the file.",
    "scan.http_code": "`{name}` · the server responded with code {code}.",
    "scan.connection_failed": "Could not download the file.",
    "scan.double_extension_name": "Double extension",
    "scan.double_extension_value": "`{name}` could be dangerous.",
    "scan.mime_name": "MIME check",
    "scan.mime_jpg": "The file has a .jpg extension but its content is `{content_type}`.",
    "scan.mime_png": "The file has a .png extension but its content is `{content_type}`.",
    "scan.file_analyze_failed": "Could not complete the file scan.",
    "scan.redirection_name": "Redirect",
    "scan.redirection_value": "Original: `{original}`\nExpanded: `{expanded}`",
    "scan.analysis_failed": "Could not complete the scan.",
    "scan.file_type": "File type",
    "status.title": "Threat — status",
    "status.no_scan": (
        "I am not checking this server's messages on my own. "
        "I only scan when someone uses `/scan`."
    ),
    "status.scan_links": "I check every message on this server: {enlaces}, attachments and images.",
    "status.scan_links_extra": "links (including ones imitating a known brand)",
    "status.scan_links_plain": "links",
    "status.delete_now": (
        "**I delete now:** confirmed malware and NSFW messages are removed "
        "and cannot be recovered."
    ),
    "status.no_delete": (
        "**I delete nothing right now:** I alert with a message and a reaction; "
        "the message stays published. To delete confirmed malware and NSFW, enable "
        "strict mode in `/settings`."
    ),
    "status.footer": "You can change any setting in /settings",
    "panel.select_section": "Settings section…",
    "panel.reset_done": "Section {section} reset to defaults.",
    "panel.log_none": "No log channel",
    "panel.log_none_desc": "No alerts will be sent to any log channel.",
    "panel.log_placeholder": "Log channel…",
    "panel.wl_modal_title": "Add trusted domain",
    "panel.wl_domain": "Domain",
    "panel.wl_add_button": "Add domain",
    "panel.wl_invalid": "That doesn't look like a domain: `{value}`",
    "panel.wl_exists": "`{domain}` is already on your trusted domains list.",
    "panel.wl_added": "`{domain}` added to your trusted domains. Its links won't be scanned.",
    "panel.wl_remove_placeholder": "Remove a domain…",
    "panel.wl_remove_desc": "Remove from trusted domains",
    "panel.wl_protected": (
        "`{domain}` is protected and cannot be removed. These domains are here to save requests."
    ),
    "panel.wl_removed": "`{domain}` removed from your trusted domains. Its links will be scanned normally.",
    "panel.notify_placeholder": "Categories that alert…",
    "panel.preset_placeholder": "Shortcut…",
    "panel.action_placeholder": "Action…",
    "panel.reset_button": "Reset {section}",
    "panel.general_extra": (
        "\n\nHere you control what Threat checks and where it keeps the log. "
        "In the **Alerts** section you choose which messages you want to receive."
    ),
    "panel.exclusions_extra": (
        "\n\nThese are your trusted domains: Threat doesn't scan their links. "
        "The {protected} protected domains come built-in and **cannot be removed**, "
        "because they are common sites and this saves requests for the rest. "
        "Only domains you add are scanned."
    ),
    "panel.title": "Settings · {section}",
    "panel.footer": "Settings · generated at {time}",
    "panel.nothing": "*Nothing*. Only the emoji will remain on messages.",
    "panel.all": "*All* ({total})",
    "panel.x_of_y": "**{n}** of {total} · {labels}{extra}",
    "panel.none": "*None*",
    "panel.not_configured": "*Not configured*",
    "panel.enabled": "Enabled",
    "panel.disabled": "Disabled",
    "panel.on": "on",
    "panel.off": "off",
    "panel.yes": "yes",
    "panel.no": "no",
    "panel.toggle_positive": "{label}: {value}",
    "panel.toggle_bool": "{label}: {value}",
    "panel.lang_placeholder": "Bot language…",
    "panel.lang_saved": "Server language changed to {lang}.",
    "section.general": "General",
    "section.aviso": "Alerts",
    "section.contenido": "Content",
    "section.moderacion": "Moderation",
    "section.exclusiones": "Exclusions",
    "section.general.desc": "What Threat checks and where it alerts you.",
    "section.aviso.desc": "Which alerts you receive and how it notifies you.",
    "section.contenido.desc": "Which images it considers dangerous.",
    "section.moderacion.desc": "What Threat does when it finds something.",
    "section.exclusiones.desc": "Which trusted domains Threat does not check.",
    "schema.auto_scan_enabled.label": "Scan messages",
    "schema.avisar_amenazas.label": "Alert in log channel",
    "schema.log_channel_id.label": "Log channel",
    "schema.avisar_todo.label": "Alert about everything",
    "schema.reacciones.label": "Add an emoji to the message",
    "schema.notificar.label": "Alert about",
    "schema.umbral_nudity.label": "Explicit nudity",
    "schema.umbral_partial.label": "Partial nudity",
    "schema.umbral_gore.label": "Gore",
    "schema.umbral_offensive.label": "Offensive",
    "schema.umbral_weapon.label": "Weapons",
    "schema.detectar_phishing.label": "Detect brand-imitating links",
    "schema.strict_mode.label": "Delete dangerous messages",
    "schema.whitelist.label": "Domains left unchecked",
    "schema.language.label": "Bot language",
    "cat.malicioso.label": "Malware",
    "cat.malicioso.desc": "Files and links confirmed malicious",
    "cat.phishing.label": "Brand impersonation",
    "cat.phishing.desc": "Domains imitating a real brand",
    "cat.nsfw.label": "NSFW",
    "cat.nsfw.desc": "Nudity, gore and offensive content in images",
    "cat.restringido.label": "Restricted",
    "cat.restringido.desc": "Weapons; alerts only, never deletes",
    "cat.sospechoso.label": "Suspicious",
    "cat.sospechoso.desc": "Weak VirusTotal signal, unconfirmed",
    "cat.nombre_sospechoso.label": "Deceptive name",
    "cat.nombre_sospechoso.desc": "Double extension or mismatched extension",
    "cat.sin_cuota.label": "Quota exhausted",
    "cat.sin_cuota.desc": "No API quota: the bot cannot scan",
    "cat.sin_claves.label": "Not configured",
    "cat.sin_claves.desc": "APIs are not configured on the bot",
    "cat.red.label": "Network failure",
    "cat.red.desc": "The API did not respond",
    "cat.sin_resultados.label": "No results",
    "cat.sin_resultados.desc": "The API responded without useful data",
    "cat.cooldown.label": "Scan limit",
    "cat.cooldown.desc": "The user reached their hourly limit",
    "cat.tamano.label": "Too large to scan",
    "cat.tamano.desc": "The file exceeds what the API supports",
    "cat.whitelist.label": "Allowed links",
    "cat.whitelist.desc": "There were links to trusted domains, ignored on purpose",
    "cat.omitidos.label": "Too many attachments",
    "cat.omitidos.desc": "The message had more attachments than are scanned",
    "cat.limpio.label": "Clean messages",
    "cat.limpio.desc": "Nothing was found",
    "preset.todo": "All",
    "preset.criticos": "Critical only",
    "preset.nada": "Nothing",
    "action.ignorar": "Ignore",
    "action.borrar": "Delete",
    "action.timeout": "Timeout",
    "action.banear": "Ban",
    "mod.warn.title": "Warning recorded",
    "mod.warn.desc": "A warning has been added to {user}.",
    "mod.warn.desc_target": "User",
    "mod.warn.desc_reason": "Reason",
    "mod.warn.desc_mod": "Moderator",
    "mod.warn.desc_count": "Total warnings",
    "mod.warn.target": "User to warn",
    "mod.warn.reason": "Warning reason",
    "mod.warn.default_reason": "No reason specified",
    "mod.warn.success": "{ok} Warning added to {user}. Total: **{count}**.",
    "mod.warn.dm_title": "You received a warning in {guild}",
    "mod.warn.dm_desc": "**Reason:** {reason}\n**Total warnings:** {count}",
    "mod.warn.dm_failed": "Could not DM the user (their direct messages are closed).",
    "mod.unwarn.success": "{ok} Warning removed from {user}. **{count}** left.",
    "mod.unwarn.none": "{error} {user} has no warnings to remove.",
    "mod.unwarn.desc": "Remove a user's latest warning",
    "mod.warnings.title": "Warnings for {user}",
    "mod.warnings.desc": "{user} has **{count}** warning(s) on this server.",
    "mod.warnings.empty": "{ok} {user} has no warnings on this server.",
    "mod.warnings.entry": "**#{n}** · {when} · {reason}",
    "mod.warnings.entry_mod": " (by {mod})",
    "mod.warnings.desc_target": "User to check",
    "mod.warnings.more": "And {n} more warning(s).",
    "mod.kick.desc": "Kick a user from the server",
    "mod.kick.success": "{ok} {user} was kicked.",
    "mod.kick.title": "User kicked",
    "mod.ban.desc": "Ban a user from the server",
    "mod.ban.success": "{ok} {user} was banned.",
    "mod.ban.title": "User banned",
    "mod.timeout.desc": "Temporarily mute a user",
    "mod.timeout.success": "{ok} {user} was timed out for {minutes} min.",
    "mod.timeout.title": "Timeout applied",
    "mod.timeout.duration": "Duration in minutes (1-40320)",
    "mod.timeout.invalid_duration": "{error} Duration must be between 1 and 40320 minutes.",
    "mod.reason": "Reason",
    "mod.dm_field": "DM",
    "mod.dm_kick": "You were kicked from {guild}.\n**Reason:** {reason}",
    "mod.dm_ban": "You were banned from {guild}.\n**Reason:** {reason}",
    "mod.dm_timeout": "You received a timeout in {guild} for {minutes} min.\n**Reason:** {reason}",
    "mod.dm_failed": "Could not notify the user by DM.",
    "mod.error_hierarchy": "{error} I can't moderate {user}: they have a role equal to or higher than mine.",
    "mod.error_self": "{error} You can't moderate yourself.",
    "mod.error_bot": "{error} I can't moderate a bot.",
    "mod.error_member": "{error} That user is not in the server.",
    "mod.error_owner": "{error} I can't moderate the server owner.",
    "mod.error_discord": "{error} Discord rejected the action: {detail}",
    "mod.error_missing_perms": (
        "{error} I'm missing permissions to do that. Check that I have the required "
        "permission and that my role is above theirs."
    ),
    "mod.log.warn": "Moderation warning",
    "mod.log.unwarn": "Warning removed",
    "mod.log.kick": "Kick",
    "mod.log.ban": "Ban",
    "mod.log.timeout": "Timeout",
    "mod.log.mod": "Moderator",
    "mod.log.target": "User",
    "mod.log.reason": "Reason",
    "mod.log.duration": "Duration",
    "mod.log.origin": "Origin",
    "mod.reason_none": "No reason specified",
    "welcome.title": "Thanks for adding me to **{guild}**",
    "welcome.body": (
        "**I'm ready to use.** You don't need to configure anything to get started: "
        "I automatically check links, attachments and images sent on the server.\n\n"
        "**How I work by default**\n"
        "• If I find phishing, malware or NSFW content, I alert the channel with "
        "a message and a reaction.\n"
        "• **I delete nothing right now**: the message stays published. If you want me "
        "to delete confirmed malware and NSFW, enable strict mode in "
        "`/settings` → Moderation.\n"
        "• If I can't check something, I say so; I never treat it as safe.\n\n"
        "**Useful shortcuts**\n"
        "• `/status` — see what I'm doing on your server right now.\n"
        "• `/settings` — change alerts, content limits, language or trusted domains.\n"
        "• `/help` — see all commands."
    ),
    "welcome.footer": "Threat · Welcome",
    "verdict.seguro.title": "All items are safe",
    "verdict.seguro.counter": "Safe",
    "verdict.sospechoso.title": "Suspicious items",
    "verdict.sospechoso.counter": "Suspicious",
    "verdict.malicioso.title": "Threats detected",
    "verdict.malicioso.counter": "Malicious",
    "verdict.nsfw.title": "NSFW content detected",
    "verdict.nsfw.counter": "NSFW",
    "verdict.restringido.title": "Restricted content detected",
    "verdict.restringido.counter": "Restricted",
    "verdict.phishing.title": "Possible brand impersonation",
    "verdict.phishing.counter": "Impersonations",
    "verdict.error.title": "Scan completed with errors",
    "verdict.error.counter": "Errors",
    "verdict.ignorado.title": "Links allowed by your trusted list",
    "verdict.ignorado.counter": "Allowed",
    "live.count_one": "**{total}** item scanned in {author}'s message:",
    "live.count_many": "**{total}** items scanned in {author}'s message:",
    "live.omitted": "{emoji} **{n}** file(s) skipped (limit {max} per message)",
    "live.cooldown": "{emoji} The message was not checked: the scan limit was reached.",
    "live.cooldown_wait": "You can scan again in **{wait}**.",
    "live.whitelist": "{emoji} **{n}** link(s) allowed by your trusted list, not scanned",
    "live.field.urls": "URLs",
    "live.field.images_url": "Images (URL)",
    "live.field.images_attached": "Images (attached)",
    "live.field.files": "Files",
    "live.field.redirection_one": "Redirect",
    "live.field.redirection_many": "Redirects",
    "live.field.signals": "Additional signals",
    "live.detections_one": "{n} detection",
    "live.detections_many": "{n} detections",
    "live.malware_one": "{n} malware detection",
    "live.malware_many": "{n} malware detections",
    "live.suspicious": "suspicious",
    "live.phishing_generic": "impersonates a brand",
    "live.phishing_brand": "impersonates **{marca}**",
    "live.clean": "clean",
    "live.file": "file",
    "live.image": "image",
    "live.vt_unchecked": "Not checked on VirusTotal",
    "live.double_extension": "Double extension: the filename hides the real one",
    "live.footer_one": "Message scan · {n} item",
    "live.footer_many": "Message scan · {n} items",
    "live.delete_fail_title": "The bot could not enforce strict mode",
    "live.origin": "Origin",
    "live.signal.acortador": "link shortener",
    "live.signal.ip_publica": "points to a public IP",
    "live.signal.estafa_nitro": "typical scam words (nitro/free/gift)",
    "live.signal.ruta_login": "login or verification path",
    "live.signal.dominio_largo": "unusually long domain",
    "live.signal.muchos_subdominios": "too many subdomains",
    "live.signal.extension_peligrosa": "executable or dangerous extension",
    "live.signal.macro": "document with macros",
    "live.signal.doble_extension_extra": "double extension",
    "reason.unknown": "could not be checked",
    "reason.too_large": "too large to scan (maximum is {max} MB)",
    "reason.too_large_size": "too large to scan ({mb:.1f} MB, maximum is {max} MB)",
    "reason.sin_claves": "content scanning not configured",
    "reason.sin_cuota": "API quota exhausted",
    "reason.sin_bytes": "could not read the file",
    "reason.sin_modelos": "the API returned no results",
    "reason.modelo_no_disponible": "models not available on the account",
    "reason.error_http": "scanning API error",
    "reason.error_excepcion": "unexpected error during scanning",
    "extra.signal.acortador": "Shortener",
    "extra.signal.ip_publica": "Public IP",
    "extra.signal.estafa_nitro": "Possible scam",
    "extra.signal.ruta_login": "Login path",
    "extra.signal.dominio_largo": "Long domain",
    "extra.signal.muchos_subdominios": "Many subdomains",
    "extra.signal.extension_peligrosa": "Dangerous extension",
    "extra.signal.macro": "Macros",
    "extra.signal.doble_extension_extra": "Double extension",
    "live.signals_value": "{emoji} {nombre}: {texto}",
    "phishing.reason.no_domain": "could not extract the domain",
    "phishing.reason.official": "`{domain}` is an official domain",
    "phishing.reason.infrastructure": "`{domain}` is legitimate infrastructure",
    "phishing.reason.local_ip": "points to a local network IP",
    "phishing.reason.ip_url": "the link points to an IP instead of a domain",
    "phishing.reason.punycode": "the domain uses punycode, which hides the real text",
    "phishing.reason.domain_characters": "The domain `{domain}` uses characters similar to **{brand}**",
    "phishing.reason.domain_similar": "The domain `{domain}` looks {pct} like **{brand}**",
    "phishing.reason.domain_embedded": "**{brand}** appears embedded in the domain `{domain}`",
    "phishing.reason.subdomain": "**{brand}** appears in the subdomain but the real domain is `{domain}`",
    "phishing.reason.suspicious_tld": ".{tld} extension typical of phishing, with a scam word in the link",
    "phishing.reason.clean": "the domain does not imitate any known brand",

    "schema.warns_para_kick.label": "Auto-kick on warnings",
    "panel.warns_one": "1 warning",
    "panel.warns_number": "{n} warnings",
    "panel.warns_placeholder": "Kick after warnings.",
    "mod.untimeout.desc": "Remove a user's timeout",
    "mod.untimeout.success": "{ok} {user} can write again.",
    "mod.untimeout.not_timed_out": "{error} {user} is not timed out.",
    "mod.dm_untimeout": "Your timeout in {guild} was removed.\n**Reason:** {reason}",
    "mod.log.untimeout": "Timeout removed",
    "mod.auto_kick.reason": "Reached {count} warnings",
    "mod.dm_auto_kick": "You were kicked from {guild}.\n**Reason:** {reason}",
    "mod.log.auto_kick": "Automatic kick",
    "mod.warn.auto_kick_field": "Automatic kick",
    "mod.warn.auto_kick_ok": "{ok} Reached {count} warnings and was automatically kicked.",
    "mod.warn.auto_kick_failed": "Reached {count} warnings, but could not be automatically kicked (check permissions and role hierarchy).",

    "content.nudity_raw": "Explicit nudity",
    "content.nudity_partial": "Partial nudity",
    "content.gore": "Gore",
    "content.offensive": "Offensive",
    "content.weapon": "Weapons",
    "log.nsfw_title": "NSFW content detected",
    "log.threat_title": "Threat detected",
    "log.nsfw_desc": "**{tipo}** with NSFW content",
    "log.field.element": "Item",
    "log.field.value": "Value",
    "log.field.user": "User",
    "log.field.id": "ID",
    "log.field.detected_by": "Detected by",
    "log.field.details": "Details",
    "log.field.origin": "Origin",
    "log.footer_nsfw": "NSFW · {tipo}",
    "log.footer_threat": "Threat · {tipo}",
    "log.headline.malicioso": "was **malicious**",
    "log.headline.restringido": "is **restricted** content",
    "log.headline.sospechoso": "was **suspicious**",
    "log.grouped.title_one": "{title} · {n} detection",
    "log.grouped.title_many": "{title} · {n} detections",
    "log.grouped.desc_one": "Found in a single message.",
    "log.grouped.desc_many": "Everything found in **a single message**.",
    "log.grouped.more_title": "and {n} more",
    "log.grouped.more_value": "The message had more detections than fit here.",
    "log.grouped.footer_one": "Threat · {n} detection",
    "log.grouped.footer_many": "Threat · {n} detections",
    "log.kind.image_nsfw": "NSFW image",
    "log.kind.restricted": "Restricted content",
    "log.kind.file_multi": "File (multiple)",
    "log.detected_multi": "Detected in multi-analysis",
    "log.modal.title": "Action reason",
    "log.modal.reason_label": "Reason (optional)",
    "log.modal.reason_placeholder": "Describe the reason for this action...",
    "log.reason_none": "No reason",
    "log.confirm_ban": "Are you sure you want to ban {user}?\n**Reason:** {reason}",
    "log.kicked": "{user} was kicked.\n**Reason:** {reason}",
    "log.no_perm_kick": "I don't have permission to kick that user.",
    "log.no_perm_ban": "I don't have permission to ban that user.",
    "log.action.ban": "Ban",
    "log.action.kick": "Kick",
    "log.action.ignore": "Ignore",
    "log.field.moderator": "Moderator",
    "log.field.action": "Action",
    "log.field.reason": "Reason",
    "log.ignored": "Infraction removed.\n**Reason:** {reason}",
    "log.no_infraction": "Could not identify the infraction.",
    "log.infraction_delete_fail": "Could not remove the infraction. Try again.",
    "log.unexpected_error": "Unexpected error: {error}",
    "log.error": "Error: {error}",
    "log.btn.ban": "Ban user",
    "log.btn.kick": "Kick user",
    "log.btn.ignore": "Ignore (remove infraction)",
    "log.no_perm_ban_user": "You don't have permission to ban.",
    "log.no_perm_kick_user": "You don't have permission to kick.",
    "log.need_admin_ignore": "Only administrators can ignore infractions.",
    "log.user_gone": "The user is no longer in the server.",
    "log.infraction_gone": "That infraction no longer exists.",
    "log.confirm_timeout": "Confirmation timed out.",
    "log.banned": "{user} was banned.\n**Reason:** {reason}",
    "log.ban_cancelled": "Ban cancelled.",
    "log.btn.confirm_ban": "Confirm ban",
    "log.btn.cancel": "Cancel",
}

# Traducciones completas de los demás idiomas, en módulos separados.
from core.i18n_pt import TRADUCCIONES_PT  # noqa: E402
from core.i18n_fr import TRADUCCIONES_FR  # noqa: E402
from core.i18n_de import TRADUCCIONES_DE  # noqa: E402
from core.i18n_it import TRADUCCIONES_IT  # noqa: E402

_TRADUCCIONES["pt"] = TRADUCCIONES_PT
_TRADUCCIONES["fr"] = TRADUCCIONES_FR
_TRADUCCIONES["de"] = TRADUCCIONES_DE
_TRADUCCIONES["it"] = TRADUCCIONES_IT
