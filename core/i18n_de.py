"""Traducciones al alemán para Threat."""

from __future__ import annotations

TRADUCCIONES_DE: dict[str, str] = {
    # Allgemein
    "common.server_only": "Dieser Befehl funktioniert nur in Servern.",
    "common.error_generic": "Ein unerwarteter Fehler ist aufgetreten.",
    "common.website": "Webseite",
    "common.unknown_setting": "Unbekannte Einstellung: `{nombre}`.",

    # Hilfe
    # Hilfe
    "help.title": "Threat-Hilfe",
    "help.intro": (
        "Threat prüft die Nachrichten deines Servers schon von selbst. "
        "Tippe `/`, um die Befehle zu sehen."
    ),
    "help.scan_name": "Manuell prüfen",
    "help.scan_value": (
        "`/scan` — prüft eine URL, Datei, einen Hash oder eine IP.\n"
        "Rechtsklick auf eine Nachricht → **Mit Threat scannen**."
    ),
    "help.config_name": "Server konfigurieren",
    "help.config_value": (
        "Nur Administratoren.\n"
        "`/status` — aktueller Bot-Status\n"
        "`/settings` — Hinweise, Inhalte, Sprache und vertrauenswürdige Domains"
    ),
    "help.mod_name": "Moderation",
    "help.mod_value": (
        "Erfordert Nachrichten verwalten.\n"
        "`/warn` `/warnings` `/unwarn` `/timeout` `/kick` `/ban`\n"
        "`/history` `/usercheck` `/report`"
    ),
    "help.emojis_name": "Bedeutung der Emojis",
    "help.emojis_value": (
        "{ok} Sicher · {guardian} Verdächtig · {flag} Eingeschränkt · {nsfw} NSFW\n"
        "{warn} Bedrohung · {phish} Identitätsdiebstahl · {error} Ungeprüft · {cool} Limit · {load} Wird geprüft"
    ),
    "help.info_name": "Informationen",
    "help.info_value": (
        "`/about` `/stats` `/uptime` `/ping` `/help`\n"
        "Standardmäßig warnt Threat nur und löscht nichts; der Strengmodus wird in `/settings` aktiviert."
    ),
    "help.footer": "Hilfe",

    # Über / Ping / Uptime
    "about.title": "Über Threat",
    "about.desc": (
        "Threat ist ein Sicherheitsbot für Discord. Er prüft automatisch Links, Dateien "
        "und Bilder, die auf deinem Server gesendet werden, und benachrichtigt den Kanal, "
        "wenn er etwas Gefährliches findet. Er funktioniert direkt nach dem Einladen: "
        "keine Einrichtung nötig."
    ),
    "about.detects_name": "Was er erkennt",
    "about.detects_value": (
        "• **Malware** in Links, Dateien und Bildern\n"
        "• **{nsfw} NSFW-Inhalte**: Nacktheit, Gore und beleidigende Inhalte\n"
        "• **{flag} Eingeschränkte Inhalte**: Alkohol und Waffen (nur Hinweis)\n"
        "• **{phish} Markentäuschung**: Domains, die echte Marken nachahmen\n"
        "• **Täuschende Namen**: doppelte Dateiendung oder Endung, die nicht zum Inhalt passt"
    ),
    "about.fail_name": "Wenn etwas fehlschlägt",
    "about.fail_value": "Wenn er ein Element nicht prüfen kann, sagt er es; er hält es nie für sicher.",
    "about.license_name": "Lizenz",
    "about.license_value": "AGPL-3.0 — der Code ist auf GitHub.",
    "about.uptime_title": "Online-Zeit",
    "about.uptime_desc": "Der Bot läuft seit **{tiempo}**.",
    "about.ping_title": "Latenz",
    "about.ping_desc": "Antwortzeit des Bots: **{ms} ms**.",

    # Statistiken und Berichte
    "stats.title": "Statistiken",
    "stats.intro": "Zusammenfassung aller durchgeführten Scans.",
    "stats.total": "Scans gesamt",
    "stats.safe": "Sicher",
    "stats.suspicious": "Verdächtig",
    "stats.malicious": "Bösartig",
    "stats.nsfw": "NSFW",
    "stats.restricted": "Eingeschränkt",
    "stats.phishing": "Täuschungen",
    "stats.errors": "Fehler",
    "stats.allowed": "Erlaubt",
    "stats.detections_name": "Erkennungen gesamt",
    "stats.detections_value": "`{bar}` **{pct}** der Scans",
    "stats.malware_name": "Nur Malware",
    "stats.malware_value": "`{bar}` **{pct}**",
    "stats.api_name": "API-Nutzung",
    "stats.vt_minute": "VirusTotal · Minute",
    "stats.vt_day": "VirusTotal · Tag",
    "stats.se_day": "SightEngine · Tag",
    "stats.se_ops": "({ops} Vorgänge pro Scan)",
    "stats.footer": "Statistiken · {total} Scans",
    "stats.error": "Statistiken konnten nicht geladen werden. Versuche es erneut.",
    "stats.no_vt_keys": "Keine VirusTotal-Schlüssel eingerichtet",
    "stats.no_se_keys": "Keine SightEngine-Schlüssel eingerichtet",
    "stats.server_title": "Serverstatistiken",
    "stats.server_intro": "Von Threat auf diesem Server durchgeführte Scans.",
    "stats.server_footer": "Server · {total} Scans",
    "report.title": "Bedrohungsbericht",
    "report.intro": "Übersicht der Threat-Aktivität in **{guild}** der letzten {days} Tage.",
    "report.summary_name": "Zusammenfassung",
    "report.summary_value": "**{total}** erfasste Scans · **{threats}** Funde ({pct})",
    "report.by_verdict_name": "Funde nach Typ",
    "report.top_users_name": "Nutzer mit den meisten Funden",
    "report.top_channels_name": "Kanäle mit den meisten Funden",
    "report.none": "*Keine Daten in diesem Zeitraum.*",
    "report.no_data": "Keine Aktivität in den letzten {days} Tagen erfasst.",
    "report.footer": "Bericht · letzte {days} Tage",
    "report.error": "Bericht konnte nicht erstellt werden. Versuche es erneut.",
    "report.user_line": "<@{uid}> · **{n}**",
    "report.channel_line": "<#{cid}> · **{n}**",

    # Verlauf
    "history.title": "Verlauf · {channel}",
    "history.empty": "Keine Scans erfasst in {channel}{user}.",
    "history.empty_user": " von {user}",
    "history.line": "{emoji} [{author}]({link}) · {time} · {count}{detail}",
    "history.count_one": "{n} Element",
    "history.count_many": "{n} Elemente",
    "history.detail": " · {detail}",
    "history.ago_now": "gerade eben",
    "history.ago_min": "vor {n} Min.",
    "history.ago_hour": "vor {n} Std.",
    "history.ago_day": "vor {n} Tagen",
    "history.menu_name": "Mit Threat scannen",
    "history.no_target": "Diese Nachricht enthält keinen Link zum Scannen.",
    "history.cooldown": "Zu viele Scans kurz hintereinander: {wait}.",
    "history.wait_min": "warte {m} Min.",
    "history.wait_sec": "warte {s} Sek.",
    "history.analyzing_file": "Anhang wird gescannt…",
    "history.analyzing": "Wird gescannt…",
    "history.limit": "Du hast dein Scan-Limit erreicht.",

    # Nutzerprofil
    "usercheck.title": "Sicherheitsreputation",
    "usercheck.user": "Nutzer",
    "usercheck.id": "ID",
    "usercheck.server": "Server",
    "usercheck.command": "Befehl",
    "usercheck.command_value": "Nutze `/help`, um die anderen Befehle zu sehen",
    "usercheck.status_many": "Hat **{count}** erfasste Verstöße.",
    "usercheck.status_none": "Keine erfassten Verstöße.",
    "usercheck.need_mod": "Du musst Moderator sein, um diesen Befehl zu nutzen.",

    # /scan
    "scan.need_file": "Hänge eine Datei zum Scannen an.",
    "scan.need_value": "Gib einen Wert für {tipo} ein.",
    "scan.too_large": "`{name}` überschreitet die maximale scannbare Größe.",
    "scan.too_large_detail": "Limit von {mb} MB pro Datei.",
    "scan.limit_hour": (
        "Limit von {per_hour} Scans pro Stunde erreicht (mit mindestens {cooldown}s "
        "zwischen Scans). Du kannst in **{wait}** wieder scannen."
    ),
    "scan.download_failed": "Die Datei konnte nicht heruntergeladen werden.",
    "scan.http_code": "`{name}` · der Server antwortete mit Code {code}.",
    "scan.connection_failed": "Die Datei konnte nicht heruntergeladen werden.",
    "scan.double_extension_name": "Doppelte Dateiendung",
    "scan.double_extension_value": "`{name}` könnte gefährlich sein.",
    "scan.mime_name": "MIME-Prüfung",
    "scan.mime_jpg": "Die Datei hat die Endung .jpg, ihr Inhalt ist aber `{content_type}`.",
    "scan.mime_png": "Die Datei hat die Endung .png, ihr Inhalt ist aber `{content_type}`.",
    "scan.file_analyze_failed": "Die Dateianalyse konnte nicht abgeschlossen werden.",
    "scan.redirection_name": "Weiterleitung",
    "scan.redirection_value": "Original: `{original}`\nErweitert: `{expanded}`",
    "scan.analysis_failed": "Die Analyse konnte nicht abgeschlossen werden.",
    "scan.cooldown_retry": "Warte **{seconds:.1f}s**, bevor du `/scan` erneut nutzt.",
    "scan.file_type": "Dateityp",

    # /status und /settings
    # /status und /settings
    "status.title": "Threat — Status",
    "status.no_scan": (
        "Ich prüfe die Nachrichten dieses Servers nicht von selbst. "
        "Ich scanne nur, wenn jemand `/scan` nutzt."
    ),
    "status.scan_links": "Ich prüfe jede Nachricht auf diesem Server: {enlaces}, Anhänge und Bilder.",
    "status.scan_links_extra": "Links (auch solche, die eine bekannte Marke nachahmen)",
    "status.scan_links_plain": "Links",
    "status.delete_now": (
        "**Jetzt lösche ich:** bestätigte Malware und NSFW werden entfernt "
        "und sind nicht wiederherstellbar."
    ),
    "status.no_delete": (
        "**Im Moment lösche ich nichts:** ich warne mit einer Nachricht und einer "
        "Reaktion; die Nachricht bleibt stehen. Um bestätigte Malware und NSFW zu "
        "löschen, aktiviere den Strengmodus in `/settings`."
    ),
    "status.footer": "Du kannst alle Einstellungen in /settings ändern",

    # Einstellungsbereich
    "panel.select_section": "Einstellungsbereich…",
    "panel.reset_done": "Bereich {section} auf Standardwerte zurückgesetzt.",
    "panel.log_none": "Kein Protokollkanal",
    "panel.log_none_desc": "Es werden keine Hinweise an einen Protokollkanal gesendet.",
    "panel.log_placeholder": "Protokollkanal…",
    "panel.wl_modal_title": "Vertrauenswürdige Domain hinzufügen",
    "panel.wl_domain": "Domain",
    "panel.wl_add_button": "Domain hinzufügen",
    "panel.wl_invalid": "Das sieht nicht nach einer Domain aus: `{value}`",
    "panel.wl_exists": "`{domain}` steht bereits auf deiner Liste vertrauenswürdiger Domains.",
    "panel.wl_added": "`{domain}` zu deinen vertrauenswürdigen Domains hinzugefügt. Seine Links werden nicht gescannt.",
    "panel.wl_remove_placeholder": "Domain entfernen…",
    "panel.wl_remove_desc": "Aus vertrauenswürdigen Domains entfernen",
    "panel.wl_protected": (
        "`{domain}` ist geschützt und kann nicht entfernt werden. Diese Domains sind "
        "hier, um Anfragen zu sparen."
    ),
    "panel.wl_removed": "`{domain}` aus deinen vertrauenswürdigen Domains entfernt. Seine Links werden normal gescannt.",
    "panel.notify_placeholder": "Kategorien, die warnen…",
    "panel.preset_placeholder": "Voreinstellung…",
    "panel.action_placeholder": "Aktion…",
    "panel.reset_button": "{section} zurücksetzen",
    "panel.general_extra": (
        "\n\nHier steuerst du, was Threat prüft und wo das Protokoll gespeichert wird. "
        "Im Bereich **Hinweise** wählst du, welche Nachrichten du erhalten möchtest."
    ),
    "panel.exclusions_extra": (
        "\n\nDas sind deine vertrauenswürdigen Domains: Threat scannt ihre Links nicht. "
        "Die {protected} geschützten Domains sind standardmäßig dabei und **können nicht "
        "entfernt werden**, weil es übliche Seiten sind und so Abfragen für den Rest "
        "gespart werden. Nur von dir hinzugefügte Domains werden gescannt."
    ),
    "panel.title": "Einstellungen · {section}",
    "panel.footer": "Einstellungen · erstellt um {time}",
    "panel.nothing": "*Nichts*. Nur das Emoji bleibt an den Nachrichten.",
    "panel.all": "*Alles* ({total})",
    "panel.x_of_y": "**{n}** von {total} · {labels}{extra}",
    "panel.none": "*Keine*",
    "panel.not_configured": "*Nicht eingerichtet*",
    "panel.enabled": "Aktiviert",
    "panel.disabled": "Deaktiviert",
    "panel.on": "aktiviert",
    "panel.off": "deaktiviert",
    "panel.yes": "ja",
    "panel.no": "nein",
    "panel.toggle_positive": "{label}: {value}",
    "panel.toggle_bool": "{label}: {value}",
    "panel.lang_placeholder": "Bot-Sprache…",
    "panel.lang_saved": "Serversprache auf {lang} geändert.",

    # Schema-Bereiche
    "section.general": "Allgemein",
    "section.aviso": "Hinweise",
    "section.contenido": "Inhalt",
    "section.moderacion": "Moderation",
    "section.exclusiones": "Ausnahmen",
    "section.general.desc": "Was Threat prüft und wo er dich benachrichtigt.",
    "section.aviso.desc": "Welche Hinweise du erhältst und wie er dich benachrichtigt.",
    "section.contenido.desc": "Welche Bilder als gefährlich gelten.",
    "section.moderacion.desc": "Was Threat tut, wenn er etwas findet.",
    "section.exclusiones.desc": "Welche vertrauenswürdigen Domains Threat nicht prüft.",

    # Schema-Bezeichnungen
    "schema.auto_scan_enabled.label": "Nachrichten scannen",
    "schema.avisar_amenazas.label": "Im Protokollkanal warnen",
    "schema.log_channel_id.label": "Protokollkanal",
    "schema.avisar_todo.label": "Vor allem warnen",
    "schema.reacciones.label": "Emoji an die Nachricht setzen",
    "schema.notificar.label": "Warnen vor",
    "schema.umbral_nudity.label": "Explizite Nacktheit",
    "schema.umbral_partial.label": "Teilweise Nacktheit",
    "schema.umbral_gore.label": "Gore",
    "schema.umbral_offensive.label": "Beleidigend",
    "schema.umbral_alcohol.label": "Alkohol",
    "schema.umbral_weapon.label": "Waffen",
    "schema.detectar_phishing.label": "Links erkennen, die eine Marke nachahmen",
    "schema.strict_mode.label": "Gefährliche Nachrichten löschen",
    "schema.whitelist.label": "Domains, die nicht geprüft werden",
    "schema.language.label": "Bot-Sprache",

    # Kategorien
    "cat.malicioso.label": "Malware",
    "cat.malicioso.desc": "Dateien und Links, die als bösartig bestätigt wurden",
    "cat.phishing.label": "Markentäuschung",
    "cat.phishing.desc": "Domains, die eine echte Marke nachahmen",
    "cat.nsfw.label": "NSFW",
    "cat.nsfw.desc": "Nacktheit, Gore und beleidigende Inhalte in Bildern",
    "cat.restringido.label": "Eingeschränkt",
    "cat.restringido.desc": "Alkohol und Waffen; warnt nur, löscht nicht",
    "cat.sospechoso.label": "Verdächtig",
    "cat.sospechoso.desc": "Schwaches VirusTotal-Signal, nicht bestätigt",
    "cat.nombre_sospechoso.label": "Täuschender Name",
    "cat.nombre_sospechoso.desc": "Doppelte Endung oder Endung, die nicht passt",
    "cat.sin_cuota.label": "Kontingent aufgebraucht",
    "cat.sin_cuota.desc": "Kein API-Kontingent: Der Bot kann nicht scannen",
    "cat.sin_claves.label": "Nicht eingerichtet",
    "cat.sin_claves.desc": "Die APIs sind im Bot nicht eingerichtet",
    "cat.red.label": "Netzwerkfehler",
    "cat.red.desc": "Die API hat nicht geantwortet",
    "cat.sin_resultados.label": "Keine Ergebnisse",
    "cat.sin_resultados.desc": "Die API hat geantwortet, aber keine verwertbaren Daten geliefert",
    "cat.cooldown.label": "Scan-Limit",
    "cat.cooldown.desc": "Der Nutzer hat sein Stundenlimit erreicht",
    "cat.tamano.label": "Zu groß zum Scannen",
    "cat.tamano.desc": "Die Datei überschreitet das, was die API unterstützt",
    "cat.whitelist.label": "Erlaubte Links",
    "cat.whitelist.desc": "Es gab Links zu vertrauenswürdigen Domains, absichtlich ignoriert",
    "cat.omitidos.label": "Zu viele Anhänge",
    "cat.omitidos.desc": "Die Nachricht enthielt mehr Anhänge, als gescannt werden",
    "cat.limpio.label": "Saubere Nachrichten",
    "cat.limpio.desc": "Nichts gefunden",
    "preset.todo": "Alles",
    "preset.criticos": "Nur Schwerwiegendes",
    "preset.nada": "Nichts",
    "action.ignorar": "Ignorieren",
    "action.borrar": "Löschen",
    "action.timeout": "Timeout",
    "action.banear": "Bannen",

    # Moderation
    "mod.warn.title": "Verwarnung erfasst",
    "mod.warn.desc": "Es wurde eine Verwarnung zu {user} hinzugefügt.",
    "mod.warn.desc_target": "Nutzer",
    "mod.warn.desc_reason": "Grund",
    "mod.warn.desc_mod": "Moderator",
    "mod.warn.desc_count": "Verwarnungen gesamt",
    "mod.warn.target": "Zu verwarnender Nutzer",
    "mod.warn.reason": "Grund der Verwarnung",
    "mod.warn.default_reason": "Kein Grund angegeben",
    "mod.warn.success": "{ok} Verwarnung zu {user} hinzugefügt. Gesamt: **{count}**.",
    "mod.warn.dm_title": "Du hast in {guild} eine Verwarnung erhalten",
    "mod.warn.dm_desc": "**Grund:** {reason}\n**Verwarnungen gesamt:** {count}",
    "mod.warn.dm_failed": "DM konnte nicht an den Nutzer gesendet werden (er hat Direktnachrichten geschlossen).",
    "mod.unwarn.success": "{ok} Verwarnung von {user} entfernt. Noch **{count}**.",
    "mod.unwarn.none": "{error} {user} hat keine Verwarnungen zum Entfernen.",
    "mod.unwarn.desc": "Die letzte Verwarnung eines Nutzers entfernen",
    "mod.warnings.title": "Verwarnungen von {user}",
    "mod.warnings.desc": "{user} hat **{count}** Verwarnung(en) auf diesem Server.",
    "mod.warnings.empty": "{ok} {user} hat keine Verwarnungen auf diesem Server.",
    "mod.warnings.entry": "**#{n}** · {when} · {reason}",
    "mod.warnings.entry_mod": " (von {mod})",
    "mod.warnings.desc_target": "Zu prüfender Nutzer",
    "mod.warnings.more": "Und {n} weitere Verwarnung(en).",
    "mod.kick.desc": "Einen Nutzer vom Server entfernen",
    "mod.kick.success": "{ok} {user} wurde entfernt.",
    "mod.kick.title": "Nutzer entfernt",
    "mod.ban.desc": "Einen Nutzer vom Server bannen",
    "mod.ban.success": "{ok} {user} wurde gebannt.",
    "mod.ban.title": "Nutzer gebannt",
    "mod.timeout.desc": "Einen Nutzer vorübergehend stummschalten",
    "mod.timeout.success": "{ok} {user} wurde für {minutes} Min. stummgeschaltet.",
    "mod.timeout.title": "Timeout angewendet",
    "mod.timeout.duration": "Dauer in Minuten (1-40320)",
    "mod.timeout.invalid_duration": "{error} Die Dauer muss zwischen 1 und 40320 Minuten liegen.",
    "mod.reason": "Grund",
    "mod.dm_kick": "Du wurdest von {guild} entfernt.\n**Grund:** {reason}",
    "mod.dm_ban": "Du wurdest von {guild} gebannt.\n**Grund:** {reason}",
    "mod.dm_timeout": "Du hast in {guild} einen Timeout für {minutes} Min. erhalten.\n**Grund:** {reason}",
    "mod.dm_failed": "Der Nutzer konnte nicht per DM benachrichtigt werden.",
    "mod.error_hierarchy": "{error} Ich kann {user} nicht maßregeln: Er hat eine Rolle, die gleich oder höher ist als meine.",
    "mod.error_self": "{error} Du kannst dich nicht selbst maßregeln.",
    "mod.error_bot": "{error} Ich kann den Bot nicht maßregeln.",
    "mod.error_member": "{error} Dieser Nutzer ist nicht auf dem Server.",
    "mod.error_owner": "{error} Ich kann den Serverinhaber nicht maßregeln.",
    "mod.error_discord": "{error} Discord hat die Aktion abgelehnt: {detail}",
    "mod.error_missing_perms": (
        "{error} Mir fehlen Berechtigungen dafür. Prüfe, ob ich die nötige Berechtigung "
        "habe und meine Rolle über seiner steht."
    ),
    "mod.log.warn": "Moderationsverwarnung",
    "mod.log.unwarn": "Verwarnung zurückgenommen",
    "mod.log.kick": "Entfernung",
    "mod.log.ban": "Bann",
    "mod.log.timeout": "Timeout",
    "mod.log.mod": "Moderator",
    "mod.log.target": "Nutzer",
    "mod.log.reason": "Grund",
    "mod.log.duration": "Dauer",
    "mod.log.origin": "Herkunft",
    "mod.reason_none": "Kein Grund angegeben",

    # Willkommens-DM an den Inhaber
    "welcome.title": "Danke, dass du mich zu **{guild}** hinzugefügt hast",
    "welcome.body": (
        "**Ich bin sofort einsatzbereit.** Du musst nichts einrichten, um loszulegen: "
        "Ich prüfe automatisch Links, Anhänge und Bilder, die auf dem Server gesendet werden.\n\n"
        "**So arbeite ich standardmäßig**\n"
        "• Wenn ich Phishing, Malware oder NSFW-Inhalte finde, warne ich im Kanal mit "
        "einer Nachricht und einer Reaktion.\n"
        "• **Im Moment lösche ich nichts**: Die Nachricht bleibt veröffentlicht. Wenn du "
        "möchtest, dass ich bestätigte Malware und bestätigten NSFW lösche, aktiviere in "
        "`/settings` → Moderation den strengen Modus.\n"
        "• Wenn ich etwas nicht prüfen kann, sage ich es; ich halte es nie für sicher.\n\n"
        "**Nützliche Abkürzungen**\n"
        "• `/status` — sieh, was ich gerade auf deinem Server tue.\n"
        "• `/settings` — Hinweise, Inhaltsgrenzen, Sprache oder vertrauenswürdige Domains ändern.\n"
        "• `/help` — alle Befehle anzeigen."
    ),
    "welcome.footer": "Threat · Willkommen",

    # Live-Analyse (Nachrichten)
    "verdict.seguro.title": "Alle Elemente sind sicher",
    "verdict.seguro.counter": "Sicher",
    "verdict.sospechoso.title": "Verdächtige Elemente",
    "verdict.sospechoso.counter": "Verdächtig",
    "verdict.malicioso.title": "Bedrohungen erkannt",
    "verdict.malicioso.counter": "Bösartig",
    "verdict.nsfw.title": "NSFW-Inhalte erkannt",
    "verdict.nsfw.counter": "NSFW",
    "verdict.restringido.title": "Eingeschränkte Inhalte erkannt",
    "verdict.restringido.counter": "Eingeschränkt",
    "verdict.phishing.title": "Mögliche Markentäuschung",
    "verdict.phishing.counter": "Täuschungen",
    "verdict.error.title": "Analyse mit Fehlern abgeschlossen",
    "verdict.error.counter": "Fehler",
    "verdict.ignorado.title": "Links durch deine Vertrauensliste erlaubt",
    "verdict.ignorado.counter": "Erlaubt",
    "live.count_one": "**{total}** Element in der Nachricht von {author} gescannt:",
    "live.count_many": "**{total}** Elemente in der Nachricht von {author} gescannt:",
    "live.omitted": "{emoji} **{n}** Datei(en) übersprungen (Limit {max} pro Nachricht)",
    "live.cooldown": "{emoji} Scan-Limit erreicht: Links wurden nicht geprüft",
    "live.whitelist": (
        "{emoji} **{n}** Link(s) durch deine Vertrauensliste erlaubt, nicht gescannt"
    ),
    "live.field.urls": "URLs",
    "live.field.images_url": "Bilder (URL)",
    "live.field.images_attached": "Bilder (Anhang)",
    "live.field.files": "Dateien",
    "live.field.redirection_one": "Weiterleitung",
    "live.field.redirection_many": "Weiterleitungen",
    "live.field.signals": "Zusätzliche Signale",
    "live.detections_one": "{n} Erkennung",
    "live.detections_many": "{n} Erkennungen",
    "live.malware_one": "{n} Malware-Erkennung",
    "live.malware_many": "{n} Malware-Erkennungen",
    "live.suspicious": "verdächtig",
    "live.phishing_generic": "ahmt eine Marke nach",
    "live.phishing_brand": "ahmt **{marca}** nach",
    "live.clean": "sauber",
    "live.file": "Datei",
    "live.image": "Bild",
    "live.vt_unchecked": "Nicht auf VirusTotal geprüft",
    "live.double_extension": "Doppelte Endung: Der Dateiname verbirgt die echte",
    "live.footer_one": "Nachrichtenanalyse · {n} Element",
    "live.footer_many": "Nachrichtenanalyse · {n} Elemente",
    "live.delete_fail_title": "Der Bot konnte den strengen Modus nicht anwenden",
    "live.origin": "Herkunft",
    "live.signal.acortador": "URL-Verkürzer",
    "live.signal.ip_publica": "zeigt auf eine öffentliche IP",
    "live.signal.estafa_nitro": "typische Betrugswörter (Nitro/gratis/Geschenk)",
    "live.signal.ruta_login": "Anmeldungs- oder Bestätigungspfad",
    "live.signal.dominio_largo": "ungewöhnlich lange Domain",
    "live.signal.muchos_subdominios": "zu viele Subdomains",
    "live.signal.extension_peligrosa": "ausführbare oder gefährliche Endung",
    "live.signal.macro": "Dokument mit Makros",
    "live.signal.doble_extension_extra": "doppelte Endung",
    "reason.unknown": "konnte nicht geprüft werden",
    "reason.too_large": "zu groß zum Scannen (Maximum sind {max} MB)",
    "reason.too_large_size": "zu groß zum Scannen ({mb:.1f} MB, Maximum sind {max} MB)",
    "reason.sin_claves": "Inhaltsanalyse nicht eingerichtet",
    "reason.sin_cuota": "API-Kontingent aufgebraucht",
    "reason.sin_bytes": "Datei konnte nicht gelesen werden",
    "reason.sin_modelos": "die API hat keine Ergebnisse geliefert",
    "reason.modelo_no_disponible": "Modelle im Konto nicht verfügbar",
    "reason.error_http": "Fehler der Analyse-API",
    "reason.error_excepcion": "unerwarteter Fehler bei der Analyse",
    "extra.signal.acortador": "URL-Verkürzer",
    "extra.signal.ip_publica": "Öffentliche IP",
    "extra.signal.estafa_nitro": "Möglicher Betrug",
    "extra.signal.ruta_login": "Login-Pfad",
    "extra.signal.dominio_largo": "Lange Domain",
    "extra.signal.muchos_subdominios": "Viele Subdomains",
    "extra.signal.extension_peligrosa": "Gefährliche Endung",
    "extra.signal.macro": "Makros",
    "extra.signal.doble_extension_extra": "Doppelte Endung",
    "live.signals_value": "{emoji} {nombre}: {texto}",
    "phishing.reason.no_domain": "die Domain konnte nicht extrahiert werden",
    "phishing.reason.official": "`{domain}` ist eine offizielle Domain",
    "phishing.reason.infrastructure": "`{domain}` ist legitime Infrastruktur",
    "phishing.reason.local_ip": "zeigt auf eine IP im lokalen Netzwerk",
    "phishing.reason.ip_url": "der Link zeigt auf eine IP statt auf eine Domain",
    "phishing.reason.punycode": "die Domain verwendet Punycode, der den echten Text verbirgt",
    "phishing.reason.domain_characters": "Die Domain `{domain}` verwendet Zeichen, die **{brand}** ähneln",
    "phishing.reason.domain_similar": "Die Domain `{domain}` ist zu {pct} ähnlich wie **{brand}**",
    "phishing.reason.domain_embedded": "**{brand}** erscheint eingebettet in der Domain `{domain}`",
    "phishing.reason.subdomain": "**{brand}** erscheint in der Subdomain, aber die echte Domain ist `{domain}`",
    "phishing.reason.suspicious_tld": "Endung .{tld} typisch für Phishing, mit einem Betrugswort im Link",
    "phishing.reason.clean": "die Domain imitiert keine bekannte Marke",

    "content.nudity_raw": "Explizite Nacktheit",
    "content.nudity_partial": "Teilweise Nacktheit",
    "content.gore": "Gore",
    "content.offensive": "Beleidigend",
    "content.alcohol": "Alkohol",
    "content.weapon": "Waffen",
    "log.nsfw_title": "NSFW-Inhalt erkannt",
    "log.threat_title": "Bedrohung erkannt",
    "log.nsfw_desc": "**{tipo}** mit NSFW-Inhalt",
    "log.field.element": "Element",
    "log.field.value": "Wert",
    "log.field.user": "Nutzer",
    "log.field.id": "ID",
    "log.field.detected_by": "Erkannt von",
    "log.field.details": "Details",
    "log.field.origin": "Herkunft",
    "log.footer_nsfw": "NSFW · {tipo}",
    "log.footer_threat": "Bedrohung · {tipo}",
    "log.headline.malicioso": "war **bösartig**",
    "log.headline.restringido": "ist **eingeschränkter** Inhalt",
    "log.headline.sospechoso": "war **verdächtig**",
    "log.grouped.title_one": "{title} · {n} Erkennung",
    "log.grouped.title_many": "{title} · {n} Erkennungen",
    "log.grouped.desc_one": "In derselben Nachricht gefunden.",
    "log.grouped.desc_many": "Alles, was in **derselben Nachricht** gefunden wurde.",
    "log.grouped.more_title": "und {n} mehr",
    "log.grouped.more_value": "Die Nachricht enthielt mehr Erkennungen, als hier Platz finden.",
    "log.grouped.footer_one": "Bedrohung · {n} Erkennung",
    "log.grouped.footer_many": "Bedrohung · {n} Erkennungen",
    "log.kind.image_nsfw": "NSFW-Bild",
    "log.kind.restricted": "Eingeschränkter Inhalt",
    "log.kind.file_multi": "Datei (mehrere)",
    "log.detected_multi": "Bei der Mehrfachanalyse erkannt",
    "log.modal.title": "Grund der Aktion",
    "log.modal.reason_label": "Grund (optional)",
    "log.modal.reason_placeholder": "Beschreibe den Grund für diese Aktion...",
    "log.reason_none": "Kein Grund",
    "log.confirm_ban": "Bist du sicher, dass du {user} bannen willst?\n**Grund:** {reason}",
    "log.kicked": "{user} wurde entfernt.\n**Grund:** {reason}",
    "log.no_perm_kick": "Ich habe keine Berechtigung, diesen Nutzer zu entfernen.",
    "log.no_perm_ban": "Ich habe keine Berechtigung, diesen Nutzer zu bannen.",
    "log.action.ban": "Bann",
    "log.action.kick": "Entfernung",
    "log.action.ignore": "Ignorieren",
    "log.field.moderator": "Moderator",
    "log.field.action": "Aktion",
    "log.field.reason": "Grund",
    "log.ignored": "Verstoß entfernt.\n**Grund:** {reason}",
    "log.no_infraction": "Der Verstoß konnte nicht identifiziert werden.",
    "log.infraction_delete_fail": "Der Verstoß konnte nicht entfernt werden. Versuche es erneut.",
    "log.unexpected_error": "Unerwarteter Fehler: {error}",
    "log.error": "Fehler: {error}",
    "log.btn.ban": "Nutzer bannen",
    "log.btn.kick": "Nutzer entfernen",
    "log.btn.ignore": "Ignorieren (Verstoß entfernen)",
    "log.no_perm_ban_user": "Du hast keine Berechtigung zu bannen.",
    "log.no_perm_kick_user": "Du hast keine Berechtigung zu entfernen.",
    "log.need_admin_ignore": "Nur Administratoren können Verstöße ignorieren.",
    "log.user_gone": "Der Nutzer ist nicht mehr auf dem Server.",
    "log.infraction_gone": "Dieser Verstoß existiert nicht mehr.",
    "log.confirm_timeout": "Bestätigungszeit abgelaufen.",
    "log.banned": "{user} wurde gebannt.\n**Grund:** {reason}",
    "log.ban_cancelled": "Bann abgebrochen.",
    "log.btn.confirm_ban": "Bann bestätigen",
    "log.btn.cancel": "Abbrechen",
}
