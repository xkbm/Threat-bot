"""Traducciones al italiano para Threat."""

from __future__ import annotations

TRADUCCIONES_IT: dict[str, str] = {
    "common.server_only": "Questo comando funziona solo nei server.",
    "common.error_generic": "Si è verificato un errore imprevisto.",
    "common.website": "Sito web",
    "common.unknown_setting": "Impostazione sconosciuta: `{nombre}`.",

    "help.title": "Guida di Threat",
    "help.intro": (
        "Non devi configurare nulla per iniziare: Threat controlla già i messaggi "
        "del server da solo. Digita `/` su Discord per usare qualsiasi comando."
    ),
    "help.scan_name": "Analizzare qualcosa manualmente",
    "help.scan_value": (
        "`/scan` — analizza un URL, un file, un hash o un IP quando vuoi.\n"
        "Puoi anche fare clic destro su un messaggio → **Analizza con Threat**."
    ),
    "help.config_name": "Configurare il server",
    "help.config_value": (
        "Richiede i permessi di amministratore.\n"
        "`/setup` — vedi cosa sta facendo Threat in questo momento e se è tutto pronto\n"
        "`/settings` — cambia gli avvisi, i contenuti controllati, la lingua o i domini fidati"
    ),
    "help.mod_name": "Moderazione",
    "help.mod_value": (
        "Richiede il permesso di gestire i messaggi.\n"
        "`/warn` e `/warnings` — avvisa un utente e vedi i suoi avvisi\n"
        "`/unwarn` — rimuovi l'ultimo avviso a un utente\n"
        "`/timeout`, `/kick` e `/ban` — sanzioni di moderazione con registro\n"
        "`/history` — ultime analisi di un canale\n"
        "`/usercheck` — storico delle infrazioni di un utente"
    ),
    "help.emojis_name": "Cosa significa ogni emoji",
    "help.emojis_value": (
        "{ok} Sicuro · {guardian} Sospetto · {flag} Limitato · {nsfw} NSFW\n"
        "{warn} Minaccia · {phish} Impersonificazione · {error} Non verificato · "
        "{cool} Limite · {load} Analisi in corso"
    ),
    "help.actions_name": "Come agire per ogni avviso",
    "help.actions_value": (
        "Per impostazione predefinita Threat avvisa e mette un'emoji, ma **non cancella nulla**.\n"
        "**Limitato** (alcol o armi) avvisa solo; non viene mai cancellato.\n"
        "Se attivi la modalità rigorosa in `/settings`, vengono cancellati solo i messaggi "
        "con **Minaccia** o **NSFW** confermati.\n"
        "**Non verificato** significa che l'analisi è fallita o mancava la quota: non viene mai mostrato come sicuro."
    ),
    "help.info_name": "Informazioni",
    "help.info_value": (
        "`/about` — cosa fa Threat\n"
        "`/stats` — statistiche di utilizzo (globali e del server)\n"
        "`/report` — riepilogo delle minacce degli ultimi giorni\n"
        "`/uptime` — tempo di attività\n"
        "`/ping` — latenza\n"
        "`/help` — questa guida"
    ),
    "help.footer": "Guida",

    "about.title": "Informazioni su Threat",
    "about.desc": (
        "Threat è un bot di sicurezza per Discord. Controlla automaticamente i link, "
        "i file e le immagini inviati nel tuo server e avvisa nel canale se "
        "trova qualcosa di pericoloso. Funziona subito dopo averlo invitato: non serve configurare nulla."
    ),
    "about.detects_name": "Cosa rileva",
    "about.detects_value": (
        "• **Malware** in link, file e immagini\n"
        "• **{nsfw} Contenuto NSFW**: nudità, gore e contenuto offensivo\n"
        "• **{flag} Contenuto limitato**: alcol e armi (solo avviso)\n"
        "• **{phish} Impersonificazione di marca**: domini che imitano marchi reali\n"
        "• **Nomi ingannevoli**: doppia estensione o estensione che non corrisponde al contenuto"
    ),
    "about.fail_name": "Se qualcosa non funziona",
    "about.fail_value": "Se non riesce a controllare un elemento, lo dice; non lo considera mai sicuro.",
    "about.license_name": "Licenza",
    "about.license_value": "AGPL-3.0 — il codice è su GitHub.",
    "about.uptime_title": "Tempo di attività",
    "about.uptime_desc": "Il bot è attivo da **{tiempo}**.",
    "about.ping_title": "Latenza",
    "about.ping_desc": "Tempo di risposta del bot: **{ms} ms**.",

    "stats.title": "Statistiche",
    "stats.intro": "Riepilogo di tutte le analisi effettuate.",
    "stats.total": "Analisi totali",
    "stats.safe": "Sicuri",
    "stats.suspicious": "Sospetti",
    "stats.malicious": "Malevoli",
    "stats.nsfw": "NSFW",
    "stats.restricted": "Limitati",
    "stats.phishing": "Impersonificazioni",
    "stats.errors": "Errori",
    "stats.allowed": "Consentiti",
    "stats.detections_name": "Rilevamenti totali",
    "stats.detections_value": "`{bar}` **{pct}** delle analisi",
    "stats.malware_name": "Solo malware",
    "stats.malware_value": "`{bar}` **{pct}**",
    "stats.api_name": "Utilizzo delle API",
    "stats.vt_minute": "VirusTotal · minuto",
    "stats.vt_day": "VirusTotal · giorno",
    "stats.se_day": "SightEngine · giorno",
    "stats.se_ops": "({ops} operazioni per analisi)",
    "stats.footer": "Statistiche · {total} analisi",
    "stats.error": "Impossibile caricare le statistiche. Riprova.",
    "stats.no_vt_keys": "Nessuna chiave di VirusTotal configurata",
    "stats.no_se_keys": "Nessuna chiave di SightEngine configurata",
    "stats.server_title": "Statistiche del server",
    "stats.server_intro": "Analisi effettuate da Threat in questo server.",
    "stats.server_footer": "Server · {total} analisi",
    "report.title": "Rapporto minacce",
    "report.intro": "Riepilogo dell'attività di Threat in **{guild}** negli ultimi {days} giorni.",
    "report.summary_name": "Riepilogo",
    "report.summary_value": "**{total}** analisi registrate · **{threats}** rilevamenti ({pct})",
    "report.by_verdict_name": "Rilevamenti per tipo",
    "report.top_users_name": "Utenti con più rilevamenti",
    "report.top_channels_name": "Canali con più rilevamenti",
    "report.none": "*Nessun dato in questo periodo.*",
    "report.no_data": "Nessuna attività registrata negli ultimi {days} giorni.",
    "report.footer": "Rapporto · ultimi {days} giorni",
    "report.error": "Impossibile generare il rapporto. Riprova.",
    "report.user_line": "<@{uid}> · **{n}**",
    "report.channel_line": "<#{cid}> · **{n}**",

    "history.title": "Storico · {channel}",
    "history.empty": "Nessuna analisi registrata in {channel}{user}.",
    "history.empty_user": " di {user}",
    "history.line": "{emoji} [{author}]({link}) · {time} · {count}{detail}",
    "history.count_one": "{n} elemento",
    "history.count_many": "{n} elementi",
    "history.detail": " · {detail}",
    "history.ago_now": "poco fa",
    "history.ago_min": "{n} min fa",
    "history.ago_hour": "{n} h fa",
    "history.ago_day": "{n} g fa",
    "history.menu_name": "Analizza con Threat",
    "history.no_target": "Questo messaggio non ha alcun link da analizzare.",
    "history.cooldown": "Serie di scansioni troppo rapida: {wait}.",
    "history.wait_min": "attendi {m} min",
    "history.wait_sec": "attendi {s} s",
    "history.analyzing_file": "Analisi dell'allegato…",
    "history.analyzing": "Analisi in corso…",
    "history.limit": "Hai raggiunto il tuo limite di scansioni.",

    "usercheck.title": "Reputazione di sicurezza",
    "usercheck.user": "Utente",
    "usercheck.id": "ID",
    "usercheck.server": "Server",
    "usercheck.command": "Comando",
    "usercheck.command_value": "Usa `/help` per vedere gli altri comandi",
    "usercheck.status_many": "Ha **{count}** infrazioni registrate.",
    "usercheck.status_none": "Nessuna infrazione registrata.",
    "usercheck.need_mod": "Devi essere moderatore per usare questo comando.",

    "scan.need_file": "Allega un file da analizzare.",
    "scan.need_value": "Inserisci un valore per {tipo}.",
    "scan.too_large": "`{name}` supera la dimensione massima analizzabile.",
    "scan.too_large_detail": "Limite di {mb} MB per file.",
    "scan.limit_hour": (
        "Raggiunto il limite di {per_hour} analisi all'ora (con {cooldown}s minimi "
        "tra un'analisi e l'altra). Potrai analizzare di nuovo tra **{wait}**."
    ),
    "scan.download_failed": "Impossibile scaricare il file.",
    "scan.http_code": "`{name}` · il server ha risposto con il codice {code}.",
    "scan.connection_failed": "Impossibile scaricare il file.",
    "scan.double_extension_name": "Doppia estensione",
    "scan.double_extension_value": "`{name}` potrebbe essere pericoloso.",
    "scan.mime_name": "Verifica MIME",
    "scan.mime_jpg": "Il file ha estensione .jpg ma il suo contenuto è `{content_type}`.",
    "scan.mime_png": "Il file ha estensione .png ma il suo contenuto è `{content_type}`.",
    "scan.file_analyze_failed": "Impossibile completare l'analisi del file.",
    "scan.redirection_name": "Reindirizzamento",
    "scan.redirection_value": "Originale: `{original}`\nEspanso: `{expanded}`",
    "scan.analysis_failed": "Impossibile completare l'analisi.",
    "scan.cooldown_retry": "Attendi **{seconds:.1f}s** prima di usare di nuovo `/scan`.",
    "scan.file_type": "Tipo di file",

    "setup.title": "Threat · stato del bot",
    "setup.no_scan": (
        "Non sto controllando i messaggi di questo server da solo. "
        "Analizzo solo quando qualcuno usa `/scan`."
    ),
    "setup.scan_links": "Sto controllando ogni messaggio di questo server: {enlaces}, allegati e immagini.",
    "setup.scan_links_extra": "link (anche quelli che imitano un marchio noto)",
    "setup.scan_links_plain": "link",
    "setup.delete_now": (
        "**Ora sì che cancello:** se rilevo malware o NSFW confermati, il messaggio "
        "viene eliminato e non può essere recuperato."
    ),
    "setup.no_delete": (
        "**Ora non cancello nulla.** Se trovo qualcosa di pericoloso, avviso con un "
        "messaggio e una reazione; il messaggio resta pubblicato. Per cancellare "
        "malware e NSFW confermati, attiva la modalità rigorosa in `/settings`."
    ),
    "setup.whitelist": "Non analizzo i link verso {n} domini della tua lista di domini fidati.",
    "setup.ready": "Il resto funziona già da solo: non serve configurare altro.",
    "setup.footer": "Puoi cambiare qualsiasi impostazione in /settings",

    "panel.select_section": "Sezione delle impostazioni…",
    "panel.reset_done": "Sezione {section} ripristinata ai valori predefiniti.",
    "panel.log_none": "Nessun canale di registro",
    "panel.log_none_desc": "Nessun avviso verrà inviato a un canale di registro.",
    "panel.log_placeholder": "Canale di registro…",
    "panel.wl_modal_title": "Aggiungi dominio fidato",
    "panel.wl_domain": "Dominio",
    "panel.wl_add_button": "Aggiungi dominio",
    "panel.wl_invalid": "Non sembra un dominio: `{value}`",
    "panel.wl_exists": "`{domain}` è già nella tua lista di domini fidati.",
    "panel.wl_added": "`{domain}` aggiunto ai tuoi domini fidati. I suoi link non verranno analizzati.",
    "panel.wl_remove_placeholder": "Rimuovi un dominio…",
    "panel.wl_remove_desc": "Rimuovi dai domini fidati",
    "panel.wl_protected": (
        "`{domain}` è protetto e non può essere rimosso. Questi domini sono qui "
        "per non sprecare richieste."
    ),
    "panel.wl_removed": "`{domain}` rimosso dai tuoi domini fidati. I suoi link verranno analizzati normalmente.",
    "panel.notify_placeholder": "Categorie che avvisano…",
    "panel.preset_placeholder": "Scorciatoia…",
    "panel.action_placeholder": "Azione…",
    "panel.reset_button": "Ripristina {section}",
    "panel.general_extra": (
        "\n\nDa qui controlli cosa controlla Threat e dove salva il registro. "
        "Nella sezione **Avvisi** scegli quali messaggi vuoi ricevere."
    ),
    "panel.exclusions_extra": (
        "\n\nQuesti sono i tuoi domini fidati: Threat non analizza i loro link. "
        "I {protected} domini protetti sono inclusi di serie e **non possono essere rimossi**, "
        "perché sono siti comuni e così risparmiamo richieste per il resto. "
        "Vengono analizzati solo i domini che aggiungi tu."
    ),
    "panel.title": "Impostazioni · {section}",
    "panel.footer": "Impostazioni · generato alle {time}",
    "panel.nothing": "*Niente*. Resterà solo l'emoji sui messaggi.",
    "panel.all": "*Tutto* ({total})",
    "panel.x_of_y": "**{n}** di {total} · {labels}{extra}",
    "panel.none": "*Nessuno*",
    "panel.not_configured": "*Non configurato*",
    "panel.enabled": "Attivato",
    "panel.disabled": "Disattivato",
    "panel.on": "attivato",
    "panel.off": "disattivato",
    "panel.yes": "sì",
    "panel.no": "no",
    "panel.toggle_positive": "{label}: {value}",
    "panel.toggle_bool": "{label}: {value}",
    "panel.lang_placeholder": "Lingua del bot…",
    "panel.lang_saved": "Lingua del server cambiata in {lang}.",

    "section.general": "Generale",
    "section.aviso": "Avvisi",
    "section.contenido": "Contenuto",
    "section.moderacion": "Moderazione",
    "section.exclusiones": "Esclusioni",
    "section.general.desc": "Cosa controlla Threat e dove ti avvisa.",
    "section.aviso.desc": "Quali avvisi ricevi e come ti avvisa.",
    "section.contenido.desc": "Quali immagini considera pericolose.",
    "section.moderacion.desc": "Cosa fa Threat quando trova qualcosa.",
    "section.exclusiones.desc": "Quali domini fidati Threat non controlla.",

    "schema.auto_scan_enabled.label": "Analizza i messaggi",
    "schema.avisar_amenazas.label": "Avvisa nel canale di registro",
    "schema.log_channel_id.label": "Canale di registro",
    "schema.avisar_todo.label": "Avvisa di tutto",
    "schema.reacciones.label": "Metti un'emoji sul messaggio",
    "schema.notificar.label": "Avvisa di",
    "schema.umbral_nudity.label": "Nudità esplicita",
    "schema.umbral_partial.label": "Nudità parziale",
    "schema.umbral_gore.label": "Gore",
    "schema.umbral_offensive.label": "Offensivo",
    "schema.umbral_alcohol.label": "Alcol",
    "schema.umbral_weapon.label": "Armi",
    "schema.detectar_phishing.label": "Cerca link che imitano un marchio",
    "schema.strict_mode.label": "Cancella i messaggi pericolosi",
    "schema.whitelist.label": "Domini in cui non si controlla",
    "schema.language.label": "Lingua del bot",

    "cat.malicioso.label": "Malware",
    "cat.malicioso.desc": "File e link confermati come malevoli",
    "cat.phishing.label": "Impersonificazione di marca",
    "cat.phishing.desc": "Domini che imitano un marchio reale",
    "cat.nsfw.label": "NSFW",
    "cat.nsfw.desc": "Nudità, gore e contenuto offensivo nelle immagini",
    "cat.restringido.label": "Limitato",
    "cat.restringido.desc": "Alcol e armi; avvisa solo, non cancella",
    "cat.sospechoso.label": "Sospetto",
    "cat.sospechoso.desc": "Segnale debole di VirusTotal, non confermato",
    "cat.nombre_sospechoso.label": "Nome ingannevole",
    "cat.nombre_sospechoso.desc": "Doppia estensione o estensione che non corrisponde",
    "cat.sin_cuota.label": "Quota esaurita",
    "cat.sin_cuota.desc": "Nessuna quota API: il bot non può analizzare",
    "cat.sin_claves.label": "Non configurato",
    "cat.sin_claves.desc": "Le API non sono configurate nel bot",
    "cat.red.label": "Errore di rete",
    "cat.red.desc": "L'API non ha risposto",
    "cat.sin_resultados.label": "Nessun risultato",
    "cat.sin_resultados.desc": "L'API ha risposto ma senza dati utili",
    "cat.cooldown.label": "Limite di scansioni",
    "cat.cooldown.desc": "L'utente ha raggiunto il limite orario",
    "cat.tamano.label": "Non analizzabile per dimensione",
    "cat.tamano.desc": "Il file supera quanto supporta l'API",
    "cat.whitelist.label": "Link consentiti",
    "cat.whitelist.desc": "C'erano link verso domini fidati, ignorati di proposito",
    "cat.omitidos.label": "Troppi allegati",
    "cat.omitidos.desc": "Il messaggio conteneva più allegati di quelli analizzati",
    "cat.limpio.label": "Messaggi puliti",
    "cat.limpio.desc": "Non è stato trovato nulla",
    "preset.todo": "Tutto",
    "preset.criticos": "Solo i gravi",
    "preset.nada": "Niente",
    "action.ignorar": "Ignora",
    "action.borrar": "Cancella",
    "action.timeout": "Timeout",
    "action.banear": "Banna",

    "mod.warn.title": "Avviso registrato",
    "mod.warn.desc": "È stato aggiunto un avviso a {user}.",
    "mod.warn.desc_target": "Utente",
    "mod.warn.desc_reason": "Motivo",
    "mod.warn.desc_mod": "Moderatore",
    "mod.warn.desc_count": "Avvisi totali",
    "mod.warn.target": "Utente da avvisare",
    "mod.warn.reason": "Motivo dell'avviso",
    "mod.warn.default_reason": "Nessun motivo specificato",
    "mod.warn.success": "{ok} Avviso aggiunto a {user}. Totale: **{count}**.",
    "mod.warn.dm_title": "Hai ricevuto un avviso in {guild}",
    "mod.warn.dm_desc": "**Motivo:** {reason}\n**Avvisi accumulati:** {count}",
    "mod.warn.dm_failed": "Impossibile inviare il DM all'utente (ha i messaggi privati chiusi).",
    "mod.unwarn.success": "{ok} Avviso rimosso a {user}. Ne restano **{count}**.",
    "mod.unwarn.none": "{error} {user} non ha avvisi da rimuovere.",
    "mod.unwarn.desc": "Rimuovi l'ultimo avviso a un utente",
    "mod.warnings.title": "Avvisi di {user}",
    "mod.warnings.desc": "{user} ha **{count}** avviso/i in questo server.",
    "mod.warnings.empty": "{ok} {user} non ha avvisi in questo server.",
    "mod.warnings.entry": "**#{n}** · {when} · {reason}",
    "mod.warnings.entry_mod": " (da {mod})",
    "mod.warnings.desc_target": "Utente da consultare",
    "mod.warnings.more": "E altri {n} avviso/i.",
    "mod.kick.desc": "Espelli un utente dal server",
    "mod.kick.success": "{ok} {user} è stato espulso.",
    "mod.kick.title": "Utente espulso",
    "mod.ban.desc": "Banna un utente dal server",
    "mod.ban.success": "{ok} {user} è stato bannato.",
    "mod.ban.title": "Utente bannato",
    "mod.timeout.desc": "Silenzia temporaneamente un utente",
    "mod.timeout.success": "{ok} {user} è stato messo in silenzio per {minutes} min.",
    "mod.timeout.title": "Timeout applicato",
    "mod.timeout.duration": "Durata in minuti (1-40320)",
    "mod.timeout.invalid_duration": "{error} La durata deve essere tra 1 e 40320 minuti.",
    "mod.reason": "Motivo",
    "mod.dm_kick": "Sei stato espulso da {guild}.\n**Motivo:** {reason}",
    "mod.dm_ban": "Sei stato bannato da {guild}.\n**Motivo:** {reason}",
    "mod.dm_timeout": "Hai ricevuto un timeout in {guild} per {minutes} min.\n**Motivo:** {reason}",
    "mod.dm_failed": "Impossibile avvisare l'utente via DM.",
    "mod.error_hierarchy": "{error} Non posso sanzionare {user}: ha un ruolo pari o superiore al mio.",
    "mod.error_self": "{error} Non puoi sanzionare te stesso.",
    "mod.error_bot": "{error} Non posso sanzionare il bot.",
    "mod.error_member": "{error} Quell'utente non è nel server.",
    "mod.error_owner": "{error} Non posso sanzionare il proprietario del server.",
    "mod.error_discord": "{error} Discord ha rifiutato l'azione: {detail}",
    "mod.error_missing_perms": (
        "{error} Mi mancano i permessi per farlo. Controlla che io abbia il permesso "
        "necessario e che il mio ruolo sia sopra il loro."
    ),
    "mod.log.warn": "Avviso di moderazione",
    "mod.log.unwarn": "Avviso ritirato",
    "mod.log.kick": "Espulsione",
    "mod.log.ban": "Ban",
    "mod.log.timeout": "Timeout",
    "mod.log.mod": "Moderatore",
    "mod.log.target": "Utente",
    "mod.log.reason": "Motivo",
    "mod.log.duration": "Durata",
    "mod.log.origin": "Origine",
    "mod.reason_none": "Nessun motivo specificato",

    "welcome.title": "Grazie per avermi aggiunto a **{guild}**",
    "welcome.body": (
        "**Sono già pronto all'uso.** Non devi configurare nulla per iniziare: "
        "controllo automaticamente i link, gli allegati e le immagini "
        "inviati nel server.\n\n"
        "**Come funziono per impostazione predefinita**\n"
        "• Se trovo phishing, malware o contenuto NSFW, avviso nel canale con "
        "un messaggio e una reazione.\n"
        "• **Per ora non cancello nulla**: il messaggio resta pubblicato. Se vuoi che "
        "cancelli malware e NSFW confermati, attiva la modalità rigorosa in "
        "`/settings` → Moderazione.\n"
        "• Se non riesco a controllare qualcosa, lo dico; non lo considero mai sicuro.\n\n"
        "**Scorciatoie utili**\n"
        "• `/setup` — vedi cosa sto facendo adesso nel tuo server.\n"
        "• `/settings` — cambia gli avvisi, i limiti di contenuto, la lingua o i domini fidati.\n"
        "• `/help` — vedi tutti i comandi."
    ),
    "welcome.footer": "Threat · Benvenuto",

    "verdict.seguro.title": "Tutti gli elementi sono sicuri",
    "verdict.seguro.counter": "Sicuri",
    "verdict.sospechoso.title": "Elementi sospetti",
    "verdict.sospechoso.counter": "Sospetti",
    "verdict.malicioso.title": "Minacce rilevate",
    "verdict.malicioso.counter": "Malevoli",
    "verdict.nsfw.title": "Contenuto NSFW rilevato",
    "verdict.nsfw.counter": "NSFW",
    "verdict.restringido.title": "Contenuto limitato rilevato",
    "verdict.restringido.counter": "Limitati",
    "verdict.phishing.title": "Possibile impersonificazione di marca",
    "verdict.phishing.counter": "Impersonificazioni",
    "verdict.error.title": "Analisi completata con errori",
    "verdict.error.counter": "Errori",
    "verdict.ignorado.title": "Link consentiti dal tuo elenco di domini fidati",
    "verdict.ignorado.counter": "Consentiti",
    "live.count_one": "**{total}** elemento analizzato nel messaggio di {author}:",
    "live.count_many": "**{total}** elementi analizzati nel messaggio di {author}:",
    "live.omitted": "{emoji} **{n}** file saltato/i (limite {max} per messaggio)",
    "live.cooldown": "{emoji} Raggiunto il limite di analisi: i link non sono stati controllati",
    "live.whitelist": (
        "{emoji} **{n}** link consentito/i dal tuo elenco di domini fidati, non analizzati"
    ),
    "live.field.urls": "URL",
    "live.field.images_url": "Immagini (URL)",
    "live.field.images_attached": "Immagini (allegate)",
    "live.field.files": "File",
    "live.field.redirection_one": "Reindirizzamento",
    "live.field.redirection_many": "Reindirizzamenti",
    "live.field.signals": "Segnali aggiuntivi",
    "live.detections_one": "{n} rilevamento",
    "live.detections_many": "{n} rilevamenti",
    "live.malware_one": "{n} rilevamento di malware",
    "live.malware_many": "{n} rilevamenti di malware",
    "live.suspicious": "sospetto",
    "live.phishing_generic": "impersona un marchio",
    "live.phishing_brand": "impersona **{marca}**",
    "live.clean": "pulito",
    "live.file": "file",
    "live.image": "immagine",
    "live.vt_unchecked": "Non verificato su VirusTotal",
    "live.double_extension": "Doppia estensione: il nome del file nasconde quella reale",
    "live.footer_one": "Analisi del messaggio · {n} elemento",
    "live.footer_many": "Analisi del messaggio · {n} elementi",
    "live.delete_fail_title": "Il bot non è riuscito ad applicare la modalità rigorosa",
    "live.origin": "Origine",
    "live.signal.acortador": "accorciatore di link",
    "live.signal.ip_publica": "punta a un IP pubblico",
    "live.signal.estafa_nitro": "parole tipiche di truffa (nitro/gratis/regalo)",
    "live.signal.ruta_login": "percorso di accesso o verifica",
    "live.signal.dominio_largo": "dominio insolitamente lungo",
    "live.signal.muchos_subdominios": "troppi sottodomini",
    "live.signal.extension_peligrosa": "estensione eseguibile o pericolosa",
    "live.signal.macro": "documento con macro",
    "live.signal.doble_extension_extra": "doppia estensione",
    "reason.unknown": "non è stato possibile controllarlo",
    "reason.too_large": "troppo grande per essere analizzato (il massimo sono {max} MB)",
    "reason.too_large_size": "troppo grande per essere analizzato ({mb:.1f} MB, il massimo sono {max} MB)",
    "reason.sin_claves": "analisi dei contenuti non configurata",
    "reason.sin_cuota": "quota API esaurita",
    "reason.sin_bytes": "impossibile leggere il file",
    "reason.sin_modelos": "l'API non ha restituito risultati",
    "reason.modelo_no_disponible": "modelli non disponibili nell'account",
    "reason.error_http": "errore dell'API di analisi",
    "reason.error_excepcion": "errore imprevisto durante l'analisi",
    "extra.signal.acortador": "Accorciatore",
    "extra.signal.ip_publica": "IP pubblico",
    "extra.signal.estafa_nitro": "Possibile truffa",
    "extra.signal.ruta_login": "Percorso di login",
    "extra.signal.dominio_largo": "Dominio lungo",
    "extra.signal.muchos_subdominios": "Troppi sottodomini",
    "extra.signal.extension_peligrosa": "Estensione pericolosa",
    "extra.signal.macro": "Macro",
    "extra.signal.doble_extension_extra": "Doppia estensione",
    "live.signals_value": "{emoji} {nombre}: {texto}",
    "phishing.reason.no_domain": "impossibile estrarre il dominio",
    "phishing.reason.official": "`{domain}` è un dominio ufficiale",
    "phishing.reason.infrastructure": "`{domain}` è infrastruttura legittima",
    "phishing.reason.local_ip": "punta a un IP della rete locale",
    "phishing.reason.ip_url": "il link punta a un IP invece che a un dominio",
    "phishing.reason.punycode": "il dominio usa punycode, che nasconde il testo reale",
    "phishing.reason.domain_characters": "Il dominio `{domain}` usa caratteri simili a **{brand}**",
    "phishing.reason.domain_similar": "Il dominio `{domain}` è simile a **{brand}** per il {pct}",
    "phishing.reason.domain_embedded": "**{brand}** appare incorporato nel dominio `{domain}`",
    "phishing.reason.subdomain": "**{brand}** appare nel sottodominio ma il dominio reale è `{domain}`",
    "phishing.reason.suspicious_tld": "Estensione .{tld} tipica del phishing, con una parola di truffa nel link",
    "phishing.reason.clean": "il dominio non imita nessun marchio noto",
}
