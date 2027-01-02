"""Traducciones al francés para Threat.

Contiene el diccionario ``TRADUCCIONES_FR`` con las mismas claves que ``es``.
"""

from __future__ import annotations

TRADUCCIONES_FR: dict[str, str] = {
    # Comunes
    "common.server_only": "Cette commande ne fonctionne que sur les serveurs.",
    "common.error_generic": "Une erreur inattendue s'est produite.",
    "common.website": "Site web",
    "common.unknown_setting": "Paramètre inconnu : `{nombre}`.",

    # Ayuda
    # Aide
    "help.title": "Aide de Threat",
    "help.intro": (
        "Threat vérifie déjà les messages du serveur tout seul. "
        "Tape `/` pour voir les commandes."
    ),
    "help.scan_name": "Analyser manuellement",
    "help.scan_value": (
        "`/scan` — analyse une URL, un fichier, un hash ou une IP.\n"
        "Clic droit sur un message → **Analyser avec Threat**."
    ),
    "help.config_name": "Configurer le serveur",
    "help.config_value": (
        "Administrateurs uniquement.\n"
        "`/status` — état actuel du bot\n"
        "`/settings` — alertes, contenu vérifié, langue et domaines de confiance"
    ),
    "help.mod_name": "Modération",
    "help.mod_value": (
        "Nécessite Gérer les messages.\n"
        "`/warn` `/warnings` `/unwarn` `/timeout` `/untimeout` `/kick` `/ban`\n"
        "`/history` `/usercheck` `/report`"
    ),
    "help.emojis_name": "Ce que signifie chaque emoji",
    "help.emojis_value": (
        "{ok} Sûr · {guardian} Suspect · {flag} Restreint · {nsfw} NSFW\n"
        "{warn} Menace · {phish} Usurpation · {error} Non vérifié · {cool} Limite · {load} Analyse"
    ),
    "help.info_name": "Informations",
    "help.info_value": (
        "`/about` `/stats` `/uptime` `/ping` `/help`\n"
        "Par défaut, Threat alerte sans rien supprimer ; le mode strict s'active dans `/settings`."
    ),
    "help.footer": "Aide",

    # Acerca de / ping / uptime
    "about.title": "À propos de Threat",
    "about.desc": (
        "Threat est un bot de sécurité pour Discord. Il vérifie automatiquement les "
        "liens, les fichiers et les images envoyés sur ton serveur et prévient le "
        "salon lorsqu'il trouve quelque chose de dangereux. Il fonctionne dès que tu "
        "l'invites : aucune configuration nécessaire."
    ),
    "about.detects_name": "Ce qu'il détecte",
    "about.detects_value": (
        "• **Malware** dans les liens, fichiers et images\n"
        "• **{nsfw} Contenu NSFW** : nudité, gore et contenu choquant\n"
        "• **{flag} Contenu restreint** : armes (alerte seulement)\n"
        "• **{phish} Usurpation de marque** : domaines qui imitent de vraies marques\n"
        "• **Noms trompeurs** : double extension ou extension qui ne correspond pas au contenu"
    ),
    "about.fail_name": "Si quelque chose échoue",
    "about.fail_value": "S'il ne peut pas vérifier un élément, il le dit ; il ne le considère jamais comme sûr.",
    "about.license_name": "Licence",
    "about.license_value": "AGPL-3.0 — le code est sur GitHub.",
    "about.uptime_title": "Temps en ligne",
    "about.uptime_desc": "Le bot fonctionne depuis **{tiempo}**.",
    "about.ping_title": "Latence",
    "about.ping_desc": "Temps de réponse du bot : **{ms} ms**.",

    # Estadísticas y reportes
    "stats.title": "Statistiques",
    "stats.intro": "Résumé de toutes les analyses effectuées.",
    "stats.total": "Total analyses",
    "stats.safe": "Sûrs",
    "stats.suspicious": "Suspects",
    "stats.malicious": "Malveillants",
    "stats.nsfw": "NSFW",
    "stats.restricted": "Restreints",
    "stats.phishing": "Usurpations",
    "stats.errors": "Erreurs",
    "stats.allowed": "Autorisés",
    "stats.detections_name": "Détections totales",
    "stats.detections_value": "`{bar}` **{pct}** des analyses",
    "stats.malware_name": "Malware uniquement",
    "stats.malware_value": "`{bar}` **{pct}**",
    "stats.api_name": "Utilisation des API",
    "stats.vt_minute": "VirusTotal · minute",
    "stats.vt_day": "VirusTotal · jour",
    "stats.se_day": "SightEngine · jour",
    "stats.se_ops": "({ops} opérations par analyse)",
    "stats.footer": "Statistiques · {total} analyses",
    "stats.error": "Impossible de charger les statistiques. Réessaie.",
    "stats.no_vt_keys": "Aucune clé VirusTotal configurée",
    "stats.no_se_keys": "Aucune clé SightEngine configurée",
    "stats.server_title": "Statistiques du serveur",
    "stats.server_intro": "Analyses effectuées par Threat sur ce serveur.",
    "stats.server_footer": "Serveur · {total} analyses",
    "report.title": "Rapport des menaces",
    "report.intro": "Résumé de l'activité de Threat sur **{guild}** durant les {days} derniers jours.",
    "report.summary_name": "Résumé",
    "report.summary_value": "**{total}** analyses enregistrées · **{threats}** constats ({pct})",
    "report.by_verdict_name": "Constats par type",
    "report.top_users_name": "Utilisateurs avec le plus de constats",
    "report.top_channels_name": "Salons avec le plus de constats",
    "report.none": "*Aucune donnée sur cette période.*",
    "report.no_data": "Aucune activité enregistrée durant les {days} derniers jours.",
    "report.footer": "Rapport · {days} derniers jours",
    "report.error": "Impossible de générer le rapport. Réessaie.",
    "report.user_line": "<@{uid}> · **{n}**",
    "report.channel_line": "<#{cid}> · **{n}**",

    # Historial
    "history.title": "Historique · {channel}",
    "history.empty": "Aucune analyse enregistrée dans {channel}{user}.",
    "history.empty_user": " par {user}",
    "history.line": "{emoji} [{author}]({link}) · {time} · {count}{detail}",
    "history.count_one": "{n} élément",
    "history.count_many": "{n} éléments",
    "history.detail": " · {detail}",
    "history.ago_now": "à l'instant",
    "history.ago_min": "il y a {n} min",
    "history.ago_hour": "il y a {n} h",
    "history.ago_day": "il y a {n} j",
    "history.menu_name": "Analyser avec Threat",
    "history.no_target": "Ce message ne contient aucun lien à analyser.",
    "history.analyzing_file": "Analyse de la pièce jointe…",
    "history.analyzing": "Analyse en cours…",

    # Expediente de usuario
    "usercheck.title": "Réputation de sécurité",
    "usercheck.user": "Utilisateur",
    "usercheck.id": "ID",
    "usercheck.server": "Serveur",
    "usercheck.command": "Commande",
    "usercheck.command_value": "Utilise `/help` pour voir les autres commandes",
    "usercheck.status_many": "A **{count}** infractions enregistrées.",
    "usercheck.status_none": "Aucune infraction enregistrée.",
    "usercheck.need_mod": "Tu dois être modérateur pour utiliser cette commande.",

    # /scan
    "rate_limit.cooldown": "Tu vas trop vite : attends **{wait}** avant de relancer une analyse.",
    "rate_limit.hora": "Tu as atteint la limite de {per_hour} analyses par heure. Tu pourras analyser de nouveau dans **{wait}**.",
    "rate_limit.vt_minuto": "Trop de nouvelles analyses en peu de temps. Tu pourras analyser de nouveau dans **{wait}**.",
    "scan.need_file": "Joins un fichier à analyser.",
    "scan.need_value": "Saisis une valeur pour {tipo}.",
    "scan.too_large": "`{name}` dépasse la taille maximale analysable.",
    "scan.too_large_detail": "Limite de {mb} Mo par fichier.",
    "scan.download_failed": "Impossible de télécharger le fichier.",
    "scan.http_code": "`{name}` · le serveur a répondu avec le code {code}.",
    "scan.connection_failed": "Impossible de télécharger le fichier.",
    "scan.double_extension_name": "Double extension",
    "scan.double_extension_value": "`{name}` pourrait être dangereux.",
    "scan.mime_name": "Vérification MIME",
    "scan.mime_jpg": "Le fichier a l'extension .jpg mais son contenu est `{content_type}`.",
    "scan.mime_png": "Le fichier a l'extension .png mais son contenu est `{content_type}`.",
    "scan.file_analyze_failed": "Impossible de terminer l'analyse du fichier.",
    "scan.redirection_name": "Redirection",
    "scan.redirection_value": "Original : `{original}`\nÉtendue : `{expanded}`",
    "scan.analysis_failed": "Impossible de terminer l'analyse.",
    "scan.file_type": "Type de fichier",

    # /status y /settings
    # /status et /settings
    "status.title": "Threat — état",
    "status.no_scan": (
        "Je ne vérifie pas les messages de ce serveur tout seul. "
        "Je n'analyse que lorsque quelqu'un utilise `/scan`."
    ),
    "status.scan_links": "Je vérifie chaque message de ce serveur : {enlaces}, pièces jointes et images.",
    "status.scan_links_extra": "liens (y compris ceux qui imitent une marque connue)",
    "status.scan_links_plain": "liens",
    "status.delete_now": (
        "**Je supprime maintenant :** les messages avec malware ou NSFW confirmés "
        "sont supprimés et irrécupérables."
    ),
    "status.no_delete": (
        "**Je ne supprime rien pour l'instant :** j'alerte avec un message et une "
        "réaction ; le message reste publié. Pour supprimer malware et NSFW confirmés, "
        "active le mode strict dans `/settings`."
    ),
    "status.footer": "Tu peux modifier n'importe quel paramètre dans /settings",

    # Panel de configuración
    "panel.select_section": "Section des paramètres…",
    "panel.reset_done": "Section {section} réinitialisée aux valeurs par défaut.",
    "panel.log_none": "Aucun salon de journalisation",
    "panel.log_none_desc": "Aucune alerte ne sera envoyée dans un salon de journalisation.",
    "panel.log_placeholder": "Salon de journalisation…",
    "panel.wl_modal_title": "Ajouter un domaine de confiance",
    "panel.wl_domain": "Domaine",
    "panel.wl_add_button": "Ajouter le domaine",
    "panel.wl_invalid": "Cela ne ressemble pas à un domaine : `{value}`",
    "panel.wl_exists": "`{domain}` est déjà dans ta liste de domaines de confiance.",
    "panel.wl_added": "`{domain}` ajouté à tes domaines de confiance. Ses liens ne seront pas analysés.",
    "panel.wl_remove_placeholder": "Retirer un domaine…",
    "panel.wl_remove_desc": "Retirer des domaines de confiance",
    "panel.wl_protected": (
        "`{domain}` est protégé et ne peut pas être retiré. Ces domaines sont là "
        "pour économiser des requêtes."
    ),
    "panel.wl_removed": "`{domain}` retiré de tes domaines de confiance. Ses liens seront analysés normalement.",
    "panel.notify_placeholder": "Catégories qui alertent…",
    "panel.preset_placeholder": "Raccourci…",
    "panel.action_placeholder": "Action…",
    "panel.reset_button": "Réinitialiser {section}",
    "panel.general_extra": (
        "\n\nIci tu contrôles ce que vérifie Threat et où il enregistre le journal. "
        "Dans la section **Alertes**, tu choisis quels messages tu veux recevoir."
    ),
    "panel.exclusions_extra": (
        "\n\nVoici tes domaines de confiance : Threat n'analyse pas leurs liens. "
        "Les {protected} domaines protégés sont inclus par défaut et **ne peuvent pas être retirés**, "
        "car ce sont des sites courants et cela économise des requêtes pour le reste. "
        "Seuls les domaines que tu ajoutes sont analysés."
    ),
    "panel.title": "Paramètres · {section}",
    "panel.footer": "Paramètres · généré à {time}",
    "panel.nothing": "*Rien*. Seul l'emoji restera sur les messages.",
    "panel.all": "*Tout* ({total})",
    "panel.x_of_y": "**{n}** sur {total} · {labels}{extra}",
    "panel.none": "*Aucun*",
    "panel.not_configured": "*Non configuré*",
    "panel.enabled": "Activé",
    "panel.disabled": "Désactivé",
    "panel.on": "activé",
    "panel.off": "désactivé",
    "panel.yes": "oui",
    "panel.no": "non",
    "panel.toggle_positive": "{label} : {value}",
    "panel.toggle_bool": "{label} : {value}",
    "panel.lang_placeholder": "Langue du bot…",
    "panel.lang_saved": "Langue du serveur changée en {lang}.",

    # Secciones del esquema
    "section.general": "Général",
    "section.aviso": "Alertes",
    "section.contenido": "Contenu",
    "section.moderacion": "Modération",
    "section.exclusiones": "Exclusions",
    "section.general.desc": "Ce que vérifie Threat et où il t'alerte.",
    "section.aviso.desc": "Quelles alertes tu reçois et comment il te prévient.",
    "section.contenido.desc": "Quelles images il considère comme dangereuses.",
    "section.moderacion.desc": "Ce que fait Threat quand il trouve quelque chose.",
    "section.exclusiones.desc": "Quels domaines de confiance Threat ne vérifie pas.",

    # Etiquetas del esquema
    "schema.auto_scan_enabled.label": "Analyser les messages",
    "schema.avisar_amenazas.label": "Alerter dans le salon de journalisation",
    "schema.log_channel_id.label": "Salon de journalisation",
    "schema.avisar_todo.label": "Alerter de tout",
    "schema.reacciones.label": "Ajouter un emoji au message",
    "schema.notificar.label": "Alerter de",
    "schema.umbral_nudity.label": "Nudité explicite",
    "schema.umbral_partial.label": "Nudité partielle",
    "schema.umbral_gore.label": "Gore",
    "schema.umbral_offensive.label": "Choquant",
    "schema.umbral_weapon.label": "Armes",
    "schema.detectar_phishing.label": "Détecter les liens imitant une marque",
    "schema.strict_mode.label": "Supprimer les messages dangereux",
    "schema.whitelist.label": "Domaines non vérifiés",
    "schema.language.label": "Langue du bot",

    # Categorías
    "cat.malicioso.label": "Malware",
    "cat.malicioso.desc": "Fichiers et liens confirmés comme malveillants",
    "cat.phishing.label": "Usurpation de marque",
    "cat.phishing.desc": "Domaines qui imitent une vraie marque",
    "cat.nsfw.label": "NSFW",
    "cat.nsfw.desc": "Nudité, gore et contenu choquant dans les images",
    "cat.restringido.label": "Restreint",
    "cat.restringido.desc": "Armes ; alerte seulement, ne supprime pas",
    "cat.sospechoso.label": "Suspect",
    "cat.sospechoso.desc": "Signal VirusTotal faible, non confirmé",
    "cat.nombre_sospechoso.label": "Nom trompeur",
    "cat.nombre_sospechoso.desc": "Double extension ou extension incohérente",
    "cat.sin_cuota.label": "Quota épuisé",
    "cat.sin_cuota.desc": "Plus de quota API : le bot ne peut pas analyser",
    "cat.sin_claves.label": "Non configuré",
    "cat.sin_claves.desc": "Les API ne sont pas configurées sur le bot",
    "cat.red.label": "Échec réseau",
    "cat.red.desc": "L'API n'a pas répondu",
    "cat.sin_resultados.label": "Aucun résultat",
    "cat.sin_resultados.desc": "L'API a répondu mais sans données utiles",
    "cat.cooldown.label": "Limite d'analyses",
    "cat.cooldown.desc": "L'utilisateur a atteint sa limite horaire",
    "cat.tamano.label": "Trop volumineux pour être analysé",
    "cat.tamano.desc": "Le fichier dépasse ce que supporte l'API",
    "cat.whitelist.label": "Liens autorisés",
    "cat.whitelist.desc": "Il y avait des liens vers des domaines de confiance, ignorés volontairement",
    "cat.omitidos.label": "Trop de pièces jointes",
    "cat.omitidos.desc": "Le message contenait plus de pièces jointes que ce qui est analysé",
    "cat.limpio.label": "Messages propres",
    "cat.limpio.desc": "Rien n'a été trouvé",
    "preset.todo": "Tout",
    "preset.criticos": "Grave uniquement",
    "preset.nada": "Rien",
    "action.ignorar": "Ignorer",
    "action.borrar": "Supprimer",
    "action.timeout": "Timeout",
    "action.banear": "Bannir",

    # Moderación
    "mod.warn.title": "Avertissement enregistré",
    "mod.warn.desc": "Un avertissement a été ajouté à {user}.",
    "mod.warn.desc_target": "Utilisateur",
    "mod.warn.desc_reason": "Motif",
    "mod.warn.desc_mod": "Modérateur",
    "mod.warn.desc_count": "Avertissements totaux",
    "mod.warn.target": "Utilisateur à avertir",
    "mod.warn.reason": "Motif de l'avertissement",
    "mod.warn.default_reason": "Aucun motif spécifié",
    "mod.warn.success": "{ok} Avertissement ajouté à {user}. Total : **{count}**.",
    "mod.warn.dm_title": "Tu as reçu un avertissement sur {guild}",
    "mod.warn.dm_desc": "**Motif :** {reason}\n**Avertissements cumulés :** {count}",
    "mod.warn.dm_failed": "Impossible d'envoyer un MP à l'utilisateur (ses messages privés sont fermés).",
    "mod.unwarn.success": "{ok} Avertissement retiré à {user}. Il en reste **{count}**.",
    "mod.unwarn.none": "{error} {user} n'a aucun avertissement à retirer.",
    "mod.unwarn.desc": "Retirer le dernier avertissement d'un utilisateur",
    "mod.warnings.title": "Avertissements de {user}",
    "mod.warnings.desc": "{user} a **{count}** avertissement(s) sur ce serveur.",
    "mod.warnings.empty": "{ok} {user} n'a aucun avertissement sur ce serveur.",
    "mod.warnings.entry": "**#{n}** · {when} · {reason}",
    "mod.warnings.entry_mod": " (par {mod})",
    "mod.warnings.desc_target": "Utilisateur à consulter",
    "mod.warnings.more": "Et {n} autre(s) avertissement(s).",
    "mod.kick.desc": "Expulser un utilisateur du serveur",
    "mod.kick.success": "{ok} {user} a été expulsé.",
    "mod.kick.title": "Utilisateur expulsé",
    "mod.ban.desc": "Bannir un utilisateur du serveur",
    "mod.ban.success": "{ok} {user} a été banni.",
    "mod.ban.title": "Utilisateur banni",
    "mod.timeout.desc": "Rendre un utilisateur muet temporairement",
    "mod.timeout.success": "{ok} {user} a été réduit au silence pendant {minutes} min.",
    "mod.timeout.title": "Timeout appliqué",
    "mod.timeout.duration": "Durée en minutes (1-40320)",
    "mod.timeout.invalid_duration": "{error} La durée doit être comprise entre 1 et 40320 minutes.",
    "mod.reason": "Motif",
    "mod.dm_field": "MP",
    "mod.dm_kick": "Tu as été expulsé de {guild}.\n**Motif :** {reason}",
    "mod.dm_ban": "Tu as été banni de {guild}.\n**Motif :** {reason}",
    "mod.dm_timeout": "Tu as reçu un timeout sur {guild} pendant {minutes} min.\n**Motif :** {reason}",
    "mod.dm_failed": "Impossible de prévenir l'utilisateur par MP.",
    "mod.error_hierarchy": "{error} Je ne peux pas sanctionner {user} : il a un rôle égal ou supérieur au mien.",
    "mod.error_self": "{error} Tu ne peux pas te sanctionner toi-même.",
    "mod.error_bot": "{error} Je ne peux pas sanctionner un bot.",
    "mod.error_member": "{error} Cet utilisateur n'est pas sur le serveur.",
    "mod.error_owner": "{error} Je ne peux pas sanctionner le propriétaire du serveur.",
    "mod.error_discord": "{error} Discord a refusé l'action : {detail}",
    "mod.error_missing_perms": (
        "{error} Il me manque des permissions pour faire cela. Vérifie que j'ai la "
        "permission nécessaire et que mon rôle est au-dessus du sien."
    ),
    "mod.log.warn": "Avertissement de modération",
    "mod.log.unwarn": "Avertissement retiré",
    "mod.log.kick": "Expulsion",
    "mod.log.ban": "Bannissement",
    "mod.log.timeout": "Timeout",
    "mod.log.mod": "Modérateur",
    "mod.log.target": "Utilisateur",
    "mod.log.reason": "Motif",
    "mod.log.duration": "Durée",
    "mod.log.origin": "Origine",
    "mod.reason_none": "Aucun motif spécifié",

    # Bienvenida al owner (DM)
    "welcome.title": "Merci de m'avoir ajouté à **{guild}**",
    "welcome.body": (
        "**Je suis déjà prêt à l'emploi.** Rien à configurer pour commencer : "
        "je vérifie automatiquement les liens, les pièces jointes et les images "
        "envoyés sur le serveur.\n\n"
        "**Comment je fonctionne par défaut**\n"
        "• Si je trouve du phishing, du malware ou du contenu NSFW, je préviens le salon "
        "avec un message et une réaction.\n"
        "• **Pour l'instant je ne supprime rien** : le message reste publié. Si tu veux que "
        "je supprime le malware et le NSFW confirmés, active le mode strict dans "
        "`/settings` → Modération.\n"
        "• Si je ne peux pas vérifier quelque chose, je le dis ; je ne le considère jamais comme sûr.\n\n"
        "**Raccourcis utiles**\n"
        "• `/status` — voir ce que je fais en ce moment sur ton serveur.\n"
        "• `/settings` — modifier les alertes, les limites de contenu, la langue ou les domaines de confiance.\n"
        "• `/help` — voir toutes les commandes."
    ),
    "welcome.footer": "Threat · Bienvenue",

    # Análisis en vivo (mensajes)
    "verdict.seguro.title": "Tous les éléments sont sûrs",
    "verdict.seguro.counter": "Sûrs",
    "verdict.sospechoso.title": "Éléments suspects",
    "verdict.sospechoso.counter": "Suspects",
    "verdict.malicioso.title": "Menaces détectées",
    "verdict.malicioso.counter": "Malveillants",
    "verdict.nsfw.title": "Contenu NSFW détecté",
    "verdict.nsfw.counter": "NSFW",
    "verdict.restringido.title": "Contenu restreint détecté",
    "verdict.restringido.counter": "Restreints",
    "verdict.phishing.title": "Possibilité d'usurpation de marque",
    "verdict.phishing.counter": "Usurpations",
    "verdict.error.title": "Analyse terminée avec des erreurs",
    "verdict.error.counter": "Erreurs",
    "verdict.ignorado.title": "Liens autorisés par ta liste de confiance",
    "verdict.ignorado.counter": "Autorisés",
    "live.count_one": "**{total}** élément analysé dans le message de {author} :",
    "live.count_many": "**{total}** éléments analysés dans le message de {author} :",
    "live.omitted": "{emoji} **{n}** fichier(s) ignoré(s) (limite {max} par message)",
    "live.cooldown": "{emoji} Le message n'a pas été vérifié : limite d'analyses atteinte.",
    "live.cooldown_wait": "Tu pourras analyser de nouveau dans **{wait}**.",
    "live.whitelist": (
        "{emoji} **{n}** lien(s) autorisé(s) par ta liste de confiance, non analysés"
    ),
    "live.field.urls": "URLs",
    "live.field.images_url": "Images (URL)",
    "live.field.images_attached": "Images (jointe)",
    "live.field.files": "Fichiers",
    "live.field.redirection_one": "Redirection",
    "live.field.redirection_many": "Redirections",
    "live.field.signals": "Signaux supplémentaires",
    "live.detections_one": "{n} détection",
    "live.detections_many": "{n} détections",
    "live.malware_one": "{n} détection de malware",
    "live.malware_many": "{n} détections de malware",
    "live.suspicious": "suspect",
    "live.phishing_generic": "imite une marque",
    "live.phishing_brand": "imite **{marca}**",
    "live.clean": "propre",
    "live.file": "fichier",
    "live.image": "image",
    "live.vt_unchecked": "Non vérifié sur VirusTotal",
    "live.double_extension": "Double extension : le nom du fichier cache la vraie",
    "live.footer_one": "Analyse de message · {n} élément",
    "live.footer_many": "Analyse de message · {n} éléments",
    "live.delete_fail_title": "Le bot n'a pas pu appliquer le mode strict",
    "live.origin": "Origine",
    "live.signal.acortador": "raccourcisseur de liens",
    "live.signal.ip_publica": "pointe vers une IP publique",
    "live.signal.estafa_nitro": "mots typiques d'arnaque (nitro/gratuit/cadeau)",
    "live.signal.ruta_login": "chemin de connexion ou de vérification",
    "live.signal.dominio_largo": "domaine anormalement long",
    "live.signal.muchos_subdominios": "trop de sous-domaines",
    "live.signal.extension_peligrosa": "extension exécutable ou dangereuse",
    "live.signal.macro": "document avec macros",
    "live.signal.doble_extension_extra": "double extension",
    "reason.unknown": "impossible de vérifier",
    "reason.too_large": "trop volumineux pour être analysé (maximum {max} Mo)",
    "reason.too_large_size": "trop volumineux pour être analysé ({mb:.1f} Mo, maximum {max} Mo)",
    "reason.sin_claves": "analyse de contenu non configurée",
    "reason.sin_cuota": "quota de l'API épuisé",
    "reason.sin_bytes": "impossible de lire le fichier",
    "reason.sin_modelos": "l'API n'a renvoyé aucun résultat",
    "reason.modelo_no_disponible": "modèles indisponibles sur le compte",
    "reason.error_http": "erreur de l'API d'analyse",
    "reason.error_excepcion": "erreur inattendue lors de l'analyse",
    "extra.signal.acortador": "Raccourcisseur",
    "extra.signal.ip_publica": "IP publique",
    "extra.signal.estafa_nitro": "Arnaque possible",
    "extra.signal.ruta_login": "Chemin de connexion",
    "extra.signal.dominio_largo": "Domaine long",
    "extra.signal.muchos_subdominios": "Beaucoup de sous-domaines",
    "extra.signal.extension_peligrosa": "Extension dangereuse",
    "extra.signal.macro": "Macros",
    "extra.signal.doble_extension_extra": "Double extension",
    "live.signals_value": "{emoji} {nombre} : {texto}",
    "phishing.reason.no_domain": "impossible d'extraire le domaine",
    "phishing.reason.official": "`{domain}` est un domaine officiel",
    "phishing.reason.infrastructure": "`{domain}` est une infrastructure légitime",
    "phishing.reason.local_ip": "pointe vers une IP du réseau local",
    "phishing.reason.ip_url": "le lien pointe vers une IP au lieu d'un domaine",
    "phishing.reason.punycode": "le domaine utilise punycode, qui masque le texte réel",
    "phishing.reason.domain_characters": "Le domaine `{domain}` utilise des caractères semblables à **{brand}**",
    "phishing.reason.domain_similar": "Le domaine `{domain}` ressemble à {pct} à **{brand}**",
    "phishing.reason.domain_embedded": "**{brand}** apparaît intégré dans le domaine `{domain}`",
    "phishing.reason.subdomain": "**{brand}** apparaît dans le sous-domaine mais le vrai domaine est `{domain}`",
    "phishing.reason.suspicious_tld": "Extension .{tld} typique du phishing, avec un mot frauduleux dans le lien",
    "phishing.reason.clean": "le domaine n'imite aucune marque connue",

    "content.nudity_raw": "Nudité explicite",
    "content.nudity_partial": "Nudité partielle",
    "content.gore": "Gore",
    "content.offensive": "Offensant",
    "content.weapon": "Armes",
    "log.nsfw_title": "Contenu NSFW détecté",
    "log.threat_title": "Menace détectée",
    "log.nsfw_desc": "**{tipo}** avec contenu NSFW",
    "log.field.element": "Élément",
    "log.field.value": "Valeur",
    "log.field.user": "Utilisateur",
    "log.field.id": "ID",
    "log.field.detected_by": "Détecté par",
    "log.field.details": "Détails",
    "log.field.origin": "Origine",
    "log.footer_nsfw": "NSFW · {tipo}",
    "log.footer_threat": "Menace · {tipo}",
    "log.headline.malicioso": "est **malveillant**",
    "log.headline.restringido": "est un contenu **restreint**",
    "log.headline.sospechoso": "est **suspect**",
    "log.grouped.title_one": "{title} · {n} détection",
    "log.grouped.title_many": "{title} · {n} détections",
    "log.grouped.desc_one": "Trouvé dans un même message.",
    "log.grouped.desc_many": "Tout ce qui a été trouvé dans **un même message**.",
    "log.grouped.more_title": "et {n} de plus",
    "log.grouped.more_value": "Le message contenait plus de détections que ce qui tient ici.",
    "log.grouped.footer_one": "Menace · {n} détection",
    "log.grouped.footer_many": "Menace · {n} détections",
    "log.kind.image_nsfw": "Image NSFW",
    "log.kind.restricted": "Contenu restreint",
    "log.kind.file_multi": "Fichier (multiples)",
    "log.detected_multi": "Détecté lors d'une analyse multiple",
    "log.modal.title": "Raison de l'action",
    "log.modal.reason_label": "Raison (facultative)",
    "log.modal.reason_placeholder": "Décris la raison de cette action...",
    "log.reason_none": "Sans raison",
    "log.confirm_ban": "Es-tu sûr de vouloir bannir {user} ?\n**Raison :** {reason}",
    "log.kicked": "{user} a été expulsé.\n**Raison :** {reason}",
    "log.no_perm_kick": "Je n'ai pas la permission d'expulser cet utilisateur.",
    "log.no_perm_ban": "Je n'ai pas la permission de bannir cet utilisateur.",
    "log.action.ban": "Bannissement",
    "log.action.kick": "Expulsion",
    "log.action.ignore": "Ignorer",
    "log.field.moderator": "Modérateur",
    "log.field.action": "Action",
    "log.field.reason": "Raison",
    "log.ignored": "Infraction supprimée.\n**Raison :** {reason}",
    "log.no_infraction": "Impossible d'identifier l'infraction.",
    "log.infraction_delete_fail": "Impossible de supprimer l'infraction. Réessaie.",
    "log.unexpected_error": "Erreur inattendue : {error}",
    "log.error": "Erreur : {error}",
    "log.btn.ban": "Bannir l'utilisateur",
    "log.btn.kick": "Expulser l'utilisateur",
    "log.btn.ignore": "Ignorer (retirer l'infraction)",
    "log.no_perm_ban_user": "Tu n'as pas la permission de bannir.",
    "log.no_perm_kick_user": "Tu n'as pas la permission d'expulser.",
    "log.need_admin_ignore": "Seuls les administrateurs peuvent ignorer des infractions.",
    "log.user_gone": "L'utilisateur n'est plus sur le serveur.",
    "log.infraction_gone": "Cette infraction n'existe plus.",
    "log.confirm_timeout": "Délai de confirmation expiré.",
    "log.banned": "{user} a été banni.\n**Raison :** {reason}",
    "log.ban_cancelled": "Bannissement annulé.",
    "log.btn.confirm_ban": "Confirmer le ban",
    "log.btn.cancel": "Annuler",

    "schema.warns_para_kick.label": "Expulsion auto sur avertissements",
    "panel.warns_one": "1 avertissement",
    "panel.warns_number": "{n} avertissements",
    "panel.warns_placeholder": "Expulser après avertissements.",
    "mod.untimeout.desc": "Retire le timeout d'un utilisateur",
    "mod.untimeout.success": "{ok} {user} peut de nouveau écrire.",
    "mod.untimeout.not_timed_out": "{error} {user} n'est pas réduit au silence.",
    "mod.dm_untimeout": "Ton timeout sur {guild} a été retiré.\n**Motif :** {reason}",
    "mod.log.untimeout": "Timeout retiré",
    "mod.auto_kick.reason": "A atteint {count} avertissements",
    "mod.dm_auto_kick": "Tu as été expulsé de {guild}.\n**Motif :** {reason}",
    "mod.log.auto_kick": "Expulsion automatique",
    "mod.warn.auto_kick_field": "Expulsion automatique",
    "mod.warn.auto_kick_ok": "{ok} A atteint {count} avertissements et a été expulsé automatiquement.",
    "mod.warn.auto_kick_failed": "A atteint {count} avertissements, mais n'a pas pu être expulsé automatiquement (vérifie les permissions et la hiérarchie des rôles).",
}
