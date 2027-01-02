"""Traducciones al portugués para Threat."""

from __future__ import annotations

TRADUCCIONES_PT: dict[str, str] = {
    # Comuns
    "common.server_only": "Este comando só funciona em servidores.",
    "common.error_generic": "Ocorreu um erro inesperado.",
    "common.website": "Site",
    "common.unknown_setting": "Configuração desconhecida: `{nombre}`.",

    # Ajuda
    # Ajuda
    "help.title": "Ajuda do Threat",
    "help.intro": (
        "O Threat já verifica as mensagens do servidor por conta própria. "
        "Escreve `/` para ver os comandos."
    ),
    "help.scan_name": "Analisar manualmente",
    "help.scan_value": (
        "`/scan` — analisa um URL, ficheiro, hash ou IP.\n"
        "Clic direito numa mensagem → **Analisar com o Threat**."
    ),
    "help.config_name": "Configurar o servidor",
    "help.config_value": (
        "Só administradores.\n"
        "`/status` — estado atual do bot\n"
        "`/settings` — avisos, conteúdo, idioma e domínios de confiança"
    ),
    "help.mod_name": "Moderação",
    "help.mod_value": (
        "Requer gerir mensagens.\n"
        "`/warn` `/warnings` `/unwarn` `/timeout` `/kick` `/ban`\n"
        "`/history` `/usercheck` `/report`"
    ),
    "help.emojis_name": "O que significa cada emoji",
    "help.emojis_value": (
        "{ok} Seguro · {guardian} Suspeito · {flag} Restrito · {nsfw} NSFW\n"
        "{warn} Ameaça · {phish} Falsificação · {error} Sem verificação · {cool} Limite · {load} A analisar"
    ),
    "help.info_name": "Informação",
    "help.info_value": (
        "`/about` `/stats` `/uptime` `/ping` `/help`\n"
        "Por defeito só avisa e não apaga nada; o modo estrito ativa-se em `/settings`."
    ),
    "help.footer": "Ajuda",

    # Acerca de / ping / uptime
    "about.title": "Sobre o Threat",
    "about.desc": (
        "O Threat é um bot de segurança para o Discord. Verifica automaticamente os "
        "links, ficheiros e imagens enviados no teu servidor e avisa no canal se "
        "encontrar algo perigoso. Funciona logo após o convidares: não é preciso configurar nada."
    ),
    "about.detects_name": "O que deteta",
    "about.detects_value": (
        "• **Malware** em links, ficheiros e imagens\n"
        "• **{nsfw} Conteúdo NSFW**: nudez, gore e conteúdo ofensivo\n"
        "• **{flag} Conteúdo restrito**: álcool e armas (apenas avisa)\n"
        "• **{phish} Falsificação de marca**: domínios que imitam marcas reais\n"
        "• **Nomes enganosos**: dupla extensão ou extensão que não corresponde ao conteúdo"
    ),
    "about.fail_name": "Se algo falhar",
    "about.fail_value": "Se não conseguir verificar um item, di-lo; nunca o dá como seguro.",
    "about.license_name": "Licença",
    "about.license_value": "AGPL-3.0 — o código está no GitHub.",
    "about.uptime_title": "Tempo em linha",
    "about.uptime_desc": "O bot está em funcionamento há **{tiempo}**.",
    "about.ping_title": "Latência",
    "about.ping_desc": "Tempo de resposta do bot: **{ms} ms**.",

    # Estatísticas e relatórios
    "stats.title": "Estatísticas",
    "stats.intro": "Resumo de todas as análises realizadas.",
    "stats.total": "Total de análises",
    "stats.safe": "Seguros",
    "stats.suspicious": "Suspeitos",
    "stats.malicious": "Maliciosos",
    "stats.nsfw": "NSFW",
    "stats.restricted": "Restritos",
    "stats.phishing": "Falsificações",
    "stats.errors": "Erros",
    "stats.allowed": "Permitidos",
    "stats.detections_name": "Deteções totais",
    "stats.detections_value": "`{bar}` **{pct}** das análises",
    "stats.malware_name": "Só malware",
    "stats.malware_value": "`{bar}` **{pct}**",
    "stats.api_name": "Utilização das APIs",
    "stats.vt_minute": "VirusTotal · minuto",
    "stats.vt_day": "VirusTotal · dia",
    "stats.se_day": "SightEngine · dia",
    "stats.se_ops": "({ops} operações por análise)",
    "stats.footer": "Estatísticas · {total} análises",
    "stats.error": "Não foi possível carregar as estatísticas. Tenta novamente.",
    "stats.no_vt_keys": "Sem chaves de VirusTotal configuradas",
    "stats.no_se_keys": "Sem chaves de SightEngine configuradas",
    "stats.server_title": "Estatísticas do servidor",
    "stats.server_intro": "Análises realizadas pelo Threat neste servidor.",
    "stats.server_footer": "Servidor · {total} análises",
    "report.title": "Relatório de ameaças",
    "report.intro": "Resumo da atividade do Threat em **{guild}** durante os últimos {days} dias.",
    "report.summary_name": "Resumo",
    "report.summary_value": "**{total}** análises registadas · **{threats}** deteções ({pct})",
    "report.by_verdict_name": "Deteções por tipo",
    "report.top_users_name": "Utilizadores com mais deteções",
    "report.top_channels_name": "Canais com mais deteções",
    "report.none": "*Sem dados neste período.*",
    "report.no_data": "Não há atividade registada nos últimos {days} dias.",
    "report.footer": "Relatório · últimos {days} dias",
    "report.error": "Não foi possível gerar o relatório. Tenta novamente.",
    "report.user_line": "<@{uid}> · **{n}**",
    "report.channel_line": "<#{cid}> · **{n}**",

    # Histórico
    "history.title": "Histórico · {channel}",
    "history.empty": "Não há análises registadas em {channel}{user}.",
    "history.empty_user": " por {user}",
    "history.line": "{emoji} [{author}]({link}) · {time} · {count}{detail}",
    "history.count_one": "{n} item",
    "history.count_many": "{n} itens",
    "history.detail": " · {detail}",
    "history.ago_now": "há pouco",
    "history.ago_min": "há {n} min",
    "history.ago_hour": "há {n} h",
    "history.ago_day": "há {n} d",
    "history.menu_name": "Analisar com o Threat",
    "history.no_target": "Esta mensagem não tem nenhum link para analisar.",
    "history.cooldown": "Ritmo de análises demasiado rápido: {wait}.",
    "history.wait_min": "espera {m} min",
    "history.wait_sec": "espera {s} s",
    "history.analyzing_file": "A analisar o anexo…",
    "history.analyzing": "A analisar…",
    "history.limit": "Atingiste o teu limite de análises.",

    # Ficheiro de utilizador
    "usercheck.title": "Reputação de segurança",
    "usercheck.user": "Utilizador",
    "usercheck.id": "ID",
    "usercheck.server": "Servidor",
    "usercheck.command": "Comando",
    "usercheck.command_value": "Usa `/help` para ver os outros comandos",
    "usercheck.status_many": "Tem **{count}** infrações registadas.",
    "usercheck.status_none": "Não tem infrações registadas.",
    "usercheck.need_mod": "Precisas de ser moderador para usar este comando.",

    # /scan
    "scan.need_file": "Anexa um ficheiro para analisar.",
    "scan.need_value": "Introduz um valor para {tipo}.",
    "scan.too_large": "`{name}` excede o tamanho máximo que pode ser analisado.",
    "scan.too_large_detail": "Limite de {mb} MB por ficheiro.",
    "scan.limit_hour": (
        "Atingido o limite de {per_hour} análises por hora (com {cooldown}s mínimos "
        "entre análises). Poderás analisar novamente em **{wait}**."
    ),
    "scan.download_failed": "Não foi possível descarregar o ficheiro.",
    "scan.http_code": "`{name}` · o servidor respondeu com o código {code}.",
    "scan.connection_failed": "Não foi possível descarregar o ficheiro.",
    "scan.double_extension_name": "Dupla extensão",
    "scan.double_extension_value": "`{name}` poderá ser perigoso.",
    "scan.mime_name": "Verificação MIME",
    "scan.mime_jpg": "O ficheiro tem extensão .jpg mas o seu conteúdo é `{content_type}`.",
    "scan.mime_png": "O ficheiro tem extensão .png mas o seu conteúdo é `{content_type}`.",
    "scan.file_analyze_failed": "Não foi possível concluir a análise do ficheiro.",
    "scan.redirection_name": "Redirecionamento",
    "scan.redirection_value": "Original: `{original}`\nExpandido: `{expanded}`",
    "scan.analysis_failed": "Não foi possível concluir a análise.",
    "scan.cooldown_retry": "Aguarda **{seconds:.1f}s** antes de usar `/scan` novamente.",
    "scan.file_type": "Tipo de ficheiro",

    # /status e /settings
    # /status e /settings
    "status.title": "Threat — estado",
    "status.no_scan": (
        "Não estou a verificar as mensagens deste servidor por conta própria. "
        "Só analiso quando alguém usa `/scan`."
    ),
    "status.scan_links": "Verifico cada mensagem deste servidor: {enlaces}, anexos e imagens.",
    "status.scan_links_extra": "links (também os que imitam uma marca conhecida)",
    "status.scan_links_plain": "links",
    "status.delete_now": (
        "**Agora apago mesmo:** o malware e o NSFW confirmados são eliminados "
        "e não podem ser recuperados."
    ),
    "status.no_delete": (
        "**Agora não apago nada:** aviso com uma mensagem e uma reação; a mensagem "
        "continua publicada. Para apagar malware e NSFW confirmados, ativa o modo "
        "estrito em `/settings`."
    ),
    "status.footer": "Podes alterar qualquer definição em /settings",

    # Painel de configuração
    "panel.select_section": "Secção das definições…",
    "panel.reset_done": "Secção {section} reposta para os valores por defeito.",
    "panel.log_none": "Sem canal de registo",
    "panel.log_none_desc": "Não serão enviados avisos para nenhum canal de registo.",
    "panel.log_placeholder": "Canal de registo…",
    "panel.wl_modal_title": "Adicionar domínio de confiança",
    "panel.wl_domain": "Domínio",
    "panel.wl_add_button": "Adicionar domínio",
    "panel.wl_invalid": "Isso não parece um domínio: `{value}`",
    "panel.wl_exists": "`{domain}` já está na tua lista de domínios de confiança.",
    "panel.wl_added": "`{domain}` adicionado aos teus domínios de confiança. Os seus links não serão analisados.",
    "panel.wl_remove_placeholder": "Remover um domínio…",
    "panel.wl_remove_desc": "Remover dos domínios de confiança",
    "panel.wl_protected": (
        "`{domain}` está protegido e não pode ser removido. Estes domínios estão aqui "
        "para não gastar pedidos."
    ),
    "panel.wl_removed": "`{domain}` removido dos teus domínios de confiança. Os seus links serão analisados normalmente.",
    "panel.notify_placeholder": "Categorias que avisam…",
    "panel.preset_placeholder": "Atalho…",
    "panel.action_placeholder": "Ação…",
    "panel.reset_button": "Repor {section}",
    "panel.general_extra": (
        "\n\nAqui controlas o que o Threat verifica e onde guarda o registo. "
        "Na secção **Avisos** escolhes que mensagens queres receber."
    ),
    "panel.exclusions_extra": (
        "\n\nEstes são os teus domínios de confiança: o Threat não analisa os seus links. "
        "Os {protected} domínios protegidos vêm de série e **não podem ser removidos**, "
        "porque são sites habituais e assim poupamos consultas para o resto. "
        "Só são analisados os domínios que adicionares tu."
    ),
    "panel.title": "Definições · {section}",
    "panel.footer": "Definições · gerado às {time}",
    "panel.nothing": "*Nada*. Só ficará o emoji nas mensagens.",
    "panel.all": "*Tudo* ({total})",
    "panel.x_of_y": "**{n}** de {total} · {labels}{extra}",
    "panel.none": "*Nenhum*",
    "panel.not_configured": "*Não configurado*",
    "panel.enabled": "Ativado",
    "panel.disabled": "Desativado",
    "panel.on": "ativado",
    "panel.off": "desativado",
    "panel.yes": "sim",
    "panel.no": "não",
    "panel.toggle_positive": "{label}: {value}",
    "panel.toggle_bool": "{label}: {value}",
    "panel.lang_placeholder": "Idioma do bot…",
    "panel.lang_saved": "Idioma do servidor alterado para {lang}.",

    # Secções do esquema
    "section.general": "Geral",
    "section.aviso": "Avisos",
    "section.contenido": "Conteúdo",
    "section.moderacion": "Moderação",
    "section.exclusiones": "Exclusões",
    "section.general.desc": "O que o Threat verifica e onde te avisa.",
    "section.aviso.desc": "Que avisos recebes e como te avisa.",
    "section.contenido.desc": "Que imagens considera perigosas.",
    "section.moderacion.desc": "O que o Threat faz quando encontra algo.",
    "section.exclusiones.desc": "Que domínios de confiança o Threat não verifica.",

    # Etiquetas do esquema
    "schema.auto_scan_enabled.label": "Analisar as mensagens",
    "schema.avisar_amenazas.label": "Avisar no canal de registo",
    "schema.log_channel_id.label": "Canal de registo",
    "schema.avisar_todo.label": "Avisar de tudo",
    "schema.reacciones.label": "Colocar um emoji na mensagem",
    "schema.notificar.label": "Avisar de",
    "schema.umbral_nudity.label": "Nudez explícita",
    "schema.umbral_partial.label": "Nudez parcial",
    "schema.umbral_gore.label": "Gore",
    "schema.umbral_offensive.label": "Ofensivo",
    "schema.umbral_alcohol.label": "Álcool",
    "schema.umbral_weapon.label": "Armas",
    "schema.detectar_phishing.label": "Procurar links que imitam uma marca",
    "schema.strict_mode.label": "Apagar as mensagens perigosas",
    "schema.whitelist.label": "Domínios que não são verificados",
    "schema.language.label": "Idioma do bot",

    # Categorias
    "cat.malicioso.label": "Malware",
    "cat.malicioso.desc": "Ficheiros e links confirmados como maliciosos",
    "cat.phishing.label": "Falsificação de marca",
    "cat.phishing.desc": "Domínios que imitam uma marca real",
    "cat.nsfw.label": "NSFW",
    "cat.nsfw.desc": "Nudez, gore e conteúdo ofensivo em imagens",
    "cat.restringido.label": "Restrito",
    "cat.restringido.desc": "Álcool e armas; apenas avisa, não apaga",
    "cat.sospechoso.label": "Suspeito",
    "cat.sospechoso.desc": "Sinal fraco do VirusTotal, sem confirmação",
    "cat.nombre_sospechoso.label": "Nome enganoso",
    "cat.nombre_sospechoso.desc": "Dupla extensão ou extensão que não corresponde",
    "cat.sin_cuota.label": "Quota esgotada",
    "cat.sin_cuota.desc": "Sem quota na API: o bot não pode analisar",
    "cat.sin_claves.label": "Não configurado",
    "cat.sin_claves.desc": "As APIs não estão configuradas no bot",
    "cat.red.label": "Falha de rede",
    "cat.red.desc": "A API não respondeu",
    "cat.sin_resultados.label": "Sem resultados",
    "cat.sin_resultados.desc": "A API respondeu mas sem dados úteis",
    "cat.cooldown.label": "Limite de análises",
    "cat.cooldown.desc": "O utilizador atingiu o seu limite por hora",
    "cat.tamano.label": "Não analisável por tamanho",
    "cat.tamano.desc": "O ficheiro excede o que a API suporta",
    "cat.whitelist.label": "Links permitidos",
    "cat.whitelist.desc": "Havia links para domínios da tua lista de confiança, ignorados de propósito",
    "cat.omitidos.label": "Demasiados anexos",
    "cat.omitidos.desc": "A mensagem tinha mais anexos do que os que são analisados",
    "cat.limpio.label": "Mensagens limpas",
    "cat.limpio.desc": "Não foi encontrado nada",
    "preset.todo": "Tudo",
    "preset.criticos": "Só o grave",
    "preset.nada": "Nada",
    "action.ignorar": "Ignorar",
    "action.borrar": "Apagar",
    "action.timeout": "Timeout",
    "action.banear": "Banir",

    # Moderação
    "mod.warn.title": "Aviso registado",
    "mod.warn.desc": "Foi adicionado um aviso a {user}.",
    "mod.warn.desc_target": "Utilizador",
    "mod.warn.desc_reason": "Motivo",
    "mod.warn.desc_mod": "Moderador",
    "mod.warn.desc_count": "Total de avisos",
    "mod.warn.target": "Utilizador a avisar",
    "mod.warn.reason": "Motivo do aviso",
    "mod.warn.default_reason": "Sem motivo especificado",
    "mod.warn.success": "{ok} Aviso adicionado a {user}. Total: **{count}**.",
    "mod.warn.dm_title": "Recebeste um aviso em {guild}",
    "mod.warn.dm_desc": "**Motivo:** {reason}\n**Avisos acumulados:** {count}",
    "mod.warn.dm_failed": "Não foi possível enviar DM ao utilizador (tem as mensagens privadas fechadas).",
    "mod.unwarn.success": "{ok} Aviso removido de {user}. Restam **{count}**.",
    "mod.unwarn.none": "{error} {user} não tem avisos para remover.",
    "mod.unwarn.desc": "Remover o último aviso de um utilizador",
    "mod.warnings.title": "Avisos de {user}",
    "mod.warnings.desc": "{user} tem **{count}** aviso(s) neste servidor.",
    "mod.warnings.empty": "{ok} {user} não tem avisos neste servidor.",
    "mod.warnings.entry": "**#{n}** · {when} · {reason}",
    "mod.warnings.entry_mod": " (por {mod})",
    "mod.warnings.desc_target": "Utilizador a consultar",
    "mod.warnings.more": "E mais {n} aviso(s).",
    "mod.kick.desc": "Expulsar um utilizador do servidor",
    "mod.kick.success": "{ok} {user} foi expulso.",
    "mod.kick.title": "Utilizador expulso",
    "mod.ban.desc": "Banir um utilizador do servidor",
    "mod.ban.success": "{ok} {user} foi banido.",
    "mod.ban.title": "Utilizador banido",
    "mod.timeout.desc": "Silenciar temporariamente um utilizador",
    "mod.timeout.success": "{ok} {user} ficou em silêncio durante {minutes} min.",
    "mod.timeout.title": "Timeout aplicado",
    "mod.timeout.duration": "Duração em minutos (1-40320)",
    "mod.timeout.invalid_duration": "{error} A duração deve estar entre 1 e 40320 minutos.",
    "mod.reason": "Motivo",
    "mod.dm_kick": "Foste expulso de {guild}.\n**Motivo:** {reason}",
    "mod.dm_ban": "Foste banido de {guild}.\n**Motivo:** {reason}",
    "mod.dm_timeout": "Recebeste um timeout em {guild} durante {minutes} min.\n**Motivo:** {reason}",
    "mod.dm_failed": "Não foi possível avisar o utilizador por DM.",
    "mod.error_hierarchy": "{error} Não posso sancionar {user}: tem um cargo igual ou superior ao meu.",
    "mod.error_self": "{error} Não podes sancionar-te a ti próprio.",
    "mod.error_bot": "{error} Não posso sancionar o bot.",
    "mod.error_member": "{error} Esse utilizador não está no servidor.",
    "mod.error_owner": "{error} Não posso sancionar o dono do servidor.",
    "mod.error_discord": "{error} O Discord rejeitou a ação: {detail}",
    "mod.error_missing_perms": (
        "{error} Faltam-me permissões para fazer isso. Verifica que tenho a permissão "
        "necessária e que o meu cargo está acima do dele."
    ),
    "mod.log.warn": "Aviso de moderação",
    "mod.log.unwarn": "Aviso retirado",
    "mod.log.kick": "Expulsão",
    "mod.log.ban": "Banimento",
    "mod.log.timeout": "Timeout",
    "mod.log.mod": "Moderador",
    "mod.log.target": "Utilizador",
    "mod.log.reason": "Motivo",
    "mod.log.duration": "Duração",
    "mod.log.origin": "Origem",
    "mod.reason_none": "Sem motivo especificado",

    # Boas-vindas ao owner (DM)
    "welcome.title": "Obrigado por me adicionares a **{guild}**",
    "welcome.body": (
        "**Já estou pronto a usar.** Não precisas de configurar nada para começar: "
        "verifico automaticamente os links, os anexos e as imagens "
        "que são enviados no servidor.\n\n"
        "**Como funciono por defeito**\n"
        "• Se encontrar phishing, malware ou conteúdo NSFW, aviso no canal com "
        "uma mensagem e uma reação.\n"
        "• **Para já não apago nada**: a mensagem continua publicada. Se quiseres que "
        "apague o malware e o NSFW confirmados, ativa o modo estrito em "
        "`/settings` → Moderação.\n"
        "• Se não conseguir verificar algo, di-lo; nunca o dou como seguro.\n\n"
        "**Atalhos úteis**\n"
        "• `/status` — ver o que estou a fazer neste momento no teu servidor.\n"
        "• `/settings` — alterar que avisos recebes, os limites de conteúdo, o idioma ou os domínios de confiança.\n"
        "• `/help` — ver todos os comandos."
    ),
    "welcome.footer": "Threat · Boas-vindas",

    # Análise em direto (mensagens)
    "verdict.seguro.title": "Todos os elementos são seguros",
    "verdict.seguro.counter": "Seguros",
    "verdict.sospechoso.title": "Elementos suspeitos",
    "verdict.sospechoso.counter": "Suspeitos",
    "verdict.malicioso.title": "Ameaças detetadas",
    "verdict.malicioso.counter": "Maliciosos",
    "verdict.nsfw.title": "Conteúdo NSFW detetado",
    "verdict.nsfw.counter": "NSFW",
    "verdict.restringido.title": "Conteúdo restrito detetado",
    "verdict.restringido.counter": "Restritos",
    "verdict.phishing.title": "Possível falsificação de marca",
    "verdict.phishing.counter": "Falsificações",
    "verdict.error.title": "Análise concluída com erros",
    "verdict.error.counter": "Erros",
    "verdict.ignorado.title": "Links permitidos pela tua lista de confiança",
    "verdict.ignorado.counter": "Permitidos",
    "live.count_one": "**{total}** elemento analisado na mensagem de {author}:",
    "live.count_many": "**{total}** elementos analisados na mensagem de {author}:",
    "live.omitted": "{emoji} **{n}** ficheiro(s) omitido(s) (limite {max} por mensagem)",
    "live.cooldown": "{emoji} Atingido o limite de análises: os links não foram verificados",
    "live.whitelist": (
        "{emoji} **{n}** link(s) permitido(s) pela tua lista de confiança, não analisados"
    ),
    "live.field.urls": "URLs",
    "live.field.images_url": "Imagens (URL)",
    "live.field.images_attached": "Imagens (anexadas)",
    "live.field.files": "Ficheiros",
    "live.field.redirection_one": "Redirecionamento",
    "live.field.redirection_many": "Redirecionamentos",
    "live.field.signals": "Sinais adicionais",
    "live.detections_one": "{n} deteção",
    "live.detections_many": "{n} deteções",
    "live.malware_one": "{n} deteção de malware",
    "live.malware_many": "{n} deteções de malware",
    "live.suspicious": "suspeito",
    "live.phishing_generic": "falsifica uma marca",
    "live.phishing_brand": "falsifica **{marca}**",
    "live.clean": "limpo",
    "live.file": "ficheiro",
    "live.image": "imagem",
    "live.vt_unchecked": "Sem verificação no VirusTotal",
    "live.double_extension": "Dupla extensão: o nome do ficheiro esconde a verdadeira",
    "live.footer_one": "Análise de mensagem · {n} elemento",
    "live.footer_many": "Análise de mensagem · {n} elementos",
    "live.delete_fail_title": "O bot não conseguiu cumprir o modo estrito",
    "live.origin": "Origem",
    "live.signal.acortador": "encurtador de links",
    "live.signal.ip_publica": "aponta para um IP público",
    "live.signal.estafa_nitro": "palavras típicas de burla (nitro/grátis/presente)",
    "live.signal.ruta_login": "caminho de início de sessão ou verificação",
    "live.signal.dominio_largo": "domínio invulgarmente longo",
    "live.signal.muchos_subdominios": "demasiados subdomínios",
    "live.signal.extension_peligrosa": "extensão executável ou perigosa",
    "live.signal.macro": "documento com macros",
    "live.signal.doble_extension_extra": "dupla extensão",
    "reason.unknown": "não foi possível verificar",
    "reason.too_large": "demasiado grande para analisar (o máximo são {max} MB)",
    "reason.too_large_size": "demasiado grande para analisar ({mb:.1f} MB, o máximo são {max} MB)",
    "reason.sin_claves": "análise de conteúdo não configurada",
    "reason.sin_cuota": "quota da API esgotada",
    "reason.sin_bytes": "não foi possível ler o ficheiro",
    "reason.sin_modelos": "a API não devolveu resultados",
    "reason.modelo_no_disponible": "modelos não disponíveis na conta",
    "reason.error_http": "erro da API de análise",
    "reason.error_excepcion": "erro inesperado na análise",
    "extra.signal.acortador": "Encurtador",
    "extra.signal.ip_publica": "IP público",
    "extra.signal.estafa_nitro": "Possível burla",
    "extra.signal.ruta_login": "Caminho de login",
    "extra.signal.dominio_largo": "Domínio longo",
    "extra.signal.muchos_subdominios": "Muitos subdomínios",
    "extra.signal.extension_peligrosa": "Extensão perigosa",
    "extra.signal.macro": "Macros",
    "extra.signal.doble_extension_extra": "Dupla extensão",
    "live.signals_value": "{emoji} {nombre}: {texto}",
    "phishing.reason.no_domain": "não foi possível extrair o domínio",
    "phishing.reason.official": "`{domain}` é um domínio oficial",
    "phishing.reason.infrastructure": "`{domain}` é infraestrutura legítima",
    "phishing.reason.local_ip": "aponta para um IP da rede local",
    "phishing.reason.ip_url": "o link aponta para um IP em vez de um domínio",
    "phishing.reason.punycode": "o domínio usa punycode, que oculta o texto real",
    "phishing.reason.domain_characters": "O domínio `{domain}` usa caracteres semelhantes a **{brand}**",
    "phishing.reason.domain_similar": "O domínio `{domain}` tem {pct} de semelhança com **{brand}**",
    "phishing.reason.domain_embedded": "**{brand}** aparece incorporado em `{domain}`",
    "phishing.reason.subdomain": "**{brand}** aparece no subdomínio mas o domínio real é `{domain}`",
    "phishing.reason.suspicious_tld": "Extensão .{tld} típica de phishing, com uma palavra de fraude no link",
    "phishing.reason.clean": "o domínio não imita nenhuma marca conhecida",

    "content.nudity_raw": "Nudez explícita",
    "content.nudity_partial": "Nudez parcial",
    "content.gore": "Gore",
    "content.offensive": "Ofensivo",
    "content.alcohol": "Álcool",
    "content.weapon": "Armas",
    "log.nsfw_title": "Conteúdo NSFW detetado",
    "log.threat_title": "Ameaça detetada",
    "log.nsfw_desc": "**{tipo}** com conteúdo NSFW",
    "log.field.element": "Elemento",
    "log.field.value": "Valor",
    "log.field.user": "Utilizador",
    "log.field.id": "ID",
    "log.field.detected_by": "Detetado por",
    "log.field.details": "Detalhes",
    "log.field.origin": "Origem",
    "log.footer_nsfw": "NSFW · {tipo}",
    "log.footer_threat": "Ameaça · {tipo}",
    "log.headline.malicioso": "foi **malicioso**",
    "log.headline.restringido": "é conteúdo **restrito**",
    "log.headline.sospechoso": "foi **suspeito**",
    "log.grouped.title_one": "{title} · {n} deteção",
    "log.grouped.title_many": "{title} · {n} deteções",
    "log.grouped.desc_one": "Encontrado numa mesma mensagem.",
    "log.grouped.desc_many": "Tudo o que foi encontrado **numa mesma mensagem**.",
    "log.grouped.more_title": "e {n} mais",
    "log.grouped.more_value": "A mensagem tinha mais deteções do que cabem aqui.",
    "log.grouped.footer_one": "Ameaça · {n} deteção",
    "log.grouped.footer_many": "Ameaça · {n} deteções",
    "log.kind.image_nsfw": "Imagem NSFW",
    "log.kind.restricted": "Conteúdo restrito",
    "log.kind.file_multi": "Ficheiro (vários)",
    "log.detected_multi": "Detetado em análise múltipla",
    "log.modal.title": "Razão da ação",
    "log.modal.reason_label": "Razão (opcional)",
    "log.modal.reason_placeholder": "Descreve a razão desta ação...",
    "log.reason_none": "Sem razão",
    "log.confirm_ban": "Tens a certeza de que queres banir {user}?\n**Razão:** {reason}",
    "log.kicked": "{user} foi expulso.\n**Razão:** {reason}",
    "log.no_perm_kick": "Não tenho permissões para expulsar esse utilizador.",
    "log.no_perm_ban": "Não tenho permissões para banir esse utilizador.",
    "log.action.ban": "Banimento",
    "log.action.kick": "Expulsão",
    "log.action.ignore": "Ignorar",
    "log.field.moderator": "Moderador",
    "log.field.action": "Ação",
    "log.field.reason": "Razão",
    "log.ignored": "Infração eliminada.\n**Razão:** {reason}",
    "log.no_infraction": "Não foi possível identificar a infração.",
    "log.infraction_delete_fail": "Não foi possível eliminar a infração. Tenta novamente.",
    "log.unexpected_error": "Erro inesperado: {error}",
    "log.error": "Erro: {error}",
    "log.btn.ban": "Banir utilizador",
    "log.btn.kick": "Expulsar utilizador",
    "log.btn.ignore": "Ignorar (remover infração)",
    "log.no_perm_ban_user": "Não tens permissões para banir.",
    "log.no_perm_kick_user": "Não tens permissões para expulsar.",
    "log.need_admin_ignore": "Só administradores podem ignorar infrações.",
    "log.user_gone": "O utilizador já não está no servidor.",
    "log.infraction_gone": "Essa infração já não existe.",
    "log.confirm_timeout": "Tempo de confirmação esgotado.",
    "log.banned": "{user} foi banido.\n**Razão:** {reason}",
    "log.ban_cancelled": "Ban cancelado.",
    "log.btn.confirm_ban": "Confirmar ban",
    "log.btn.cancel": "Cancelar",
}
