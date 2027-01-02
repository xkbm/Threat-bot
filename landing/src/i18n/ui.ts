import type { Lang } from './config';

export interface LayoutUi {
  siteTitle: string;
  siteDescription: string;
  ogImageAlt: string;
  skip: string;
  homeLabel: string;
  nav: {
    threats: string;
    demo: string;
    stack: string;
    faq: string;
    cta: string;
    topgg: string;
    topggLink: string;
    mainNav: string;
    mobileNav: string;
    openMenu: string;
    closeMenu: string;
    menuLabel: string;
    langLabel: string;
  };
  footer: {
    tagline: string;
    product: string;
    threats: string;
    demo: string;
    stack: string;
    faq: string;
    legal: string;
    privacy: string;
    terms: string;
    code: string;
    copyright: string;
    githubAria: string;
    topggAria: string;
    discordAria: string;
  };
}

export const layoutUi: Record<Lang, LayoutUi> = {
  es: {
    siteTitle: 'Threat — Bot de seguridad gratis para Discord',
    siteDescription:
      'Threat revisa los enlaces, archivos e imágenes de tu servidor de Discord y avisa de phishing, malware o contenido NSFW antes de que nadie haga clic. Gratis.',
    ogImageAlt:
      'Threat: tu servidor no hace clic a ciegas. Bot de seguridad gratis para Discord.',
    skip: 'Saltar al contenido principal',
    homeLabel: 'Threat, inicio',
    nav: {
      threats: 'Amenazas',
      demo: 'Demo',
      stack: 'Análisis',
      faq: 'Preguntas',
      cta: 'Añadir a Discord',
      topgg: 'Threat en Top.gg',
      topggLink: 'Ver en Top.gg',
      mainNav: 'Navegación principal',
      mobileNav: 'Navegación móvil',
      openMenu: 'Abrir menú',
      closeMenu: 'Cerrar menú',
      menuLabel: 'Menú de navegación',
      langLabel: 'Idioma',
    },
    footer: {
      tagline:
        'Enlaces, archivos e imágenes revisados antes de que nadie haga clic en tu servidor de Discord.',
      product: 'Producto',
      threats: 'Amenazas',
      demo: 'Demo',
      stack: 'Análisis',
      faq: 'Preguntas frecuentes',
      legal: 'Legal',
      privacy: 'Privacidad',
      terms: 'Términos',
      code: 'Código en GitHub',
      copyright: 'Código abierto bajo AGPL-3.0.',
      githubAria: 'Threat en GitHub',
      topggAria: 'Threat en Top.gg',
      discordAria: 'Añadir Threat a Discord',
    },
  },
  en: {
    siteTitle: 'Threat — Free security bot for Discord',
    siteDescription:
      'Threat checks the links, files and images on your Discord server and warns about phishing, malware or NSFW content before anyone clicks. Free.',
    ogImageAlt:
      'Threat: your server never clicks blindly. Free security bot for Discord.',
    skip: 'Skip to main content',
    homeLabel: 'Threat, home',
    nav: {
      threats: 'Threats',
      demo: 'Demo',
      stack: 'How it works',
      faq: 'FAQ',
      cta: 'Add to Discord',
      topgg: 'Threat on Top.gg',
      topggLink: 'View on Top.gg',
      mainNav: 'Main navigation',
      mobileNav: 'Mobile navigation',
      openMenu: 'Open menu',
      closeMenu: 'Close menu',
      menuLabel: 'Navigation menu',
      langLabel: 'Language',
    },
    footer: {
      tagline:
        'Links, files and images checked before anyone clicks on your Discord server.',
      product: 'Product',
      threats: 'Threats',
      demo: 'Demo',
      stack: 'How it works',
      faq: 'Frequently asked questions',
      legal: 'Legal',
      privacy: 'Privacy',
      terms: 'Terms',
      code: 'Code on GitHub',
      copyright: 'Open source under AGPL-3.0.',
      githubAria: 'Threat on GitHub',
      topggAria: 'Threat on Top.gg',
      discordAria: 'Add Threat to Discord',
    },
  },
  pt: {
    siteTitle: 'Threat — Bot de segurança grátis para o Discord',
    siteDescription:
      'O Threat verifica os links, arquivos e imagens do seu servidor do Discord e avisa sobre phishing, malware ou conteúdo NSFW antes que alguém clique. Grátis.',
    ogImageAlt:
      'Threat: seu servidor não clica às cegas. Bot de segurança grátis para o Discord.',
    skip: 'Pular para o conteúdo principal',
    homeLabel: 'Threat, início',
    nav: {
      threats: 'Ameaças',
      demo: 'Demonstração',
      stack: 'Como funciona',
      faq: 'Perguntas',
      cta: 'Adicionar ao Discord',
      topgg: 'Threat no Top.gg',
      topggLink: 'Ver no Top.gg',
      mainNav: 'Navegação principal',
      mobileNav: 'Navegação móvel',
      openMenu: 'Abrir menu',
      closeMenu: 'Fechar menu',
      menuLabel: 'Menu de navegação',
      langLabel: 'Idioma',
    },
    footer: {
      tagline:
        'Links, arquivos e imagens verificados antes que alguém clique no seu servidor do Discord.',
      product: 'Produto',
      threats: 'Ameaças',
      demo: 'Demonstração',
      stack: 'Como funciona',
      faq: 'Perguntas frequentes',
      legal: 'Legal',
      privacy: 'Privacidade',
      terms: 'Termos',
      code: 'Código no GitHub',
      copyright: 'Código aberto sob AGPL-3.0.',
      githubAria: 'Threat no GitHub',
      topggAria: 'Threat no Top.gg',
      discordAria: 'Adicionar o Threat ao Discord',
    },
  },
  fr: {
    siteTitle: 'Threat — Bot de sécurité gratuit pour Discord',
    siteDescription:
      "Threat vérifie les liens, fichiers et images de votre serveur Discord et vous prévient en cas de phishing, de malware ou de contenu NSFW avant que quiconque clique. Gratuit.",
    ogImageAlt:
      "Threat : votre serveur ne clique pas à l'aveugle. Bot de sécurité gratuit pour Discord.",
    skip: 'Aller au contenu principal',
    homeLabel: 'Threat, accueil',
    nav: {
      threats: 'Menaces',
      demo: 'Démo',
      stack: 'Fonctionnement',
      faq: 'FAQ',
      cta: 'Ajouter à Discord',
      topgg: 'Threat sur Top.gg',
      topggLink: 'Voir sur Top.gg',
      mainNav: 'Navigation principale',
      mobileNav: 'Navigation mobile',
      openMenu: 'Ouvrir le menu',
      closeMenu: 'Fermer le menu',
      menuLabel: 'Menu de navigation',
      langLabel: 'Langue',
    },
    footer: {
      tagline:
        'Liens, fichiers et images vérifiés avant que quiconque clique sur votre serveur Discord.',
      product: 'Produit',
      threats: 'Menaces',
      demo: 'Démo',
      stack: 'Fonctionnement',
      faq: 'Questions fréquentes',
      legal: 'Légal',
      privacy: 'Confidentialité',
      terms: 'Conditions',
      code: 'Code sur GitHub',
      copyright: 'Open source sous AGPL-3.0.',
      githubAria: 'Threat sur GitHub',
      topggAria: 'Threat sur Top.gg',
      discordAria: 'Ajouter Threat à Discord',
    },
  },
  de: {
    siteTitle: 'Threat — Kostenloser Sicherheitsbot für Discord',
    siteDescription:
      'Threat prüft die Links, Dateien und Bilder auf deinem Discord-Server und warnt vor Phishing, Malware oder NSFW-Inhalten, bevor jemand klickt. Kostenlos.',
    ogImageAlt:
      'Threat: Dein Server klickt nie blind. Kostenloser Sicherheitsbot für Discord.',
    skip: 'Zum Hauptinhalt springen',
    homeLabel: 'Threat, Startseite',
    nav: {
      threats: 'Bedrohungen',
      demo: 'Demo',
      stack: 'Funktionsweise',
      faq: 'FAQ',
      cta: 'Zu Discord hinzufügen',
      topgg: 'Threat auf Top.gg',
      topggLink: 'Auf Top.gg ansehen',
      mainNav: 'Hauptnavigation',
      mobileNav: 'Mobile Navigation',
      openMenu: 'Menü öffnen',
      closeMenu: 'Menü schließen',
      menuLabel: 'Navigationsmenü',
      langLabel: 'Sprache',
    },
    footer: {
      tagline:
        'Links, Dateien und Bilder geprüft, bevor jemand auf deinem Discord-Server klickt.',
      product: 'Produkt',
      threats: 'Bedrohungen',
      demo: 'Demo',
      stack: 'Funktionsweise',
      faq: 'Häufige Fragen',
      legal: 'Rechtliches',
      privacy: 'Datenschutz',
      terms: 'Nutzungsbedingungen',
      code: 'Code auf GitHub',
      copyright: 'Open Source unter AGPL-3.0.',
      githubAria: 'Threat auf GitHub',
      topggAria: 'Threat auf Top.gg',
      discordAria: 'Threat zu Discord hinzufügen',
    },
  },
  it: {
    siteTitle: 'Threat — Bot di sicurezza gratuito per Discord',
    siteDescription:
      'Threat controlla link, file e immagini del tuo server Discord e avvisa di phishing, malware o contenuti NSFW prima che qualcuno clicchi. Gratuito.',
    ogImageAlt:
      'Threat: il tuo server non clicca alla cieca. Bot di sicurezza gratuito per Discord.',
    skip: 'Vai al contenuto principale',
    homeLabel: 'Threat, home',
    nav: {
      threats: 'Minacce',
      demo: 'Demo',
      stack: 'Come funziona',
      faq: 'FAQ',
      cta: 'Aggiungi a Discord',
      topgg: 'Threat su Top.gg',
      topggLink: 'Vedi su Top.gg',
      mainNav: 'Navigazione principale',
      mobileNav: 'Navigazione mobile',
      openMenu: 'Apri menu',
      closeMenu: 'Chiudi menu',
      menuLabel: 'Menu di navigazione',
      langLabel: 'Lingua',
    },
    footer: {
      tagline:
        'Link, file e immagini controllati prima che qualcuno clicchi sul tuo server Discord.',
      product: 'Prodotto',
      threats: 'Minacce',
      demo: 'Demo',
      stack: 'Come funziona',
      faq: 'Domande frequenti',
      legal: 'Legale',
      privacy: 'Privacy',
      terms: 'Termini',
      code: 'Codice su GitHub',
      copyright: 'Open source con licenza AGPL-3.0.',
      githubAria: 'Threat su GitHub',
      topggAria: 'Threat su Top.gg',
      discordAria: 'Aggiungi Threat a Discord',
    },
  },
};

export interface Verdict {
  tone: string;
  chip: string;
  title: string;
  desc: string;
  action: string;
}

export interface StackItem {
  figure: string;
  name: string;
  desc: string;
}

export interface CommandItem {
  name: string;
  desc: string;
}

export interface FaqItem {
  q: string;
  a: string;
}

export interface ScenarioText {
  label: string;
  descHtml: string;
  conv: string;
}

export interface HomeContent {
  metaTitle: string;
  metaDescription: string;
  ogImageAlt: string;
  appSubCategory: string;
  appDescription: string;
  heroHtml: string;
  heroSub: string;
  ctaAdd: string;
  heroAlert: string;
  heroNoteHtml: string;
  mockToday: string;
  mockAnalyzedHtml: string;
  mockSafeLabel: string;
  mockMaliciousLabel: string;
  mockUrls: string;
  mockImagesUrl: string;
  mockDetOne: string;
  mockDetOther: string;
  mockReport: string;
  mockTyping: string;
  messagePlaceholder: string;
  verdictsTitle: string;
  verdictsIntro: string;
  inChannel: string;
  verdicts: Verdict[];
  warningHighlightHtml: string;
  warningExtraHtml: string;
  demoTitle: string;
  demoIntro: string;
  chooseExample: string;
  demoGroupAria: string;
  scenarios: ScenarioText[];
  demoChatAria: string;
  textChannel: string;
  demoWhitelistText: string;
  stackTitle: string;
  stackIntro: string;
  stack: StackItem[];
  commandsTitle: string;
  commandsIntro: string;
  commands: CommandItem[];
  faqTitle: string;
  faqIntro: string;
  faqs: FaqItem[];
  ctaTitle: string;
  ctaIntroHtml: string;
  ctaGithub: string;
  ctaNote: string;
  descMalHtml: string;
  descNsfwHtml: string;
  descSafeHtml: string;
  nsfwDetailHtml: string;
}

const DEMO_URLS = [
  'https://free-nitro.download/claim',
  'https://i.imgur.com/NSFWimage.jpg',
  'https://github.com/discord.py/releases',
  'https://www.youtube.com/watch?v=dQw4w9WgXcQ',
];

const STRONG = '<strong class="font-semibold text-night-100">';

export const homeContent: Record<Lang, HomeContent> = {
  es: {
    metaTitle: 'Threat — Bot de seguridad gratis para Discord',
    metaDescription:
      'Threat revisa los enlaces, archivos e imágenes de tu servidor de Discord y avisa de phishing, malware o contenido NSFW antes de que nadie haga clic. Gratis.',
    ogImageAlt:
      'Threat: tu servidor no hace clic a ciegas. Bot de seguridad gratis para Discord.',
    appSubCategory: 'Bot de seguridad para Discord',
    appDescription:
      'Bot de seguridad gratis para Discord: analiza enlaces, archivos e imágenes con VirusTotal y SightEngine y avisa de phishing, malware y contenido NSFW antes de que nadie haga clic.',
    heroHtml:
      'Nadie hace<br class="hidden md:inline" /> <span class="clic">clic</span> a ciegas<br class="hidden md:inline" /> en tu servidor de Discord',
    heroSub:
      'Threat revisa automáticamente los enlaces, archivos e imágenes de tu servidor. Si detecta phishing, malware o contenido NSFW, te avisa en el canal. Funciona nada más invitarlo.',
    ctaAdd: 'Añadir a Discord',
    heroAlert: 'Ver una alerta real',
    heroNoteHtml:
      'Gratis y sin planes de pago. No hace falta configurar nada; si quieres cambiar algo, usa <code class="code code-night">/status</code> y <code class="code code-night">/settings</code>.',
    mockToday: 'hoy, 21:04',
    mockAnalyzedHtml: `Se analizó ${STRONG}1</strong> elemento:`,
    mockSafeLabel: 'Seguros',
    mockMaliciousLabel: 'Maliciosos',
    mockUrls: 'URLs',
    mockImagesUrl: 'Imágenes (URL)',
    mockDetOne: 'detección',
    mockDetOther: 'detecciones',
    mockReport: 'Informe',
    mockTyping: 'Threat está escribiendo…',
    messagePlaceholder: 'Escribe un mensaje...',
    verdictsTitle: 'Cuatro avisos posibles en el canal',
    verdictsIntro:
      'Cuando alguien comparte un enlace, un archivo o una imagen, Threat responde con uno de estos cuatro mensajes, con el texto y el color de Discord.',
    inChannel: 'En el canal',
    verdicts: [
      {
        tone: 'verdict-warn',
        chip: 'Malicioso',
        title: 'Amenazas detectadas',
        desc: 'VirusTotal encuentra malware o phishing en un enlace o en un archivo. El aviso llega al canal con el número de detecciones y el enlace al informe.',
        action: 'Avisa siempre en el canal',
      },
      {
        tone: 'verdict-danger',
        chip: 'NSFW',
        title: 'Contenido NSFW detectado',
        desc: 'SightEngine revisa las imágenes (desnudez, gore, armas, alcohol y contenido ofensivo) y avisa si no son aptas para tu servidor.',
        action: 'Avisa siempre en el canal',
      },
      {
        tone: 'verdict-safe',
        chip: 'Seguro',
        title: 'Todos los elementos son seguros',
        desc: 'Ningún motor encuentra nada. Threat lo confirma en el canal.',
        action: 'Confirma que está limpio',
      },
      {
        tone: 'verdict-allow',
        chip: 'Permitido',
        title: 'Enlaces permitidos por tu lista de confianza',
        desc: 'El dominio está en tu lista de confianza. Threat lo deja pasar sin gastar una consulta a la API.',
        action: 'Lo deja pasar sin analizar',
      },
    ],
    warningHighlightHtml:
      '<mark class="hl">Si no puede comprobar algo, lo dice.</mark> Aunque se agote la cuota, falle la API o el archivo sea demasiado grande, Threat nunca da por seguro lo que no ha mirado.',
    warningExtraHtml:
      'También limita el abuso del bot (30 análisis por hora y 10 segundos entre uno y otro), detecta dominios que imitan a una marca real como <code class="code">rnicrosoft.com</code> y avisa de archivos con doble extensión, como <code class="code">factura.pdf.exe</code>.',
    demoTitle: 'Así se ve un aviso en tu canal',
    demoIntro:
      'Elige un ejemplo para ver cómo responde Threat. Son los mismos mensajes, iconos y colores que verás en Discord.',
    chooseExample: 'Elige un ejemplo',
    demoGroupAria: 'Escenarios de demostración',
    scenarios: [
      {
        label: 'Enlace peligroso',
        descHtml:
          'Alguien envía <code class="code code-night">free-nitro.download/claim</code>. Threat lo comprueba con VirusTotal y avisa de que es phishing.',
        conv: 'Alguien pasó un link raro',
      },
      {
        label: 'Imagen NSFW',
        descHtml:
          'Alguien sube una imagen no apta. SightEngine la revisa en segundos y Threat avisa en el canal.',
        conv: 'Alguien pasó una imagen',
      },
      {
        label: 'Enlace seguro',
        descHtml:
          'Alguien comparte un repositorio de GitHub. Threat lo comprueba y confirma en el canal que no hay nada peligroso.',
        conv: '¿Alguien ha usado esto?',
      },
      {
        label: 'Dominio de confianza',
        descHtml:
          'Alguien comparte un enlace de YouTube. Threat reconoce que el dominio está en tu lista de confianza y lo deja pasar sin gastar una consulta.',
        conv: 'Miren este video',
      },
    ],
    demoChatAria: 'Ejemplo de conversación con Threat',
    textChannel: 'Canal de texto',
    demoWhitelistText: 'Enlaces permitidos por tu lista de confianza',
    stackTitle: 'Cómo revisa Threat lo que se envía',
    stackIntro:
      'El análisis lo hacen VirusTotal y SightEngine. Si el mismo enlace o archivo vuelve a aparecer, la caché lo recuerda y responde al momento.',
    stack: [
      {
        figure: '70+',
        name: 'VirusTotal',
        desc: 'Más de 70 antivirus revisan enlaces, archivos, hashes e IPs. Los enlaces acortados se expanden antes de analizarlos para ver su destino real.',
      },
      {
        figure: '5',
        name: 'SightEngine',
        desc: 'Cinco análisis de imagen: desnudez, gore, armas, alcohol y contenido ofensivo. Puedes ajustar la sensibilidad en /settings.',
      },
      {
        figure: '7 días',
        name: 'Caché',
        desc: 'Si un enlace o un archivo ya se analizó, no se vuelve a consultar: los enlaces se guardan 7 días y los archivos 30.',
      },
    ],
    commandsTitle: 'Comandos que vas a usar',
    commandsIntro:
      'Estos son los atajos para consultar el estado o cambiar algo.',
    commands: [
      {
        name: '/status',
        desc: 'Te dice qué está haciendo Threat en tu servidor y si ya está todo listo. Solo administradores.',
      },
      {
        name: '/settings',
        desc: 'Abre el panel para cambiar qué avisa, qué imágenes considera peligrosas, si borra mensajes y qué dominios de confianza deja pasar.',
      },
      {
        name: '/scan',
        desc: 'Analiza una URL, un archivo, un hash o una IP cuando quieras.',
      },
      {
        name: '/history',
        desc: 'Los últimos análisis de un canal. Solo moderadores.',
      },
      {
        name: '/help',
        desc: 'La lista completa de comandos y qué significa cada aviso.',
      },
    ],
    faqTitle: 'Preguntas frecuentes',
    faqIntro:
      'Lo que conviene saber antes de invitar a Threat a tu servidor.',
    faqs: [
      {
        q: '¿Qué hace Threat exactamente?',
        a: 'Revisa automáticamente los enlaces, archivos e imágenes que se envían en tu servidor. Usa VirusTotal para detectar malware y phishing, y SightEngine para detectar contenido NSFW (desnudez, gore, armas, alcohol y contenido ofensivo). Si encuentra algo peligroso, te avisa en el canal. También limita el abuso del bot y avisa de dominios que imitan a una marca real.',
      },
      {
        q: '¿Tengo que configurar algo después de invitarlo?',
        a: 'No. Nada más añadir Threat al servidor ya empieza a revisar los mensajes y a avisar en el canal. No hace falta crear canales ni tocar ajustes. Si quieres cambiar algo, ejecuta /status para ver el estado y /settings para abrir el panel de configuración.',
      },
      {
        q: '¿Threat borra los mensajes automáticamente?',
        a: 'Por defecto no: avisa con un mensaje y un emoji, y deja el mensaje donde está. Si quieres que borre el malware y el contenido NSFW confirmados, activa el modo estricto en /settings, dentro de Moderación. El alcohol, las armas y los enlaces sospechosos nunca se borran.',
      },
      {
        q: '¿Qué pasa si el bot se equivoca?',
        a: 'Si avisa de un dominio que es de confianza para ti, añádelo en /settings, dentro de Dominios en los que no se mira, y Threat dejará de analizar sus enlaces. Si el aviso es de una imagen, puedes subir el umbral de contenido en la sección Contenido.',
      },
      {
        q: '¿Threat guarda mis datos personales?',
        a: 'Solo guarda lo necesario para funcionar: la configuración del servidor y una caché temporal de los análisis. No guarda mensajes completos, información personal ni el contenido de las conversaciones.',
      },
      {
        q: '¿Cuánto cuesta usar Threat?',
        a: 'Nada. Threat es gratis, sin planes de pago ni funciones reservadas.',
      },
    ],
    ctaTitle: 'Añade Threat a tu servidor',
    ctaIntroHtml:
      'Invítalo: empieza a revisar los mensajes al momento y avisa en el canal si detecta algo. No hay que configurar nada; con <code class="code code-night">/status</code> ves su estado.',
    ctaGithub: 'Ver el código en GitHub',
    ctaNote: 'Gratis, sin planes de pago. Código abierto bajo AGPL-3.0',
    descMalHtml: `Se analizó ${STRONG}1</strong> elemento:<br/>{CHECK} Seguros: ${STRONG}0</strong><br/>{WARN} Maliciosos: ${STRONG}1</strong>`,
    descNsfwHtml: `Se analizó ${STRONG}1</strong> elemento:<br/>{CHECK} Seguros: ${STRONG}0</strong><br/>{NSFW} NSFW: ${STRONG}1</strong>`,
    descSafeHtml: `Se analizó ${STRONG}1</strong> elemento:<br/>{CHECK} Seguros: ${STRONG}1</strong>`,
    nsfwDetailHtml: `Desnudez ${STRONG}72%</strong>, Armas ${STRONG}55%</strong>`,
  },

  en: {
    metaTitle: 'Threat — Free security bot for Discord',
    metaDescription:
      'Threat checks the links, files and images on your Discord server and warns about phishing, malware or NSFW content before anyone clicks. Free.',
    ogImageAlt:
      'Threat: your server never clicks blindly. Free security bot for Discord.',
    appSubCategory: 'Security bot for Discord',
    appDescription:
      'Free security bot for Discord: scans links, files and images with VirusTotal and SightEngine and warns about phishing, malware and NSFW content before anyone clicks.',
    heroHtml:
      'Nobody <span class="clic">clicks</span><br class="hidden md:inline" /> blindly<br class="hidden md:inline" /> on your Discord server',
    heroSub:
      'Threat automatically checks the links, files and images on your server. If it detects phishing, malware or NSFW content, it warns you in the channel. It works the moment you invite it.',
    ctaAdd: 'Add to Discord',
    heroAlert: 'See a real alert',
    heroNoteHtml:
      'Free, with no paid plans. Nothing to set up; if you want to change something, use <code class="code code-night">/status</code> and <code class="code code-night">/settings</code>.',
    mockToday: 'today, 21:04',
    mockAnalyzedHtml: `Analyzed ${STRONG}1</strong> element:`,
    mockSafeLabel: 'Safe',
    mockMaliciousLabel: 'Malicious',
    mockUrls: 'URLs',
    mockImagesUrl: 'Images (URL)',
    mockDetOne: 'detection',
    mockDetOther: 'detections',
    mockReport: 'Report',
    mockTyping: 'Threat is typing…',
    messagePlaceholder: 'Type a message...',
    verdictsTitle: 'Four possible alerts in the channel',
    verdictsIntro:
      "When someone shares a link, a file or an image, Threat replies with one of these four messages, using Discord's own text and colours.",
    inChannel: 'In the channel',
    verdicts: [
      {
        tone: 'verdict-warn',
        chip: 'Malicious',
        title: 'Threats detected',
        desc: 'VirusTotal finds malware or phishing in a link or a file. The alert arrives in the channel with the number of detections and a link to the report.',
        action: 'Always warns in the channel',
      },
      {
        tone: 'verdict-danger',
        chip: 'NSFW',
        title: 'NSFW content detected',
        desc: 'SightEngine checks images (nudity, gore, weapons, alcohol and offensive content) and warns if they are not suitable for your server.',
        action: 'Always warns in the channel',
      },
      {
        tone: 'verdict-safe',
        chip: 'Safe',
        title: 'All items are safe',
        desc: 'No engine finds anything. Threat confirms it in the channel.',
        action: 'Confirms it is clean',
      },
      {
        tone: 'verdict-allow',
        chip: 'Allowed',
        title: 'Links allowed by your trusted list',
        desc: 'The domain is on your trusted list. Threat lets it through without using an API query.',
        action: 'Lets it through without checking',
      },
    ],
    warningHighlightHtml:
      "<mark class=\"hl\">If it can't check something, it says so.</mark> Even if the quota runs out, the API fails or the file is too large, Threat never treats something it hasn't checked as safe.",
    warningExtraHtml:
      'It also rate-limits the bot (30 checks per hour and 10 seconds between each), detects domains that imitate a real brand such as <code class="code">rnicrosoft.com</code> and warns about files with double extensions, such as <code class="code">factura.pdf.exe</code>.',
    demoTitle: 'This is what an alert looks like in your channel',
    demoIntro:
      "Pick an example to see how Threat responds. These are the same messages, icons and colours you'll see in Discord.",
    chooseExample: 'Pick an example',
    demoGroupAria: 'Demo scenarios',
    scenarios: [
      {
        label: 'Dangerous link',
        descHtml:
          'Someone sends <code class="code code-night">free-nitro.download/claim</code>. Threat checks it with VirusTotal and warns that it is phishing.',
        conv: 'Someone shared a weird link',
      },
      {
        label: 'NSFW image',
        descHtml:
          'Someone uploads an unsuitable image. SightEngine checks it in seconds and Threat warns in the channel.',
        conv: 'Someone shared an image',
      },
      {
        label: 'Safe link',
        descHtml:
          'Someone shares a GitHub repository. Threat checks it and confirms in the channel that nothing dangerous was found.',
        conv: 'Has anyone used this?',
      },
      {
        label: 'Trusted domain',
        descHtml:
          'Someone shares a YouTube link. Threat recognises that the domain is on your trusted list and lets it through without using a query.',
        conv: 'Check out this video',
      },
    ],
    demoChatAria: 'Example conversation with Threat',
    textChannel: 'Text channel',
    demoWhitelistText: 'Links allowed by your trusted list',
    stackTitle: 'How Threat checks what gets posted',
    stackIntro:
      'The analysis is done by VirusTotal and SightEngine. If the same link or file shows up again, the cache remembers it and answers instantly.',
    stack: [
      {
        figure: '70+',
        name: 'VirusTotal',
        desc: 'More than 70 antivirus engines check links, files, hashes and IPs. Shortened links are expanded before analysis so their real destination is visible.',
      },
      {
        figure: '5',
        name: 'SightEngine',
        desc: 'Five image checks: nudity, gore, weapons, alcohol and offensive content. You can adjust the sensitivity in /settings.',
      },
      {
        figure: '7 days',
        name: 'Cache',
        desc: 'If a link or file has already been analysed, it is not queried again: links are kept for 7 days and files for 30.',
      },
    ],
    commandsTitle: "Commands you'll use",
    commandsIntro:
      'These are the shortcuts to check the status or change something.',
    commands: [
      {
        name: '/status',
        desc: 'Tells you what Threat is doing on your server and whether everything is ready. Administrators only.',
      },
      {
        name: '/settings',
        desc: 'Opens the panel to change what it warns about, which images it considers dangerous, whether it deletes messages and which trusted domains it lets through.',
      },
      {
        name: '/scan',
        desc: 'Checks a URL, a file, a hash or an IP whenever you want.',
      },
      {
        name: '/history',
        desc: 'The latest checks in a channel. Moderators only.',
      },
      {
        name: '/help',
        desc: 'The full list of commands and what each alert means.',
      },
    ],
    faqTitle: 'Frequently asked questions',
    faqIntro:
      'What to know before inviting Threat to your server.',
    faqs: [
      {
        q: 'What does Threat actually do?',
        a: 'It automatically checks the links, files and images posted on your server. It uses VirusTotal to detect malware and phishing, and SightEngine to detect NSFW content (nudity, gore, weapons, alcohol and offensive content). If it finds something dangerous, it warns you in the channel. It also rate-limits the bot and warns about domains that imitate a real brand.',
      },
      {
        q: 'Do I need to set anything up after inviting it?',
        a: 'No. As soon as you add Threat to the server it starts checking messages and warning in the channel. You do not need to create channels or touch any settings. If you want to change something, run /status to see the status and /settings to open the configuration panel.',
      },
      {
        q: 'Does Threat delete messages automatically?',
        a: 'Not by default: it warns with a message and an emoji and leaves the message where it is. If you want it to delete confirmed malware and NSFW content, turn on strict mode in /settings, under Moderation. Alcohol, weapons and suspicious links are never deleted.',
      },
      {
        q: 'What if the bot gets it wrong?',
        a: 'If it warns about a domain you trust, add it in /settings, under Domains that are not checked, and Threat will stop analysing its links. If the alert is about an image, you can raise the content threshold in the Content section.',
      },
      {
        q: 'Does Threat store my personal data?',
        a: 'It only stores what it needs to work: the server configuration and a temporary cache of the checks. It does not store full messages, personal information or the content of conversations.',
      },
      {
        q: 'How much does it cost to use Threat?',
        a: 'Nothing. Threat is free, with no paid plans or reserved features.',
      },
    ],
    ctaTitle: 'Add Threat to your server',
    ctaIntroHtml:
      "Invite it: it starts checking messages right away and warns in the channel if it detects anything. Nothing to configure; with <code class=\"code code-night\">/status</code> you can see its status.",
    ctaGithub: 'See the code on GitHub',
    ctaNote: 'Free, no paid plans. Open source under AGPL-3.0',
    descMalHtml: `Analyzed ${STRONG}1</strong> element:<br/>{CHECK} Safe: ${STRONG}0</strong><br/>{WARN} Malicious: ${STRONG}1</strong>`,
    descNsfwHtml: `Analyzed ${STRONG}1</strong> element:<br/>{CHECK} Safe: ${STRONG}0</strong><br/>{NSFW} NSFW: ${STRONG}1</strong>`,
    descSafeHtml: `Analyzed ${STRONG}1</strong> element:<br/>{CHECK} Safe: ${STRONG}1</strong>`,
    nsfwDetailHtml: `Nudity ${STRONG}72%</strong>, Weapons ${STRONG}55%</strong>`,
  },

  pt: {
    metaTitle: 'Threat — Bot de segurança grátis para o Discord',
    metaDescription:
      'O Threat verifica os links, arquivos e imagens do seu servidor do Discord e avisa sobre phishing, malware ou conteúdo NSFW antes que alguém clique. Grátis.',
    ogImageAlt:
      'Threat: seu servidor não clica às cegas. Bot de segurança grátis para o Discord.',
    appSubCategory: 'Bot de segurança para Discord',
    appDescription:
      'Bot de segurança grátis para Discord: analisa links, arquivos e imagens com VirusTotal e SightEngine e avisa sobre phishing, malware e conteúdo NSFW antes que alguém clique.',
    heroHtml:
      'Ninguém <span class="clic">clica</span><br class="hidden md:inline" /> às cegas<br class="hidden md:inline" /> no seu servidor do Discord',
    heroSub:
      'O Threat verifica automaticamente os links, arquivos e imagens do seu servidor. Se detectar phishing, malware ou conteúdo NSFW, avisa no canal. Funciona assim que você o convida.',
    ctaAdd: 'Adicionar ao Discord',
    heroAlert: 'Ver um alerta real',
    heroNoteHtml:
      'Grátis e sem planos pagos. Não precisa configurar nada; se quiser mudar algo, use <code class="code code-night">/status</code> e <code class="code code-night">/settings</code>.',
    mockToday: 'hoje, 21:04',
    mockAnalyzedHtml: `Analisado ${STRONG}1</strong> elemento:`,
    mockSafeLabel: 'Seguros',
    mockMaliciousLabel: 'Maliciosos',
    mockUrls: 'URLs',
    mockImagesUrl: 'Imagens (URL)',
    mockDetOne: 'detecção',
    mockDetOther: 'detecções',
    mockReport: 'Relatório',
    mockTyping: 'Threat está digitando…',
    messagePlaceholder: 'Escreva uma mensagem...',
    verdictsTitle: 'Quatro avisos possíveis no canal',
    verdictsIntro:
      'Quando alguém compartilha um link, um arquivo ou uma imagem, o Threat responde com uma destas quatro mensagens, com o texto e a cor do Discord.',
    inChannel: 'No canal',
    verdicts: [
      {
        tone: 'verdict-warn',
        chip: 'Malicioso',
        title: 'Ameaças detectadas',
        desc: 'O VirusTotal encontra malware ou phishing em um link ou arquivo. O aviso chega ao canal com o número de detecções e o link para o relatório.',
        action: 'Avisa sempre no canal',
      },
      {
        tone: 'verdict-danger',
        chip: 'NSFW',
        title: 'Conteúdo NSFW detectado',
        desc: 'O SightEngine analisa as imagens (nudez, gore, armas, álcool e conteúdo ofensivo) e avisa se não forem adequadas para o seu servidor.',
        action: 'Avisa sempre no canal',
      },
      {
        tone: 'verdict-safe',
        chip: 'Seguro',
        title: 'Todos os elementos são seguros',
        desc: 'Nenhum mecanismo encontra nada. O Threat confirma no canal.',
        action: 'Confirma que está limpo',
      },
      {
        tone: 'verdict-allow',
        chip: 'Permitido',
        title: 'Links permitidos pela sua lista de confiança',
        desc: 'O domínio está na sua lista de confiança. O Threat deixa passar sem gastar uma consulta à API.',
        action: 'Deixa passar sem analisar',
      },
    ],
    warningHighlightHtml:
      '<mark class="hl">Se não conseguir verificar algo, avisa.</mark> Mesmo que a cota acabe, a API falhe ou o arquivo seja grande demais, o Threat nunca considera seguro aquilo que não examinou.',
    warningExtraHtml:
      'Também limita o abuso do bot (30 análises por hora e 10 segundos entre uma e outra), detecta domínios que imitam uma marca real como <code class="code">rnicrosoft.com</code> e avisa sobre arquivos com extensão dupla, como <code class="code">factura.pdf.exe</code>.',
    demoTitle: 'É assim que um aviso aparece no seu canal',
    demoIntro:
      'Escolha um exemplo para ver como o Threat responde. São as mesmas mensagens, ícones e cores que você verá no Discord.',
    chooseExample: 'Escolha um exemplo',
    demoGroupAria: 'Cenários de demonstração',
    scenarios: [
      {
        label: 'Link perigoso',
        descHtml:
          'Alguém envia <code class="code code-night">free-nitro.download/claim</code>. O Threat verifica com o VirusTotal e avisa que é phishing.',
        conv: 'Alguém mandou um link estranho',
      },
      {
        label: 'Imagem NSFW',
        descHtml:
          'Alguém envia uma imagem inadequada. O SightEngine analisa em segundos e o Threat avisa no canal.',
        conv: 'Alguém mandou uma imagem',
      },
      {
        label: 'Link seguro',
        descHtml:
          'Alguém compartilha um repositório do GitHub. O Threat verifica e confirma no canal que não há nada perigoso.',
        conv: 'Alguém já usou isto?',
      },
      {
        label: 'Domínio de confiança',
        descHtml:
          'Alguém compartilha um link do YouTube. O Threat reconhece que o domínio está na sua lista de confiança e deixa passar sem gastar uma consulta.',
        conv: 'Olhem este vídeo',
      },
    ],
    demoChatAria: 'Exemplo de conversa com o Threat',
    textChannel: 'Canal de texto',
    demoWhitelistText: 'Links permitidos pela sua lista de confiança',
    stackTitle: 'Como o Threat verifica o que é enviado',
    stackIntro:
      'A análise é feita pelo VirusTotal e pelo SightEngine. Se o mesmo link ou arquivo aparecer de novo, o cache lembra e responde na hora.',
    stack: [
      {
        figure: '70+',
        name: 'VirusTotal',
        desc: 'Mais de 70 antivírus verificam links, arquivos, hashes e IPs. Os links encurtados são expandidos antes da análise para revelar o destino real.',
      },
      {
        figure: '5',
        name: 'SightEngine',
        desc: 'Cinco análises de imagem: nudez, gore, armas, álcool e conteúdo ofensivo. Você pode ajustar a sensibilidade em /settings.',
      },
      {
        figure: '7 dias',
        name: 'Cache',
        desc: 'Se um link ou arquivo já foi analisado, não é consultado de novo: os links ficam guardados por 7 dias e os arquivos por 30.',
      },
    ],
    commandsTitle: 'Comandos que você vai usar',
    commandsIntro:
      'Estes são os atalhos para consultar o status ou mudar algo.',
    commands: [
      {
        name: '/status',
        desc: 'Diz o que o Threat está fazendo no seu servidor e se já está tudo pronto. Apenas administradores.',
      },
      {
        name: '/settings',
        desc: 'Abre o painel para mudar o que ele avisa, quais imagens considera perigosas, se apaga mensagens e quais domínios de confiança deixa passar.',
      },
      {
        name: '/scan',
        desc: 'Analisa uma URL, um arquivo, um hash ou um IP quando você quiser.',
      },
      {
        name: '/history',
        desc: 'As últimas análises de um canal. Apenas moderadores.',
      },
      {
        name: '/help',
        desc: 'A lista completa de comandos e o que significa cada aviso.',
      },
    ],
    faqTitle: 'Perguntas frequentes',
    faqIntro:
      'O que convém saber antes de convidar o Threat para o seu servidor.',
    faqs: [
      {
        q: 'O que o Threat faz exatamente?',
        a: 'Verifica automaticamente os links, arquivos e imagens enviados no seu servidor. Usa o VirusTotal para detectar malware e phishing e o SightEngine para detectar conteúdo NSFW (nudez, gore, armas, álcool e conteúdo ofensivo). Se encontrar algo perigoso, avisa no canal. Também limita o abuso do bot e avisa sobre domínios que imitam uma marca real.',
      },
      {
        q: 'Preciso configurar algo depois de convidá-lo?',
        a: 'Não. Assim que você adiciona o Threat ao servidor ele já começa a verificar as mensagens e a avisar no canal. Não é preciso criar canais nem mexer em configurações. Se quiser mudar algo, execute /status para ver o status e /settings para abrir o painel de configuração.',
      },
      {
        q: 'O Threat apaga mensagens automaticamente?',
        a: 'Por padrão, não: avisa com uma mensagem e um emoji e deixa a mensagem onde está. Se quiser que ele apague malware e conteúdo NSFW confirmados, ative o modo estrito em /settings, dentro de Moderação. Álcool, armas e links suspeitos nunca são apagados.',
      },
      {
        q: 'E se o bot errar?',
        a: 'Se ele avisar sobre um domínio em que você confia, adicione-o em /settings, dentro de Domínios que não são verificados, e o Threat deixará de analisar seus links. Se o aviso for de uma imagem, você pode aumentar o limite de conteúdo na seção Conteúdo.',
      },
      {
        q: 'O Threat guarda meus dados pessoais?',
        a: 'Guarda apenas o necessário para funcionar: a configuração do servidor e um cache temporário das análises. Não guarda mensagens completas, informações pessoais nem o conteúdo das conversas.',
      },
      {
        q: 'Quanto custa usar o Threat?',
        a: 'Nada. O Threat é grátis, sem planos pagos nem funções reservadas.',
      },
    ],
    ctaTitle: 'Adicione o Threat ao seu servidor',
    ctaIntroHtml:
      'Convide: ele começa a verificar as mensagens na hora e avisa no canal se detectar algo. Não há nada para configurar; com <code class="code code-night">/status</code> você vê o status.',
    ctaGithub: 'Ver o código no GitHub',
    ctaNote: 'Grátis, sem planos pagos. Código aberto sob AGPL-3.0',
    descMalHtml: `Analisado ${STRONG}1</strong> elemento:<br/>{CHECK} Seguros: ${STRONG}0</strong><br/>{WARN} Maliciosos: ${STRONG}1</strong>`,
    descNsfwHtml: `Analisado ${STRONG}1</strong> elemento:<br/>{CHECK} Seguros: ${STRONG}0</strong><br/>{NSFW} NSFW: ${STRONG}1</strong>`,
    descSafeHtml: `Analisado ${STRONG}1</strong> elemento:<br/>{CHECK} Seguros: ${STRONG}1</strong>`,
    nsfwDetailHtml: `Nudez ${STRONG}72%</strong>, Armas ${STRONG}55%</strong>`,
  },

  fr: {
    metaTitle: 'Threat — Bot de sécurité gratuit pour Discord',
    metaDescription:
      "Threat vérifie les liens, fichiers et images de votre serveur Discord et vous prévient en cas de phishing, de malware ou de contenu NSFW avant que quiconque clique. Gratuit.",
    ogImageAlt:
      "Threat : votre serveur ne clique pas à l'aveugle. Bot de sécurité gratuit pour Discord.",
    appSubCategory: 'Bot de sécurité pour Discord',
    appDescription:
      "Bot de sécurité gratuit pour Discord : analyse les liens, fichiers et images avec VirusTotal et SightEngine et prévient en cas de phishing, de malware et de contenu NSFW avant que quiconque clique.",
    heroHtml:
      'Personne ne <span class="clic">clique</span><br class="hidden md:inline" /> à l\'aveugle<br class="hidden md:inline" /> sur votre serveur Discord',
    heroSub:
      "Threat vérifie automatiquement les liens, fichiers et images de votre serveur. S'il détecte du phishing, des malwares ou du contenu NSFW, il vous prévient dans le salon. Il fonctionne dès que vous l'invitez.",
    ctaAdd: 'Ajouter à Discord',
    heroAlert: 'Voir une vraie alerte',
    heroNoteHtml:
      "Gratuit et sans formules payantes. Rien à configurer ; si vous voulez changer quelque chose, utilisez <code class=\"code code-night\">/status</code> et <code class=\"code code-night\">/settings</code>.",
    mockToday: "aujourd'hui, 21:04",
    mockAnalyzedHtml: `${STRONG}1</strong> élément analysé :`,
    mockSafeLabel: 'Sûrs',
    mockMaliciousLabel: 'Malveillants',
    mockUrls: 'URLs',
    mockImagesUrl: 'Images (URL)',
    mockDetOne: 'détection',
    mockDetOther: 'détections',
    mockReport: 'Rapport',
    mockTyping: "Threat est en train d'écrire…",
    messagePlaceholder: 'Écrivez un message...',
    verdictsTitle: 'Quatre alertes possibles dans le salon',
    verdictsIntro:
      "Quand quelqu'un partage un lien, un fichier ou une image, Threat répond avec l'un de ces quatre messages, avec le texte et la couleur de Discord.",
    inChannel: 'Dans le salon',
    verdicts: [
      {
        tone: 'verdict-warn',
        chip: 'Malveillant',
        title: 'Menaces détectées',
        desc: "VirusTotal détecte des malwares ou du phishing dans un lien ou un fichier. L'alerte arrive dans le salon avec le nombre de détections et le lien vers le rapport.",
        action: 'Prévient toujours dans le salon',
      },
      {
        tone: 'verdict-danger',
        chip: 'NSFW',
        title: 'Contenu NSFW détecté',
        desc: "SightEngine examine les images (nudité, gore, armes, alcool et contenu offensant) et prévient si elles ne conviennent pas à votre serveur.",
        action: 'Prévient toujours dans le salon',
      },
      {
        tone: 'verdict-safe',
        chip: 'Sûr',
        title: 'Tous les éléments sont sûrs',
        desc: "Aucun moteur ne trouve rien. Threat le confirme dans le salon.",
        action: "Confirme que c'est propre",
      },
      {
        tone: 'verdict-allow',
        chip: 'Autorisé',
        title: 'Liens autorisés par votre liste de confiance',
        desc: "Le domaine figure dans votre liste de confiance. Threat le laisse passer sans consommer de requête API.",
        action: 'Laisse passer sans analyser',
      },
    ],
    warningHighlightHtml:
      "<mark class=\"hl\">S'il ne peut pas vérifier quelque chose, il le dit.</mark> Même si le quota est épuisé, que l'API échoue ou que le fichier soit trop volumineux, Threat ne considère jamais comme sûr ce qu'il n'a pas examiné.",
    warningExtraHtml:
      "Il limite aussi les abus du bot (30 analyses par heure et 10 secondes entre chacune), détecte les domaines qui imitent une vraie marque comme <code class=\"code\">rnicrosoft.com</code> et prévient pour les fichiers à double extension, comme <code class=\"code\">factura.pdf.exe</code>.",
    demoTitle: "Voici à quoi ressemble une alerte dans votre salon",
    demoIntro:
      "Choisissez un exemple pour voir comment Threat répond. Ce sont les mêmes messages, icônes et couleurs que vous verrez dans Discord.",
    chooseExample: 'Choisissez un exemple',
    demoGroupAria: 'Scénarios de démonstration',
    scenarios: [
      {
        label: 'Lien dangereux',
        descHtml:
          'Quelqu\'un envoie <code class="code code-night">free-nitro.download/claim</code>. Threat le vérifie avec VirusTotal et prévient qu\'il s\'agit de phishing.',
        conv: 'Quelqu\'un a partagé un lien bizarre',
      },
      {
        label: 'Image NSFW',
        descHtml:
          'Quelqu\'un publie une image inappropriée. SightEngine l\'examine en quelques secondes et Threat prévient dans le salon.',
        conv: 'Quelqu\'un a partagé une image',
      },
      {
        label: 'Lien sûr',
        descHtml:
          'Quelqu\'un partage un dépôt GitHub. Threat le vérifie et confirme dans le salon qu\'il n\'y a rien de dangereux.',
        conv: 'Quelqu\'un a déjà utilisé ça ?',
      },
      {
        label: 'Domaine de confiance',
        descHtml:
          'Quelqu\'un partage un lien YouTube. Threat reconnaît que le domaine est dans votre liste de confiance et le laisse passer sans consommer de requête.',
        conv: 'Regardez cette vidéo',
      },
    ],
    demoChatAria: 'Exemple de conversation avec Threat',
    textChannel: 'Salon textuel',
    demoWhitelistText: 'Liens autorisés par votre liste de confiance',
    stackTitle: 'Comment Threat vérifie ce qui est envoyé',
    stackIntro:
      "L'analyse est réalisée par VirusTotal et SightEngine. Si le même lien ou fichier réapparaît, le cache s'en souvient et répond immédiatement.",
    stack: [
      {
        figure: '70+',
        name: 'VirusTotal',
        desc: 'Plus de 70 antivirus examinent les liens, fichiers, hashes et IPs. Les liens raccourcis sont développés avant analyse pour révéler leur véritable destination.',
      },
      {
        figure: '5',
        name: 'SightEngine',
        desc: 'Cinq analyses d\'image : nudité, gore, armes, alcool et contenu offensant. Vous pouvez ajuster la sensibilité dans /settings.',
      },
      {
        figure: '7 jours',
        name: 'Cache',
        desc: "Si un lien ou un fichier a déjà été analysé, il n'est pas interrogé de nouveau : les liens sont conservés 7 jours et les fichiers 30.",
      },
    ],
    commandsTitle: 'Les commandes que vous utiliserez',
    commandsIntro:
      "Voici les raccourcis pour consulter l'état ou modifier quelque chose.",
    commands: [
      {
        name: '/status',
        desc: "Vous dit ce que Threat fait sur votre serveur et si tout est prêt. Administrateurs uniquement.",
      },
      {
        name: '/settings',
        desc: "Ouvre le panneau pour changer ce qu'il signale, les images qu'il considère dangereuses, s'il supprime les messages et quels domaines de confiance il laisse passer.",
      },
      {
        name: '/scan',
        desc: 'Analyse une URL, un fichier, un hash ou une IP quand vous le souhaitez.',
      },
      {
        name: '/history',
        desc: "Les dernières analyses d'un salon. Modérateurs uniquement.",
      },
      {
        name: '/help',
        desc: 'La liste complète des commandes et la signification de chaque alerte.',
      },
    ],
    faqTitle: 'Questions fréquentes',
    faqIntro:
      "L'essentiel avant d'inviter Threat sur votre serveur.",
    faqs: [
      {
        q: 'Que fait Threat exactement ?',
        a: "Il vérifie automatiquement les liens, fichiers et images envoyés sur votre serveur. Il utilise VirusTotal pour détecter les malwares et le phishing, et SightEngine pour détecter les contenus NSFW (nudité, gore, armes, alcool et contenu offensant). S'il trouve quelque chose de dangereux, il vous prévient dans le salon. Il limite aussi les abus du bot et signale les domaines qui imitent une vraie marque.",
      },
      {
        q: "Faut-il configurer quelque chose après l'avoir invité ?",
        a: "Non. Dès que vous ajoutez Threat au serveur, il commence à vérifier les messages et à prévenir dans le salon. Inutile de créer des salons ou de toucher aux réglages. Si vous voulez changer quelque chose, lancez /status pour voir l'état et /settings pour ouvrir le panneau de configuration.",
      },
      {
        q: 'Threat supprime-t-il les messages automatiquement ?',
        a: "Par défaut, non : il prévient avec un message et un emoji, et laisse le message en place. Si vous voulez qu'il supprime les malwares et les contenus NSFW confirmés, activez le mode strict dans /settings, rubrique Modération. L'alcool, les armes et les liens suspects ne sont jamais supprimés.",
      },
      {
        q: 'Que se passe-t-il si le bot se trompe ?',
        a: "S'il signale un domaine auquel vous faites confiance, ajoutez-le dans /settings, rubrique Domaines non vérifiés, et Threat cessera d'analyser ses liens. Si l'alerte concerne une image, vous pouvez augmenter le seuil de contenu dans la section Contenu.",
      },
      {
        q: 'Threat conserve-t-il mes données personnelles ?',
        a: "Il ne conserve que le nécessaire pour fonctionner : la configuration du serveur et un cache temporaire des analyses. Il n'enregistre ni les messages complets, ni les informations personnelles, ni le contenu des conversations.",
      },
      {
        q: 'Combien coûte Threat ?',
        a: "Rien. Threat est gratuit, sans formule payante ni fonctionnalité réservée.",
      },
    ],
    ctaTitle: 'Ajoutez Threat à votre serveur',
    ctaIntroHtml:
      "Invitez-le : il commence à vérifier les messages immédiatement et prévient dans le salon s'il détecte quelque chose. Rien à configurer ; avec <code class=\"code code-night\">/status</code> vous voyez son état.",
    ctaGithub: 'Voir le code sur GitHub',
    ctaNote: 'Gratuit, sans formule payante. Open source sous AGPL-3.0',
    descMalHtml: `${STRONG}1</strong> élément analysé :<br/>{CHECK} Sûrs : ${STRONG}0</strong><br/>{WARN} Malveillants : ${STRONG}1</strong>`,
    descNsfwHtml: `${STRONG}1</strong> élément analysé :<br/>{CHECK} Sûrs : ${STRONG}0</strong><br/>{NSFW} NSFW : ${STRONG}1</strong>`,
    descSafeHtml: `${STRONG}1</strong> élément analysé :<br/>{CHECK} Sûrs : ${STRONG}1</strong>`,
    nsfwDetailHtml: `Nudité ${STRONG}72%</strong>, Armes ${STRONG}55%</strong>`,
  },

  de: {
    metaTitle: 'Threat — Kostenloser Sicherheitsbot für Discord',
    metaDescription:
      'Threat prüft die Links, Dateien und Bilder auf deinem Discord-Server und warnt vor Phishing, Malware oder NSFW-Inhalten, bevor jemand klickt. Kostenlos.',
    ogImageAlt:
      'Threat: Dein Server klickt nie blind. Kostenloser Sicherheitsbot für Discord.',
    appSubCategory: 'Sicherheitsbot für Discord',
    appDescription:
      'Kostenloser Sicherheitsbot für Discord: prüft Links, Dateien und Bilder mit VirusTotal und SightEngine und warnt vor Phishing, Malware und NSFW-Inhalten, bevor jemand klickt.',
    heroHtml:
      'Niemand <span class="clic">klickt</span><br class="hidden md:inline" /> blind<br class="hidden md:inline" /> auf deinem Discord-Server',
    heroSub:
      'Threat prüft automatisch die Links, Dateien und Bilder auf deinem Server. Wenn es Phishing, Malware oder NSFW-Inhalte erkennt, warnt es dich im Kanal. Es funktioniert, sobald du es einlädst.',
    ctaAdd: 'Zu Discord hinzufügen',
    heroAlert: 'Echte Warnung ansehen',
    heroNoteHtml:
      'Kostenlos, ohne Bezahlpläne. Nichts einzurichten; wenn du etwas ändern willst, nutze <code class="code code-night">/status</code> und <code class="code code-night">/settings</code>.',
    mockToday: 'heute, 21:04',
    mockAnalyzedHtml: `${STRONG}1</strong> Element analysiert:`,
    mockSafeLabel: 'Sicher',
    mockMaliciousLabel: 'Bösartig',
    mockUrls: 'URLs',
    mockImagesUrl: 'Bilder (URL)',
    mockDetOne: 'Erkennung',
    mockDetOther: 'Erkennungen',
    mockReport: 'Bericht',
    mockTyping: 'Threat schreibt…',
    messagePlaceholder: 'Nachricht schreiben...',
    verdictsTitle: 'Vier mögliche Warnungen im Kanal',
    verdictsIntro:
      'Wenn jemand einen Link, eine Datei oder ein Bild teilt, antwortet Threat mit einer dieser vier Nachrichten – mit dem Text und der Farbe von Discord.',
    inChannel: 'Im Kanal',
    verdicts: [
      {
        tone: 'verdict-warn',
        chip: 'Bösartig',
        title: 'Bedrohungen erkannt',
        desc: 'VirusTotal findet Malware oder Phishing in einem Link oder einer Datei. Die Warnung erscheint im Kanal mit der Anzahl der Erkennungen und dem Link zum Bericht.',
        action: 'Warnt immer im Kanal',
      },
      {
        tone: 'verdict-danger',
        chip: 'NSFW',
        title: 'NSFW-Inhalt erkannt',
        desc: 'SightEngine prüft Bilder (Nacktheit, Gore, Waffen, Alkohol und anstößige Inhalte) und warnt, wenn sie nicht für deinen Server geeignet sind.',
        action: 'Warnt immer im Kanal',
      },
      {
        tone: 'verdict-safe',
        chip: 'Sicher',
        title: 'Alle Elemente sind sicher',
        desc: 'Keine Engine findet etwas. Threat bestätigt es im Kanal.',
        action: 'Bestätigt, dass alles sauber ist',
      },
      {
        tone: 'verdict-allow',
        chip: 'Erlaubt',
        title: 'Links, die deine Vertrauensliste erlaubt',
        desc: 'Die Domain steht auf deiner Vertrauensliste. Threat lässt sie durch, ohne eine API-Anfrage zu verbrauchen.',
        action: 'Lässt es ohne Prüfung durch',
      },
    ],
    warningHighlightHtml:
      '<mark class="hl">Wenn es etwas nicht prüfen kann, sagt es das.</mark> Selbst wenn das Kontingent aufgebraucht ist, die API ausfällt oder die Datei zu groß ist, hält Threat nie für sicher, was es nicht geprüft hat.',
    warningExtraHtml:
      'Es begrenzt auch den Missbrauch des Bots (30 Prüfungen pro Stunde und 10 Sekunden dazwischen), erkennt Domains, die eine echte Marke imitieren, wie <code class="code">rnicrosoft.com</code>, und warnt vor Dateien mit doppelter Endung, etwa <code class="code">factura.pdf.exe</code>.',
    demoTitle: 'So sieht eine Warnung in deinem Kanal aus',
    demoIntro:
      'Wähle ein Beispiel, um zu sehen, wie Threat antwortet. Es sind dieselben Nachrichten, Symbole und Farben wie in Discord.',
    chooseExample: 'Wähle ein Beispiel',
    demoGroupAria: 'Demo-Szenarien',
    scenarios: [
      {
        label: 'Gefährlicher Link',
        descHtml:
          'Jemand sendet <code class="code code-night">free-nitro.download/claim</code>. Threat prüft ihn mit VirusTotal und warnt, dass es sich um Phishing handelt.',
        conv: 'Jemand hat einen komischen Link geschickt',
      },
      {
        label: 'NSFW-Bild',
        descHtml:
          'Jemand lädt ein ungeeignetes Bild hoch. SightEngine prüft es in Sekunden und Threat warnt im Kanal.',
        conv: 'Jemand hat ein Bild geschickt',
      },
      {
        label: 'Sicherer Link',
        descHtml:
          'Jemand teilt ein GitHub-Repository. Threat prüft es und bestätigt im Kanal, dass nichts Gefährliches gefunden wurde.',
        conv: 'Hat das schon jemand benutzt?',
      },
      {
        label: 'Vertrauenswürdige Domain',
        descHtml:
          'Jemand teilt einen YouTube-Link. Threat erkennt, dass die Domain auf deiner Vertrauensliste steht, und lässt sie ohne Anfrage durch.',
        conv: 'Schaut euch dieses Video an',
      },
    ],
    demoChatAria: 'Beispielgespräch mit Threat',
    textChannel: 'Textkanal',
    demoWhitelistText: 'Links, die deine Vertrauensliste erlaubt',
    stackTitle: 'Wie Threat prüft, was gesendet wird',
    stackIntro:
      'Die Analyse übernehmen VirusTotal und SightEngine. Taucht derselbe Link oder dieselbe Datei erneut auf, erinnert sich der Cache und antwortet sofort.',
    stack: [
      {
        figure: '70+',
        name: 'VirusTotal',
        desc: 'Mehr als 70 Virenscanner prüfen Links, Dateien, Hashes und IPs. Gekürzte Links werden vor der Analyse aufgelöst, um ihr wahres Ziel zu zeigen.',
      },
      {
        figure: '5',
        name: 'SightEngine',
        desc: 'Fünf Bildanalysen: Nacktheit, Gore, Waffen, Alkohol und anstößige Inhalte. Die Empfindlichkeit kannst du in /settings anpassen.',
      },
      {
        figure: '7 Tage',
        name: 'Cache',
        desc: 'Wurde ein Link oder eine Datei schon analysiert, wird nicht erneut gefragt: Links werden 7 Tage gespeichert, Dateien 30.',
      },
    ],
    commandsTitle: 'Befehle, die du nutzt',
    commandsIntro:
      'Das sind die Abkürzungen, um den Status abzufragen oder etwas zu ändern.',
    commands: [
      {
        name: '/status',
        desc: 'Sagt dir, was Threat auf deinem Server macht und ob schon alles bereit ist. Nur für Administratoren.',
      },
      {
        name: '/settings',
        desc: 'Öffnet das Panel, um zu ändern, wovor gewarnt wird, welche Bilder als gefährlich gelten, ob Nachrichten gelöscht werden und welche vertrauenswürdigen Domains durchgelassen werden.',
      },
      {
        name: '/scan',
        desc: 'Prüft eine URL, eine Datei, einen Hash oder eine IP, wann immer du willst.',
      },
      {
        name: '/history',
        desc: 'Die letzten Prüfungen eines Kanals. Nur für Moderatoren.',
      },
      {
        name: '/help',
        desc: 'Die vollständige Befehlsliste und die Bedeutung jeder Warnung.',
      },
    ],
    faqTitle: 'Häufige Fragen',
    faqIntro:
      'Das Wichtigste, bevor du Threat auf deinen Server einlädst.',
    faqs: [
      {
        q: 'Was macht Threat genau?',
        a: 'Es prüft automatisch die Links, Dateien und Bilder, die auf deinem Server gepostet werden. Es nutzt VirusTotal zur Erkennung von Malware und Phishing und SightEngine für NSFW-Inhalte (Nacktheit, Gore, Waffen, Alkohol und anstößige Inhalte). Findet es etwas Gefährliches, warnt es dich im Kanal. Außerdem begrenzt es den Missbrauch des Bots und warnt vor Domains, die eine echte Marke imitieren.',
      },
      {
        q: 'Muss ich nach dem Einladen etwas einrichten?',
        a: 'Nein. Sobald du Threat zum Server hinzufügst, beginnt es Nachrichten zu prüfen und im Kanal zu warnen. Du musst keine Kanäle anlegen oder Einstellungen anfassen. Wenn du etwas ändern willst, führe /status aus, um den Status zu sehen, und /settings, um das Konfigurationspanel zu öffnen.',
      },
      {
        q: 'Löscht Threat Nachrichten automatisch?',
        a: 'Standardmäßig nicht: Es warnt mit einer Nachricht und einem Emoji und lässt die Nachricht stehen. Wenn es bestätigte Malware und NSFW-Inhalte löschen soll, aktiviere den strengen Modus in /settings unter Moderation. Alkohol, Waffen und verdächtige Links werden nie gelöscht.',
      },
      {
        q: 'Was passiert, wenn der Bot sich irrt?',
        a: 'Wenn es vor einer Domain warnt, der du vertraust, füge sie in /settings unter Domains, die nicht geprüft werden, hinzu, und Threat analysiert ihre Links nicht mehr. Betrifft die Warnung ein Bild, kannst du den Inhaltsschwellenwert im Bereich Inhalt erhöhen.',
      },
      {
        q: 'Speichert Threat meine persönlichen Daten?',
        a: 'Es speichert nur, was für den Betrieb nötig ist: die Serverkonfiguration und einen temporären Cache der Analysen. Es speichert keine vollständigen Nachrichten, keine persönlichen Informationen und keine Gesprächsinhalte.',
      },
      {
        q: 'Was kostet die Nutzung von Threat?',
        a: 'Nichts. Threat ist kostenlos, ohne Bezahlpläne oder reservierte Funktionen.',
      },
    ],
    ctaTitle: 'Füge Threat zu deinem Server hinzu',
    ctaIntroHtml:
      'Lade es ein: Es beginnt sofort mit der Prüfung der Nachrichten und warnt im Kanal, wenn es etwas erkennt. Nichts zu konfigurieren; mit <code class="code code-night">/status</code> siehst du den Status.',
    ctaGithub: 'Den Code auf GitHub ansehen',
    ctaNote: 'Kostenlos, keine Bezahlpläne. Open Source unter AGPL-3.0',
    descMalHtml: `${STRONG}1</strong> Element analysiert:<br/>{CHECK} Sicher: ${STRONG}0</strong><br/>{WARN} Bösartig: ${STRONG}1</strong>`,
    descNsfwHtml: `${STRONG}1</strong> Element analysiert:<br/>{CHECK} Sicher: ${STRONG}0</strong><br/>{NSFW} NSFW: ${STRONG}1</strong>`,
    descSafeHtml: `${STRONG}1</strong> Element analysiert:<br/>{CHECK} Sicher: ${STRONG}1</strong>`,
    nsfwDetailHtml: `Nacktheit ${STRONG}72%</strong>, Waffen ${STRONG}55%</strong>`,
  },

  it: {
    metaTitle: 'Threat — Bot di sicurezza gratuito per Discord',
    metaDescription:
      'Threat controlla link, file e immagini del tuo server Discord e avvisa di phishing, malware o contenuti NSFW prima che qualcuno clicchi. Gratuito.',
    ogImageAlt:
      'Threat: il tuo server non clicca alla cieca. Bot di sicurezza gratuito per Discord.',
    appSubCategory: 'Bot di sicurezza per Discord',
    appDescription:
      'Bot di sicurezza gratuito per Discord: analizza link, file e immagini con VirusTotal e SightEngine e avvisa di phishing, malware e contenuti NSFW prima che qualcuno clicchi.',
    heroHtml:
      'Nessuno <span class="clic">clicca</span><br class="hidden md:inline" /> alla cieca<br class="hidden md:inline" /> sul tuo server Discord',
    heroSub:
      'Threat controlla automaticamente link, file e immagini del tuo server. Se rileva phishing, malware o contenuti NSFW, ti avvisa nel canale. Funziona appena lo inviti.',
    ctaAdd: 'Aggiungi a Discord',
    heroAlert: 'Vedi un avviso reale',
    heroNoteHtml:
      'Gratuito e senza piani a pagamento. Non bisogna configurare nulla; se vuoi cambiare qualcosa, usa <code class="code code-night">/status</code> e <code class="code code-night">/settings</code>.',
    mockToday: 'oggi, 21:04',
    mockAnalyzedHtml: `Analizzato ${STRONG}1</strong> elemento:`,
    mockSafeLabel: 'Sicuri',
    mockMaliciousLabel: 'Malevoli',
    mockUrls: 'URL',
    mockImagesUrl: 'Immagini (URL)',
    mockDetOne: 'rilevamento',
    mockDetOther: 'rilevamenti',
    mockReport: 'Rapporto',
    mockTyping: 'Threat sta scrivendo…',
    messagePlaceholder: 'Scrivi un messaggio...',
    verdictsTitle: 'Quattro avvisi possibili nel canale',
    verdictsIntro:
      'Quando qualcuno condivide un link, un file o un\'immagine, Threat risponde con uno di questi quattro messaggi, con il testo e il colore di Discord.',
    inChannel: 'Nel canale',
    verdicts: [
      {
        tone: 'verdict-warn',
        chip: 'Malevolo',
        title: 'Minacce rilevate',
        desc: 'VirusTotal trova malware o phishing in un link o in un file. L\'avviso arriva nel canale con il numero di rilevamenti e il link al rapporto.',
        action: 'Avvisa sempre nel canale',
      },
      {
        tone: 'verdict-danger',
        chip: 'NSFW',
        title: 'Contenuto NSFW rilevato',
        desc: 'SightEngine controlla le immagini (nudità, gore, armi, alcol e contenuti offensivi) e avvisa se non sono adatte al tuo server.',
        action: 'Avvisa sempre nel canale',
      },
      {
        tone: 'verdict-safe',
        chip: 'Sicuro',
        title: 'Tutti gli elementi sono sicuri',
        desc: 'Nessun motore trova nulla. Threat lo conferma nel canale.',
        action: 'Conferma che è pulito',
      },
      {
        tone: 'verdict-allow',
        chip: 'Consentito',
        title: 'Link consentiti dalla tua lista di fiducia',
        desc: 'Il dominio è nella tua lista di fiducia. Threat lo lascia passare senza consumare una richiesta API.',
        action: 'Lo lascia passare senza analizzare',
      },
    ],
    warningHighlightHtml:
      '<mark class="hl">Se non riesce a controllare qualcosa, lo dice.</mark> Anche se la quota si esaurisce, l\'API fallisce o il file è troppo grande, Threat non considera mai sicuro ciò che non ha esaminato.',
    warningExtraHtml:
      'Limita anche gli abusi del bot (30 analisi all\'ora e 10 secondi tra una e l\'altra), rileva domini che imitano un marchio reale come <code class="code">rnicrosoft.com</code> e avvisa di file con doppia estensione, come <code class="code">factura.pdf.exe</code>.',
    demoTitle: 'Ecco come appare un avviso nel tuo canale',
    demoIntro:
      'Scegli un esempio per vedere come risponde Threat. Sono gli stessi messaggi, icone e colori che vedrai su Discord.',
    chooseExample: 'Scegli un esempio',
    demoGroupAria: 'Scenari dimostrativi',
    scenarios: [
      {
        label: 'Link pericoloso',
        descHtml:
          'Qualcuno invia <code class="code code-night">free-nitro.download/claim</code>. Threat lo controlla con VirusTotal e avvisa che è phishing.',
        conv: 'Qualcuno ha mandato un link strano',
      },
      {
        label: 'Immagine NSFW',
        descHtml:
          'Qualcuno carica un\'immagine non adatta. SightEngine la esamina in pochi secondi e Threat avvisa nel canale.',
        conv: 'Qualcuno ha mandato un\'immagine',
      },
      {
        label: 'Link sicuro',
        descHtml:
          'Qualcuno condivide un repository GitHub. Threat lo controlla e conferma nel canale che non c\'è nulla di pericoloso.',
        conv: 'Qualcuno l\'ha già usato?',
      },
      {
        label: 'Dominio di fiducia',
        descHtml:
          'Qualcuno condivide un link YouTube. Threat riconosce che il dominio è nella tua lista di fiducia e lo lascia passare senza consumare una richiesta.',
        conv: 'Guardate questo video',
      },
    ],
    demoChatAria: 'Esempio di conversazione con Threat',
    textChannel: 'Canale di testo',
    demoWhitelistText: 'Link consentiti dalla tua lista di fiducia',
    stackTitle: 'Come Threat controlla ciò che viene inviato',
    stackIntro:
      'L\'analisi è affidata a VirusTotal e SightEngine. Se lo stesso link o file ricompare, la cache lo ricorda e risponde subito.',
    stack: [
      {
        figure: '70+',
        name: 'VirusTotal',
        desc: 'Più di 70 antivirus controllano link, file, hash e IP. I link accorciati vengono espansi prima dell\'analisi per mostrare la destinazione reale.',
      },
      {
        figure: '5',
        name: 'SightEngine',
        desc: 'Cinque analisi delle immagini: nudità, gore, armi, alcol e contenuti offensivi. Puoi regolare la sensibilità in /settings.',
      },
      {
        figure: '7 giorni',
        name: 'Cache',
        desc: 'Se un link o un file è già stato analizzato, non viene interrogato di nuovo: i link restano 7 giorni, i file 30.',
      },
    ],
    commandsTitle: 'I comandi che userai',
    commandsIntro:
      'Queste sono le scorciatoie per controllare lo stato o cambiare qualcosa.',
    commands: [
      {
        name: '/status',
        desc: 'Ti dice cosa sta facendo Threat sul tuo server e se è già tutto pronto. Solo amministratori.',
      },
      {
        name: '/settings',
        desc: 'Apre il pannello per cambiare cosa segnala, quali immagini considera pericolose, se elimina i messaggi e quali domini di fiducia lascia passare.',
      },
      {
        name: '/scan',
        desc: 'Analizza un URL, un file, un hash o un IP quando vuoi.',
      },
      {
        name: '/history',
        desc: 'Le ultime analisi di un canale. Solo moderatori.',
      },
      {
        name: '/help',
        desc: 'L\'elenco completo dei comandi e il significato di ogni avviso.',
      },
    ],
    faqTitle: 'Domande frequenti',
    faqIntro:
      'Cosa sapere prima di invitare Threat sul tuo server.',
    faqs: [
      {
        q: 'Cosa fa esattamente Threat?',
        a: 'Controlla automaticamente link, file e immagini pubblicati sul tuo server. Usa VirusTotal per rilevare malware e phishing e SightEngine per rilevare contenuti NSFW (nudità, gore, armi, alcol e contenuti offensivi). Se trova qualcosa di pericoloso, ti avvisa nel canale. Limita anche gli abusi del bot e avvisa di domini che imitano un marchio reale.',
      },
      {
        q: 'Devo configurare qualcosa dopo averlo invitato?',
        a: 'No. Appena aggiungi Threat al server inizia a controllare i messaggi e ad avvisare nel canale. Non serve creare canali né toccare le impostazioni. Se vuoi cambiare qualcosa, esegui /status per vedere lo stato e /settings per aprire il pannello di configurazione.',
      },
      {
        q: 'Threat elimina i messaggi automaticamente?',
        a: 'Per impostazione predefinita no: avvisa con un messaggio e un\'emoji e lascia il messaggio dov\'è. Se vuoi che elimini malware e contenuti NSFW confermati, attiva la modalità rigorosa in /settings, sezione Moderazione. Alcol, armi e link sospetti non vengono mai eliminati.',
      },
      {
        q: 'Cosa succede se il bot sbaglia?',
        a: 'Se avvisa di un dominio di cui ti fidi, aggiungilo in /settings, sezione Domini non controllati, e Threat smetterà di analizzare i suoi link. Se l\'avviso riguarda un\'immagine, puoi alzare la soglia dei contenuti nella sezione Contenuto.',
      },
      {
        q: 'Threat conserva i miei dati personali?',
        a: 'Conserva solo ciò che serve per funzionare: la configurazione del server e una cache temporanea delle analisi. Non salva messaggi completi, informazioni personali né il contenuto delle conversazioni.',
      },
      {
        q: 'Quanto costa usare Threat?',
        a: 'Nulla. Threat è gratuito, senza piani a pagamento né funzioni riservate.',
      },
    ],
    ctaTitle: 'Aggiungi Threat al tuo server',
    ctaIntroHtml:
      'Invitalo: inizia subito a controllare i messaggi e avvisa nel canale se rileva qualcosa. Non c\'è nulla da configurare; con <code class="code code-night">/status</code> vedi lo stato.',
    ctaGithub: 'Vedi il codice su GitHub',
    ctaNote: 'Gratuito, senza piani a pagamento. Open source con licenza AGPL-3.0',
    descMalHtml: `Analizzato ${STRONG}1</strong> elemento:<br/>{CHECK} Sicuri: ${STRONG}0</strong><br/>{WARN} Malevoli: ${STRONG}1</strong>`,
    descNsfwHtml: `Analizzato ${STRONG}1</strong> elemento:<br/>{CHECK} Sicuri: ${STRONG}0</strong><br/>{NSFW} NSFW: ${STRONG}1</strong>`,
    descSafeHtml: `Analizzato ${STRONG}1</strong> elemento:<br/>{CHECK} Sicuri: ${STRONG}1</strong>`,
    nsfwDetailHtml: `Nudità ${STRONG}72%</strong>, Armi ${STRONG}55%</strong>`,
  },
};

export { DEMO_URLS };
