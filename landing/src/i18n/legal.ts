import type { Lang } from './config';

export interface LegalBlock {
  heading: string;
  html: string;
}

export interface LegalDoc {
  title: string;
  description: string;
  heading: string;
  back: string;
  updatedHtml: string;
  blocks: LegalBlock[];
}

export type LegalLang = Exclude<Lang, 'es'>;

export interface LegalContent {
  privacy: LegalDoc;
  terms: LegalDoc;
}

export const legalContent: Record<LegalLang, LegalContent> = {
  en: {
    privacy: {
      title: 'Privacy Policy — Threat',
      description:
        'What data the Threat Discord bot collects, how it stores that data and what rights you have as a user.',
      heading: 'Privacy policy',
      back: 'Back',
      updatedHtml: '<strong>Last updated:</strong> October 2026',
      blocks: [
        {
          heading: '1. Data we collect',
          html: `<p>Threat processes this data to run its security checks:</p>
<ul>
<li><strong>URLs and links</strong> sent in messages, for threat analysis through VirusTotal.</li>
<li><strong>IP addresses</strong> taken from URLs, for reputation checks through VirusTotal. Retention: 7 days.</li>
<li><strong>Attachments</strong> (images and documents), checked for NSFW content and malware.</li>
<li><strong>Server, channel and user IDs</strong>, needed to configure the bot.</li>
<li><strong>SHA-256 hashes</strong> of analysed files, stored in the cache so the same file isn't analysed twice.</li>
<li><strong>Activity history</strong>: timestamps of each analysis requested by a user, used to rate-limit the bot. Retention: 1 hour in RAM, persisted across bot restarts.</li>
</ul>`,
        },
        {
          heading: '2. Storage',
          html: `<p>Data is stored locally:</p>
<ul>
<li><strong>SQLite</strong>: analysis cache (URLs/IPs: 7 days, hashes/NSFW: 30 days) and server configuration: log channel, trusted domains, content modes and limits. The configuration persists until the user changes it or removes the bot from the server. The <code>data.json</code> file holds the runtime state (API quota counters and usage history for rate-limiting) and is reloaded when the bot restarts. It also holds a backup from an earlier migration.</li>
<li><strong>RAM</strong>: temporary cache that expires after 1 hour (maximum 100,000 entries).</li>
</ul>`,
        },
        {
          heading: '3. Third-party services',
          html: `<p>Threat uses external APIs to analyse content:</p>
<ul>
<li><strong>VirusTotal</strong>: URL and file analysis. Its <a href="https://support.virustotal.com/hc/en-us/articles/115002168385-Privacy-Policy" target="_blank" rel="noopener">privacy policy</a> applies to the data sent.</li>
<li><strong>SightEngine</strong>: NSFW detection in images.</li>
<li><strong>Discord</strong>: the bot runs on the Discord platform. Its <a href="https://discord.com/privacy" target="_blank" rel="noopener">privacy policy</a> applies to your interaction with the bot.</li>
<li><strong>Cloudflare</strong>: hosts this website. Its <a href="https://www.cloudflare.com/privacypolicy/" target="_blank" rel="noopener">privacy policy</a> applies to that data.</li>
</ul>`,
        },
        {
          heading: '4. Retention and deletion',
          html: `<p>Cached data expires on its own after the periods above. Removing Threat from a server immediately deletes that server's configuration, its infractions and its event log. Cached analysis data stays until it expires.</p>
<p>When a user posts content that is detected as a threat, their user ID is linked to the specific URL or hash that triggered the alert (infractions system) and stored in a dedicated database table. These records are purged automatically after <strong>90 days</strong>. That lets server administrators identify repeat offenders.</p>`,
        },
        {
          heading: '5. Your rights',
          html: `<p>As a user, you may:</p>
<ul>
<li>Ask what data is stored about your user.</li>
<li>Ask us to delete your data from the cache.</li>
<li>Remove Threat from your server, which deletes the associated configuration.</li>
</ul>
<p>To use any of these rights, contact imsh4d0w_ through Discord.</p>`,
        },
        {
          heading: '6. Contact',
          html: `<p>Questions about this privacy policy? Send imsh4d0w_ a direct message on Discord.</p>`,
        },
        {
          heading: '7. Legal basis',
          html: `<p>Data processing is based on:</p>
<ul>
<li><strong>Consent</strong>: by inviting and using Threat on your server, you agree to the data processing described in this policy.</li>
<li><strong>Legitimate interest</strong>: Threat processes URLs and files solely to provide the security service requested by the server.</li>
</ul>`,
        },
        {
          heading: '8. International transfers',
          html: `<p>Threat uses third-party services located in the United States (VirusTotal, SightEngine and Cloudflare). By using the bot, you agree that the data needed for analysis may be transferred to and processed on servers outside your country of residence.</p>`,
        },
        {
          heading: '9. Analytics and cookies',
          html: `<p>This website does not use cookies or its own analytics tools.</p>`,
        },
      ],
    },
    terms: {
      title: 'Terms of Service — Threat',
      description:
        'Terms of service of the Threat Discord bot. Using Threat means you accept our conditions of use and limitations of liability.',
      heading: 'Terms of service',
      back: 'Back',
      updatedHtml: '<strong>Last updated:</strong> October 2026',
      blocks: [
        {
          heading: '1. Acceptance of the terms',
          html: `<p>By inviting and using Threat on your Discord server, you accept these terms of service in full. If you disagree with any part of them, you must not use the bot.</p>`,
        },
        {
          heading: '2. Service description',
          html: `<p>Threat is a security bot for Discord that provides:</p>
<ul>
<li>URL analysis through VirusTotal.</li>
<li>File analysis by hash and by real content, not by extension.</li>
<li>NSFW detection in images through SightEngine.</li>
<li>Detection of domains that impersonate well-known brands (phishing).</li>
<li>Usage limits to prevent abuse, with configurable values.</li>
<li>A list of trusted domains that are not analysed.</li>
<li>Logging of threats in configurable log channels.</li>
</ul>`,
        },
        {
          heading: '3. Responsible use',
          html: `<p>When you use Threat, you agree:</p>
<ul>
<li>Not to use the bot to harass, stalk or violate Discord's terms of service.</li>
<li>Not to attempt to manipulate, sabotage or reverse engineer the bot.</li>
<li>Not to intentionally send malicious content to test the bot without proper precautions.</li>
<li>Not to use the bot on servers that promote illegal or harmful content.</li>
</ul>`,
        },
        {
          heading: '4. Limitation of liability',
          html: `<p>Threat is provided "as is", without warranties of any kind. The Threat team is not liable for:</p>
<ul>
<li>False positives or false negatives in threat detection.</li>
<li>Damages arising from the use of, or inability to use, the bot.</li>
<li>Malicious content not detected by third-party analysis services.</li>
<li>Service interruptions due to API limits, maintenance or technical failures.</li>
</ul>`,
        },
        {
          heading: '5. Termination',
          html: `<p>We reserve the right to restrict or deny access to Threat to any server or user that violates these terms, without prior notice and without liability.</p>`,
        },
        {
          heading: '6. Contact',
          html: `<p>For any questions about these terms, contact imsh4d0w_ through Discord.</p>`,
        },
        {
          heading: '7. Intellectual property',
          html: `<p>Threat is licensed under the <a href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" rel="noopener">GNU Affero General Public License v3.0</a>. You may view, copy and use the source code, but any modification or distribution must keep this same licence. You may create a private fork and use it without issue; the obligation to publish your version arises when you distribute it or offer it as a service to third parties.</p>`,
        },
        {
          heading: '8. Changes',
          html: `<p>We reserve the right to modify these terms at any time. Changes take effect when published on this page. Continued use of Threat after the changes implies acceptance of the new terms.</p>`,
        },
      ],
    },
  },

  pt: {
    privacy: {
      title: 'Política de Privacidade — Threat',
      description:
        'O que o bot Threat para Discord coleta, como guarda os dados e quais direitos você tem como usuário.',
      heading: 'Política de privacidade',
      back: 'Voltar',
      updatedHtml: '<strong>Última atualização:</strong> Outubro de 2026',
      blocks: [
        {
          heading: '1. Dados que coletamos',
          html: `<p>O Threat processa estes dados para fazer as verificações de segurança:</p>
<ul>
<li><strong>URLs e links</strong> enviados em mensagens, para análise de ameaças via VirusTotal.</li>
<li><strong>Endereços IP</strong> retirados das URLs, para verificação de reputação via VirusTotal. Guardamos por 7 dias.</li>
<li><strong>Anexos</strong> (imagens e documentos), verificados em busca de NSFW e malware.</li>
<li><strong>IDs de servidor, canais e usuários</strong>, necessários para configurar o bot.</li>
<li><strong>Hashes SHA-256</strong> dos arquivos analisados, guardados em cache para não repetir a análise.</li>
<li><strong>Histórico de atividade</strong>: data e hora de cada análise solicitada por um usuário, usadas para limitar abusos do bot. Retenção: 1 hora na RAM, persistido entre reinicializações do bot.</li>
</ul>`,
        },
        {
          heading: '2. Armazenamento',
          html: `<p>Os dados são armazenados localmente em:</p>
<ul>
<li><strong>SQLite</strong>: cache de análises (URLs/IPs: 7 dias, hashes/NSFW: 30 dias) e configuração dos servidores: canal de registro, domínios de confiança, modos e limites de conteúdo. A configuração persiste até que o usuário a altere ou remova o bot do servidor. O arquivo <code>data.json</code> guarda o estado em execução (contadores de cota das APIs e histórico de uso para limitar abusos) e é recarregado quando o bot reinicia. Também mantém o backup de uma migração anterior.</li>
<li><strong>RAM</strong>: cache temporário que expira em 1 hora (máximo de 100.000 entradas).</li>
</ul>`,
        },
        {
          heading: '3. Serviços de terceiros',
          html: `<p>O Threat utiliza APIs externas para a análise de conteúdo:</p>
<ul>
<li><strong>VirusTotal</strong>: análise de URLs e arquivos. Sua <a href="https://support.virustotal.com/hc/en-us/articles/115002168385-Privacy-Policy" target="_blank" rel="noopener">política de privacidade</a> se aplica aos dados enviados.</li>
<li><strong>SightEngine</strong>: detecção de NSFW em imagens.</li>
<li><strong>Discord</strong>: o bot opera dentro da plataforma Discord. Sua <a href="https://discord.com/privacy" target="_blank" rel="noopener">política de privacidade</a> se aplica à interação com o bot.</li>
<li><strong>Cloudflare</strong>: hospeda este site. Sua <a href="https://www.cloudflare.com/privacypolicy/" target="_blank" rel="noopener">política de privacidade</a> se aplica a esses dados.</li>
</ul>`,
        },
        {
          heading: '4. Retenção e exclusão',
          html: `<p>Os dados em cache expiram sozinhos nos prazos indicados. Remover o Threat de um servidor exclui na hora a configuração, as infrações e o registro de eventos desse servidor. Os dados de análise em cache ficam até expirarem.</p>
<p>Quando um usuário envia algo detectado como ameaça, o ID dele fica ligado à URL ou ao hash que disparou o alerta (sistema de infrações), numa tabela própria do banco de dados. Esses registros são apagados automaticamente após <strong>90 dias</strong>, para que os administradores do servidor possam identificar reincidentes.</p>`,
        },
        {
          heading: '5. Seus direitos',
          html: `<p>Você pode:</p>
<ul>
<li>Pedir informações sobre os dados guardados referentes ao seu usuário.</li>
<li>Pedir a exclusão dos seus dados do cache.</li>
<li>Remover o Threat do seu servidor, o que apaga a configuração associada.</li>
</ul>
<p>Para exercer qualquer um desses direitos, fale com imsh4d0w_ pelo Discord.</p>`,
        },
        {
          heading: '6. Contato',
          html: `<p>Dúvidas sobre esta política de privacidade? Mande uma mensagem direta para imsh4d0w_ no Discord.</p>`,
        },
        {
          heading: '7. Base legal',
          html: `<p>O tratamento de dados se baseia em:</p>
<ul>
<li><strong>Consentimento</strong>: ao convidar e usar o Threat no seu servidor, você aceita o processamento de dados descrito nesta política.</li>
<li><strong>Interesse legítimo</strong>: o Threat processa URLs e arquivos apenas para oferecer o serviço de segurança solicitado pelo servidor.</li>
</ul>`,
        },
        {
          heading: '8. Transferências internacionais',
          html: `<p>O Threat utiliza serviços de terceiros localizados nos Estados Unidos (VirusTotal, SightEngine e Cloudflare). Ao usar o bot, você aceita que os dados necessários para a análise possam ser transferidos e processados em servidores fora do seu país de residência.</p>`,
        },
        {
          heading: '9. Análise e cookies',
          html: `<p>Este site não usa cookies nem ferramentas próprias de análise.</p>`,
        },
      ],
    },
    terms: {
      title: 'Termos de Serviço — Threat',
      description:
        'Termos de serviço do bot Threat para Discord. Ao usar o Threat você aceita nossas condições de uso e limitações de responsabilidade.',
      heading: 'Termos de serviço',
      back: 'Voltar',
      updatedHtml: '<strong>Última atualização:</strong> Outubro de 2026',
      blocks: [
        {
          heading: '1. Aceitação dos termos',
          html: `<p>Ao convidar e usar o Threat no seu servidor do Discord, você aceita estes termos de serviço por completo. Se não concordar com alguma parte, não use o bot.</p>`,
        },
        {
          heading: '2. Descrição do serviço',
          html: `<p>O Threat é um bot de segurança para Discord que oferece:</p>
<ul>
<li>Análise de URLs via VirusTotal.</li>
<li>Análise de arquivos pelo hash e pelo conteúdo real, não pela extensão.</li>
<li>Detecção de NSFW em imagens via SightEngine.</li>
<li>Detecção de domínios que se passam por marcas conhecidas (phishing).</li>
<li>Limites de uso para evitar abusos, com valores configuráveis.</li>
<li>Lista de domínios de confiança, que não são analisados.</li>
<li>Registro de ameaças em canais de log configuráveis.</li>
</ul>`,
        },
        {
          heading: '3. Uso responsável',
          html: `<p>Ao usar o Threat, você concorda em:</p>
<ul>
<li>Não usar o bot para assediar, perseguir ou violar os termos de serviço do Discord.</li>
<li>Não tentar manipular, sabotar ou fazer engenharia reversa do bot.</li>
<li>Não enviar intencionalmente conteúdo malicioso para testar o bot sem as devidas precauções.</li>
<li>Não usar o bot em servidores que promovam conteúdo ilegal ou prejudicial.</li>
</ul>`,
        },
        {
          heading: '4. Limitação de responsabilidade',
          html: `<p>O Threat é fornecido "como está", sem garantias de qualquer tipo. A equipe do Threat não se responsabiliza por:</p>
<ul>
<li>Falsos positivos ou falsos negativos na detecção de ameaças.</li>
<li>Danos decorrentes do uso ou da impossibilidade de uso do bot.</li>
<li>Conteúdo malicioso não detectado pelos serviços de análise de terceiros.</li>
<li>Interrupções do serviço devido a limites de API, manutenção ou falhas técnicas.</li>
</ul>`,
        },
        {
          heading: '5. Encerramento',
          html: `<p>Reservamo-nos o direito de restringir ou negar o acesso ao Threat a qualquer servidor ou usuário que viole estes termos, sem aviso prévio nem responsabilidade.</p>`,
        },
        {
          heading: '6. Contato',
          html: `<p>Para qualquer dúvida sobre estes termos, fale com imsh4d0w_ pelo Discord.</p>`,
        },
        {
          heading: '7. Propriedade intelectual',
          html: `<p>O Threat está licenciado sob a <a href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" rel="noopener">GNU Affero General Public License v3.0</a>. Você pode ver, copiar e usar o código-fonte, mas qualquer alteração ou distribuição precisa manter esta mesma licença. Você pode criar um fork privado e usá-lo sem problema; a obrigação de publicar sua versão surge ao distribuí-la ou oferecê-la como serviço a terceiros.</p>`,
        },
        {
          heading: '8. Alterações',
          html: `<p>Reservamo-nos o direito de modificar estes termos a qualquer momento. As alterações entram em vigor ao serem publicadas nesta página. O uso contínuo do Threat após as mudanças implica a aceitação dos novos termos.</p>`,
        },
      ],
    },
  },

  fr: {
    privacy: {
      title: 'Politique de confidentialité — Threat',
      description:
        "Quelles données le bot Discord Threat collecte, comment elles sont stockées et quels sont vos droits.",
      heading: 'Politique de confidentialité',
      back: 'Retour',
      updatedHtml: '<strong>Dernière mise à jour :</strong> Octobre 2026',
      blocks: [
        {
          heading: '1. Données que nous collectons',
          html: `<p>Threat traite ces données pour assurer le service de sécurité :</p>
<ul>
<li><strong>URLs et liens</strong> envoyés dans les messages, pour l'analyse des menaces via VirusTotal.</li>
<li><strong>Adresses IP</strong> extraites des URLs, pour vérifier leur réputation via VirusTotal. Conservation : 7 jours.</li>
<li><strong>Pièces jointes</strong> (images et documents), analysées pour détecter le NSFW et les malwares.</li>
<li><strong>IDs de serveur, de salons et d'utilisateurs</strong>, nécessaires à la configuration du bot.</li>
<li><strong>Hashes SHA-256</strong> des fichiers analysés, pour le cache et pour éviter de refaire l'analyse.</li>
<li><strong>Historique d'activité</strong> : horodatage de chaque analyse demandée par un utilisateur, pour limiter les abus du bot. Conservation : 1 heure en RAM, conservé entre les redémarrages du bot.</li>
</ul>`,
        },
        {
          heading: '2. Stockage',
          html: `<p>Les données sont stockées localement dans :</p>
<ul>
<li><strong>SQLite</strong> : cache d'analyses (URLs/IPs : 7 jours, hashes/NSFW : 30 jours) et configuration des serveurs : salon de journalisation, domaines de confiance, modes et limites de contenu. La configuration persiste jusqu'à ce que l'utilisateur la modifie ou retire le bot du serveur. Le fichier <code>data.json</code> conserve l'état d'exécution (compteurs de quota des APIs et historique d'utilisation pour limiter les abus) et est rechargé au redémarrage du bot. Il garde aussi la sauvegarde d'une migration antérieure.</li>
<li><strong>RAM</strong> : cache temporaire qui expire au bout d'1 heure (maximum 100 000 entrées).</li>
</ul>`,
        },
        {
          heading: '3. Services tiers',
          html: `<p>Threat utilise des APIs externes pour l'analyse de contenu :</p>
<ul>
<li><strong>VirusTotal</strong> : analyse d'URLs et de fichiers. Sa <a href="https://support.virustotal.com/hc/en-us/articles/115002168385-Privacy-Policy" target="_blank" rel="noopener">politique de confidentialité</a> s'applique aux données envoyées.</li>
<li><strong>SightEngine</strong> : détection NSFW dans les images.</li>
<li><strong>Discord</strong> : le bot fonctionne au sein de la plateforme Discord. Sa <a href="https://discord.com/privacy" target="_blank" rel="noopener">politique de confidentialité</a> s'applique à l'interaction avec le bot.</li>
<li><strong>Cloudflare</strong> : héberge ce site. Sa <a href="https://www.cloudflare.com/privacypolicy/" target="_blank" rel="noopener">politique de confidentialité</a> s'applique à ces données.</li>
</ul>`,
        },
        {
          heading: '4. Conservation et suppression',
          html: `<p>Les données en cache expirent d'elles-mêmes selon les délais indiqués. Quand Threat est retiré d'un serveur, sa configuration, ses infractions et le journal d'événements de ce serveur sont supprimés tout de suite. Les données d'analyse en cache restent jusqu'à leur expiration.</p>
<p>Lorsqu'un utilisateur envoie un contenu détecté comme une menace, son ID utilisateur est lié à l'URL ou au hash précis qui a déclenché l'alerte (système d'infractions), dans une table dédiée de la base de données. Ces enregistrements sont purgés automatiquement au bout de <strong>90 jours</strong>, ce qui permet aux administrateurs du serveur de repérer les récidivistes.</p>`,
        },
        {
          heading: '5. Vos droits',
          html: `<p>Vous pouvez :</p>
<ul>
<li>Demander quelles données sont stockées au sujet de votre utilisateur.</li>
<li>Demander la suppression de vos données du cache.</li>
<li>Retirer Threat de votre serveur, ce qui efface la configuration associée.</li>
</ul>
<p>Pour exercer ces droits, contactez imsh4d0w_ via Discord.</p>`,
        },
        {
          heading: '6. Contact',
          html: `<p>Pour toute question sur cette politique de confidentialité, contactez imsh4d0w_ par message privé sur Discord.</p>`,
        },
        {
          heading: '7. Base légale',
          html: `<p>Le traitement des données repose sur :</p>
<ul>
<li><strong>Le consentement</strong> : en invitant et en utilisant Threat sur votre serveur, vous acceptez le traitement des données décrit dans cette politique.</li>
<li><strong>L'intérêt légitime</strong> : Threat traite les URLs et les fichiers uniquement pour fournir le service de sécurité demandé par le serveur.</li>
</ul>`,
        },
        {
          heading: '8. Transferts internationaux',
          html: `<p>Threat utilise des services tiers situés aux États-Unis (VirusTotal, SightEngine et Cloudflare). En utilisant le bot, vous acceptez que les données nécessaires à l'analyse soient transférées et traitées sur des serveurs situés en dehors de votre pays de résidence.</p>`,
        },
        {
          heading: '9. Analyse et cookies',
          html: `<p>Ce site n'utilise ni cookies ni outils d'analyse qui lui soient propres.</p>`,
        },
      ],
    },
    terms: {
      title: "Conditions d'utilisation — Threat",
      description:
        "Conditions d'utilisation du bot Discord Threat. En utilisant Threat, vous acceptez nos conditions d'utilisation et nos limitations de responsabilité.",
      heading: "Conditions d'utilisation",
      back: 'Retour',
      updatedHtml: '<strong>Dernière mise à jour :</strong> Octobre 2026',
      blocks: [
        {
          heading: '1. Acceptation des conditions',
          html: `<p>En invitant et en utilisant Threat sur votre serveur Discord, vous acceptez l'intégralité de ces conditions d'utilisation. Si vous n'êtes pas d'accord avec une partie de celles-ci, vous ne devez pas utiliser le bot.</p>`,
        },
        {
          heading: '2. Description du service',
          html: `<p>Threat est un bot de sécurité pour Discord qui fournit :</p>
<ul>
<li>L'analyse d'URLs via VirusTotal.</li>
<li>L'analyse de fichiers par leur hash et par leur contenu réel, et non par leur extension.</li>
<li>La détection NSFW dans les images via SightEngine.</li>
<li>La détection de domaines qui usurpent des marques connues (phishing).</li>
<li>Des limites d'utilisation pour éviter les abus, avec des valeurs configurables.</li>
<li>Une liste de domaines de confiance, qui ne sont pas analysés.</li>
<li>La journalisation des menaces dans des salons de log configurables.</li>
</ul>`,
        },
        {
          heading: '3. Utilisation responsable',
          html: `<p>En tant qu'utilisateur de Threat, vous vous engagez à :</p>
<ul>
<li>Ne pas utiliser le bot pour harceler, traquer ou enfreindre les conditions d'utilisation de Discord.</li>
<li>Ne pas tenter de manipuler, saboter ou faire de l'ingénierie inverse du bot.</li>
<li>Ne pas envoyer intentionnellement de contenu malveillant pour tester le bot sans les précautions nécessaires.</li>
<li>Ne pas utiliser le bot sur des serveurs qui promeuvent des contenus illégaux ou nuisibles.</li>
</ul>`,
        },
        {
          heading: '4. Limitation de responsabilité',
          html: `<p>Threat est fourni « tel quel », sans garantie d'aucune sorte. L'équipe de Threat n'est pas responsable :</p>
<ul>
<li>Des faux positifs ou faux négatifs dans la détection des menaces.</li>
<li>Des dommages résultant de l'utilisation ou de l'impossibilité d'utiliser le bot.</li>
<li>Du contenu malveillant non détecté par les services d'analyse tiers.</li>
<li>Des interruptions de service dues aux limites d'API, à la maintenance ou à des pannes techniques.</li>
</ul>`,
        },
        {
          heading: '5. Résiliation',
          html: `<p>Nous nous réservons le droit de restreindre ou de refuser l'accès à Threat à tout serveur ou utilisateur qui enfreint ces conditions, sans préavis ni responsabilité.</p>`,
        },
        {
          heading: '6. Contact',
          html: `<p>Pour toute question sur ces conditions, contactez imsh4d0w_ via Discord.</p>`,
        },
        {
          heading: '7. Propriété intellectuelle',
          html: `<p>Threat est distribué sous la <a href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" rel="noopener">GNU Affero General Public License v3.0</a>. Vous pouvez consulter, copier et utiliser le code source, mais toute modification ou distribution doit conserver cette même licence. Vous pouvez créer un fork privé et l'utiliser sans problème ; l'obligation de publier votre version naît lorsque vous la distribuez ou l'offrez comme service à des tiers.</p>`,
        },
        {
          heading: '8. Modifications',
          html: `<p>Nous nous réservons le droit de modifier ces conditions à tout moment. Les modifications prennent effet dès leur publication sur cette page. L'utilisation continue de Threat après les changements vaut acceptation des nouvelles conditions.</p>`,
        },
      ],
    },
  },

  de: {
    privacy: {
      title: 'Datenschutzerklärung — Threat',
      description:
        'Datenschutzerklärung des Discord-Bots Threat. Erfahre, welche Daten wir erheben, wie wir sie speichern und welche Rechte du als Nutzer hast.',
      heading: 'Datenschutzerklärung',
      back: 'Zurück',
      updatedHtml: '<strong>Zuletzt aktualisiert:</strong> Oktober 2026',
      blocks: [
        {
          heading: '1. Erhobene Daten',
          html: `<p>Threat verarbeitet diese Daten, um den Sicherheitsdienst zu betreiben:</p>
<ul>
<li><strong>URLs und Links</strong> aus Nachrichten, zur Bedrohungsanalyse über VirusTotal.</li>
<li><strong>IP-Adressen</strong> aus URLs, für die Reputationsprüfung über VirusTotal. Aufbewahrung: 7 Tage.</li>
<li><strong>Anhänge</strong> (Bilder und Dokumente), die auf NSFW-Inhalte und Malware geprüft werden.</li>
<li><strong>Server-, Kanal- und Benutzer-IDs</strong>, die für die Konfiguration des Bots nötig sind.</li>
<li><strong>SHA-256-Hashes</strong> analysierter Dateien, im Cache gespeichert, damit dieselbe Datei nicht zweimal analysiert wird.</li>
<li><strong>Aktivitätsverlauf</strong>: Zeitstempel jeder von einem Benutzer angeforderten Analyse, um die Nutzung des Bots zu begrenzen. Aufbewahrung: 1 Stunde im RAM, über Neustarts des Bots hinweg erhalten.</li>
</ul>`,
        },
        {
          heading: '2. Speicherung',
          html: `<p>Die Daten werden lokal gespeichert in:</p>
<ul>
<li><strong>SQLite</strong>: Analyse-Cache (URLs/IPs: 7 Tage, Hashes/NSFW: 30 Tage) und Serverkonfiguration: Log-Kanal, vertrauenswürdige Domains, Inhaltsmodi und -grenzen. Die Konfiguration bleibt bestehen, bis der Benutzer sie ändert oder den Bot vom Server entfernt. Die Datei <code>data.json</code> speichert den Laufzeitzustand (API-Kontingentzähler und Nutzungsverlauf zur Missbrauchsbegrenzung) und wird beim Neustart des Bots neu geladen. Sie enthält außerdem eine Sicherung einer früheren Migration.</li>
<li><strong>RAM</strong>: temporärer Cache mit einer Ablaufzeit von 1 Stunde (höchstens 100.000 Einträge).</li>
</ul>`,
        },
        {
          heading: '3. Dienste Dritter',
          html: `<p>Threat nutzt externe APIs zur Inhaltsanalyse:</p>
<ul>
<li><strong>VirusTotal</strong>: Analyse von URLs und Dateien. Für die übermittelten Daten gilt die <a href="https://support.virustotal.com/hc/en-us/articles/115002168385-Privacy-Policy" target="_blank" rel="noopener">Datenschutzerklärung</a> von VirusTotal.</li>
<li><strong>SightEngine</strong>: NSFW-Erkennung in Bildern.</li>
<li><strong>Discord</strong>: der Bot arbeitet innerhalb der Discord-Plattform. Für die Interaktion mit dem Bot gilt die <a href="https://discord.com/privacy" target="_blank" rel="noopener">Datenschutzerklärung</a> von Discord.</li>
<li><strong>Cloudflare</strong>: hostet diese Website. Für diese Daten gilt die <a href="https://www.cloudflare.com/privacypolicy/" target="_blank" rel="noopener">Datenschutzerklärung</a> von Cloudflare.</li>
</ul>`,
        },
        {
          heading: '4. Aufbewahrung und Löschung',
          html: `<p>Cache-Daten verfallen von selbst nach den genannten Fristen. Wird Threat von einem Server entfernt, werden die Konfiguration, die Verstöße und das Ereignisprotokoll dieses Servers sofort gelöscht. Zwischengespeicherte Analysedaten bleiben bis zu ihrem natürlichen Ablauf.</p>
<p>Wenn ein Benutzer Inhalte sendet, die als Bedrohung erkannt werden, wird seine Benutzer-ID mit der jeweiligen URL oder dem Hash verknüpft, die den Alarm ausgelöst haben (Verstoßsystem), und in einer eigenen Datenbanktabelle gespeichert. Diese Einträge werden automatisch nach <strong>90 Tagen</strong> gelöscht. So können Serveradministratoren Wiederholungstäter erkennen.</p>`,
        },
        {
          heading: '5. Deine Rechte',
          html: `<p>Du kannst:</p>
<ul>
<li>Auskunft über die zu deinem Benutzer gespeicherten Daten verlangen.</li>
<li>Die Löschung deiner Daten aus dem Cache zu verlangen.</li>
<li>Threat von deinem Server zu entfernen, wodurch die zugehörige Konfiguration gelöscht wird.</li>
</ul>
<p>Um diese Rechte auszuüben, kontaktiere imsh4d0w_ über Discord.</p>`,
        },
        {
          heading: '6. Kontakt',
          html: `<p>Bei Fragen zu dieser Datenschutzerklärung schreib imsh4d0w_ eine Direktnachricht auf Discord.</p>`,
        },
        {
          heading: '7. Rechtsgrundlage',
          html: `<p>Die Datenverarbeitung beruht auf:</p>
<ul>
<li><strong>Einwilligung</strong>: durch das Einladen und Nutzen von Threat auf deinem Server stimmst du der in dieser Erklärung beschriebenen Datenverarbeitung zu.</li>
<li><strong>Berechtigtes Interesse</strong>: Threat verarbeitet URLs und Dateien ausschließlich, um den vom Server angefragten Sicherheitsdienst bereitzustellen.</li>
</ul>`,
        },
        {
          heading: '8. Internationale Übermittlungen',
          html: `<p>Threat nutzt Dienste Dritter mit Sitz in den Vereinigten Staaten (VirusTotal, SightEngine und Cloudflare). Durch die Nutzung des Bots stimmst du zu, dass die für die Analyse nötigen Daten auf Server außerhalb deines Wohnsitzlandes übermittelt und dort verarbeitet werden können.</p>`,
        },
        {
          heading: '9. Analyse und Cookies',
          html: `<p>Diese Website verwendet weder Cookies noch eigene Analysemethoden.</p>`,
        },
      ],
    },
    terms: {
      title: 'Nutzungsbedingungen — Threat',
      description:
        'Nutzungsbedingungen des Discord-Bots Threat. Durch die Nutzung von Threat akzeptierst du unsere Nutzungsbedingungen und Haftungsbeschränkungen.',
      heading: 'Nutzungsbedingungen',
      back: 'Zurück',
      updatedHtml: '<strong>Zuletzt aktualisiert:</strong> Oktober 2026',
      blocks: [
        {
          heading: '1. Annahme der Bedingungen',
          html: `<p>Durch das Einladen und Nutzen von Threat auf deinem Discord-Server akzeptierst du diese Nutzungsbedingungen vollständig. Wenn du mit einem Teil davon nicht einverstanden bist, darfst du den Bot nicht nutzen.</p>`,
        },
        {
          heading: '2. Beschreibung des Dienstes',
          html: `<p>Threat ist ein Sicherheitsbot für Discord und bietet:</p>
<ul>
<li>URL-Analyse über VirusTotal.</li>
<li>Dateianalyse anhand des Hashes und des tatsächlichen Inhalts, nicht anhand der Dateiendung.</li>
<li>NSFW-Erkennung in Bildern über SightEngine.</li>
<li>Erkennung von Domains, die bekannte Marken nachahmen (Phishing).</li>
<li>Nutzungsgrenzen zur Missbrauchsvermeidung, mit konfigurierbaren Werten.</li>
<li>Eine Liste vertrauenswürdiger Domains, die nicht analysiert werden.</li>
<li>Protokollierung von Bedrohungen in konfigurierbaren Log-Kanälen.</li>
</ul>`,
        },
        {
          heading: '3. Verantwortungsvolle Nutzung',
          html: `<p>Als Nutzer von Threat stimmst du zu:</p>
<ul>
<li>Den Bot nicht zu belästigen, zu stalken oder die Nutzungsbedingungen von Discord zu verletzen.</li>
<li>Den Bot nicht zu manipulieren, zu sabotieren oder rückzuentwickeln.</li>
<li>Ohne entsprechende Vorsichtsmaßnahmen keine bösartigen Inhalte absichtlich zum Testen des Bots zu senden.</li>
<li>Den Bot nicht auf Servern einzusetzen, die illegale oder schädliche Inhalte fördern.</li>
</ul>`,
        },
        {
          heading: '4. Haftungsbeschränkung',
          html: `<p>Threat wird „wie besehen" bereitgestellt, ohne Gewährleistung jeglicher Art. Das Threat-Team haftet nicht für:</p>
<ul>
<li>Falschpositive oder falschnegative Ergebnisse bei der Bedrohungserkennung.</li>
<li>Schäden aus der Nutzung oder der Unmöglichkeit der Nutzung des Bots.</li>
<li>Bösartige Inhalte, die von Analyse-Diensten Dritter nicht erkannt werden.</li>
<li>Dienstunterbrechungen durch API-Grenzen, Wartung oder technische Störungen.</li>
</ul>`,
        },
        {
          heading: '5. Kündigung',
          html: `<p>Wir behalten uns das Recht vor, jedem Server oder Benutzer, der gegen diese Bedingungen verstößt, den Zugang zu Threat ohne Vorankündigung und ohne Haftung zu beschränken oder zu verweigern.</p>`,
        },
        {
          heading: '6. Kontakt',
          html: `<p>Bei Fragen zu diesen Bedingungen kontaktiere imsh4d0w_ über Discord.</p>`,
        },
        {
          heading: '7. Geistiges Eigentum',
          html: `<p>Threat steht unter der <a href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" rel="noopener">GNU Affero General Public License v3.0</a>. Du darfst den Quellcode ansehen, kopieren und nutzen, aber jede Änderung oder Weitergabe muss unter derselben Lizenz stehen. Du kannst einen privaten Fork erstellen und ohne Weiteres nutzen; die Pflicht, deine Version zu veröffentlichen, entsteht erst, wenn du sie weitergibst oder als Dienst für Dritte anbietest.</p>`,
        },
        {
          heading: '8. Änderungen',
          html: `<p>Wir behalten uns das Recht vor, diese Bedingungen jederzeit zu ändern. Änderungen treten mit ihrer Veröffentlichung auf dieser Seite in Kraft. Die weitere Nutzung von Threat nach den Änderungen gilt als Zustimmung zu den neuen Bedingungen.</p>`,
        },
      ],
    },
  },

  it: {
    privacy: {
      title: 'Informativa sulla privacy — Threat',
      description:
        'Quali dati raccoglie il bot Discord Threat, come li conserva e quali diritti hai come utente.',
      heading: 'Informativa sulla privacy',
      back: 'Indietro',
      updatedHtml: '<strong>Ultimo aggiornamento:</strong> Ottobre 2026',
      blocks: [
        {
          heading: '1. Dati che raccogliamo',
          html: `<p>Threat tratta questi dati per fornire il servizio di sicurezza:</p>
<ul>
<li><strong>URL e link</strong> inviati nei messaggi, per l'analisi delle minacce tramite VirusTotal.</li>
<li><strong>Indirizzi IP</strong> estratti dagli URL, per controllarne la reputazione tramite VirusTotal. Conservazione: 7 giorni.</li>
<li><strong>Allegati</strong> (immagini e documenti), controllati per rilevare NSFW e malware.</li>
<li><strong>ID di server, canali e utenti</strong>, necessari alla configurazione del bot.</li>
<li><strong>Hash SHA-256</strong> dei file analizzati, per la cache e per evitare di ripetere l'analisi.</li>
<li><strong>Cronologia attività</strong>: data e ora di ogni analisi richiesta da un utente, usate per limitare gli abusi del bot. Conservazione: 1 ora in RAM, mantenuta tra i riavvii del bot.</li>
</ul>`,
        },
        {
          heading: '2. Archiviazione',
          html: `<p>I dati sono archiviati localmente in:</p>
<ul>
<li><strong>SQLite</strong>: cache delle analisi (URL/IP: 7 giorni, hash/NSFW: 30 giorni) e configurazione dei server: canale di log, domini di fiducia, modalità e limiti dei contenuti. La configurazione resta finché l'utente non la modifica o non rimuove il bot dal server. Il file <code>data.json</code> conserva lo stato in esecuzione (contatori di quota delle API e cronologia d'uso per limitare gli abusi) e viene ricaricato al riavvio del bot. Contiene anche il backup di una migrazione precedente.</li>
<li><strong>RAM</strong>: cache temporanea che scade dopo 1 ora (massimo 100.000 voci).</li>
</ul>`,
        },
        {
          heading: '3. Servizi di terze parti',
          html: `<p>Threat utilizza API esterne per l'analisi dei contenuti:</p>
<ul>
<li><strong>VirusTotal</strong>: analisi di URL e file. La sua <a href="https://support.virustotal.com/hc/en-us/articles/115002168385-Privacy-Policy" target="_blank" rel="noopener">informativa sulla privacy</a> si applica ai dati inviati.</li>
<li><strong>SightEngine</strong>: rilevamento NSFW nelle immagini.</li>
<li><strong>Discord</strong>: il bot opera all'interno della piattaforma Discord. La sua <a href="https://discord.com/privacy" target="_blank" rel="noopener">informativa sulla privacy</a> si applica all'interazione con il bot.</li>
<li><strong>Cloudflare</strong>: ospita questo sito. La sua <a href="https://www.cloudflare.com/privacypolicy/" target="_blank" rel="noopener">informativa sulla privacy</a> si applica a questi dati.</li>
</ul>`,
        },
        {
          heading: '4. Conservazione e cancellazione',
          html: `<p>I dati in cache scadono da soli nei termini indicati. Quando Threat viene rimosso da un server, configurazione, infrazioni e registro eventi di quel server vengono eliminati subito. I dati di analisi in cache restano fino alla scadenza.</p>
<p>Quando un utente invia contenuti rilevati come minaccia, il suo ID viene collegato all'URL o all'hash che ha fatto scattare l'avviso (sistema di infrazioni) e salvato in una tabella dedicata del database. Questi record vengono eliminati automaticamente dopo <strong>90 giorni</strong>, così gli amministratori del server possono identificare i recidivi.</p>`,
        },
        {
          heading: '5. I tuoi diritti',
          html: `<p>Puoi:</p>
<ul>
<li>Chiedere quali dati sono archiviati per il tuo utente.</li>
<li>Chiedere la cancellazione dei tuoi dati dalla cache.</li>
<li>Rimuovere Threat dal tuo server, il che cancella la configurazione associata.</li>
</ul>
<p>Per esercitare questi diritti, contatta imsh4d0w_ tramite Discord.</p>`,
        },
        {
          heading: '6. Contatti',
          html: `<p>Per domande su questa informativa sulla privacy, contatta imsh4d0w_ con un messaggio diretto su Discord.</p>`,
        },
        {
          heading: '7. Base giuridica',
          html: `<p>Il trattamento dei dati si basa su:</p>
<ul>
<li><strong>Consenso</strong>: invitando e usando Threat sul tuo server, accetti il trattamento dei dati descritto in questa informativa.</li>
<li><strong>Interesse legittimo</strong>: Threat tratta URL e file solo per fornire il servizio di sicurezza richiesto dal server.</li>
</ul>`,
        },
        {
          heading: '8. Trasferimenti internazionali',
          html: `<p>Threat utilizza servizi di terze parti situati negli Stati Uniti (VirusTotal, SightEngine e Cloudflare). Usando il bot, accetti che i dati necessari per l'analisi possano essere trasferiti e trattati su server al di fuori del tuo paese di residenza.</p>`,
        },
        {
          heading: '9. Analisi e cookie',
          html: `<p>Questo sito non utilizza cookie né strumenti di analisi propri.</p>`,
        },
      ],
    },
    terms: {
      title: 'Termini di servizio — Threat',
      description:
        'Termini di servizio del bot Discord Threat. Usando Threat accetti le nostre condizioni d\'uso e le limitazioni di responsabilità.',
      heading: 'Termini di servizio',
      back: 'Indietro',
      updatedHtml: '<strong>Ultimo aggiornamento:</strong> Ottobre 2026',
      blocks: [
        {
          heading: '1. Accettazione dei termini',
          html: `<p>Invitando e utilizzando Threat sul tuo server Discord, accetti integralmente questi termini di servizio. Se non sei d'accordo con una parte, non devi usare il bot.</p>`,
        },
        {
          heading: '2. Descrizione del servizio',
          html: `<p>Threat è un bot di sicurezza per Discord che offre:</p>
<ul>
<li>Analisi di URL tramite VirusTotal.</li>
<li>Analisi dei file tramite hash e contenuto reale, non tramite estensione.</li>
<li>Rilevamento NSFW nelle immagini tramite SightEngine.</li>
<li>Rilevamento di domini che si spacciano per marchi noti (phishing).</li>
<li>Limiti d'uso per prevenire abusi, con valori configurabili.</li>
<li>Una lista di domini di fiducia, che non vengono analizzati.</li>
<li>Registro delle minacce in canali di log configurabili.</li>
</ul>`,
        },
        {
          heading: '3. Uso responsabile',
          html: `<p>Come utente di Threat accetti di:</p>
<ul>
<li>Non usare il bot per molestare, perseguitare o violare i termini di servizio di Discord.</li>
<li>Non tentare di manipolare, sabotare o fare reverse engineering del bot.</li>
<li>Non inviare intenzionalmente contenuti malevoli per testare il bot senza le dovute precauzioni.</li>
<li>Non usare il bot su server che promuovono contenuti illegali o dannosi.</li>
</ul>`,
        },
        {
          heading: '4. Limitazione di responsabilità',
          html: `<p>Threat è fornito "così com'è", senza garanzie di alcun tipo. Il team di Threat non è responsabile per:</p>
<ul>
<li>Falsi positivi o falsi negativi nel rilevamento delle minacce.</li>
<li>Danni derivanti dall'uso o dall'impossibilità di usare il bot.</li>
<li>Contenuti malevoli non rilevati dai servizi di analisi di terze parti.</li>
<li>Interruzioni del servizio dovute a limiti delle API, manutenzione o guasti tecnici.</li>
</ul>`,
        },
        {
          heading: '5. Terminazione',
          html: `<p>Ci riserviamo il diritto di limitare o negare l'accesso a Threat a qualsiasi server o utente che violi questi termini, senza preavviso né responsabilità.</p>`,
        },
        {
          heading: '6. Contatti',
          html: `<p>Per qualsiasi domanda su questi termini, contatta imsh4d0w_ tramite Discord.</p>`,
        },
        {
          heading: '7. Proprietà intellettuale',
          html: `<p>Threat è distribuito con licenza <a href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" rel="noopener">GNU Affero General Public License v3.0</a>. Puoi vedere, copiare e usare il codice sorgente, ma qualsiasi modifica o distribuzione deve mantenere questa stessa licenza. Puoi creare un fork privato e usarlo senza problemi; l'obbligo di pubblicare la tua versione nasce quando la distribuisci o la offri come servizio a terzi.</p>`,
        },
        {
          heading: '8. Modifiche',
          html: `<p>Ci riserviamo il diritto di modificare questi termini in qualsiasi momento. Le modifiche entrano in vigore quando vengono pubblicate su questa pagina. L'uso continuato di Threat dopo le modifiche implica l'accettazione dei nuovi termini.</p>`,
        },
      ],
    },
  },
};
