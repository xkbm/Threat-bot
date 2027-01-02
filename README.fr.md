<p align="center">
  <img src="docs/banner.png" alt="Threat — sécurité automatique pour Discord" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Ajouter%20%C3%A0%20Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Ajouter à Discord" />
  <img src="https://img.shields.io/badge/Site%20web-141412?style=for-the-badge&logo=googlechrome&logoColor=f2f2f2" alt="Site web" />
  <img src="https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/discord.py-2.7+-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="discord.py 2.7+" />
  <img src="https://img.shields.io/badge/Licence-AGPL--3.0-3f3f3f?style=for-the-badge" alt="AGPL-3.0" />
</p>

[Español](README.md) · [English](README.en.md) · [Português](README.pt.md) · Français · [Deutsch](README.de.md) · [Italiano](README.it.md)

Threat est un bot de sécurité pour Discord. Il vérifie automatiquement les liens, fichiers et images avec VirusTotal et SightEngine, et alerte sur le canal s'il détecte du phishing, des malwares ou du contenu NSFW. Il fonctionne dès son ajout.

## Ce qu'il fait

- **Liens.** Développe les liens raccourcis et les vérifie avec VirusTotal. Détecte aussi les domaines qui imitent une marque réelle, comme `rnicrosoft.com` ou `discord.com.evil.io`, sans consommer de quota.
- **Fichiers.** Recherche des malwares jusqu'à 32 Mo. Le type est décidé par ses octets, pas par l'extension : un `.png` qui est en réalité un exécutable est envoyé à VirusTotal.
- **Images.** SightEngine détecte la nudité, le gore, les armes, l'alcool et le contenu offensant.
- **Noms trompeurs.** Double extension (`.pdf.exe`) ou une extension qui ne correspond pas au contenu.
- **Pas de faux « sûr ».** S'il n'y a plus de quota, si l'API échoue ou si le fichier est trop gros, le verdict est `error`, jamais `seguro`.
- **Mode strict facultatif.** Par défaut, il signale seulement. Si vous l'activez, il supprime les malwares et contenus NSFW confirmés ; le contenu restreint (alcool, armes) n'est jamais supprimé.

Verdicts possibles : `seguro`, `sospechoso`, `restringido`, `nsfw`, `malicioso`, `phishing` et `error`. Chaque message reçoit une seule réaction : celle de son résultat le plus grave.

## Commandes

- **Tout le monde :** `/scan`, `/help`, `/about`, `/stats`, `/uptime`, `/ping`
- **Administration :** `/status`, `/settings`
- **Modération :** `/history`, `/usercheck`, `/report`, `/warn`, `/warnings`, `/unwarn`, `/timeout`, `/kick`, `/ban`
- **Propriétaire du bot uniquement :** `/eval`, `/reboot`

`/settings` ouvre le panneau de configuration du serveur : alertes, contenu, modération, canal de journalisation et domaines de confiance. Un clic droit sur un message → **Analyser avec Threat**.

## Mise en route

```bash
git clone https://github.com/xkbm/Threat-bot.git
cd Threat-bot
uv sync
cp .env.example .env
# éditez .env avec votre DISCORD_TOKEN et les clés d'API dont vous disposez
uv run python bot.py
```

Il vous faut [uv](https://docs.astral.sh/uv/) et un bot du [Discord Developer Portal](https://discord.com/developers/applications) avec l'intent **Message Content** activé. Les variables se trouvent dans [`.env.example`](.env.example) ; seule `DISCORD_TOKEN` est obligatoire. Sans clés VirusTotal ou SightEngine, le bot démarre, mais ces vérifications restent en `error`.

## Développement

```bash
uv run python -m compileall -q .
uv run ruff check .
uv run pytest tests -q
```

Chaque push sur `main` exécute **Bot Check** ; s'il réussit, le serveur est synchronisé et le bot redémarre. Le flux d'un message et les décisions de conception sont dans [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md).

Ne supprimez pas `analisis.db*` ni `data.json` : ils contiennent la configuration, les infractions et les quotas, et git les ignore volontairement.

## Licence

[GNU Affero General Public License v3.0](LICENSE). Si vous modifiez Threat et le proposez comme service, partagez également vos modifications.
