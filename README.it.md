<p align="center">
  <img src="docs/banner.png" alt="Threat — sicurezza automatica per Discord" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Aggiungi%20a%20Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Aggiungi a Discord" />
  <img src="https://img.shields.io/badge/Sito%20web-141412?style=for-the-badge&logo=googlechrome&logoColor=f2f2f2" alt="Sito web" />
  <img src="https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/discord.py-2.7+-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="discord.py 2.7+" />
  <img src="https://img.shields.io/badge/Licenza-AGPL--3.0-3f3f3f?style=for-the-badge" alt="AGPL-3.0" />
</p>

[Español](README.md) · [English](README.en.md) · [Português](README.pt.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · Italiano

Threat è un bot di sicurezza per Discord. Controlla automaticamente link, file e immagini con VirusTotal e SightEngine, e avvisa nel canale se rileva phishing, malware o contenuti NSFW. Funziona non appena lo aggiungi.

## Cosa fa

- **Link.** Espande i link accorciati e li controlla con VirusTotal. Rileva anche domini che imitano un marchio reale, come `rnicrosoft.com` o `discord.com.evil.io`, senza consumare quota.
- **File.** Cerca malware fino a 32 MB. Il tipo si decide dai byte, non dall'estensione: un `.png` che in realtà è un eseguibile va a VirusTotal.
- **Immagini.** SightEngine rileva nudità, gore, armi, alcol e contenuti offensivi.
- **Nomi ingannevoli.** Doppia estensione (`.pdf.exe`) o un'estensione non corrispondente al contenuto.
- **Nessun falso «sicuro».** Se manca la quota, l'API fallisce o il file è troppo grande, resta come `error`, mai come `seguro`.
- **Modalità rigorosa opzionale.** Per impostazione predefinita si limita ad avvisare. Se attivata, elimina malware e NSFW confermati; i contenuti ristretti (alcol, armi) non vengono mai eliminati.

Verdetti possibili: `seguro`, `sospechoso`, `restringido`, `nsfw`, `malicioso`, `phishing` e `error`. Ogni messaggio riceve una sola reazione, quella del suo risultato più grave.

## Comandi

- **Chiunque:** `/scan`, `/help`, `/about`, `/stats`, `/uptime`, `/ping`
- **Amministrazione:** `/status`, `/settings`
- **Moderazione:** `/history`, `/usercheck`, `/report`, `/warn`, `/warnings`, `/unwarn`, `/timeout`, `/kick`, `/ban`
- **Solo proprietario del bot:** `/eval`, `/reboot`

`/settings` apre il pannello di configurazione del server: avvisi, contenuti, moderazione, canale di log e domini fidati. Clic destro su un messaggio → **Analizza con Threat**.

## Introduzione

```bash
git clone https://github.com/xkbm/Threat-bot.git
cd Threat-bot
uv sync
cp .env.example .env
# modifica .env con il tuo DISCORD_TOKEN e le chiavi API che hai
uv run python bot.py
```

Ti serve [uv](https://docs.astral.sh/uv/) e un bot del [Discord Developer Portal](https://discord.com/developers/applications) con l'intent **Message Content** attivato. Le variabili sono in [`.env.example`](.env.example); solo `DISCORD_TOKEN` è obbligatoria. Senza chiavi di VirusTotal o SightEngine il bot si avvia, ma quei controlli restano come `error`.

## Sviluppo

```bash
uv run python -m compileall -q .
uv run ruff check .
uv run pytest tests -q
```

Ogni push su `main` esegue **Bot Check**; se passa, sincronizza il server e riavvia il bot. Il flusso di un messaggio e le decisioni di design sono in [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md).

Non cancellare `analisis.db*` né `data.json`: contengono configurazione, infrazioni e quote, e sono ignorati da git di proposito.

## Licenza

[GNU Affero General Public License v3.0](LICENSE). Se modifichi Threat e lo offri come servizio, condividi anche le tue modifiche.
