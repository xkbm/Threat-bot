<p align="center">
  <img src="docs/banner.png" alt="Threat — automatische Sicherheit für Discord" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Zu%20Discord%20hinzuf%C3%BCgen-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Zu Discord hinzufügen" />
  <img src="https://img.shields.io/badge/Website-141412?style=for-the-badge&logo=googlechrome&logoColor=f2f2f2" alt="Website" />
  <img src="https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/discord.py-2.7+-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="discord.py 2.7+" />
  <img src="https://img.shields.io/badge/Lizenz-AGPL--3.0-3f3f3f?style=for-the-badge" alt="AGPL-3.0" />
</p>

[Español](README.md) · [English](README.en.md) · [Português](README.pt.md) · [Français](README.fr.md) · Deutsch · [Italiano](README.it.md)

Threat ist ein Sicherheitsbot für Discord. Er prüft automatisch Links, Dateien und Bilder mit VirusTotal und SightEngine und warnt im Kanal, wenn er Phishing, Malware oder NSFW-Inhalte erkennt. Es funktioniert direkt nach dem Hinzufügen.

## Was es macht

- **Links.** Entwirrt URL-Verkürzer und prüft sie mit VirusTotal. Er erkennt zudem Domains, die eine echte Marke imitieren, wie `rnicrosoft.com` oder `discord.com.evil.io`, ohne Kontingent zu verbrauchen.
- **Dateien.** Sucht bis zu 32 MB nach Malware. Der Typ wird über die Bytes bestimmt, nicht über die Endung: eine `.png`-Datei, die tatsächlich ausführbar ist, geht an VirusTotal.
- **Bilder.** SightEngine erkennt Nacktheit, Gore, Waffen, Alkohol und anstößige Inhalte.
- **Täuschende Namen.** Doppelte Endung (`.pdf.exe`) oder eine Endung, die nicht zum Inhalt passt.
- **Kein falses „sicher“.** Fehlt das Kontingent, schlägt die API ab oder ist die Datei zu groß, bleibt es bei `error`, nie bei `sicher`.
- **Optionaler Strengmodus.** Standardmäßig wird nur gewarnt. Wenn du ihn aktivierst, werden bestätigte Malware und NSFW gelöscht; eingeschränkte Inhalte (Alkohol, Waffen) werden nie gelöscht.

Mögliche Verdikte: `sicher`, `verdächtig`, `eingeschränkt`, `nsfw`, `bösartig`, `phishing` und `error`. Jede Nachricht erhält genau eine Reaktion: die ihres schwerwiegendsten Ergebnisses.

## Befehle

- **Jeder:** `/scan`, `/help`, `/about`, `/stats`, `/uptime`, `/ping`
- **Administration:** `/status`, `/settings`
- **Moderation:** `/history`, `/usercheck`, `/report`, `/warn`, `/warnings`, `/unwarn`, `/timeout`, `/kick`, `/ban`
- **Nur Bot-Besitzer:** `/eval`, `/reboot`

`/settings` öffnet das Server-Konfigurationspanel: Warnungen, Inhalte, Moderation, Log-Kanal und vertrauenswürdige Domains. Rechtsklick auf eine Nachricht → **Mit Threat scannen**.

## Erste Schritte

```bash
git clone https://github.com/xkbm/Threat-bot.git
cd Threat-bot
uv sync
cp .env.example .env
# .env mit deinem DISCORD_TOKEN und den vorhandenen API-Schlüsseln ausfüllen
uv run python bot.py
```

Du brauchst [uv](https://docs.astral.sh/uv/) und einen Bot im [Discord Developer Portal](https://discord.com/developers/applications) mit aktiviertem Intent **Message Content**. Die Variablen stehen in [`.env.example`](.env.example); nur `DISCORD_TOKEN` ist Pflicht. Ohne VirusTotal- oder SightEngine-Keys startet der Bot, aber diese Prüfungen bleiben bei `error`.

## Entwicklung

```bash
uv run python -m compileall -q .
uv run ruff check .
uv run pytest tests -q
```

Jeder Push auf `main` führt **Bot Check** aus; bei Erfolg wird der Server synchronisiert und der Bot neu gestartet. Den Nachrichtenfluss und die Designentscheidungen findest du in [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md).

Lösche nicht `analisis.db*` ni `data.json`: Sie enthalten Konfiguration, Verstöße und Kontingente und sind mit Absicht von git ausgenommen.

## Lizenz

[GNU Affero General Public License v3.0](LICENSE). Wenn du Threat modifizierst und als Dienst anbietest, teile ebenfalls deine Änderungen.
