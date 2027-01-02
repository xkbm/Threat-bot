<p align="center">
  <img src="docs/banner.png" alt="Threat — automatic security for Discord" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Add%20to%20Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Add to Discord" />
  <img src="https://img.shields.io/badge/Website-141412?style=for-the-badge&logo=googlechrome&logoColor=f2f2f2" alt="Website" />
  <img src="https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/discord.py-2.7+-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="discord.py 2.7+" />
  <img src="https://img.shields.io/badge/License-AGPL--3.0-3f3f3f?style=for-the-badge" alt="AGPL-3.0" />
</p>

[Español](README.md) · English · [Português](README.pt.md) · [Français](README.fr.md) · [Deutsch](README.de.md) · [Italiano](README.it.md)

Threat is a Discord security bot. It automatically checks links, files, and images with VirusTotal and SightEngine, and warns in the channel if it detects phishing, malware, or NSFW content. It works as soon as you add it.

## What it does

- **Links.** Expands URL shorteners and checks them with VirusTotal. Also detects domains that imitate a real brand, such as `rnicrosoft.com` or `discord.com.evil.io`, without spending quota.
- **Files.** Scans for malware up to 32 MB. Its bytes decide the type, not the extension: a `.png` that is actually an executable goes to VirusTotal.
- **Images.** SightEngine detects nudity, gore, weapons, alcohol, and offensive content.
- **Deceptive names.** Double extension (`.pdf.exe`) or an extension that doesn't match the content.
- **No false "safe".** If quota is missing, the API fails, or the file is too large, it stays `error`, never `safe`.
- **Optional strict mode.** By default it only warns. If you enable it, it deletes confirmed malware and NSFW content; restricted content (alcohol, weapons) is never deleted.

Possible verdicts: `safe`, `suspicious`, `restricted`, `nsfw`, `malicious`, `phishing`, and `error`. Each message gets one reaction: the one for its most severe result.

## Commands

- **Anyone:** `/scan`, `/help`, `/about`, `/stats`, `/uptime`, `/ping`
- **Administration:** `/status`, `/settings`
- **Moderation:** `/history`, `/usercheck`, `/report`, `/warn`, `/warnings`, `/unwarn`, `/timeout`, `/kick`, `/ban`
- **Bot owner only:** `/eval`, `/reboot`

`/settings` opens the server configuration panel: alerts, content, moderation, log channel, and trusted domains. You can also right-click a message → **Scan with Threat**.

## Getting Started

```bash
git clone https://github.com/xkbm/Threat-bot.git
cd Threat-bot
uv sync
cp .env.example .env
# edit .env with your DISCORD_TOKEN and the API keys you have
uv run python bot.py
```

You need [uv](https://docs.astral.sh/uv/) and a bot from the [Discord Developer Portal](https://discord.com/developers/applications) with the **Message Content** intent enabled. Variables are in [`.env.example`](.env.example); only `DISCORD_TOKEN` is required. Without VirusTotal or SightEngine keys the bot starts, but those checks remain `error`.

## Development

```bash
uv run python -m compileall -q .
uv run ruff check .
uv run pytest tests -q
```

Every push to `main` runs **Bot Check**; if it passes, it syncs the server and restarts the bot. Message flow and design decisions are in [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md).

Do not delete `analisis.db*` or `data.json`: they contain configuration, infractions, and quotas, and are intentionally ignored by git.

## License

[GNU Affero General Public License v3.0](LICENSE). If you modify Threat and offer it as a service, share your changes as well.
