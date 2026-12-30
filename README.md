<p align="center">
  <img src="docs/banner.png" alt="Threat — seguridad automática para Discord" width="100%" />
</p>

<p align="center">
  <a href="https://discord.com/oauth2/authorize?client_id=1038186932456390726&permissions=277025745990&scope=bot+applications.commands">
    <img src="https://img.shields.io/badge/Añadir_a_Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Añadir a Discord" />
  </a>
  <a href="https://threatbot.pages.dev">
    <img src="https://img.shields.io/badge/Sitio_web-141412?style=for-the-badge&logo=googlechrome&logoColor=f59e0b" alt="Sitio web" />
  </a>
  <img src="https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/discord.py-2.7+-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="discord.py 2.7+" />
  <img src="https://img.shields.io/badge/Licencia-AGPL--3.0-b45309?style=for-the-badge" alt="AGPL-3.0" />
</p>

Threat es un bot de seguridad para Discord. Revisa automáticamente enlaces, archivos e imágenes con **VirusTotal** y **SightEngine**, y avisa en el canal si detecta phishing, malware o contenido NSFW. Funciona nada más añadirlo: no hace falta configurar nada.

## Qué hace

- **Enlaces.** Expande acortadores y los comprueba con VirusTotal. También detecta dominios que imitan una marca real, como `rnicrosoft.com` o `discord.com.evil.io`, sin gastar cuota.
- **Archivos.** Busca malware hasta 32 MB. El tipo se decide por sus bytes, no por la extensión: un `.png` que en realidad es un ejecutable va a VirusTotal.
- **Imágenes.** SightEngine detecta desnudez, gore, armas, alcohol y contenido ofensivo.
- **Nombres engañosos.** Doble extensión (`.pdf.exe`) o una extensión que no coincide con el contenido.
- **Sin falsos «seguro».** Si falta cuota, falla la API o el archivo es demasiado grande, queda como `error`, nunca como `seguro`.
- **Modo estricto opcional.** Por defecto solo avisa. Si lo activas, borra malware y NSFW confirmados; el contenido restringido (alcohol, armas) nunca se borra.

Veredictos posibles: `seguro`, `sospechoso`, `restringido`, `nsfw`, `malicioso`, `phishing` y `error`. Cada mensaje recibe una sola reacción, la de su resultado más grave.

## Comandos

- **Cualquiera:** `/scan`, `/help`, `/about`, `/stats`, `/uptime`, `/ping`
- **Administración:** `/setup`, `/settings`
- **Moderación:** `/history`, `/usercheck`
- **Solo dueño del bot:** `/eval`, `/reboot`

`/settings` abre el panel de configuración del servidor: avisos, contenido, moderación, canal de registro y dominios de confianza. También puedes hacer clic derecho en un mensaje → **Analizar con Threat**.

## Puesta en marcha

```bash
git clone https://github.com/xkbm/Threat-bot.git
cd Threat-bot
uv sync
cp .env.example .env
# edita .env con tu DISCORD_TOKEN y las claves de API que tengas
uv run python bot.py
```

Necesitas [uv](https://docs.astral.sh/uv/) y un bot del [Discord Developer Portal](https://discord.com/developers/applications) con el intent **Message Content** activado. Las variables están en [`.env.example`](.env.example); solo `DISCORD_TOKEN` es obligatoria. Sin claves de VirusTotal o SightEngine el bot arranca, pero esas comprobaciones quedan como `error`.

## Desarrollo

```bash
uv run python -m compileall -q .
uv run ruff check .
uv run pytest tests -q
```

Cada push a `dev` o `main` ejecuta **Bot Check**; si pasa en `dev`, se fusiona solo en `main` y reinicia el bot. El flujo de un mensaje y las decisiones de diseño están en [`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md).

No borres `analisis.db*` ni `data.json`: contienen la configuración, las infracciones y las cuotas, y están ignorados por git a propósito.

## Licencia

[GNU Affero General Public License v3.0](LICENSE). Si modificas Threat y lo ofreces como servicio, comparte también tus cambios.
