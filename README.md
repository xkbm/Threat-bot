<p align="center">
  <img src="landing/public/threat-logo.png" alt="Threat" width="80" />
</p>

<h1 align="center">Threat</h1>

<p align="center">Bot de seguridad para Discord que escanea URLs, archivos, imágenes y más automáticamente.</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/discord.py-2.7+-7289DA?style=for-the-badge&logo=discord&logoColor=white" alt="discord.py" />
  <img src="https://img.shields.io/badge/Licencia-AGPL--3.0-blue?style=for-the-badge" alt="Licencia" />
</p>

---

## Qué hace

Threat revisa cada mensaje de un servidor y avisa cuando encuentra algo peligroso.
No necesita comandos para funcionar: enlaces, adjuntos e imágenes se analizan solos.
Cuando no puede comprobar algo (sin cuota, API caída, archivo demasiado grande) lo dice;
nunca presenta como seguro algo que no ha mirado.

### Análisis automático

| Tipo | Qué hace |
|------|----------|
| **URLs** | Expande acortadores y escanea con VirusTotal |
| **Archivos** | Detecta malware (hasta 32 MB) |
| **Imágenes** | Detección de contenido sensible: desnudez, gore, armas, alcohol, ofensivo |
| **Hashes** | Verificación directa de SHA256/MD5, por `/scan` o el menú contextual |
| **IPs** | Análisis de reputación, por `/scan` |
| **Nombres sospechosos** | Doble extensión (`.pdf.exe`) y extensión que no cuadra con el contenido |

Cada adjunto se clasifica por sus **bytes iniciales**, no por su extensión: un
`malware.png` que en realidad es un ejecutable va a VirusTotal, no a la revisión de
contenido. La extensión solo sirve como pista para no descargar de más.

### Veredictos

| Veredicto | Qué significa | ¿Borra en modo estricto? |
|-----------|---------------|---------------------------|
| `seguro` | Nada detectado | no |
| `sospechoso` | Señal débil, sin confirmar | no |
| `restringido` | Alcohol, armas | no; avisa y queda registrado |
| `nsfw` | Desnudez, gore, contenido ofensivo | sí |
| `malicioso` | Malware confirmado | sí |
| `phishing` | Suplantación de marca (local, sin gastar cuota) | no |
| `error` | **No se pudo comprobar**: sin cuota, fallo o tamaño | no |

**Un elemento que no se pudo comprobar es `error`, nunca `seguro`.** Si falta cuota o la
API falla, el bot lo dice; no afirma estar limpio de algo que nunca miró.

### Protección y configuración

| Característica | Descripción |
|---------|-------------|
| **Modo estricto** | Borra los mensajes con malware o NSFW confirmados |
| **Dominios de confianza** | Lista por servidor de dominios cuyos enlaces no se analizan |
| **Anti-spam** | 30 análisis por hora y usuario, con 10 segundos de espera entre uno y otro |
| **Anti-phishing** | Detecta `rnicrosoft.com`, `steamcomunnity.ru` o `discord.com.evil.io` sin gastar cuota |
| **Panel `/settings`** | Todos los ajustes por servidor en un panel con botones y desplegables, generado desde un esquema declarativo |
| **Menú contextual** | Clic derecho sobre cualquier mensaje → **Analizar con Threat** |
| **`/history`** | Últimos análisis de un canal |
| **Una sola reacción** | Cada mensaje lleva la de su peor resultado, no tres contradictorias |
| **Avisos por categoría** | Eliges qué categorías llegan al canal, con un interruptor general y las reacciones aparte |

`/usercheck` y `/history` exigen permiso de moderar mensajes, y `/settings` exige
administrador. El expediente de seguridad de una persona no es público, y el registro de
análisis de un canal tampoco.

## Comandos

| Comando | Descripción |
|---------|-------------|
| `/scan` | Escanea una URL, archivo, hash o IP |
| `/setup` | Qué hace el bot en el servidor y en qué estado está la configuración (administrador) |
| `/usercheck` | Reputación de un usuario (moderación) |
| `/history` | Últimos análisis de un canal (moderación) |
| `/settings` | **Panel de configuración**: todo se ajusta ahí (administrador) |
| `/stats` | Estadísticas globales y uso de las APIs |
| `/help` | Lista de comandos |
| `/about` | Qué detecta el bot y enlaces |
| `/uptime` | Tiempo en línea |
| `/ping` | Latencia |

`/eval` y `/reboot` son solo del dueño del bot (`OWNER_ID`).

Cuando el bot encuentra algo y el servidor tiene canal de registro, envía allí un embed
con botones para **Banear usuario**, **Expulsar usuario** o **Ignorar**.

## Puesta en marcha

Requisitos: [uv](https://docs.astral.sh/uv/) y un bot creado en el
[Discord Developer Portal](https://discord.com/developers/applications) con el intent
**Message Content** activado. uv instala el Python 3.12+ que haga falta.

```bash
git clone https://github.com/xkbm/Threat-bot.git
cd Threat-bot
uv sync
cp .env.example .env
# edita .env con tu DISCORD_TOKEN y las claves de API que tengas
uv run python bot.py
```

Las dependencias viven en `pyproject.toml` y `uv.lock` fija las versiones exactas.

Sin claves de VirusTotal o SightEngine el bot arranca igual, pero esas comprobaciones
quedan como **sin comprobar** (no como seguras).

### Variables de entorno

Todas están documentadas en [`.env.example`](.env.example):

| Variable | Obligatoria | Uso |
|----------|-------------|-----|
| `DISCORD_TOKEN` | sí | Token del bot |
| `VT_API_KEY` (`_2`, `_3`) | no | Claves de VirusTotal; se rotan para repartir cuota |
| `SIGHTENGINE_API_USER` / `SIGHTENGINE_API_KEY` (`_2`, `_3`) | no | Credenciales de SightEngine para imágenes |
| `OWNER_ID` | no | ID de usuario con acceso a `/eval` y `/reboot` |
| `GUILD_LOG_CHANNEL_ID` | no | Canal donde se registran altas y bajas de servidores |
| `LOG_FORMAT` | no | `text` (por defecto) o `json` |
| `BETA_MODE` / `BETA_GUILD_IDS` | no | Activa funciones nuevas solo en servidores concretos |

Los ajustes por servidor (modo estricto, dominios de confianza, umbrales de contenido,
categorías que avisan, canal de registro...) se cambian desde el panel `/settings`, no
por variables de entorno.

### Tests y lint

```bash
uv run python -m compileall -q .
uv run ruff check .
uv run pytest tests -q
```

El workflow **Bot Check** ejecuta lo mismo en cada push a `dev`/`main` y en cada pull
request. Un push a `dev` que pase en verde se fusiona solo en `main` y reinicia el bot en
producción.

## Estructura del proyecto

```
bot.py                  Arranque, eventos de servidor y limpieza periódica
api/                    Clientes de VirusTotal y SightEngine
core/                   Configuración, esquema, base de datos, caché, reglas y veredictos
cogs/                   Comandos de Discord
ui/                     Embeds, panel de ajustes, vistas de moderación y flujo de mensajes
tests/                  Suite de pytest (sin red ni Discord real)
docs/ARQUITECTURA.md    Cómo se organiza el código y qué pasa con cada mensaje
landing/                Web pública (Astro), desplegada por separado
```

Detalle del flujo de un mensaje y de las decisiones de diseño en
[`docs/ARQUITECTURA.md`](docs/ARQUITECTURA.md).

## Persistencia

La configuración de cada servidor, las infracciones y el registro de `/history` viven en
SQLite (`analisis.db`, modo WAL). `data.json` guarda el estado en marcha (cuotas de API e
historial antispam) y sirve de respaldo: si la base falla, el bot arranca con el JSON.
Las infracciones se purgan a los 90 días y los eventos a los 30. La caché en RAM se
reconstruye a partir de SQLite.

El despliegue hace `git reset --hard && git clean -fd`, así que `analisis.db*` y
`data.json` están ignorados por git a propósito: no los borres ni los saques de
`.gitignore`.

## Licencia

[GNU Affero General Public License v3.0](LICENSE)

---

<p align="center">
  <a href="https://discord.com/oauth2/authorize?client_id=1038186932456390726&permissions=277025745990&scope=bot+applications.commands">
    <img src="https://img.shields.io/badge/Añadir_a_Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" alt="Añadir a Discord" />
  </a>
  <a href="https://threatbot.pages.dev">
    <img src="https://img.shields.io/badge/Sitio_web-36393f?style=for-the-badge&logo=googlechrome&logoColor=white" alt="Sitio web" />
  </a>
</p>
