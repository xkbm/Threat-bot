# Arquitectura de Threat

Threat es un bot de Discord que revisa los mensajes de un servidor (enlaces, adjuntos e
imágenes) y avisa cuando encuentra algo peligroso. Este documento explica cómo está
organizado el código y por dónde pasa un mensaje desde que se publica hasta que recibe su
veredicto.

## Visión general

```
Mensaje de Discord
      │
      ▼
bot.py  ──►  ui/message_handler.py  ──►  core/* (reglas, señales, caché, config)
   │                 │                          │
   │                 ├──► api/virustotal.py    (malware: URL, hash, IP, archivo)
   │                 ├──► api/sightengine.py   (contenido: imágenes)
   │                 └──► core/filetypes.py    (tipo real por bytes, doble extensión)
   │
   └──►  cogs/*  (comandos /scan, /settings, /stats, /help, /about...)
                 │
                 └──► ui/embed.py + ui/panel.py + ui/views.py  (lo que ve el usuario)
```

La idea central es separar **qué se detecta** (`core/` y `api/`) de **cómo se cuenta**
(`ui/`) y de **cómo se pide** (`cogs/`). Los cogs no analizan nada: delegan en las
funciones que `bot.py` inyecta en la instancia del bot.

## Directorios

| Ruta | Responsabilidad |
|------|-----------------|
| `bot.py` | Arranque, intents, inyección de dependencias en el bot, eventos de servidor (bienvenida al owner, log de altas/bajas), limpieza periódica y parada ordenada. |
| `api/virustotal.py` | Cliente de VirusTotal con rotación de claves, cuotas por minuto/día y persistencia de resultados. |
| `api/sightengine.py` | Cliente de SightEngine: parseo de modelos de contenido y evaluación frente a los umbrales del servidor. |
| `core/config.py` | Variables de entorno, límites de API, emojis, colores, dominios protegidos y forma de las estadísticas. |
| `core/config_schema.py` | Esquema declarativo de todos los ajustes por servidor: etiqueta, ayuda, valor por defecto, sección. El panel `/settings` se genera desde aquí. |
| `core/utils.py` | Utilidades compartidas: validación de URLs (SSRF), descarga segura, antispam, expansión de redirecciones, normalización de dominios. |
| `core/database.py` | SQLite (`analisis.db`) con WAL: análisis, infracciones, eventos e historial. `data.json` actúa de respaldo. |
| `core/cache.py` | Caché en RAM de análisis recientes; guarda los datos y re-renderiza el embed al leer. |
| `core/guild_config.py` | Configuración por servidor con bloqueo por guild y persistencia. |
| `core/filetypes.py` | Detección del tipo real de archivo por sus primeros bytes, no por la extensión. |
| `core/phishing.py` | Detección local de dominios que imitan marcas (sin gastar cuota). |
| `core/senales.py` | Modelo `Elemento`/`Senales`: todo lo observado en un mensaje, independiente de la presentación. |
| `core/veredictos.py` | Enum `Veredicto`, orden de severidad, emoji, color, título y si borra en modo estricto. |
| `core/aviso.py` | Decide si un mensaje debe generar aviso y por qué, según la config del servidor. |
| `core/reacciones.py` | Controlador de la reacción única por mensaje (carga → veredicto). |
| `core/state.py` | Referencia global al bot para módulos que la necesitan. |
| `ui/embed.py` | Constructor único de embeds: resultados, errores, avisos, amenazas. |
| `ui/message_handler.py` | Flujo principal de análisis de un mensaje: extrae URLs/adjuntos, llama a las APIs, construye señales, decide aviso/borrado y registra. |
| `ui/panel.py` | Vistas del panel `/settings` generadas desde `config_schema`. |
| `ui/views.py` | Botones de moderación en el canal de registro, confirmación de ban y paginador de dominios de confianza. |
| `cogs/analisis.py` | Comando `/scan` (URL, IP, hash, archivo) y su cooldown. |
| `cogs/historial.py` | `/history` y el menú contextual "Analizar con Threat". |
| `cogs/configuracion.py` | `/settings` y `/status`. |
| `cogs/stats.py`, `cogs/about.py`, `cogs/help.py`, `cogs/rep.py` | `/stats`, `/about` + `/ping` + `/uptime`, `/help`, `/usercheck`. |
| `cogs/eval.py`, `cogs/reboot.py` | Comandos exclusivos del owner (`OWNER_ID`). |
| `tests/` | Suite de pytest; no usa frameworks de UI, simula Discord y las APIs. |
| `landing/` | Web pública (Astro) desplegada por separado; fuera del bot. |

## Flujo de un mensaje

1. `bot.on_message` ignora bots, webhooks y mensajes propios, y lanza
   `procesar_analisis` bajo un semáforo (`MAX_ANALYSIS_TASKS`).
2. `ui/message_handler.procesar_analisis` lee la configuración del servidor y extrae
   URLs y adjuntos.
3. **URLs**: se comprueba la lista de dominios de confianza (`whitelist`), se expanden
   redirecciones, se detecta phishing local y, si procede, se consulta VirusTotal o
   SightEngine (si el enlace apunta a una imagen).
4. **Adjuntos**: se descarga el archivo (con límite de tamaño), se detecta el tipo real
   por bytes, se comprueba doble extensión y se envía a VirusTotal (malware) y/o a
   SightEngine (contenido) según corresponda.
5. Con todo lo observado se construye un `Senales` con un `Elemento` por pieza. El
   veredicto global es el peor resultado (`core.veredictos.peor`).
6. `core.aviso` decide si se manda aviso (según `avisar_todo` y `notificar`) y
   `core.reacciones` pone la reacción única. En modo estricto se borra el mensaje solo si
   el veredicto lo permite (`malicioso` o `nsfw` confirmados).
7. Los resultados se guardan en caché RAM y SQLite, y quedan en `/history`. Si hay una
   amenaza y el servidor tiene canal de registro, se envía allí un embed con botones de
   moderación (`ui/views.py`).

## Decisiones de diseño

- **Un resultado no comprobado nunca es `seguro`.** Si falta cuota, falla la API o el
  archivo es demasiado grande, el veredicto es `error` y se explica el motivo.
- **El tipo real manda.** Un `.png` que empieza por `MZ` es un ejecutable y va a
  VirusTotal; la extensión solo sirve para no descargar de más.
- **Las descargas de URLs pasan por validación SSRF** (`core/utils.py`): se resuelve el
  dominio, se rechazan IPs privadas/locales/CGNAT/reservadas y se conecta a la IP validada
  manteniendo el `Host` y el SNI originales.
- **Los ajustes son datos.** Añadir un ajuste es añadir una entrada a `ESQUEMA` en
  `core/config_schema.py`; el panel, la validación y las pruebas de coherencia lo recogen.
- **La caché guarda datos, no embeds.** Al leer se re-renderiza con el diseño vigente.

## Configuración y persistencia

- Variables de entorno: ver `.env.example` y `core/config.py`.
- Por servidor: `core/config_schema.py` define qué existe y `core/guild_config.py` lo
  guarda. Los dominios protegidos (`DOMINIOS_PROTEGIDOS`) no se pueden quitar desde el
  panel.
- Persistencia: SQLite en `analisis.db` (con `-wal` y `-shm`) y `data.json`. Ambos están
  ignorados por git a propósito: el despliegue hace `git reset --hard && git clean -fd`
  con el bot en marcha y no debe borrarlos.

## Pruebas

```bash
uv run python -m compileall -q .
uv run ruff check .
uv run pytest tests -q
```

Los tests leen en ocasiones el código fuente (`inspect.getsource`) para fijar invariantes
de seguridad (por ejemplo, que la descarga segura use `server_hostname` o que las claves
de cuota no sean configurables). Mantén esos nombres y estructuras si refactorizas.
