"""Panel de configuración interactivo de `/settings`."""

from __future__ import annotations

import logging
from typing import Optional

import discord

from core import config_schema as esq
from core.guild_config import actualizar_config, obtener_config_guild
from core.utils import es_dominio_valido, normalizar_dominio
from ui import embed as emb
from core.config import EMOJI_CORRECTO, EMOJI_ERROR

log = logging.getLogger("panel")

PREFIJO = "threat:cfg:"
BOOLEANO = f"{PREFIJO}bool:"
UMBRAL = f"{PREFIJO}thr:"

MAX_FILAS = 5
MAX_BOTONES_POR_FILA = 5

class MenuSecciones(discord.ui.Select):
    """Elige la sección del panel."""

    def __init__(self, seccion_actual: str):
        super().__init__(
            placeholder="Sección de los ajustes…",
            min_values=1,
            max_values=1,
            custom_id=f"{PREFIJO}menu",
            options=[
                discord.SelectOption(
                    label=esq.TITULOS_SECCION[s],
                    value=s,
                    description=esq.DESCRIPCION_SECCION[s],
                    default=(s == seccion_actual),
                )
                for s in esq.secciones()
            ],
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        if interaction.guild is None:
            await interaction.response.send_message(
                f"{EMOJI_ERROR} Este panel solo funciona en servidores.", ephemeral=True)
            return
        panel = await PanelConfig.crear(self.values[0], interaction.guild)
        await interaction.response.edit_message(embed=await panel.embed(), view=panel)

class SelectorUmbral(discord.ui.Button):
    """Un umbral, ajustado con un botón que cicla entre pasos."""

    PASOS = (0.0, 0.25, 0.5, 0.75, 1.0)

    def __init__(self, nombre: str, etiqueta: str, valor: float):
        self.nombre = nombre
        super().__init__(
            label=f"{etiqueta[:56]} \u00b7 {valor:.0%}",
            custom_id=f"{UMBRAL}{nombre}",
            style=discord.ButtonStyle.primary,
        )

    def siguiente(self, valor: float) -> float:
        """El paso siguiente, dando la vuelta al final."""
        try:
            i = self.PASOS.index(round(valor, 2))
        except ValueError:
            i = min(range(len(self.PASOS)), key=lambda j: abs(self.PASOS[j] - valor))
        return self.PASOS[(i + 1) % len(self.PASOS)]

    async def callback(self, interaction: discord.Interaction) -> None:
        if interaction.guild is None:
            return
        config = await obtener_config_guild(interaction.guild.id)
        await _guardar(interaction, self.nombre, self.siguiente(float(config.get(self.nombre, 0.5))))

class BotonResetSeccion(discord.ui.Button):
    """Restablece todos los valores de la sección a los de por defecto."""

    def __init__(self, seccion: str):
        self.seccion = seccion
        super().__init__(
            label=f"Restablecer {esq.TITULOS_SECCION[seccion]}",
            custom_id=f"{PREFIJO}reset:{seccion}",
            style=discord.ButtonStyle.danger,
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        if interaction.guild is None:
            return
        campos = {}
        for clave in esq.ESQUEMA:
            if clave.seccion == self.seccion:
                campos[clave.nombre] = clave.default
        await actualizar_config(interaction.guild.id, **campos)
        panel = await PanelConfig.crear(self.seccion, interaction.guild)
        await interaction.response.edit_message(
            embed=await panel.embed(), view=panel)
        await interaction.followup.send(
            f"Sección {esq.TITULOS_SECCION[self.seccion]} restablecida a los valores por defecto.",
            ephemeral=True)

class SelectorCanalLog(discord.ui.Select):
    """Elige el canal de logs entre los del servidor."""

    def __init__(self, actual: Optional[int], canales: list[discord.TextChannel]):
        opciones = [
            discord.SelectOption(
                label="Sin canal de registro",
                value="0",
                description="No se enviarán avisos a ningún canal de registro.",
                default=(not actual),
            )
        ]
        texto = [c for c in canales if c is not None][:24]
        if len([c for c in canales if c is not None]) > 24:
            log.warning(
                "Más de 24 canales de texto: el desplegable muestra los primeros. "
                "Usa /setlogchannel para elegir uno que no aparezca."
            )
        for c in texto:
            opciones.append(discord.SelectOption(
                label=c.name[:100],
                value=str(c.id),
                description=(c.topic or "")[:100] or None,
                default=(c.id == actual),
            ))
        super().__init__(placeholder="Canal de registro…", min_values=1, max_values=1,
                         custom_id=f"{UMBRAL}log_channel_id", options=opciones)

    async def callback(self, interaction: discord.Interaction) -> None:
        valor = int(self.values[0])
        await _guardar(interaction, "log_channel_id", valor or None)

class AnadirWhitelist(discord.ui.Modal, title="Añadir dominio exento"):
    """Pedir el dominio a escribir. Un `Select` de canales no sirve para texto libre."""

    def __init__(self):
        super().__init__()
        self.dominio = discord.ui.TextInput(
            label="Dominio",
            placeholder="ejemplo.com",
            max_length=100,
            required=True,
        )
        self.add_item(self.dominio)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        from core.guild_config import agregar_dominio, obtener_config_guild

        bruto = normalizar_dominio(self.dominio.value)
        if not es_dominio_valido(bruto):
            await interaction.response.send_message(
                f"{EMOJI_ERROR} Eso no parece un dominio: `{self.dominio.value}`",
                ephemeral=True)
            return

        config = await obtener_config_guild(interaction.guild.id)
        if bruto in config.get("whitelist", []):
            await interaction.response.send_message(
                f"{EMOJI_CORRECTO} `{bruto}` ya está en la lista de dominios exentos.",
                ephemeral=True)
            return

        await agregar_dominio(interaction.guild.id, bruto)
        await interaction.response.send_message(
            f"{EMOJI_CORRECTO} `{bruto}` añadido a los dominios exentos. Sus enlaces no se "
            f"analizan.",
            ephemeral=True)

class BotonAnadirWhitelist(discord.ui.Button):
    def __init__(self):
        super().__init__(label="Añadir dominio", custom_id=f"{PREFIJO}wl_add",
                         style=discord.ButtonStyle.secondary)

    async def callback(self, interaction: discord.Interaction) -> None:
        await interaction.response.send_modal(AnadirWhitelist())

class SelectorQuitarWhitelist(discord.ui.Select):
    """Quita un dominio exento."""

    def __init__(self, dominios: list[str], protegidos: frozenset):
        self.dominios = list(dominios)
        quitables = [d for d in self.dominios if d not in protegidos]
        if len(quitables) > 25:
            log.warning(
                f"PANEL dominios exentos: {len(quitables)} dominios propios y el desplegable "
                f"admite 25. Se muestran los 25 primeros."
            )
            quitables = quitables[:25]
        opciones = [
            discord.SelectOption(label=d[:100], value=d,
                                 description="Quitar de los dominios exentos")
            for d in quitables
        ]
        super().__init__(placeholder="Quitar un dominio…", min_values=1, max_values=1,
                         custom_id=f"{UMBRAL}wl_quitar", options=opciones)

    async def callback(self, interaction: discord.Interaction) -> None:
        from core.guild_config import quitar_dominio

        dominio = self.values[0]
        if not await quitar_dominio(interaction.guild.id, dominio):
            await interaction.response.send_message(
                f"{EMOJI_ERROR} `{dominio}` está protegido y no se puede quitar. "
                "Estos dominios están ahí para no gastar peticiones.",
                ephemeral=True,
            )
            return
        await interaction.response.send_message(
            f"{EMOJI_CORRECTO} `{dominio}` quitado de los dominios exentos. Sus enlaces se "
            f"analizarán con normalidad.",
            ephemeral=True,
        )

class SelectorNotificaciones(discord.ui.Select):
    """Qué categorías avisan al canal. Un dial por categoría, en un solo desplegable."""

    def __init__(self, seleccion: list[str]):
        marcados = set(seleccion)
        super().__init__(
            placeholder="Categorías que avisan…",
            min_values=0,
            max_values=len(esq.CATEGORIAS),
            custom_id=f"{UMBRAL}notificar",
            options=[
                discord.SelectOption(
                    label=etiqueta,
                    value=clave,
                    description=ayuda[:100],
                    default=(clave in marcados),
                )
                for clave, (etiqueta, ayuda) in esq.CATEGORIAS.items()
            ],
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        elegidos = set(self.values)
        ordenados = [c for c in esq.CATEGORIAS if c in elegidos]
        await _guardar(interaction, "notificar", ordenados)

class SelectorPresetNotificaciones(discord.ui.Select):
    """Atajo para los tres casos que se dan de verdad."""

    def __init__(self):
        super().__init__(
            placeholder="Atajo…",
            min_values=1, max_values=1,
            custom_id=f"{UMBRAL}preset_notificar",
            options=[
                discord.SelectOption(label=texto, value=valor)
                for valor, texto in esq.PRESETS_NOTIFICACION.items()
            ],
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        valor = self.values[0]
        if valor == esq.PRESET_TODO:
            seleccion = list(esq.CATEGORIAS_AVISO)
        elif valor == esq.PRESET_CRITICOS:
            seleccion = list(esq.CATEGORIAS_CRITICAS)
        else:
            seleccion = []
        await _guardar(interaction, "notificar", seleccion)

class SelectorAccion(discord.ui.Select):
    """Qué hacer ante una categoría: ignorar, borrar, timeout o banear."""

    def __init__(self, nombre: str, actual: str):
        super().__init__(
            placeholder="Acción…",
            min_values=1, max_values=1,
            custom_id=f"{UMBRAL}{nombre}",
            options=[
                discord.SelectOption(label=a.capitalize(), value=a, default=(a == actual))
                for a in esq.ACCIONES
            ],
        )
        self.nombre = nombre

    async def callback(self, interaction: discord.Interaction) -> None:
        await _guardar(interaction, self.nombre, self.values[0])

class BotonBool(discord.ui.Button):
    """Interruptor. Solo sabe su clave; el valor vive en la config del guild."""

    def __init__(self, nombre: str, etiqueta: str, activo: bool, positivo: bool = False):
        self.nombre = nombre
        if positivo:
            texto = f"{etiqueta}: {'activado' if activo else 'desactivado'}"
        else:
            texto = f"{etiqueta}: {'sí' if activo else 'no'}"
        super().__init__(
            label=texto[:80],
            custom_id=f"{BOOLEANO}{nombre}",
            style=discord.ButtonStyle.success if activo else discord.ButtonStyle.secondary,
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        if interaction.guild is None:
            return
        config = await obtener_config_guild(interaction.guild.id)
        await _guardar(interaction, self.nombre, not bool(config.get(self.nombre)))

class PanelConfig(discord.ui.View):
    """Formulario de una sección. El estado vive en la config, aquí no hay nada."""

    def __init__(self, seccion: str):
        super().__init__(timeout=None)
        self.seccion = seccion
        self.guild: Optional[discord.Guild] = None
        import time as _time
        self._creado = _time.time()

    @classmethod
    async def crear(cls, seccion: str, guild: discord.Guild) -> "PanelConfig":
        panel = cls(seccion)
        panel.guild = guild
        panel._rellenar(await obtener_config_guild(guild.id))
        return panel

    def _rellenar(self, config: dict) -> None:
        self.add_item(MenuSecciones(self.seccion))

        if self.seccion == esq.GENERAL and self.guild is not None:
            canales = self._canales_de_texto()
            if canales is not None:
                self.add_item(SelectorCanalLog(config.get("log_channel_id"), canales))

        if self.seccion == esq.EXCLUSIONES:
            self.add_item(BotonAnadirWhitelist())
            dominios = list(config.get("whitelist") or [])
            if any(d not in esq.DOMINIOS_PROTEGIDOS for d in dominios):
                self.add_item(SelectorQuitarWhitelist(
                    dominios, esq.DOMINIOS_PROTEGIDOS))

        if self.seccion == esq.CONTENIDO:
            for clave in esq.claves_de(esq.CONTENIDO):
                if clave.tipo == "float":
                    self.add_item(SelectorUmbral(
                        clave.nombre, clave.etiqueta,
                        float(config.get(clave.nombre, clave.default))))

        claves = [c for c in esq.claves_de(self.seccion) if c.tipo == "bool"]

        fila: list[discord.ui.Button] = []
        for clave in claves:
            activo = bool(config.get(clave.nombre, clave.default))
            fila.append(BotonBool(clave.nombre, clave.etiqueta, activo,
                                  positivo=clave.afirmativa))
            if len(fila) == MAX_BOTONES_POR_FILA:
                for boton in fila:
                    self.add_item(boton)
                fila = []
        for boton in fila:
            self.add_item(boton)

        if self.seccion == esq.AVISO:
            self.add_item(SelectorNotificaciones(
                list(config.get("notificar") or esq.CATEGORIAS_POR_DEFECTO)))
            self.add_item(SelectorPresetNotificaciones())

        self.add_item(BotonResetSeccion(self.seccion))

        self._avisar_si_no_cabe()

    def _canales_de_texto(self):
        """Canales de texto del guild, o None si no se pueden obtener."""
        try:
            return [c for c in self.guild.text_channels if c.permissions_for(self.guild.me).send_messages]
        except Exception as e:
            log.debug(f"No se pudieron listar los canales: {type(e).__name__}")
            return None

    def _avisar_si_no_cabe(self) -> None:
        """Falla ruidosamente en el log, no de forma incomprensible en el comando."""
        filas, ocupada = 1, 0
        for hijo in self.children:
            ancho = getattr(hijo, "width", 5)
            if ocupada + ancho > 5:
                filas, ocupada = filas + 1, 0
            ocupada += ancho
        if filas > MAX_FILAS:
            log.error(
                f"El panel de '{self.seccion}' necesita {filas} filas y Discord admite "
                f"{MAX_FILAS}. Partir el esquema en dos paneles o quitar controles.")

    async def embed(self) -> discord.Embed:
        config = await obtener_config_guild(self.guild.id)
        lineas = esq.resumen_seccion(config, self.seccion)
        descripcion = esq.DESCRIPCION_SECCION[self.seccion]
        if self.seccion == esq.GENERAL:
            descripcion += (
                "\n\nTodo se ajusta desde aquí: el interruptor general silencia el bot "
                "de golpe, y en **Aviso** hay un dial por cada categoría."
            )
        if self.seccion == esq.EXCLUSIONES:
            protegidos = len(esq.DOMINIOS_PROTEGIDOS)
            descripcion += (
                f"\n\nLos {protegidos} dominios protegidos vienen de serie y **no se "
                "pueden quitar**. Están aquí para no gastar peticiones de la cuota del "
                "bot: un enlace de youtube.com o de spotify.com no llega a analizarse "
                "nunca, así que no consumen la cuota compartida de SightEngine y "
                "VirusTotal. Quitar uno no ahorraría nada: gastaría más de esa cuota."
            )
        return emb.aviso(
            f"Ajustes \u00b7 {esq.TITULOS_SECCION[self.seccion]}",
            descripcion,
            campos=[(etiqueta, valor, True) for etiqueta, valor in lineas] or None,
            pie_texto=f"Ajustes \u00b7 generado a las {self._generado().strftime('%H:%M')}",
        )

    def _generado(self):
        import datetime as _dt
        import time as _time

        return _dt.datetime.fromtimestamp(self._creado or _time.time())

async def _guardar(interaction: discord.Interaction, nombre: str, valor) -> None:
    """Valida, guarda y repinta. Todo va editado en el sitio y efímero."""
    if interaction.guild is None:
        await interaction.response.send_message(
            f"{EMOJI_ERROR} Este panel solo funciona en servidores.", ephemeral=True)
        return

    clave = esq.POR_NOMBRE.get(nombre)
    if clave is None:
        await interaction.response.send_message(
            f"{EMOJI_ERROR} Ajuste desconocido: `{nombre}`.", ephemeral=True)
        return

    try:
        validado = clave.valida(valor)
    except ValueError as e:
        await interaction.response.send_message(f"{EMOJI_ERROR} {e}", ephemeral=True)
        return

    await actualizar_config(interaction.guild.id, **{nombre: validado})
    log.debug(f"PANEL {nombre}={validado!r} → guild={interaction.guild.id}")

    panel = await PanelConfig.crear(_seccion_de(nombre), interaction.guild)
    await interaction.response.edit_message(embed=await panel.embed(), view=panel)

def _seccion_de(nombre: str) -> str:
    clave = esq.POR_NOMBRE.get(nombre)
    return clave.seccion if clave else esq.AVISO

async def panel_por_guild(guild: discord.Guild, seccion: str = esq.AVISO):
    """Punto de entrada para `/settings`: devuelve (embed, vista)."""
    panel = await PanelConfig.crear(seccion, guild)
    return await panel.embed(), panel
