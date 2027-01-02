"""Panel de configuración interactivo de `/settings`."""

from __future__ import annotations

import logging
from typing import Optional

import discord

from core import config_schema as esq
from core.guild_config import actualizar_config, obtener_config_guild
from core.i18n import (
    IDIOMAS, formatear_porcentaje, idioma_de_config, idioma_de_interaccion, t,
)
from core.utils import es_dominio_valido, normalizar_dominio
from ui import embed as emb
from core.config import EMOJI_CORRECTO, EMOJI_ERROR

log = logging.getLogger("panel")

PREFIJO = "threat:cfg:"
BOOLEANO = f"{PREFIJO}bool:"
UMBRAL = f"{PREFIJO}thr:"

MAX_FILAS = 5
MAX_BOTONES_POR_FILA = 5


def _etiqueta(nombre: str, lang: str, por_defecto: str = "") -> str:
    """Etiqueta traducida de una clave del esquema (cae a la del esquema)."""
    clave = t(f"schema.{nombre}.label", lang)
    if clave == f"schema.{nombre}.label":
        return por_defecto or esq.POR_NOMBRE[nombre].etiqueta if nombre in esq.POR_NOMBRE else por_defecto
    return clave


def _titulo_seccion(seccion: str, lang: str) -> str:
    texto = t(f"section.{seccion}", lang)
    return esq.TITULOS_SECCION[seccion] if texto == f"section.{seccion}" else texto


def _desc_seccion(seccion: str, lang: str) -> str:
    texto = t(f"section.{seccion}.desc", lang)
    return esq.DESCRIPCION_SECCION[seccion] if texto == f"section.{seccion}.desc" else texto


class MenuSecciones(discord.ui.Select):
    """Elige la sección del panel."""

    def __init__(self, seccion_actual: str, lang: str = "es"):
        opciones = []
        for s in esq.secciones():
            descripcion = _desc_seccion(s, lang)
            opciones.append(discord.SelectOption(
                label=_titulo_seccion(s, lang),
                value=s,
                description=descripcion[:100],
                default=(s == seccion_actual),
            ))
        super().__init__(
            placeholder=t("panel.select_section", lang),
            min_values=1,
            max_values=1,
            custom_id=f"{PREFIJO}menu",
            options=opciones,
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        if interaction.guild is None:
            lang = await idioma_de_interaccion(interaction)
            await interaction.response.send_message(
                f"{EMOJI_ERROR} {t('common.server_only', lang)}", ephemeral=True)
            return
        panel = await PanelConfig.crear(self.values[0], interaction.guild)
        await interaction.response.edit_message(embed=await panel.embed(), view=panel)


class SelectorIdioma(discord.ui.Select):
    """Elige el idioma de las respuestas del bot en este servidor."""

    def __init__(self, actual: str, lang: str = "es"):
        opciones = [
            discord.SelectOption(
                label=f"{nombre} ({codigo})",
                value=codigo,
                default=(codigo == actual),
            )
            for codigo, nombre in IDIOMAS.items()
        ]
        super().__init__(
            placeholder=t("panel.lang_placeholder", lang),
            min_values=1,
            max_values=1,
            custom_id=f"{PREFIJO}lang",
            options=opciones,
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        await _guardar(interaction, "language", self.values[0])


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

    def __init__(self, seccion: str, lang: str = "es"):
        self.seccion = seccion
        super().__init__(
            label=t("panel.reset_button", lang, section=_titulo_seccion(seccion, lang))[:80],
            custom_id=f"{PREFIJO}reset:{seccion}",
            style=discord.ButtonStyle.danger,
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        if interaction.guild is None:
            return
        lang = await idioma_de_interaccion(interaction)
        campos = {}
        for clave in esq.ESQUEMA:
            if clave.seccion == self.seccion:
                campos[clave.nombre] = clave.default
        await actualizar_config(interaction.guild.id, **campos)
        panel = await PanelConfig.crear(self.seccion, interaction.guild)
        await interaction.response.edit_message(embed=await panel.embed(), view=panel)
        await interaction.followup.send(
            t("panel.reset_done", lang, section=_titulo_seccion(self.seccion, lang)),
            ephemeral=True)


class SelectorCanalLog(discord.ui.Select):
    """Elige el canal de logs entre los del servidor."""

    def __init__(self, actual: Optional[int], canales: list[discord.TextChannel], lang: str = "es"):
        opciones = [
            discord.SelectOption(
                label=t("panel.log_none", lang),
                value="0",
                description=t("panel.log_none_desc", lang)[:100],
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
        super().__init__(placeholder=t("panel.log_placeholder", lang), min_values=1, max_values=1,
                         custom_id=f"{UMBRAL}log_channel_id", options=opciones)

    async def callback(self, interaction: discord.Interaction) -> None:
        valor = int(self.values[0])
        await _guardar(interaction, "log_channel_id", valor or None)


class AnadirWhitelist(discord.ui.Modal):
    """Pedir el dominio a escribir. Un `Select` de canales no sirve para texto libre."""

    def __init__(self, lang: str = "es"):
        super().__init__(title=t("panel.wl_modal_title", lang))
        self.lang = lang
        self.dominio = discord.ui.TextInput(
            label=t("panel.wl_domain", lang),
            placeholder="ejemplo.com",
            max_length=100,
            required=True,
        )
        self.add_item(self.dominio)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        from core.guild_config import agregar_dominio, obtener_config_guild

        lang = await idioma_de_interaccion(interaction)
        bruto = normalizar_dominio(self.dominio.value)
        if not es_dominio_valido(bruto):
            await interaction.response.send_message(
                f"{EMOJI_ERROR} {t('panel.wl_invalid', lang, value=self.dominio.value)}",
                ephemeral=True)
            return

        config = await obtener_config_guild(interaction.guild.id)
        if bruto in config.get("whitelist", []):
            await interaction.response.send_message(
                f"{EMOJI_CORRECTO} {t('panel.wl_exists', lang, domain=bruto)}",
                ephemeral=True)
            return

        await agregar_dominio(interaction.guild.id, bruto)
        await interaction.response.send_message(
            f"{EMOJI_CORRECTO} {t('panel.wl_added', lang, domain=bruto)}",
            ephemeral=True)


class BotonAnadirWhitelist(discord.ui.Button):
    def __init__(self, lang: str = "es"):
        self.lang = lang
        super().__init__(label=t("panel.wl_add_button", lang), custom_id=f"{PREFIJO}wl_add",
                         style=discord.ButtonStyle.secondary)

    async def callback(self, interaction: discord.Interaction) -> None:
        lang = await idioma_de_interaccion(interaction)
        await interaction.response.send_modal(AnadirWhitelist(lang))


class SelectorQuitarWhitelist(discord.ui.Select):
    """Quita un dominio de confianza."""

    def __init__(self, dominios: list[str], protegidos: frozenset, lang: str = "es"):
        self.dominios = list(dominios)
        quitables = [d for d in self.dominios if d not in protegidos]
        if len(quitables) > 25:
            log.warning(
                f"PANEL dominios de confianza: {len(quitables)} dominios propios y el desplegable "
                f"admite 25. Se muestran los 25 primeros."
            )
            quitables = quitables[:25]
        opciones = [
            discord.SelectOption(label=d[:100], value=d,
                                 description=t("panel.wl_remove_desc", lang)[:100])
            for d in quitables
        ]
        super().__init__(placeholder=t("panel.wl_remove_placeholder", lang), min_values=1, max_values=1,
                         custom_id=f"{UMBRAL}wl_quitar", options=opciones)

    async def callback(self, interaction: discord.Interaction) -> None:
        from core.guild_config import quitar_dominio

        lang = await idioma_de_interaccion(interaction)
        dominio = self.values[0]
        if not await quitar_dominio(interaction.guild.id, dominio):
            await interaction.response.send_message(
                f"{EMOJI_ERROR} {t('panel.wl_protected', lang, domain=dominio)}",
                ephemeral=True,
            )
            return
        await interaction.response.send_message(
            f"{EMOJI_CORRECTO} {t('panel.wl_removed', lang, domain=dominio)}",
            ephemeral=True,
        )


class SelectorNotificaciones(discord.ui.Select):
    """Qué categorías avisan al canal. Un dial por categoría, en un solo desplegable."""

    def __init__(self, seleccion: list[str], lang: str = "es"):
        marcados = set(seleccion)
        opciones = []
        for clave, (etiqueta_es, ayuda_es) in esq.CATEGORIAS.items():
            etiqueta = t(f"cat.{clave}.label", lang)
            if etiqueta == f"cat.{clave}.label":
                etiqueta = etiqueta_es
            ayuda = t(f"cat.{clave}.desc", lang)
            if ayuda == f"cat.{clave}.desc":
                ayuda = ayuda_es
            opciones.append(discord.SelectOption(
                label=etiqueta[:100],
                value=clave,
                description=ayuda[:100],
                default=(clave in marcados),
            ))
        super().__init__(
            placeholder=t("panel.notify_placeholder", lang),
            min_values=0,
            max_values=len(esq.CATEGORIAS),
            custom_id=f"{UMBRAL}notificar",
            options=opciones,
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        elegidos = set(self.values)
        ordenados = [c for c in esq.CATEGORIAS if c in elegidos]
        await _guardar(interaction, "notificar", ordenados)


class SelectorPresetNotificaciones(discord.ui.Select):
    """Atajo para los tres casos que se dan de verdad."""

    def __init__(self, lang: str = "es"):
        super().__init__(
            placeholder=t("panel.preset_placeholder", lang),
            min_values=1,
            max_values=1,
            custom_id=f"{UMBRAL}preset_notificar",
            options=[
                discord.SelectOption(label=t(f"preset.{valor}", lang), value=valor)
                for valor in (esq.PRESET_TODO, esq.PRESET_CRITICOS, esq.PRESET_NADA)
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

    def __init__(self, nombre: str, actual: str, lang: str = "es"):
        super().__init__(
            placeholder=t("panel.action_placeholder", lang),
            min_values=1,
            max_values=1,
            custom_id=f"{UMBRAL}{nombre}",
            options=[
                discord.SelectOption(
                    label=t(f"action.{a}", lang) if t(f"action.{a}", lang) != f"action.{a}" else a.capitalize(),
                    value=a,
                    default=(a == actual),
                )
                for a in esq.ACCIONES
            ],
        )
        self.nombre = nombre

    async def callback(self, interaction: discord.Interaction) -> None:
        await _guardar(interaction, self.nombre, self.values[0])


class SelectorWarnsKick(discord.ui.Select):
    """Cuántos avisos hacen falta para expulsar automáticamente. 0 lo desactiva."""

    CANTIDADES = (0, 1, 2, 3, 4, 5, 6, 8, 10, 15, 20)

    def __init__(self, actual: int, lang: str = "es"):
        self.actual = int(actual)
        opciones = []
        for n in self.CANTIDADES:
            etiqueta = t("panel.disabled", lang) if n == 0 else _warns_label(n, lang)
            opciones.append(discord.SelectOption(
                label=etiqueta[:100], value=str(n), default=(n == self.actual)))
        if not any(o.default for o in opciones):
            etiqueta = _warns_label(self.actual, lang)
            opciones.append(discord.SelectOption(
                label=etiqueta[:100], value=str(self.actual), default=True))
        super().__init__(
            placeholder=t("panel.warns_placeholder", lang),
            min_values=1,
            max_values=1,
            custom_id=f"{UMBRAL}warns_para_kick",
            options=opciones,
        )

    async def callback(self, interaction: discord.Interaction) -> None:
        await _guardar(interaction, "warns_para_kick", int(self.values[0]))


class BotonBool(discord.ui.Button):
    """Interruptor. Solo sabe su clave; el valor vive en la config del guild."""

    def __init__(self, nombre: str, etiqueta: str, activo: bool, positivo: bool = False, lang: str = "es"):
        self.nombre = nombre
        if positivo:
            valor = t("panel.on", lang) if activo else t("panel.off", lang)
            texto = t("panel.toggle_positive", lang, label=etiqueta, value=valor)
        else:
            valor = t("panel.yes", lang) if activo else t("panel.no", lang)
            texto = t("panel.toggle_bool", lang, label=etiqueta, value=valor)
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
        lang = idioma_de_config(config)
        self._lang = lang
        self.add_item(MenuSecciones(self.seccion, lang))

        if self.seccion == esq.GENERAL and self.guild is not None:
            canales = self._canales_de_texto()
            if canales is not None:
                self.add_item(SelectorCanalLog(config.get("log_channel_id"), canales, lang))
            self.add_item(SelectorIdioma(idioma_de_config(config), lang))

        if self.seccion == esq.EXCLUSIONES:
            self.add_item(BotonAnadirWhitelist(lang))
            dominios = list(config.get("whitelist") or [])
            if any(d not in esq.DOMINIOS_PROTEGIDOS for d in dominios):
                self.add_item(SelectorQuitarWhitelist(
                    dominios, esq.DOMINIOS_PROTEGIDOS, lang))

        if self.seccion == esq.CONTENIDO:
            for clave in esq.claves_de(esq.CONTENIDO):
                if clave.tipo == "float":
                    self.add_item(SelectorUmbral(
                        clave.nombre, _etiqueta(clave.nombre, lang, clave.etiqueta),
                        float(config.get(clave.nombre, clave.default))))

        for clave in esq.claves_de(self.seccion):
            if clave.nombre == "warns_para_kick":
                self.add_item(SelectorWarnsKick(
                    int(config.get(clave.nombre, clave.default) or 0), lang))

        claves = [c for c in esq.claves_de(self.seccion) if c.tipo == "bool"]

        fila: list[discord.ui.Button] = []
        for clave in claves:
            activo = bool(config.get(clave.nombre, clave.default))
            fila.append(BotonBool(
                clave.nombre, _etiqueta(clave.nombre, lang, clave.etiqueta), activo,
                positivo=clave.afirmativa, lang=lang))
            if len(fila) == MAX_BOTONES_POR_FILA:
                for boton in fila:
                    self.add_item(boton)
                fila = []
        for boton in fila:
            self.add_item(boton)

        if self.seccion == esq.AVISO:
            self.add_item(SelectorNotificaciones(
                list(config.get("notificar") or esq.CATEGORIAS_POR_DEFECTO), lang))
            self.add_item(SelectorPresetNotificaciones(lang))

        self.add_item(BotonResetSeccion(self.seccion, lang))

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

    def _lineas_legibles(self, config: dict, lang: str) -> list[tuple[str, str]]:
        resultado = []
        for clave in esq.claves_de(self.seccion):
            valor = config.get(clave.nombre, clave.default)
            etiqueta = _etiqueta(clave.nombre, lang, clave.etiqueta)
            resultado.append((etiqueta, _legible(clave, valor, lang)))
        return resultado

    async def embed(self) -> discord.Embed:
        config = await obtener_config_guild(self.guild.id)
        lang = idioma_de_config(config)
        lineas = self._lineas_legibles(config, lang)
        descripcion = _desc_seccion(self.seccion, lang)
        if self.seccion == esq.GENERAL:
            descripcion += t("panel.general_extra", lang)
        if self.seccion == esq.EXCLUSIONES:
            descripcion += t("panel.exclusions_extra", lang, protected=len(esq.DOMINIOS_PROTEGIDOS))
        return emb.aviso(
            t("panel.title", lang, section=_titulo_seccion(self.seccion, lang)),
            descripcion,
            campos=[(etiqueta, valor, True) for etiqueta, valor in lineas] or None,
            pie_texto=t("panel.footer", lang, time=self._generado().strftime("%H:%M")),
        )

    def _generado(self):
        import datetime as _dt
        import time as _time

        return _dt.datetime.fromtimestamp(self._creado or _time.time())


def _notificar_legible(seleccion: list[str], lang: str) -> str:
    activos = [c for c in esq.CATEGORIAS if c in set(seleccion)]
    total = len(esq.CATEGORIAS)
    if not activos:
        return t("panel.nothing", lang)
    if len(activos) == total:
        return t("panel.all", lang, total=total)

    def _nombre(categoria: str) -> str:
        texto = t(f"cat.{categoria}.label", lang)
        return esq.CATEGORIAS[categoria][0] if texto == f"cat.{categoria}.label" else texto

    extra = f" (+{len(activos) - 3})" if len(activos) > 3 else ""
    return t(
        "panel.x_of_y", lang,
        n=len(activos), total=total,
        labels=", ".join(_nombre(c) for c in activos[:3]),
        extra=extra,
    )


def _warns_label(n: int, lang: str) -> str:
    if int(n) == 1:
        return t("panel.warns_one", lang)
    return t("panel.warns_number", lang, n=int(n))


def _legible(clave: esq.Clave, valor, lang: str) -> str:
    if clave.tipo == "bool":
        return t("panel.enabled", lang) if valor else t("panel.disabled", lang)
    if clave.tipo == "float":
        return formatear_porcentaje(float(valor) * 100, lang, 0)
    if clave.nombre == "notificar":
        return _notificar_legible(valor or [], lang)
    if clave.nombre == "language":
        codigo = str(valor or "es")
        return IDIOMAS.get(codigo, codigo)
    if clave.nombre == "warns_para_kick":
        return t("panel.disabled", lang) if not valor else _warns_label(valor, lang)
    if clave.tipo == "list":
        if not valor:
            return t("panel.none", lang)
        texto = ", ".join(str(v) for v in valor[:3])
        extra = f" *+{len(valor) - 3}*" if len(valor) > 3 else ""
        return texto + extra
    return t("panel.not_configured", lang) if valor is None else str(valor)


async def _guardar(interaction: discord.Interaction, nombre: str, valor) -> None:
    """Valida, guarda y repinta. Todo va editado en el sitio y efímero."""
    lang = await idioma_de_interaccion(interaction)
    if interaction.guild is None:
        await interaction.response.send_message(
            f"{EMOJI_ERROR} {t('common.server_only', lang)}", ephemeral=True)
        return

    clave = esq.POR_NOMBRE.get(nombre)
    if clave is None:
        await interaction.response.send_message(
            f"{EMOJI_ERROR} {t('common.unknown_setting', lang, nombre=nombre)}", ephemeral=True)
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
