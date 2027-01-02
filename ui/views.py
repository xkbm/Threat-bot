import logging
from typing import Optional

import discord

from core.config import EMOJI_BAN, EMOJI_KICK, EMOJI_CLEAN, EMOJI_FINGERPRINT, EMOJI_SHIELD, EMOJI_LINK, EMOJI_COOLDOWN
from core.i18n import idioma_de_interaccion, t
from ui import embed as emb

log = logging.getLogger("views")

async def _lang(interaction: discord.Interaction, fallback: str = "es") -> str:
    try:
        return await idioma_de_interaccion(interaction)
    except Exception:
        return fallback

class RazonModal(discord.ui.Modal):
    razon = discord.ui.TextInput(
        label="Razón (opcional)",
        style=discord.TextStyle.short,
        placeholder="Describe la razón de esta acción...",
        required=False,
        max_length=200,
    )

    def __init__(self, accion: str, parent_view: 'LogActionView', parent_interaction: discord.Interaction,
                 lang: str = "es") -> None:
        super().__init__(title=t("log.modal.title", lang))
        self.razon.label = t("log.modal.reason_label", lang)
        self.razon.placeholder = t("log.modal.reason_placeholder", lang)
        self.accion = accion
        self.parent_view = parent_view
        self.parent_interaction = parent_interaction
        self.lang = lang
        self.razon_texto: str = t("log.reason_none", lang)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        lang = await _lang(interaction, self.lang)
        self.razon_texto = (self.razon.value.strip() if self.razon.value and self.razon.value.strip()
                            else t("log.reason_none", lang))
        if self.accion == "ban":
            confirm_view = ConfirmBanView(
                self.parent_view.guild, self.parent_view._target_user,
                self.parent_view, self.parent_interaction, self.razon_texto, lang=lang,
            )
            await interaction.response.send_message(
                t("log.confirm_ban", lang,
                  user=self.parent_view._target_user.mention, reason=self.razon_texto),
                view=confirm_view, ephemeral=True
            )
        elif self.accion == "kick":
            guild = self.parent_view.guild
            user = self.parent_view._target_user
            razon_completa = f"Threat Bot: {self.razon_texto}"
            try:
                await guild.kick(user, reason=razon_completa)
                await interaction.response.send_message(
                    t("log.kicked", lang, user=user.mention, reason=self.razon_texto),
                    ephemeral=True)
            except discord.Forbidden:
                await interaction.response.send_message(t("log.no_perm_kick", lang), ephemeral=True)
            except Exception as e:
                await interaction.response.send_message(
                    t("log.unexpected_error", lang, error=e), ephemeral=True)
            else:
                await self.parent_view._finalizar_accion(
                    interaction, "log.action.kick", self.razon_texto)
        elif self.accion == "ignore":
            from core.guild_config import ignorar_infraccion
            elementos = self.parent_view.elementos_id
            if not elementos:
                await interaction.response.send_message(
                    t("log.no_infraction", lang), ephemeral=True)
                return
            try:
                for elemento in elementos:
                    await ignorar_infraccion(
                        self.parent_view.guild_id, self.parent_view.user_id, elemento
                    )
            except Exception as e:
                log.error(f"Ignorar no pudo borrar la infracción: {e}")
                await interaction.response.send_message(
                    t("log.infraction_delete_fail", lang), ephemeral=True)
                return
            await interaction.response.send_message(
                t("log.ignored", lang, reason=self.razon_texto), ephemeral=True)
            await self.parent_view._finalizar_accion(
                interaction, "log.action.ignore", self.razon_texto)

    async def on_error(self, interaction: discord.Interaction, error: Exception) -> None:
        lang = await _lang(interaction, self.lang)
        await interaction.response.send_message(
            t("log.error", lang, error=error), ephemeral=True)

class LogActionView(discord.ui.View):
    def __init__(self, guild_id: int, user_id: int, elemento_id: Optional[str] = None,
                 elementos_id: Optional[list[str]] = None, lang: str = "es") -> None:
        super().__init__(timeout=None)
        self.guild_id = guild_id
        self.user_id = user_id
        self.elemento_id = elemento_id
        self.elementos_id: list[str] = list(elementos_id or [])
        if elemento_id and elemento_id not in self.elementos_id:
            self.elementos_id.insert(0, elemento_id)
        self.message: Optional[discord.Message] = None
        self.guild: Optional[discord.Guild] = None
        self._target_user: Optional[discord.Member] = None
        self.lang = lang
        self.banear_btn.label = t("log.btn.ban", lang)
        self.kick_btn.label = t("log.btn.kick", lang)
        self.ignorar_btn.label = t("log.btn.ignore", lang)
        if not self.elementos_id:
            self.remove_item(self.ignorar_btn)

    async def _finalizar_accion(self, interaction: discord.Interaction, accion: str, razon: str) -> None:
        for child in self.children:
            child.disabled = True
        if self.message:
            lang = await _lang(interaction, self.lang)
            try:
                embed = self.message.embeds[0].copy()
                embed.add_field(
                    name=f"{EMOJI_FINGERPRINT} {t('log.field.moderator', lang)}",
                    value=f"{interaction.user.mention}",
                    inline=True
                )
                embed.add_field(
                    name=f"{EMOJI_SHIELD} {t('log.field.action', lang)}",
                    value=t(accion, lang),
                    inline=True
                )
                embed.add_field(
                    name=f"{EMOJI_LINK} {t('log.field.reason', lang)}",
                    value=razon,
                    inline=False
                )
                await self.message.edit(embed=embed, view=self)
            except Exception:
                pass

    @discord.ui.button(label="Banear usuario", style=discord.ButtonStyle.danger, emoji=EMOJI_BAN)
    async def banear_btn(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        lang = await _lang(interaction, self.lang)
        if not interaction.user.guild_permissions.ban_members:
            await interaction.response.send_message(
                t("log.no_perm_ban_user", lang), ephemeral=True)
            return
        guild = interaction.guild
        user = guild.get_member(self.user_id) if guild else None
        if user is None:
            await interaction.response.send_message(t("log.user_gone", lang), ephemeral=True)
            return
        self.guild = guild
        self._target_user = user
        modal = RazonModal("ban", self, interaction, lang=lang)
        await interaction.response.send_modal(modal)

    @discord.ui.button(label="Expulsar usuario", style=discord.ButtonStyle.danger, emoji=EMOJI_KICK)
    async def kick_btn(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        lang = await _lang(interaction, self.lang)
        if not interaction.user.guild_permissions.kick_members:
            await interaction.response.send_message(
                t("log.no_perm_kick_user", lang), ephemeral=True)
            return
        guild = interaction.guild
        user = guild.get_member(self.user_id) if guild else None
        if user is None:
            await interaction.response.send_message(t("log.user_gone", lang), ephemeral=True)
            return
        self.guild = guild
        self._target_user = user
        modal = RazonModal("kick", self, interaction, lang=lang)
        await interaction.response.send_modal(modal)

    @discord.ui.button(label="Ignorar (quitar infracción)", style=discord.ButtonStyle.secondary, emoji=EMOJI_CLEAN)
    async def ignorar_btn(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        lang = await _lang(interaction, self.lang)
        if not interaction.user.guild_permissions.administrator:
            await interaction.response.send_message(
                t("log.need_admin_ignore", lang), ephemeral=True)
            return
        if not self.elementos_id:
            await interaction.response.send_message(t("log.no_infraction", lang), ephemeral=True)
            return
        from core.guild_config import tiene_infraccion
        if not any(await tiene_infraccion(self.guild_id, self.user_id, eid)
                   for eid in self.elementos_id):
            await interaction.response.send_message(t("log.infraction_gone", lang), ephemeral=True)
            return
        modal = RazonModal("ignore", self, interaction, lang=lang)
        await interaction.response.send_modal(modal)

class ConfirmBanView(discord.ui.View):
    def __init__(self, guild: discord.Guild, user: discord.User, parent_view: LogActionView, parent_interaction: discord.Interaction, razon: Optional[str] = None, lang: str = "es") -> None:
        super().__init__(timeout=30)
        self.message: Optional[discord.Message] = None
        self.guild = guild
        self.user = user
        self.parent_view = parent_view
        self.parent_interaction = parent_interaction
        self.lang = lang
        self.razon = razon or t("log.reason_none", lang)
        self.confirm_btn.label = t("log.btn.confirm_ban", lang)
        self.cancel_btn.label = t("log.btn.cancel", lang)

    async def on_timeout(self) -> None:
        for child in self.children:
            child.disabled = True
        if self.message:
            try:
                await self.message.edit(
                    content=f"{EMOJI_COOLDOWN} {t('log.confirm_timeout', self.lang)}", view=self
                )
            except discord.NotFound:
                pass

    @discord.ui.button(label="Confirmar Ban", style=discord.ButtonStyle.danger)
    async def confirm_btn(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        lang = await _lang(interaction, self.lang)
        razon_completa = f"Threat Bot: {self.razon}"
        try:
            await self.guild.ban(self.user, reason=razon_completa)
            await interaction.response.edit_message(
                content=t("log.banned", lang, user=self.user.mention, reason=self.razon),
                view=None)
        except discord.Forbidden:
            await interaction.response.edit_message(
                content=t("log.no_perm_ban", lang), view=None)
        except Exception as e:
            await interaction.response.edit_message(
                content=t("log.unexpected_error", lang, error=e), view=None)
        else:
            await self.parent_view._finalizar_accion(interaction, "log.action.ban", self.razon)

    @discord.ui.button(label="Cancelar", style=discord.ButtonStyle.secondary)
    async def cancel_btn(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        lang = await _lang(interaction, self.lang)
        await interaction.response.edit_message(content=t("log.ban_cancelled", lang), view=None)

class WhitelistPaginatorView(discord.ui.View):
    def __init__(self, guild_name: str, domains: list[str], shield_emoji: str, per_page: int = 20) -> None:
        super().__init__(timeout=60)
        self.message: Optional[discord.Message] = None
        self.domains = domains
        self.guild_name = guild_name
        self.shield_emoji = shield_emoji
        self.per_page = per_page
        self.total_pages = max(1, (len(domains) + per_page - 1) // per_page)
        self.current_page = 0
        self._update_buttons()

    def get_page_embed(self) -> discord.Embed:
        start = self.current_page * self.per_page
        end = start + self.per_page
        page_domains = self.domains[start:end]
        lista = "\n".join(f"• `{d}`" for d in page_domains)
        return emb.aviso(
            f"Dominios de confianza de {self.guild_name}",
            lista,
            campos=[
                (f"{self.shield_emoji} Paginación",
                 f"Página **{self.current_page + 1}** de **{self.total_pages}** · "
                 f"{len(self.domains)} dominios en total", False),
            ],
            icono=self.shield_emoji,
        )

    def _update_buttons(self) -> None:
        self.prev_btn.disabled = self.current_page <= 0
        self.next_btn.disabled = self.current_page >= self.total_pages - 1

    async def on_timeout(self) -> None:
        for child in self.children:
            child.disabled = True
        if self.message:
            try:
                await self.message.edit(view=self)
            except discord.NotFound:
                pass

    @discord.ui.button(label="◀ Anterior", style=discord.ButtonStyle.secondary)
    async def prev_btn(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        if self.current_page > 0:
            self.current_page -= 1
            self._update_buttons()
            await interaction.response.edit_message(embed=self.get_page_embed(), view=self)

    @discord.ui.button(label="Siguiente ▶", style=discord.ButtonStyle.secondary)
    async def next_btn(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        if self.current_page < self.total_pages - 1:
            self.current_page += 1
            self._update_buttons()
            await interaction.response.edit_message(embed=self.get_page_embed(), view=self)

