from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .. import i18n
from ..guard import BanState, SshState
from ..store import State
from ..ui import bold, button, muted, quote, row


@dataclass
class View:
    state: State
    core: dict[str, Any] = field(default_factory=dict)
    ban: BanState | None = None
    sshd: SshState | None = None
    notice: str = ""
    error: str = ""
    busy: str = ""
    lang: str = i18n.DEFAULT_LANGUAGE
    emoji_default: bool = False
    ft_clients: int = 0

    @property
    def emoji_on(self) -> bool:
        return ui_icons_on()

    @property
    def running(self) -> bool:
        return str(self.core.get("service", "")) == "active"

    @property
    def installed(self) -> bool:
        return bool(self.core.get("installed", False))

    @property
    def clients(self) -> int:
        return sum(len(item.clients) for item in self.state.xray.inbounds)

    def tr(self) -> i18n.Translator:
        return i18n.translator(self.lang)


def yes_no(lang: str, value: bool) -> str:
    return i18n.t("UI_YES" if value else "UI_NO", lang)


def banner(view: View, t: i18n.Translator) -> list[str]:
    out: list[str] = []
    if view.notice:
        out.append(quote(muted(view.notice)))
    if view.error:
        out.append(quote(bold(view.error)))
    if view.busy:
        out.append(quote(muted(view.busy)))
    return out


def back_row(t: i18n.Translator, target: str) -> str:
    return row(button(t("UI_BACK"), target, icon="back"))


def ui_icons_on() -> bool:
    from .. import ui

    return bool(ui.icons_on())
