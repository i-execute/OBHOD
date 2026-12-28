from __future__ import annotations

from typing import Any

from .. import ipscan, notify
from ..ui import bold, button, code, details, muted, quote, row, screen, table
from .base import DbgView, back_row, banner


def notify_kind_key(kind: str) -> str:
    name = str(kind).upper()
    if name == "SSH_BRUTE":
        name = "SSH"
    return "NTF_KIND_" + name


def notify_kind_label(t: Any, kind: str) -> str:
    return t(notify_kind_key(kind))


def notify_hint(t: Any, kind: str) -> str:
    if kind == notify.KIND_PORTSCAN:
        return t("NTF_HINT_PORTSCAN", ports=notify.PORT_SCAN_PORTS, window=int(notify.PORT_SCAN_WINDOW))
    if kind == notify.KIND_SSH:
        return t("NTF_HINT_SSH", count=notify.SSH_FAILS, window=int(notify.SSH_WINDOW))
    if kind == notify.KIND_BAN:
        return t("NTF_HINT_BAN", days=7)
    if kind == notify.KIND_HONEYPOT:
        return t("NTF_HINT_HONEYPOT")
    if kind == notify.KIND_SUBS:
        return t("NTF_HINT_SUBS")
    if kind == notify.KIND_DDOS:
        return t("NTF_HINT_DDOS")
    return t("NTF_HINT_CORE")


def notify_message(event: Any, t: Any, scan_data: dict[str, Any] | None = None) -> Any:
    days = 7
    shown = ", ".join(str(item) for item in (getattr(event, "evidence", None) or [])[:8]) or "-"
    address = str(getattr(event, "address", "") or "").strip() or "-"
    count = int(getattr(event, "count", 1) or 1)
    kind = getattr(event, "kind", notify.KIND_CORE)
    if kind == notify.KIND_PORTSCAN:
        body = t("NTF_MSG_PORTSCAN", address=address, count=count, ports=shown)
    elif kind == notify.KIND_SSH:
        body = t("NTF_MSG_SSH", address=address, count=count, days=days)
    elif kind == notify.KIND_BAN:
        body = t("NTF_MSG_BAN", address=address, days=days)
    elif kind == notify.KIND_HONEYPOT:
        body = t("NTF_MSG_HONEYPOT", address=address, ports=shown)
    elif kind == notify.KIND_SUBS:
        body = t("NTF_MSG_SUBS", address=address, count=count)
    elif kind == notify.KIND_DDOS:
        body = t("NTF_MSG_DDOS", address=address, value=str(getattr(event, "detail", "") or "-")[:60])
    else:
        body = t("NTF_MSG_CORE", value=str(getattr(event, "detail", "") or "-")[:60])
    mark = {"bad": "shield", "warn": "warn"}.get(getattr(event, "severity", lambda: "warn")(), "bell")
    blocks = [
        table([(mark, notify_kind_label(t, kind), code(body))], (t("NTF_MSG_TITLE"), notify_kind_label(t, kind))),
    ]
    if scan_data is not None:
        blocks.extend(ipscan.notification_blocks(scan_data, t.language))
    btns = []
    target = ipscan.scan_ip(address)
    if target:
        btns.append(row(button(t("IPSCAN_BTN_RESCAN"), "ipscan:run:" + target, icon="radar")))
    btns.extend(
        [
            row(button(t("DDOS_BTN_IPS_OPEN"), "dbg:dd:ips", icon="shield")),
            back_row(t, "nav:protect"),
        ]
    )
    return screen(t("NTF_MSG_TITLE"), t("NTF_TITLE"), blocks, btns, icon="bell")


def notify_screen(view: "DbgView") -> Any:
    t = view.tr()
    centre = view.notify
    settings = getattr(centre, "settings", None) if centre is not None else None
    summary = centre.summary() if hasattr(centre, "summary") else {}
    blocks = banner(view, t)
    any_on = bool(settings.any_on()) if settings is not None else False
    rows_data = [
        ("bell" if any_on else "mute", t("NTF_STATE"), code(t("NTF_STATE_ON") if any_on else t("NTF_STATE_OFF"))),
        ("clock", t("NTF_QUEUE"), code(int(summary.get("queued", 0)))),
        ("target", t("NTF_TRACKED"), code(int(summary.get("tracked", 0)))),
    ]
    if settings is not None and settings.muted():
        rows_data.append(("mute", t("NTF_STATE"), code(t("NTF_MUTED"))))
    blocks.append(table(rows_data, (t("NTF_TITLE"), t("UI_VALUE"))))
    kinds = []
    for kind in notify.KINDS:
        on = settings.on(kind) if settings is not None else notify.DEFAULT_ON.get(kind, False)
        kinds.append(("bell" if on else "mute", notify_kind_label(t, kind), code(t("NTF_STATE_ON") if on else t("NTF_STATE_OFF"))))
    blocks.append(table(kinds, (t("NTF_TITLE"), t("UI_VALUE"))))
    hints = []
    for kind in notify.KINDS:
        hints.append((notify.SEVERITY.get(kind, "warn"), notify_kind_label(t, kind), notify_hint(t, kind)))
    blocks.append(details(t("HOME_DETAILS"), table(hints, (t("NTF_TITLE"), t("UI_VALUE")))))
    blocks.append(quote(muted(t("NTF_OWNER_RULE"))))
    buttons = []
    kind_btns = []
    for kind in notify.KINDS:
        on = settings.on(kind) if settings is not None else notify.DEFAULT_ON.get(kind, False)
        kind_btns.append(button(notify_kind_label(t, kind), "dbg:ntf:" + kind, icon="mute" if on else "bell"))
    for idx in range(0, len(kind_btns), 2):
        buttons.append(row(*kind_btns[idx:idx + 2]))
    buttons.append(row(button(t("NTF_BTN_TEST"), "dbg:ntf:test", icon="bell"), button(t("NTF_BTN_ALL_ON"), "dbg:ntf:on", icon="bell"), button(t("NTF_BTN_ALL_OFF"), "dbg:ntf:off", icon="mute")))
    buttons.append(row(button(t("HP_BTN_OPEN"), "dbg:hp", icon="target")))
    buttons.append(back_row(t, "nav:protect"))
    return screen(t("NTF_TITLE"), t("NTF_SUBTITLE"), blocks, buttons, icon="bell")


def honey_quote(t: Any, state: Any, error: str = "", busy: bool = False, ban_ready: bool | None = None) -> str:
    if error:
        return t("HP_ERR", value=error[:90])
    if busy:
        return t("HP_QUOTE_BUSY")
    if state is None or not getattr(state, "installed", False):
        return t("HP_QUOTE_OFF")
    if not getattr(state, "running", False):
        return t("HP_QUOTE_STOPPED")
    if ban_ready is True:
        return t("HP_QUOTE_ON", days=7)
    if ban_ready is False:
        return t("HP_QUOTE_NO_BAN")
    return t("HP_QUOTE_CHECK_BAN")


def honeypot_screen(view: "DbgView") -> Any:
    t = view.tr()
    state = view.honeypot
    scan_ips: list[str] = []
    blocks = banner(view, t)
    blocks.append(quote(bold(honey_quote(t, state, view.error, view.honey_busy, view.honey_ban_ready))))
    if state is not None:
        ports = ", ".join(str(item) for item in state.ports) or "-"
        profiles = ", ".join("%s %s" % (key, value) for key, value in sorted(state.profiles.items())) or "-"
        blocks.append(
            table(
                [
                    ("target" if state.active else "mute", t("HP_INSTALLED"), code(t("HP_ON") if state.installed else t("HP_OFF"))),
                    ("radar" if state.running else "mute", t("HP_RUNNING"), code(t("HP_ON") if state.running else t("HP_OFF"))),
                    ("shield" if view.honey_ban_ready is True else "warn", t("HP_BAN"), code(t("HP_BAN_READY") if view.honey_ban_ready is True else t("HP_BAN_OFF") if view.honey_ban_ready is False else t("UI_NOT_SET"))),
                    ("plug", t("HP_PORTS"), code(ports)),
                    ("route", t("HP_PROFILES"), code(profiles)),
                    ("logs", t("HP_TOTAL"), code(int(state.total))),
                ],
                (t("HP_TITLE"), t("UI_VALUE")),
            )
        )
        counts = sorted((state.events or {}).items(), key=lambda item: (-item[1], item[0]))
        if counts:
            blocks.append(table([("chart", key, code(value)) for key, value in counts[:8]], (t("HP_EVENTS"), t("UI_VALUE"))))
        if state.top:
            top_rows = list(state.top[:8])
            blocks.append(table([("target", str(item[0] or "-"), code(item[1])) for item in top_rows], (t("HP_TOP"), t("UI_VALUE"))))
            scan_ips = [target for item in top_rows if (target := ipscan.scan_ip(item[0]))]
        if state.log:
            blocks.append(quote(muted(t("HP_LOG") + " " + state.log)))
    blocks.append(quote(muted(t("HP_NOTE"))))
    blocks.append(quote(muted(t("HP_BANNER"))))
    buttons = [
        row(button(t("HP_BTN_INSTALL"), "dbg:hp:install", icon="add"), button(t("HP_BTN_REFRESH"), "dbg:hp:refresh", icon="refresh")),
        row(button(t("HP_BTN_START"), "dbg:hp:start", icon="restart"), button(t("HP_BTN_STOP"), "dbg:hp:stop", icon="stop")),
        row(button(t("HP_BTN_SELFCHECK"), "dbg:hp:check", icon="ok"), button(t("HP_BTN_REMOVE"), "dbg:hp:remove", icon="delete")),
        row(button(t("NTF_BTN_OPEN"), "dbg:ntf", icon="bell")),
    ]
    for start in range(0, len(scan_ips), 2):
        buttons.append(row(*[button(t("IPSCAN_BTN_SCAN_IP", ip=target), "ipscan:run:" + target, icon="radar") for target in scan_ips[start:start + 2]]))
    buttons.append(back_row(t, "nav:protect"))
    return screen(t("HP_TITLE"), t("HP_SUBTITLE"), blocks, buttons, icon="target")
