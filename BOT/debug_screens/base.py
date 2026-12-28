from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .. import i18n, net, scripts
from ..ui import bold, button, code, details, heading, input_row, muted, muted_html, pre, quote, row, rows, screen, table


@dataclass
class DbgView:
    scan: net.Answer | None = None
    trace: net.Answer | None = None
    vk: dict[str, Any] = field(default_factory=dict)
    report: scripts.Report = field(default_factory=scripts.Report)
    target: str = ""
    ports: str = ""
    hops: int = 0
    notice: str = ""
    error: str = ""
    trace_text: str = ""
    emoji: bool = False
    owners: list[Any] = field(default_factory=list)
    dpi: Any = None
    notify: Any = None
    honeypot: Any = None
    honey_busy: bool = False
    honey_ban_ready: bool | None = None
    ddos: Any = None
    ddos_exposure: Any = None
    ddos_busy: bool = False
    ddos_page: int = 0
    ddos_alerts: bool = True
    ddos_bot_mismatch: bool = False
    lang: str = i18n.DEFAULT_LANGUAGE

    def tr(self) -> i18n.Translator:
        return i18n.translator(self.lang)


def banner(view: DbgView, t: i18n.Translator) -> list[str]:
    out: list[str] = []
    if view.notice:
        out.append(quote(muted(view.notice)))
    if view.error:
        out.append(quote(bold(view.error)))
    return out


def back_row(t: i18n.Translator, target: str) -> str:
    return row(button(t("UI_BACK"), target, icon="back"))


def home(view: DbgView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    buttons = [
        row(button(t("TOOLS_NETWORK"), "dbg:network", icon="radar"), button(t("TOOLS_DIAGNOSTICS"), "dbg:diagnostics", icon="scan")),
        row(button(t("VKCALLS_BTN"), "vk:home", icon="calls")),
        back_row(t, "nav:home"),
    ]
    return screen(t("TOOLS_TITLE"), t("DBG_SUBTITLE"), blocks, buttons, icon="tools")


def network_screen(view: DbgView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    buttons = [
        row(button(t("DBG_SCAN_BTN"), "dbg:scan", icon="radar"), button(t("DBG_TRACE_BTN"), "dbg:trace", icon="route")),
        row(button(t("DBG_PORTS_BTN"), "dbg:ports", icon="plug")),
        back_row(t, "dbg:home"),
    ]
    return screen(t("TOOLS_NETWORK"), t("TOOLS_SCAN_SUB"), blocks, buttons, icon="radar")


def diagnostics_screen(view: DbgView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    buttons = [
        row(button(t("DPI_BTN_OPEN"), "dbg:dpi", icon="warn"), button(t("DBG_VK_BTN"), "dbg:vk", icon="world")),
        row(button(t("DBG_SCRIPTS_BTN"), "dbg:scr", icon="file"), button(t("DBG_INFO_BTN"), "dbg:info", icon="server")),
        back_row(t, "dbg:home"),
    ]
    return screen(t("TOOLS_DIAGNOSTICS"), t("DBG_SUBTITLE"), blocks, buttons, icon="scan")


def protection_screen(view: DbgView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    buttons = [
        row(button(t("DDOS_BTN_OPEN"), "dbg:dd", icon="shield"), button(t("FT_FW_TITLE"), "ft:fw", icon="shield")),
        row(button(t("NAV_FAIL2BAN"), "nav:ban", icon="shield"), button(t("NAV_SSHD"), "nav:sshd", icon="key")),
        row(button(t("HP_BTN_OPEN"), "dbg:hp", icon="target"), button(t("NTF_BTN_OPEN"), "dbg:ntf", icon="bell")),
        back_row(t, "nav:home"),
    ]
    return screen(t("NAV_PROTECTION"), t("DDOS_SUBTITLE"), blocks, buttons, icon="shield")


def scan_screen(view: DbgView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(
        table(
            [
                ("radar", t("DBG_SCAN_TARGET_LABEL"), code(view.target or "-")),
                ("plug", t("DBG_SCAN_PORTS_LABEL"), code(view.ports or "-")),
            ],
            (t("DBG_SCAN_TITLE"), t("UI_VALUE")),
        )
    )
    answer = view.scan
    if answer is not None and answer.error:
        blocks.append(quote(bold(answer.error)))
    if answer is not None and not answer.error:
        blocks.append(
            table(
                [
                    ("ok", t("DBG_SCAN_HOSTS"), code(answer.hosts)),
                    ("users", t("DBG_SCAN_ALIVE"), code(answer.alive)),
                    ("scan", t("DBG_SCAN_OPEN"), code(len(answer.open_ports))),
                    ("clock", t("DBG_SCAN_TAKEN"), code("%.2fs" % answer.spent)),
                ],
                (t("DBG_SCAN_TITLE"), t("UI_VALUE")),
            )
        )
        if answer.open_ports:
            blocks.append(table([("plug", t("DBG_SCAN_OPEN"), item) for item in answer.open_ports[:40]], (t("DBG_SCAN_OPEN"), t("UI_VALUE"))))
        else:
            blocks.append(quote(muted(t("DBG_SCAN_NONE"))))
    buttons = [
        row(button(t("DBG_SCAN_BTN"), "dbg:scan:go", icon="scan"), button(t("DBG_TRACE_BTN"), "dbg:trace", icon="route")),
        input_row(t("DBG_SCAN_TARGET_LABEL"), "dbg_target", "-", view.lang),
        input_row(t("DBG_SCAN_PORTS_LABEL"), "dbg_ports", "-", view.lang),
        back_row(t, "dbg:network"),
    ]
    return screen(t("DBG_SCAN_TITLE"), t("DBG_SCAN_SUBTITLE"), blocks, buttons, icon="radar")


def inline_inputs(view: DbgView, t: i18n.Translator) -> str:
    return rows(
        [
            input_row(t("DBG_SCAN_TARGET_LABEL"), "dbg_target", "-", view.lang),
            input_row(t("DBG_SCAN_PORTS_LABEL"), "dbg_ports", "-", view.lang),
        ]
    )


def trace_screen_view(view: DbgView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(
        table(
            [
                ("radar", t("DBG_SCAN_TARGET_LABEL"), code(view.target or "-")),
                ("route", t("DBG_TRACE_HOPS_LABEL"), code(view.hops)),
            ],
            (t("DBG_TRACE_TITLE"), t("UI_VALUE")),
        )
    )
    answer = view.trace
    if answer is not None and answer.error:
        blocks.append(quote(bold(answer.error)))
    if answer is not None and not answer.error:
        if answer.hops:
            blocks.append(pre("\n".join(item.line() for item in answer.hops)))
        else:
            blocks.append(quote(muted(t("DBG_TRACE_EMPTY"))))
        blocks.append(f"<p>{muted(t('DBG_SCAN_TAKEN') + ': ' + ('%.2fs' % answer.spent))}</p>")
    buttons = [
        row(button(t("DBG_TRACE_BTN"), "dbg:trace:go", icon="route"), button(t("DBG_SCAN_BTN"), "dbg:scan", icon="radar")),
        input_row(t("DBG_SCAN_TARGET_LABEL"), "dbg_target", "-", view.lang),
        input_row(t("DBG_TRACE_HOPS_LABEL"), "dbg_hops", "-", view.lang),
        back_row(t, "dbg:network"),
    ]
    return screen(t("DBG_TRACE_TITLE"), t("DBG_TRACE_SUBTITLE"), blocks, buttons, icon="route")


def vk_screen(view: DbgView) -> Any:
    from .. import fwguard

    t = view.tr()
    blocks = banner(view, t)
    data = view.vk or {}
    cidrs = data.get("cidrs") or []
    asn_list = ", ".join("AS%d" % asn for asn, _label in fwguard.ASNS)
    blocks.append(
        table(
            [
                ("world", t("DBG_VK_DOMAINS"), code(asn_list)),
                ("module", t("DBG_VK_PREFIXES"), code(len(cidrs))),
                ("clock", t("TOOLS_STATUS"), code(str(data.get("reason") or "ok")[:24] if cidrs or data.get("reason") else "-")),
            ],
            (t("DBG_VK_TITLE"), t("UI_VALUE")),
        )
    )
    if cidrs:
        blocks.append(details("%s (%d)" % (t("DBG_VK_PREFIXES"), len(cidrs)), pre("\n".join(cidrs[:60]))))
    else:
        blocks.append(quote(muted(t("DBG_SCAN_NONE"))))
    blocks.append(quote(muted(t("DBG_PORTS_NOTE"))))
    buttons = [
        row(button(t("DBG_VK_BTN"), "dbg:vk:go", icon="refresh"), button(t("DBG_VK_APPLY"), "dbg:vk:apply", icon="shield")),
        back_row(t, "dbg:diagnostics"),
    ]
    return screen(t("DBG_VK_TITLE"), t("DBG_VK_SUBTITLE"), blocks, buttons, icon="world")


def ports_screen(view: DbgView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    owners = view.owners
    if owners:
        blocks.append(
            table(
                [(("shield" if item.protected else "plug"), "%d/%s" % (item.port, item.proto or "?"), "%s %s" % (item.process or "-", t("DBG_PORTS_PROTECTED") if item.protected else t("DBG_PORTS_FREE"))) for item in owners[:40]],
                (t("DBG_PORTS_TITLE"), t("UI_VALUE")),
            )
        )
    else:
        blocks.append(quote(muted(t("DBG_PORTS_NONE"))))
    blocks.append(f"<p>{muted(t('DBG_PORTS_NOTE'))}</p>")
    buttons = [
        row(button(t("DBG_PORTS_BTN"), "dbg:ports:go", icon="refresh")),
        back_row(t, "dbg:network"),
    ]
    return screen(t("DBG_PORTS_TITLE"), t("DBG_PORTS_SUBTITLE"), blocks, buttons, icon="plug")


def scripts_screen(view: DbgView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    report = view.report
    rows_list = []
    for item in report.records:
        rows_list.append((("file" if item.cached else "warn"), "%s %s" % (item.name, item.short()), t(item.state_key())))
    if rows_list:
        blocks.append(table(rows_list, (t("SCR_TITLE"), t("TOOLS_STATUS"))))
    else:
        blocks.append(quote(muted(t("SCR_EMPTY"))))
    pending = report.pending()
    if pending:
        blocks.append(heading(t("SCR_LIST"), 3, icon="warn"))
        blocks.append(quote(bold(t("SCR_WARN"))))
        blocks.append(table([("link", item.name, item.url) for item in pending], (t("SCR_TITLE"), t("SCR_SOURCE"))))
    blocks.append(f"<p>{muted(t('SCR_NOTE'))}</p>")
    buttons = [
        row(button(t("SCR_REFRESH"), "dbg:scr", icon="refresh"), button(t("SCR_FETCH"), "dbg:scr:fetch", icon="save")),
        row(button(t("SCR_KEEP"), "dbg:scr:keep", icon="back")),
        back_row(t, "dbg:diagnostics"),
    ]
    return screen(t("SCR_TITLE"), t("SCR_SUBTITLE"), blocks, buttons, icon="file")


def info_screen(view: DbgView, info: dict[str, Any]) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    uptime = int(info.get("uptime", 0) or 0)
    blocks.append(
        table(
            [
                ("server", t("FT_SHARE_PEER"), code(str(info.get("address") or "-")[:64])),
                ("clock", t("TOOLS_STATUS"), code("%dd %02dh %02dm" % (uptime // 86400, (uptime % 86400) // 3600, (uptime % 3600) // 60))),
                ("module", t("HOME_SUMMARY_TITLE"), code(len(info.get("cores") or []))),
            ],
            (t("DBG_INFO_TITLE"), t("UI_VALUE")),
        )
    )
    cards = info.get("cores") or []
    if cards:
        blocks.append(table([(item.icon, t(item.name), "%s %s" % (item.state_text(t), item.ports_text())) for item in cards], (t("HOME_SUMMARY_TITLE"), t("UI_VALUE"))))
    buttons = [back_row(t, "dbg:diagnostics")]
    return screen(t("DBG_INFO_TITLE"), t("DBG_INFO_SUBTITLE"), blocks, buttons, icon="server")


def busy(view: DbgView, text: str = "") -> Any:
    t = view.tr()
    blocks = banner(view, t)
    if text:
        blocks.append(quote(muted(text)))
    return screen(t("BUSY_TITLE"), "", blocks, [], icon="loading")


def stub_screen(view: DbgView, name: str, reason: str, host: str, retry: str = "") -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(bold(t("DBG_STUB_TITLE"))))
    blocks.append(f"<p>{t('DBG_STUB_BODY', name=code(name[:40]), reason=code(reason[:120]))}</p>")
    if host:
        blocks.append(quote(muted_html(t("DBG_STUB_HINT", host=bold(host[:64])))))
    buttons = []
    if retry:
        buttons.append(row(button(t("DBG_STUB_RETRY"), retry, icon="refresh")))
    buttons.append(back_row(t, "dbg:home"))
    return screen(t("DBG_STUB_TITLE"), t("DBG_SUBTITLE"), blocks, buttons, icon="warn")


def crash_screen(view: DbgView, route: str, trace: str) -> Any:

    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(bold(view.error or t("DBG_ERR_TITLE"))))
    blocks.append(f"<p>{muted(t('DBG_ERR_TRACE'))}</p>")
    blocks.append(table([("bug", t("DBG_TITLE"), code(route[:48]))], (t("UI_PARAM"), t("UI_VALUE"))))
    blocks.append(pre((trace or t("UI_NONE"))[-3400:]))
    buttons = [back_row(t, "dbg:home")]
    return screen(t("DBG_ERR_TITLE"), t("DBG_SUBTITLE"), blocks, buttons, icon="fail")
