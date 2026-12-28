from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from . import i18n, network_input, network_screens, traffic
from .freeturn import FtClient, FtConfig, FtShare, FtState, valid_name
from .socks5 import Socks5Config
from .ui import (
    bold,
    bullet_list,
    button,
    button_cell,
    code,
    details,
    esc,
    input_row,
    fitted,
    long_block,
    link_button as url_button,
    muted,
    pre,
    quote,
    row,
    screen,
    table,
)

MAX_CLIENT_BUTTONS = 6
CLIENT_INLINE_VALUE_LIMIT = 400
CLIENT_PAYLOAD_LIMIT = 2200


def _payload_chunks(value: str, limit: int = CLIENT_PAYLOAD_LIMIT) -> list[str]:
    chunks: list[str] = []
    current: list[str] = []
    size = 0
    for char in str(value or ""):
        width = len(esc(char))
        if current and size + width > limit:
            chunks.append("".join(current))
            current = []
            size = 0
        current.append(char)
        size += width
    if current:
        chunks.append("".join(current))
    return chunks or [""]


@dataclass
class FtView:
    state: FtState = field(default_factory=FtState)
    draft: FtConfig | None = None
    clients: list[FtClient] = field(default_factory=list)
    share: FtShare | None = None
    notice: str = ""
    error: str = ""
    busy: str = ""
    logs: list[str] = field(default_factory=list)
    link: str = ""
    conf: str = ""
    vk_join_link: str = ""
    vk_authorized: bool = False
    vk_user_id: int = 0
    name: str = ""
    core: str = "xray"
    guard: dict[str, Any] = field(default_factory=dict)
    lang: str = i18n.DEFAULT_LANGUAGE
    usage: list[traffic.Usage] = field(default_factory=list)
    totals: dict[str, Any] = field(default_factory=dict)
    page: int = 0
    pages: int = 1
    traffic_error: str = ""
    xray_installed: bool = False
    network_health: Any = field(default=None, repr=False)

    def tr(self) -> i18n.Translator:
        return i18n.translator(self.lang)

    def usage_of(self, name: str) -> traffic.Usage | None:
        for item in self.usage:
            if item.name == name:
                return item
        return None

    def page_rows(self) -> list[traffic.Usage]:
        if self.usage:
            rows = list(self.usage)
        else:
            rows = [traffic.Usage(name=item.name, pub=item.pub, hs=item.handshake, owner=item.owner) for item in self.clients]
        start = max(int(self.page), 0) * MAX_CLIENT_BUTTONS
        return rows[start:start + MAX_CLIENT_BUTTONS]

    @property
    def plan(self) -> FtConfig:
        return self.draft if self.draft is not None else self.state.config


def yes_no(lang: str, value: bool) -> str:
    return i18n.t("UI_YES" if value else "UI_NO", lang)


def banner(view: FtView, t: i18n.Translator) -> list[str]:
    out: list[str] = []
    if view.notice:
        out.append(quote(muted(view.notice)))
    if view.error:
        out.append(quote(bold(view.error)))
    return out


def back_row(target: str = "ft:home", lang: str = i18n.DEFAULT_LANGUAGE) -> str:
    return row(button(i18n.t("UI_BACK", lang), target, icon="back"))


def home(view: FtView) -> Any:
    t = view.tr()
    state = view.state
    plan = view.plan
    blocks = banner(view, t)
    egress_status = dict(getattr(state, "egress_status", {}) or {})
    if egress_status.get("mode") == "mismatch":
        blocks.append(quote(bold(t("FT_NETWORK_MISMATCH"))))
    elif egress_status.get("mode") == "blocked" or (egress_status.get("mode") == "proxy" and not egress_status.get("ready", False)):
        blocks.append(quote(muted(t("FT_SOCKS_RUNTIME_BLOCKED"))))
    endpoint = ("%s:%s" % (plan.host, plan.listen_port)) if plan.host else str(plan.listen_port)
    if state.installed:
        pairs = [
            ("info", t("FT_STATE_RUNNING"), code(yes_no(view.lang, state.running))),
            ("world", t("FT_SHARE_PEER"), code(endpoint)),
            ("settings", t("FT_STATE_METHOD"), code("%s / %s / %s" % (state.method or plan.method, plan.mode, plan.obf_profile))),
        ]
        if view.clients:
            pairs.append(("users", t("FT_CLIENTS_TITLE"), code(len(view.clients))))
        guard_mode = str((view.guard or {}).get("mode", "") or "")
        if guard_mode in {"vk", "open", "closed"}:
            pairs.append(("shield", t("FT_FW_MODE"), code(mode_label(t, guard_mode))))
    else:
        pairs = [
            ("info", t("FT_STATE_INSTALLED"), code(yes_no(view.lang, False))),
            ("world", t("FT_SHARE_PEER"), code(endpoint)),
            ("settings", t("FT_STATE_METHOD"), code("%s / %s / %s" % (plan.method, plan.mode, plan.obf_profile))),
        ]
    blocks.append(table(pairs, (t("FT_STATE_TITLE"), t("UI_VALUE"))))
    vk_status = t("VKCALLS_AUTH_SET") if view.vk_authorized else t("VKCALLS_AUTH_REQUIRED")
    if view.vk_user_id:
        vk_status = "%s (%s)" % (vk_status, view.vk_user_id)
    blocks.append(table([("calls", t("VKCALLS_TITLE"), code(vk_status))], (t("UI_FIELD"), t("UI_VALUE"))))
    if state.installed:
        buttons = [
            row(
                button(t("FT_BTN_SHARE"), "ft:share", icon="gift"),
                button(t("FT_BTN_CLIENTS"), "ft:clients", icon="users"),
                button(t("FT_BTN_TRAFFIC"), "ft:tr", icon="chart"),
            ),
            row(
                button(t("FT_BTN_PLAN"), "ft:plan", icon="settings"),
                button(t("FT_BTN_STATUS"), "ft:check", icon="refresh"),
                button(t("FT_FW_TITLE"), "ft:fw", icon="shield"),
            ),
            row(button(t("FT_BTN_RESTART"), "ft:restart", icon="restart"), button(t("FT_BTN_STOP"), "ft:stop", icon="stop")),
            row(button(t("FT_BTN_LOGS"), "ft:logs", icon="logs"), button(t("FT_BTN_UNINSTALL"), "ft:un", icon="delete")),
        ]
    else:
        buttons = [
            row(button(t("FT_BTN_INSTALL"), "ft:apply", icon="ok"), button(t("FT_BTN_PLAN"), "ft:plan", icon="settings")),
            row(button(t("FT_BTN_STATUS"), "ft:check", icon="refresh")),
        ]
    buttons.append(back_row("nav:home", view.lang))
    return screen(t("FT_TITLE"), t("FT_SUBTITLE"), blocks, buttons, icon="tunnel")


def mode_label(t: i18n.Translator, mode: str) -> str:
    name = str(mode or "unknown").strip().upper()
    key = "FT_FW_MODE_%s" % name
    if i18n.has_key(key, t.language):
        return t(key)
    return str(mode or "unknown")[:24]


def fw_screen(view: FtView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    data = dict(view.guard or {})
    if not data:
        blocks.append(quote(muted(t("FT_FW_UNKNOWN"))))
    else:
        pairs = [
            ("shield", t("FT_FW_PORT"), code("%s/%s" % (data.get("port", 0), data.get("proto", "udp")))),
            ("shield", t("FT_FW_BACKEND"), code(data.get("backend") or t("UI_NONE"))),
            ("shield", t("FT_FW_MODE"), code(mode_label(t, str(data.get("mode", "unknown"))))),
            ("shield", t("FT_FW_RULES"), code(data.get("rules", 0))),
            ("shield", t("FT_FW_CIDRS"), code(data.get("cidrs", 0))),
        ]
        blocks.append(table(pairs, (t("FT_FW_TITLE"), t("UI_VALUE"))))
        blocks.append(quote(muted(t("FT_FW_NOTE"))))
    buttons = [
        row(button(t("FT_FW_BTN_VK"), "ft:fw:vk", icon="shield"), button(t("FT_FW_BTN_OPEN"), "ft:fw:open", icon="unlock")),
        row(button(t("FT_FW_BTN_CLOSE"), "ft:fw:closed", icon="lock"), button(t("UI_REFRESH"), "ft:fw", icon="shield")),
        back_row("nav:protect", view.lang),
    ]
    return screen(t("FT_FW_TITLE"), t("FT_FW_SUBTITLE"), blocks, buttons, icon="shield")


def plan_screen(view: FtView) -> Any:
    t = view.tr()
    plan = view.plan
    blocks = banner(view, t)
    egress_status = dict(getattr(view.state, "egress_status", {}) or {})
    if egress_status.get("mode") == "mismatch":
        blocks.append(quote(bold(t("FT_NETWORK_MISMATCH"))))
    elif egress_status.get("mode") == "blocked" or (egress_status.get("mode") == "proxy" and not egress_status.get("ready", False)):
        blocks.append(quote(muted(t("FT_SOCKS_RUNTIME_BLOCKED"))))
    if not view.error:
        blocks.append(f"<p>{muted(t('FT_CONFIG_NOTE'))}</p>")
    else:
        if view.state and getattr(view.state, "logs", None):
            last = network_input.redact_proxy_secrets(view.state.logs[-1], [view.state.config.socks5, plan.socks5]) if view.state.logs else ""
            if last:
                blocks.append(f"<p>{muted('log:')} {code((last or '')[:180])}</p>")
    pairs = [
        ("settings", t("FT_FIELD_METHOD"), code(plan.method)),
        ("settings", t("FT_FIELD_BACKEND"), code(plan.backend)),
        ("info", t("FT_FIELD_LISTEN"), code(plan.listen_port)),
        ("settings", t("FT_FIELD_MODE"), code(plan.mode)),
        ("link", t("FT_FIELD_TRANSPORT"), code(plan.transport)),
        ("info", t("FT_FIELD_OBF"), code(plan.obf_profile)),
        ("world", t("FT_FIELD_HOST"), code(plan.host or "auto")),
        ("shield", t("FT_FIELD_EGRESS"), code(t("FT_EGRESS_PROXY") if plan.egress == "proxy" else t("FT_EGRESS_DIRECT"))),
    ]
    if plan.backend == "new":
        pairs.append(("info", t("FT_FIELD_WG_NET"), code("%s (:%s)" % (plan.wg_net, plan.wg_port))))
    else:
        pairs.append(("link", t("FT_FIELD_CONNECT"), code(plan.connect or t("UI_NOT_SET"))))
    if plan.egress == "proxy":
        endpoint = "%s:%s" % (network_input.safe_host(plan.socks5.host) or t("UI_NOT_SET"), plan.socks5.port)
        pairs.extend(
            [
                ("link", t("FT_SOCKS_ENDPOINT"), code(endpoint)),
                ("lock", t("FT_SOCKS_AUTH"), code(t("FT_SOCKS_AUTH_SET") if plan.socks5.username and plan.socks5.password else t("FT_SOCKS_AUTH_NONE"))),
                ("link", t("FT_SOCKS_UDP"), code(t("FT_SOCKS_UDP_YES") if plan.socks5.udp_supported is True else t("FT_SOCKS_UDP_NO") if plan.socks5.udp_supported is False else t("FT_SOCKS_UDP_UNKNOWN"))),
            ]
        )
    blocks.append(table(pairs, (t("FT_CONFIG_TITLE"), t("UI_VALUE"))))
    if plan.egress == "proxy" and plan.socks5.udp_supported is False:
        blocks.append(quote(muted(t("FT_SOCKS_UDP_BLOCKED"))))
    blocks.append(
        details(
            t("FT_HINTS_TITLE"),
            bullet_list(
                [
                    t("FT_HINT_METHOD"),
                    t("FT_HINT_BACKEND"),
                    t("FT_HINT_MODE"),
                    t("FT_HINT_TRANSPORT"),
                    t("FT_HINT_OBF"),
                    t("FT_HINT_VERSION"),
                ]
            ),
        )
    )
    apply_key = "FT_BTN_APPLY" if view.state.installed else "FT_BTN_INSTALL"
    buttons = [
        row(button(t("FT_FIELD_METHOD"), "ft:cyc:method", icon="tools"), button(t("FT_FIELD_BACKEND"), "ft:cyc:backend", icon="module")),
        row(button(t("FT_FIELD_MODE"), "ft:cyc:mode", icon="settings"), button(t("FT_FIELD_TRANSPORT"), "ft:cyc:transport", icon="link")),
        row(button(t("XR_NETWORK_TITLE"), "ft:net", icon="route")),
        row(button(t("FT_FIELD_OBF"), "ft:cyc:obf_profile", icon="lock"), button(t("FT_FIELD_VERSION"), "ft:cyc:version", icon="tag")),
        row(button(t("FT_BTN_RANDOM_PORT"), "ft:rport", icon="refresh"), button(t(apply_key), "ft:apply", icon="ok")),
        input_row(t("FT_PORT_INPUT"), "ft_port", "-", view.lang),
        input_row(t("FT_HOST_INPUT"), "ft_host", "-", view.lang),
    ]
    if plan.backend == "new":
        buttons.append(input_row(t("FT_WG_PORT_INPUT"), "ft_wg_port", "-", view.lang))
        buttons.append(input_row(t("FT_WG_NET_INPUT"), "ft_wg_net", "-", view.lang))
    else:
        buttons.append(input_row(t("FT_CONNECT_INPUT"), "ft_connect", "-", view.lang))
    if plan.obf_profile != "none":
        buttons.append(input_row(t("FT_KEY_INPUT"), "ft_key", "-", view.lang))
    buttons.append(back_row("ft:home", view.lang))
    return screen(t("FT_CONFIG_TITLE"), t("FT_CONFIG_SUBTITLE"), blocks, buttons, icon="settings")


def network_screen(view: FtView, *, address: str = "") -> Any:
    from copy import deepcopy

    config = deepcopy(view.state.config.socks5)
    config.enabled = view.state.config.egress == "proxy"
    return network_screens.route_screen(
        view, config, prefix="ft:net", subtitle=view.tr()("FT_NETWORK_SUBTITLE"),
        back="ft:plan", freeturn=True, health=view.network_health,
    )


def socks5_settings_screen(view: FtView, config: Socks5Config, *, auth: bool = False, context: str = "ft:socks5") -> Any:
    return network_screens.settings_screen(
        view, config, prefix="ft:net", input_prefix="ft", context=context,
        subtitle=view.tr()("FT_NETWORK_SUBTITLE"), auth=auth, freeturn=True,
    )


def tone(usage: traffic.Usage | None, lang: str) -> str:
    if usage is None or not usage.hs:
        return i18n.t("FT_TRAFFIC_NEVER", lang)
    if usage.online:
        return i18n.t("FT_TRAFFIC_ONLINE", lang)
    return i18n.t("FT_TRAFFIC_SEEN", lang, when=traffic.ago(usage.last_seen()))


def usage_line(usage: traffic.Usage | None, lang: str) -> str:
    if usage is None:
        return i18n.t("FT_TRAFFIC_EMPTY_VALUE", lang)
    return "%s / %s" % (traffic.human(usage.rx), traffic.human(usage.tx))


def pager(view: FtView, t: i18n.Translator, prefix: str) -> list[str]:
    pages = max(int(view.pages), 1)
    page = min(max(int(view.page), 0), pages - 1)
    if pages <= 1:
        return []
    items = []
    if page > 0:
        items.append(button(t("FT_PAGE_PREV"), "%s:%d" % (prefix, page), icon="back"))
    items.append(button(t("FT_PAGE_OF", page=page + 1, pages=pages), prefix, icon="docs"))
    if page + 1 < pages:
        items.append(button(t("FT_PAGE_NEXT"), "%s:%d" % (prefix, page + 2), icon="add"))
    return [row(*items)]


def clients_screen(view: FtView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    if view.clients:
        rows = []
        for item in view.page_rows():
            usage = view.usage_of(item.name)
            kind = t("FT_CLIENTS_OWNER") if item.owner else t("FT_CLIENTS_GUEST")
            action = button_cell(button(t("FT_BTN_CLIENT_DETAILS"), "ft:cl:%s" % item.name, icon="user")) if valid_name(item.name) else ""
            rows.append(
                (
                    "user",
                    item.name,
                    "%s %s %s" % (kind, usage_line(usage, view.lang), tone(usage, view.lang)),
                    action,
                )
            )
        if rows:
            blocks.append(table(rows, (t("FT_CLIENTS_TITLE"), t("FT_CLIENTS_SUBTITLE"), t("UI_ACTION"))))
        else:
            blocks.append(quote(muted(t("FT_CLIENTS_EMPTY"))))
        total = view.totals or {}
        if total:
            blocks.append(
                table(
                    [
                        ("ok", t("FT_TRAFFIC_ONLINE_COUNT"), code(total.get("online", 0))),
                        ("users", t("FT_TRAFFIC_CLIENT_COUNT"), code(total.get("clients", 0))),
                        ("chart", t("FT_TRAFFIC_RX"), code(traffic.human(total.get("rx", 0)))),
                        ("chart", t("FT_TRAFFIC_TX"), code(traffic.human(total.get("tx", 0)))),
                    ],
                    (t("FT_TRAFFIC_SHORT"), t("UI_VALUE")),
                )
            )
    else:
        blocks.append(quote(muted(t("FT_CLIENTS_EMPTY"))))
    if view.traffic_error:
        blocks.append(quote(muted(view.traffic_error)))
    buttons = [input_row(t("FT_BTN_CLIENT_ADD"), "ft_client", "-", view.lang)]
    buttons.append(
        row(
            button(t("FT_BTN_REFRESH_CLIENTS"), "ft:clients:%d" % (view.page + 1), icon="users"),
            button(t("FT_BTN_TRAFFIC"), "ft:tr:%d" % (view.page + 1), icon="chart"),
            button(t("FT_BTN_SHARE"), "ft:share", icon="gift"),
        )
    )
    buttons.extend(pager(view, t, "ft:clients"))
    buttons.append(back_row("ft:home", view.lang))
    return screen(t("FT_CLIENTS_TITLE"), t("FT_CLIENTS_SUBTITLE"), blocks, buttons, icon="users")


def client_screen(view: FtView, name: str) -> Any:
    clean = str(name or "").strip()
    if not valid_name(clean):
        return clients_screen(view)
    t = view.tr()
    blocks = banner(view, t)
    client = next((item for item in view.clients if item.name == clean), None)
    usage = view.usage_of(clean)
    pairs = [
        ("user", t("FT_CLIENTS_SUBTITLE"), code(t("FT_CLIENTS_OWNER") if client is not None and client.owner else t("FT_CLIENTS_GUEST"))),
        ("world", t("FT_CLIENTS_IP"), code(client.ip if client is not None and client.ip else "-")),
        ("clock", t("FT_CLIENTS_HANDSHAKE"), code(client.handshake if client is not None and client.handshake else t("FT_CLIENTS_NEVER"))),
        ("chart", t("FT_TRAFFIC_TOTAL"), code(traffic.human(usage.total if usage else 0))),
    ]
    blocks.append(table(pairs, (t("FT_CLIENT_TITLE", name=clean), t("UI_VALUE"))))
    traffic_pairs = [
        ("save", t("FT_TRAFFIC_RX"), code(traffic.human(usage.rx if usage else 0))),
        ("link", t("FT_TRAFFIC_TX"), code(traffic.human(usage.tx if usage else 0))),
        ("calendar", t("FT_TRAFFIC_DAY"), code("%s / %s" % (traffic.human(usage.day_rx if usage else 0), traffic.human(usage.day_tx if usage else 0)))),
        ("update", t("FT_TRAFFIC_SPEED"), code("%s / %s" % (traffic.speed(usage.down if usage else 0), traffic.speed(usage.up if usage else 0)))),
        ("clock", t("FT_TRAFFIC_LAST"), code(tone(usage, view.lang))),
        ("compass", t("FT_TRAFFIC_ENDPOINT"), code((usage.endpoint if usage and usage.endpoint else "-"))),
    ]
    if usage is not None and usage.first_at:
        traffic_pairs.append(("calendar", t("FT_TRAFFIC_FIRST"), code(traffic.stamp(usage.first_at))))
    blocks.append(details(t("FT_TRAFFIC_TITLE"), table(traffic_pairs, (t("FT_TRAFFIC_TITLE"), t("UI_VALUE")))))
    if view.traffic_error:
        blocks.append(quote(muted(view.traffic_error)))
    buttons = []
    if view.link:
        link_button = ""
        if len(esc(view.link)) <= CLIENT_INLINE_VALUE_LIMIT:
            link_button, _link_block = fitted(t("FT_BTN_LINK"), view.link, view.lang)
        if link_button:
            buttons.append(link_button)
        else:
            buttons.append(row(button(t("FT_BTN_OPEN_LINK"), "ft:cl:%s:link" % clean, icon="link")))
    if view.conf:
        if len(esc(view.conf)) <= CLIENT_INLINE_VALUE_LIMIT:
            blocks.append(long_block(t("FT_BTN_CONF"), view.conf, limit=CLIENT_INLINE_VALUE_LIMIT))
        else:
            buttons.append(row(button(t("FT_BTN_OPEN_CONF"), "ft:cl:%s:conf" % clean, icon="docs")))
    if view.vk_join_link:
        if len(esc(view.vk_join_link)) <= CLIENT_INLINE_VALUE_LIMIT:
            buttons.append(row(url_button(t("VKCALLS_JOIN"), view.vk_join_link, icon="calls")))
        else:
            buttons.append(row(button(t("VKCALLS_JOIN"), "ft:cl:%s:vk" % clean, icon="calls")))
    buttons.append(
        row(
            button(t("FT_BTN_REFRESH_CLIENT"), "ft:cl:%s" % clean, icon="refresh"),
            button(t("FT_BTN_REFRESH_TRAFFIC"), "ft:cl:%s:t" % clean, icon="chart"),
        )
    )
    buttons.append(
        row(
            button(t("FT_BTN_TRAFFIC"), "ft:tr:%d" % (view.page + 1), icon="chart"),
            button(t("FT_BTN_CLIENTS"), "ft:clients:%d" % (view.page + 1), icon="users"),
        )
    )
    if clean == "owner" or (client is not None and client.owner):
        buttons.append(row(button(t("FT_BTN_REVOKE_OWNER"), "ft:rm:owner", icon="delete")))
    else:
        buttons.append(row(button(t("FT_BTN_REMOVE"), "ft:rm:%s" % clean, icon="delete")))
    buttons.append(back_row("ft:clients:%d" % (view.page + 1), view.lang))
    return screen(t("FT_CLIENT_TITLE", name=clean), client.ip if client and client.ip else "", blocks, buttons, icon="user")


def _payload_pager(name: str, kind: str, page: int, pages: int, t: i18n.Translator) -> list[str]:
    if pages <= 1:
        return []
    clean = str(name or "").strip()
    prefix = "ft:cl:%s:%s" % (clean, kind)
    buttons = []
    if page > 0:
        buttons.append(button(t("FT_PAGE_PREV"), "%s:%d" % (prefix, page), icon="back"))
    buttons.append(button(t("FT_PAGE_OF", page=page + 1, pages=pages), "%s:%d" % (prefix, page + 1), icon="docs"))
    if page + 1 < pages:
        buttons.append(button(t("FT_PAGE_NEXT"), "%s:%d" % (prefix, page + 2), icon="add"))
    return [row(*buttons)]


def client_payload_screen(view: FtView, name: str, kind: str, page: int = 0) -> Any:
    clean = str(name or "").strip()
    if not valid_name(clean):
        return clients_screen(view)
    t = view.tr()
    labels = {"link": t("FT_BTN_LINK"), "conf": t("FT_BTN_CONF"), "vk": t("VKCALLS_CONFIG_LINK")}
    label = labels.get(kind, "")
    value = view.link if kind == "link" else view.conf if kind == "conf" else view.vk_join_link if kind == "vk" else ""
    if not label or not value:
        return client_screen(view, clean)
    chunks = _payload_chunks(value)
    current = min(max(int(page), 0), len(chunks) - 1)
    blocks = banner(view, t)
    blocks.append(pre(chunks[current]))
    if len(chunks) > 1:
        blocks.append(quote(muted(t("FT_PAGE_OF", page=current + 1, pages=len(chunks)))))
    buttons = []
    copy_button, _copy_block = fitted(label, value, view.lang)
    if copy_button:
        buttons.append(copy_button)
    buttons.extend(_payload_pager(clean, kind, current, len(chunks), t))
    buttons.append(row(button(t("FT_BTN_CLIENT_DETAILS"), "ft:cl:%s" % clean, icon="user")))
    return screen("%s · %s" % (t("FT_CLIENT_TITLE", name=clean), label), "", blocks, buttons, icon="user")


def traffic_screen(view: FtView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    total = view.totals or {}
    blocks.append(
        table(
            [
                ("ok", t("FT_TRAFFIC_ONLINE_COUNT"), code(total.get("online", 0))),
                ("users", t("FT_TRAFFIC_CLIENT_COUNT"), code(total.get("clients", 0))),
                ("module", t("FT_TRAFFIC_PEER_COUNT"), code(total.get("peers", 0))),
                ("save", t("FT_TRAFFIC_RX"), code(traffic.human(total.get("rx", 0)))),
                ("link", t("FT_TRAFFIC_TX"), code(traffic.human(total.get("tx", 0)))),
                ("chart", t("FT_TRAFFIC_TOTAL"), code(traffic.human(int(total.get("rx", 0)) + int(total.get("tx", 0))))),
                ("calendar", t("FT_TRAFFIC_DAY_TOTAL"), code("%s / %s" % (traffic.human(total.get("day_rx", 0)), traffic.human(total.get("day_tx", 0))))),
                ("update", t("FT_TRAFFIC_SPEED"), code("%s / %s" % (traffic.speed(total.get("down", 0)), traffic.speed(total.get("up", 0))))),
                ("clock", t("FT_TRAFFIC_CHECKED"), code(traffic.stamp(total.get("checked_at", 0)) or "-")),
            ],
            (t("UI_FIELD"), t("FT_TRAFFIC_TITLE")),
        )
    )
    page_rows = view.page_rows()
    safe_rows = [item for item in page_rows if valid_name(item.name)]
    if page_rows:
        blocks.append(table([("user", item.name, "%s %s %s" % (traffic.human(item.total), traffic.human(item.rx), tone(item, view.lang))) for item in page_rows], (t("FT_TRAFFIC_TOP"), t("UI_VALUE"))))
    else:
        blocks.append(quote(muted(t("FT_TRAFFIC_EMPTY"))))
    if view.traffic_error:
        blocks.append(quote(muted(view.traffic_error)))
    buttons = [row(button(t("FT_BTN_REFRESH_TRAFFIC"), "ft:tr:%d" % (view.page + 1), icon="refresh"), button(t("FT_BTN_CLIENTS"), "ft:clients:%d" % (view.page + 1), icon="users"))]
    for item in safe_rows[:4]:
        buttons.append(row(button(item.name, "ft:cl:%s:t" % item.name, icon="user")))
    buttons.extend(pager(view, t, "ft:tr"))
    buttons.append(back_row("ft:clients:%d" % (view.page + 1), view.lang))
    return screen(t("FT_TRAFFIC_TITLE"), t("FT_TRAFFIC_SUBTITLE"), blocks, buttons, icon="chart")


def share_screen(view: FtView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    peer_label = view.share.peer() if view.share is not None else ""
    if not view.state.installed and not peer_label:
        blocks.append(quote(muted(t("FT_ERR_NOT_INSTALLED"))))
        btns = [row(button(t("FT_BTN_INSTALL"), "ft:apply", icon="ok")), back_row("ft:home", view.lang)]
        return screen(t("FT_SHARE_TITLE"), "", blocks, btns, icon="gift")
    if view.share is not None and peer_label:
        pairs = [
            ("link", t("FT_SHARE_PEER"), code(peer_label)),
            ("settings", t("FT_SHARE_MODE"), code("%s / %s" % (view.share.mode or "-", view.share.obf_profile or "-"))),
        ]
        blocks.append(table(pairs, (t("FT_SHARE_TITLE"), t("UI_VALUE"))))
    buttons = []
    if view.link:
        link_button = ""
        if len(esc(view.link)) <= CLIENT_INLINE_VALUE_LIMIT:
            link_button, _link_block = fitted(t("FT_BTN_LINK"), view.link, view.lang)
        if link_button:
            buttons.append(link_button)
        else:
            buttons.append(row(button(t("FT_BTN_OPEN_LINK"), "ft:cl:owner:link", icon="link")))
    if view.conf:
        if len(esc(view.conf)) <= CLIENT_INLINE_VALUE_LIMIT:
            blocks.append(long_block(t("FT_BTN_CONF"), view.conf, limit=CLIENT_INLINE_VALUE_LIMIT))
        else:
            buttons.append(row(button(t("FT_BTN_OPEN_CONF"), "ft:cl:owner:conf", icon="docs")))
    if view.vk_join_link:
        if len(esc(view.vk_join_link)) <= CLIENT_INLINE_VALUE_LIMIT:
            buttons.append(row(url_button(t("VKCALLS_JOIN"), view.vk_join_link, icon="calls")))
        else:
            buttons.append(row(button(t("VKCALLS_JOIN"), "ft:cl:owner:vk", icon="calls")))
    if view.link:
        buttons.append(
            row(
                button(t("FT_BTN_REFRESH_CLIENT"), "ft:share", icon="refresh"),
                button(t("FT_BTN_CLIENTS"), "ft:clients", icon="users"),
            )
        )
        buttons.append(
            row(
                button(t("FT_BTN_REVOKE_OWNER"), "ft:rm:owner", icon="delete"),
                button(t("FT_BTN_UNINSTALL"), "ft:un", icon="delete"),
            )
        )
    else:
        if not view.notice:
            blocks.append(quote(muted(t("FT_OWNER_REVOKED"))))
        blocks.append(quote(muted(t("FT_SHARE_MANUAL_NOTE"))))
        buttons.append(row(button(t("FT_BTN_CLIENTS"), "ft:clients", icon="users")))
        buttons.append(
            row(
                button(t("FT_BTN_REISSUE_OWNER"), "ft:owner:issue", icon="add"),
                button(t("FT_BTN_UNINSTALL"), "ft:un", icon="delete"),
            )
        )
    buttons.append(back_row("ft:home", view.lang))
    return screen(t("FT_SHARE_TITLE"), peer_label, blocks, buttons, icon="gift")


def logs_screen(view: FtView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    if view.logs:
        blocks.append(pre("\n".join(view.logs[-40:])))
    else:
        blocks.append(quote(muted(t("FT_LOGS_EMPTY"))))
    buttons = [
        row(button(t("FT_BTN_REFRESH"), "ft:logs", icon="logs")),
        back_row("ft:home", view.lang),
    ]
    return screen(t("FT_LOGS_TITLE"), view.state.method or "", blocks, buttons, icon="logs")


def core_screen(view: FtView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    name = t("CORE_BTN_FREETURN") if view.core == "freeturn" else t("CORE_BTN_XRAY")
    blocks.append(f"<p>{t('CORE_CURRENT')}: {code(name)}</p>")
    blocks.append(f"<p>{muted(t('CORE_NOTE'))}</p>")
    xr_action = (
        button(i18n.t("XR_CORE_PURGE", view.lang), "xr:core:purge", icon="delete")
        if view.xray_installed
        else button(i18n.t("XR_CORE_INSTALL", view.lang), "xr:core:install", icon="box")
    )
    ft_action = (
        button(t("FT_BTN_UNINSTALL"), "ft:un", icon="delete")
        if view.state.installed
        else button(t("FT_BTN_INSTALL"), "ft:apply", icon="ok")
    )
    buttons = [
        row(button(t("CORE_BTN_XRAY"), "core:set:xray", icon="xray"), button(t("CORE_BTN_FREETURN"), "core:set:freeturn", icon="tunnel")),
        row(button(i18n.t("NAV_XRAY", view.lang), "xr:home", icon="xray"), button(i18n.t("NAV_FREETURN", view.lang), "ft:home", icon="tunnel")),
        row(xr_action, ft_action),
        back_row("nav:home", view.lang),
    ]
    return screen(t("CORE_TITLE"), t("CORE_SUBTITLE"), blocks, buttons, icon="module")


def confirm_screen(view: FtView, title: str, body: str, action: str, back: str = "ft:home") -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(bold(body)))
    buttons = [row(button(t("UI_CONFIRM"), action, icon="ok"), button(t("UI_BACK"), back, icon="back"))]
    return screen(title, t("UI_ACTION_IRREVERSIBLE"), blocks, buttons, icon="warn")


def busy_screen(title: str, lang: str = i18n.DEFAULT_LANGUAGE, steps: list[str] | None = None) -> Any:
    t = i18n.translator(lang)
    blocks = [quote(muted(title))] if title else []
    if steps:
        blocks.append(bullet_list([muted(item) for item in steps]))
    return screen(t("FT_TITLE"), "", blocks, [], icon="tunnel")


def error_screen(view: FtView, title: str, message: str) -> Any:
    blocks = [quote(bold(message))]
    buttons = [back_row("ft:home", view.lang)]
    return screen(title, i18n.t("UI_ACTION_FAILED", view.lang), blocks, buttons, icon="fail")
