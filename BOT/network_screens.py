from __future__ import annotations

from time import monotonic
from typing import Any

from . import sub_names

from .network_input import safe_host
from .socks5 import Socks5Config
from .ui import bold, button, code, esc, input_row, muted, quote, row, screen, table


def _blocks(view: Any) -> list[str]:
    out: list[str] = []
    if view.notice:
        out.append(quote(muted(view.notice)))
    if view.error:
        out.append(quote(bold(view.error)))
    return out


def _auth_label(t: Any, config: Socks5Config) -> str:
    if config.username and config.password:
        return t("XR_SOCKS5_AUTH_SET")
    if config.username or config.password:
        return t("XR_SOCKS5_AUTH_PARTIAL")
    return t("XR_SOCKS5_AUTH_NONE")


def _fallback_button(t: Any, config: Socks5Config, prefix: str, edit: str = "") -> str:
    enabled = getattr(config, "fallback_enabled", False) is True
    action = "fallback-off" if enabled else "fallback-on"
    suffix = f":{edit}" if edit else ""
    label = t("XR_NETWORK_FALLBACK_DISABLE" if enabled else "XR_NETWORK_FALLBACK_ENABLE")
    return row(button(label, f"{prefix}:{action}{suffix}", icon="route"))


def _fallback_pair(t: Any, config: Socks5Config) -> tuple[str, str, str]:
    return "route", t("XR_NETWORK_FALLBACK"), code(t("UI_ON" if getattr(config, "fallback_enabled", False) is True else "UI_OFF"))


def _back(view: Any, target: str) -> str:
    return row(button(view.tr()("UI_BACK"), target, icon="back"))


def _live_pairs(t: Any, config: Socks5Config, health: Any) -> list[tuple[str, str, str]]:
    unknown = t("XR_NETWORK_LIVE_UNKNOWN")
    if getattr(health, "valid_until", None) is None or not sub_names.route_is_fresh(health, monotonic()):
        return [("route", t("XR_NETWORK_LIVE_EXIT"), code(unknown))]
    if config.enabled and getattr(health, "mode", "") == "direct" and config.fallback_enabled is not True:
        return [("route", t("XR_NETWORK_LIVE_EXIT"), code(unknown))]
    label = sub_names.route_label(health, proxy_configured=bool(config.enabled))
    pairs = [("route", t("XR_NETWORK_LIVE_EXIT"), code(label.status))]
    if label.status in {sub_names.PROXY_ON, sub_names.PROXY_OFF}:
        address = sub_names.verified_ipv4(getattr(health, "egress", None))
        if address:
            pairs.append(("world", t("XR_NETWORK_PUBLIC_IP"), code(address)))
        if label.country:
            pairs.append(("world", t("XR_NETWORK_LIVE_COUNTRY"), code(label.country + " " + sub_names.country_flag(label.country))))
    if config.enabled:
        udp = getattr(health, "udp_ok", None)
        udp_label = t("XR_NETWORK_LIVE_UDP_OK") if udp is True else t("XR_NETWORK_LIVE_UDP_FAILED") if udp is False else unknown
        pairs.append(("link", t("XR_NETWORK_LIVE_UDP"), code(udp_label)))
    return pairs


def route_screen(view: Any, config: Socks5Config, *, prefix: str, subtitle: str, back: str, address: str = "", freeturn: bool = False, runtime: str = "", health: Any = None) -> Any:
    t = view.tr()
    proxy = bool(config.enabled)
    blocks = _blocks(view)
    pairs = [("route", t("XR_NETWORK_ROUTE"), code(t("XR_NETWORK_SOCKS5") if proxy else t("XR_NETWORK_DIRECT")))]
    pairs.extend(_live_pairs(t, config, health))
    if proxy:
        pairs.extend([
            ("world", t("XR_SOCKS5_HOST"), code(safe_host(config.host) or t("UI_NOT_SET"))),
            ("plug", t("XR_SOCKS5_PORT"), code(config.port)),
            ("key", t("XR_SOCKS5_AUTH_TITLE"), code(_auth_label(t, config))),
            _fallback_pair(t, config),
        ])
        if freeturn:
            pairs.append(("link", t("FT_SOCKS_UDP"), code(t("FT_SOCKS_UDP_YES") if config.udp_supported is True else t("FT_SOCKS_UDP_NO") if config.udp_supported is False else t("FT_SOCKS_UDP_UNKNOWN"))))
    blocks.append(table(pairs, (t("UI_FIELD"), t("UI_VALUE"))))
    blocks.append(quote(muted(t("FT_NETWORK_NOTE" if freeturn else "XR_NETWORK_NOTE"))))
    if proxy:
        blocks.append(quote(muted(t("XR_NETWORK_FALLBACK_NOTE"))))
    status = getattr(view.state, "egress_status", {}) if freeturn else {}
    if status.get("mode") == "mismatch":
        blocks.append(quote(bold(t("FT_NETWORK_MISMATCH"))))
    elif status.get("mode") == "blocked" or (status.get("mode") == "proxy" and not status.get("ready", False)):
        blocks.append(quote(muted(t("FT_SOCKS_RUNTIME_BLOCKED"))))
    if not freeturn and runtime in {"mismatch", "blocked", "unverified"}:
        message = {"mismatch": t("XR_NETWORK_RUNTIME_MISMATCH"), "blocked": t("XR_NETWORK_RUNTIME_BLOCKED"), "unverified": t("XR_NETWORK_RUNTIME_UNKNOWN")}[runtime]
        blocks.append(quote(bold(message)))
    fallback_active = proxy and getattr(config, "fallback_enabled", False) is True and (
        runtime in {"fallback", "direct-fallback"} or runtime == "verified" and getattr(config, "active_mode", "") == "direct" or freeturn and status.get("mode") == "direct" and status.get("ready") is True
    )
    if fallback_active:
        blocks.append(quote(bold(t("XR_NETWORK_FALLBACK_ACTIVE"))))
    if freeturn and proxy and config.udp_supported is False:
        blocks.append(quote(muted(t("FT_SOCKS_UDP_BLOCKED"))))
    pending = runtime in {"mismatch", "blocked", "unverified", "staged"} or status.get("mode") in {"blocked", "mismatch"}
    if freeturn and proxy and (not view.state.installed or status.get("mode") != "proxy" or status.get("ready") is not True):
        pending = True
    pending = pending or fallback_active
    marker = t("XR_NETWORK_CONFIGURED") if pending else t("XR_NETWORK_ACTIVE")
    direct_label = t("XR_NETWORK_DIRECT") + (" (" + marker + ")" if not proxy else "")
    proxy_label = t("XR_NETWORK_SOCKS5") + (" (" + marker + ")" if proxy else "")
    buttons = [
        row(button(direct_label, f"{prefix}:direct", style="primary" if not proxy and not pending else "", icon="ok" if not proxy else "link")),
        row(button(proxy_label, f"{prefix}:socks5", style="primary" if proxy and not pending else "", icon="ok" if proxy else "route")),
        *([_fallback_button(t, config, prefix)] if proxy else []),
        _back(view, back),
    ]
    return screen(t("XR_NETWORK_TITLE"), esc(subtitle), blocks, buttons, icon="route")


def settings_screen(view: Any, config: Socks5Config, *, prefix: str, input_prefix: str, context: str, subtitle: str, auth: bool = False, freeturn: bool = False) -> Any:
    t = view.tr()
    blocks = _blocks(view)
    edit = context.rpartition(":")[2]
    if auth:
        pairs = [
            ("key", t("XR_SOCKS5_USERNAME"), code(t("UI_NOT_SET") if not config.username else t("XR_SOCKS5_AUTH_VALUE_SET"))),
            ("lock", t("XR_SOCKS5_PASSWORD"), code(t("UI_NOT_SET") if not config.password else t("XR_SOCKS5_AUTH_VALUE_SET"))),
        ]
        blocks.append(table(pairs, (t("UI_FIELD"), t("UI_VALUE"))))
        blocks.append(quote(muted(t("XR_SOCKS5_PASSWORD_HINT"))))
        buttons = [
            input_row(t("XR_SOCKS5_USERNAME"), f"{input_prefix}_socks5_username", context, view.lang),
            input_row(t("XR_SOCKS5_PASSWORD"), f"{input_prefix}_socks5_pass", context, view.lang),
            row(button(t("FT_SOCKS_CLEAR_AUTH" if freeturn else "XR_SOCKS5_CLEAR_AUTH"), f"{prefix}:clear-auth:{edit}", icon="delete")),
            _back(view, f"{prefix}:socks5:{edit}"),
        ]
        return screen(t("XR_SOCKS5_AUTH_TITLE"), esc(subtitle), blocks, buttons, icon="lock")
    pairs = [
        ("world", t("XR_SOCKS5_HOST"), code(safe_host(config.host) or t("UI_NOT_SET"))),
        ("plug", t("XR_SOCKS5_PORT"), code(config.port)),
        ("key", t("XR_SOCKS5_AUTH_TITLE"), code(_auth_label(t, config))),
        _fallback_pair(t, config),
    ]
    blocks.append(table(pairs, (t("UI_FIELD"), t("UI_VALUE"))))
    blocks.append(quote(muted(t("FT_NETWORK_NOTE" if freeturn else "XR_NETWORK_NOTE"))))
    blocks.append(quote(muted(t("XR_NETWORK_FALLBACK_NOTE"))))
    buttons = [
        input_row(t("XR_SOCKS5_HOST"), f"{input_prefix}_socks5_host", context, view.lang),
        input_row(t("XR_SOCKS5_PORT"), f"{input_prefix}_socks5_port", context, view.lang),
        row(button(t("XR_SOCKS5_AUTH_TITLE"), f"{prefix}:auth:{edit}", icon="key")),
        _fallback_button(t, config, prefix, edit),
        row(button(t("XR_SOCKS5_TEST_SAVE"), f"{prefix}:save:{edit}", style="primary", icon="ok")),
        _back(view, f"{prefix}:cancel:{edit}"),
    ]
    return screen(t("XR_NETWORK_SOCKS5"), esc(subtitle), blocks, buttons, icon="route")
