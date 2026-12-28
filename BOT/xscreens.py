from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any

from . import i18n, inline, network_screens, subs
from .scan import ML_DSA65_CHAIN_MIN, ScanResult, canonical_kind, kind_has_mldsa, security_fit, security_fits, top_fastest_targets
from .ui import (
    bold,
    bold_html,
    bullet_list,
    button,
    button_cell,
    code,
    copy_row,
    details,
    heading,
    inline_button,
    input_row,
    link_button,
    long_block,
    muted,
    muted_html,
    pre,
    quote,
    row,
    screen,
    table,
)
from .xray import (
    DEFAULT_DEST,
    DEFAULT_NETWORK,
    DEFAULT_SNI,
    NETWORKS,
    VLESS_COMBOS,
    XHTTP_MODES,
    XHTTP_PADDING_PLACEMENTS,
    XHTTP_PADDING_METHODS,
    XHTTP_META_PLACEMENTS,
    XHTTP_UPLINK_METHODS,
    XHTTP_UPLINK_DATA_PLACEMENTS,
    XHTTP_INPUT_FIELDS,
    normalize_xhttp_options,
    xhttp_input_context,
    XrayError,
    XrayInbound,
    XrayState,
    canonical_tunnel_host,
    inbound_link,
    relevant_fields,
    summary,
    tailnet_expiry_label,
    tailnet_expiry_stage,
)

LINK_PREVIEW = 10
MAX_LINKS = 4
XHTTP_SECTIONS = ("home", "padding", "session", "uplink", "pool", "server", "client")
XHTTP_CONTENT_SECTIONS = XHTTP_SECTIONS[1:]
XHTTP_SECTION_LABELS = {
    "padding": "XR_XHTTP_NAV_PADDING",
    "session": "XR_XHTTP_NAV_SESSION",
    "uplink": "XR_XHTTP_NAV_UPLINK",
    "pool": "XR_XHTTP_NAV_POOL",
    "server": "XR_XHTTP_NAV_SERVER",
    "client": "XR_XHTTP_NAV_CLIENT",
}
XHTTP_MODE_LABELS = {
    "auto": "XR_XHTTP_MODE_AUTO",
    "packet-up": "XR_XHTTP_MODE_PACKET",
    "stream-up": "XR_XHTTP_MODE_STREAM_UP",
    "stream-one": "XR_XHTTP_MODE_STREAM_ONE",
}
XHTTP_MODE_HINTS = {
    "auto": "XR_XHTTP_MODE_AUTO_HINT",
    "packet-up": "XR_XHTTP_MODE_PACKET_HINT",
    "stream-up": "XR_XHTTP_MODE_STREAM_UP_HINT",
    "stream-one": "XR_XHTTP_MODE_STREAM_ONE_HINT",
}
XHTTP_OPTION_LABELS = {
    "xPaddingObfsMode": "XR_XHTTP_PADDING_TOGGLE",
    "xPaddingPlacement": "XR_XHTTP_PADDING_PLACEMENT",
    "xPaddingMethod": "XR_XHTTP_PADDING_METHOD",
    "sessionIDPlacement": "XR_XHTTP_SESSION_PLACEMENT",
    "seqPlacement": "XR_XHTTP_SEQ_PLACEMENT",
    "uplinkHTTPMethod": "XR_XHTTP_UPLINK_METHOD",
    "uplinkDataPlacement": "XR_XHTTP_UPLINK_DATA_PLACEMENT",
    "noGRPCHeader": "XR_XHTTP_NO_GRPC_HEADER",
    "noSSEHeader": "XR_XHTTP_NO_SSE_HEADER",
}
XHTTP_CHOICE_LABELS = {
    "queryInHeader": "XR_XHTTP_PLACE_QUERY_IN_HEADER",
    "header": "XR_XHTTP_PLACE_HEADER",
    "cookie": "XR_XHTTP_PLACE_COOKIE",
    "query": "XR_XHTTP_PLACE_QUERY",
    "path": "XR_XHTTP_PLACE_PATH",
    "repeat-x": "XR_XHTTP_PADDING_REPEAT_X",
    "tokenish": "XR_XHTTP_PADDING_TOKENISH",
    "POST": "XR_XHTTP_HTTP_POST",
    "PUT": "XR_XHTTP_HTTP_PUT",
    "OPTIONS": "XR_XHTTP_HTTP_OPTIONS",
    "GET": "XR_XHTTP_HTTP_GET",
    "auto": "XR_XHTTP_DATA_AUTO",
    "body": "XR_XHTTP_DATA_BODY",
}

FIELD_LABELS = {
    "dest": "FIELD_DEST",
    "sni": "FIELD_SNI",
    "short_id": "FIELD_SHORT_ID",
    "spider_x": "FIELD_SPIDER_X",
    "fingerprint": "FIELD_FINGERPRINT",
    "mldsa65": "FIELD_MLDSA65",
    "service": "FIELD_SERVICE",
    "path": "FIELD_PATH",
    "host_header": "FIELD_HOST_HEADER",
    "mode": "FIELD_MODE",
    "alpn": "FIELD_ALPN",
    "cert_file": "FIELD_CERT_FILE",
    "key_file": "FIELD_KEY_FILE",
}

FIELD_BUTTONS = {
    "dest": "xr_dest",
    "sni": "xr_sni",
    "short_id": "xr_short_id",
    "spider_x": "xr_spider_x",
    "fingerprint": "xr_fingerprint",
    "mldsa65": "xr_mldsa65_seed",
    "service": "xr_service",
    "path": "xr_path",
    "host_header": "xr_host_header",
    "alpn": "xr_alpn",
    "cert_file": "xr_cert_file",
    "key_file": "xr_key_file",
}

ALL_FIELDS = tuple(FIELD_LABELS)


@dataclass
class XrayView:
    state: XrayState
    core: dict[str, Any] = field(default_factory=dict)
    notice: str = ""
    error: str = ""
    busy: str = ""
    draft: dict[str, str] = field(default_factory=dict)
    lang: str = i18n.DEFAULT_LANGUAGE
    bundle: Any = None
    address: str = ""
    key_mask: str = ""
    picked_dest: str = ""
    picked_sni: str = ""
    vps_subnet: str = ""
    last_subnet: str = ""
    network_route_status: dict[int, str] = field(default_factory=dict)

    @property
    def installed(self) -> bool:
        return bool(self.core.get("installed", False))

    @property
    def running(self) -> bool:
        return str(self.core.get("service", "")) == "active"

    @property
    def version(self) -> str:
        return str(self.core.get("version", "") or "")

    def tr(self) -> i18n.Translator:
        return i18n.translator(self.lang)


def field_label(name: str, lang: str) -> str:
    return i18n.t(FIELD_LABELS.get(name, "FIELD_UNKNOWN"), lang)


def banner(view: XrayView, t: i18n.Translator) -> list[str]:
    out: list[str] = []
    if view.notice:
        out.append(quote(muted(view.notice)))
    if view.error:
        out.append(quote(bold(view.error)))
    if view.busy:
        out.append(quote(muted(view.busy)))
    return out


def core_line(view: XrayView, t: i18n.Translator) -> str:
    if not view.core:
        return muted(t("HOME_CORE_UNKNOWN"))
    if not view.installed:
        return bold(t("HOME_CORE_MISSING"))
    state = t("HOME_CORE_RUNNING") if view.running else t("HOME_CORE_STOPPED")
    return bold(t("HOME_CORE_STATE", version=str(view.core.get("version", "") or ""), state=state))


def back_row(target: str = "nav:home", lang: str = i18n.DEFAULT_LANGUAGE) -> str:
    return row(button(i18n.t("UI_BACK", lang), target, icon="back"))


def home(view: XrayView) -> Any:
    t = view.tr()
    state = view.state
    blocks = banner(view, t)
    blocks.append(f"<p>{core_line(view, t)}</p>")
    if state.inbounds:
        rows = []
        for item in state.inbounds:
            icon_name, status_text = inbound_runtime_label(view, item)
            rows.append((icon_name, str(item.port), f"{transport_title(item.network)} - {status_text}"))
        blocks.append(table(rows, (t("SUM_PORT"), t("SUM_NETWORK"))))
    else:
        blocks.append(quote(muted(t("XR_HOME_EMPTY"))))
    buttons = [
        row(button(t("XR_BTN_NEW"), "xr:new", icon="add"), button(t("XR_BTN_INBOUNDS_LIST"), "xr:list", icon="folder")),
        row(button(t("NAV_SUBS"), "xr:subs", icon="link"), button(t("CLOUDFLARED_NAV"), "xr:cf:status", icon="tunnel")),
        row(button(t("NAV_CORE"), "xr:core", icon="xray"), button(t("NAV_LOGS"), "xr:logs", icon="logs")),
        back_row("nav:home", view.lang),
    ]
    return screen(t("XR_TITLE"), t("XR_SUBTITLE"), blocks, buttons, icon="xray")


def inbound_runtime_label(view: XrayView, item: XrayInbound) -> tuple[str, str]:
    t = view.tr()
    status = view.network_route_status.get(item.id)
    if status == "mismatch":
        return "stop", t("XR_NETWORK_STATUS_MISMATCH")
    if status == "blocked":
        return "stop", t("XR_NETWORK_STATUS_BLOCKED")
    if status == "unverified":
        return "stop", t("XR_NETWORK_STATUS_UNVERIFIED")
    return ("ok", t("XR_DAEMON_RUNNING")) if item.enable else ("stop", t("XR_DAEMON_STOPPED"))


def inbounds_list_screen(view: XrayView, page: int = 0) -> Any:
    t = view.tr()
    state = view.state
    blocks = banner(view, t)
    items = list(state.inbounds)
    if not items:
        blocks.append(quote(muted(t("XR_HOME_EMPTY"))))
        buttons = [
            row(button(t("XR_BTN_NEW"), "xr:new", icon="add")),
            back_row("xr:home", view.lang),
        ]
        return screen(t("XR_LIST_TITLE"), t("XR_LIST_SUBTITLE"), blocks, buttons, icon="folder")
    per_page = 10
    total_pages = max(1, (len(items) + per_page - 1) // per_page)
    cur_page = max(0, min(int(page or 0), total_pages - 1))
    chunk = items[cur_page * per_page : (cur_page + 1) * per_page]
    rows = []
    for item in chunk:
        icon_name, status_text = inbound_runtime_label(view, item)
        rows.append(
            (
                icon_name,
                str(item.port),
                f"{item.remark} ({transport_title(item.network)} - {status_text})",
                button_cell(button(t("UI_OPEN"), f"xr:in:{item.id}", icon=icon_name)),
            )
        )
    blocks.append(table(rows, (t("SUM_PORT"), t("SUM_NETWORK"), t("UI_ACTION"))))
    buttons: list[str] = []
    if total_pages > 1:
        nav_btns = []
        if cur_page > 0:
            nav_btns.append(button("<", f"xr:list:{cur_page - 1}", icon="back"))
        if cur_page + 1 < total_pages:
            nav_btns.append(button(">", f"xr:list:{cur_page + 1}", icon="compass"))
        if nav_btns:
            buttons.append(row(*nav_btns))
    buttons.append(row(button(t("XR_BTN_NEW"), "xr:new", icon="add")))
    buttons.append(back_row("xr:home", view.lang))
    return screen(t("XR_LIST_TITLE"), t("XR_LIST_SUBTITLE"), blocks, buttons, icon="folder")


def transport_title(network: str) -> str:
    if network == "grpc":
        return "gRPC"
    return str(network or "raw").upper()


def compact_target_rows(items: list[ScanResult]) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    for idx, item in enumerate(items[:10]):
        sni_name = (item.server_names[0] if item.server_names else "") or item.host or item.target
        base_host = item.ip or item.host or item.target
        if int(item.port or 443) != 443 and ":" not in base_host:
            base_host = f"{base_host}:{item.port}"
        elif base_host.endswith(":443"):
            base_host = base_host[:-4]
        sni_short = sni_name[:-4] if sni_name.endswith(":443") else sni_name
        if item.ip and sni_short and sni_short != base_host:
            left = f"{idx + 1}. {base_host} ({sni_short[:14]})"
        else:
            shown = sni_short or base_host
            left = f"{idx + 1}. {shown[:24]}"
        ping_part = f"{item.latency_ms} ms" if item.latency_ms > 0 else "-"
        if item.pq_hybrid and item.ml_dsa_ready:
            cert_part = "PQ+MLDSA"
        elif item.ml_dsa_ready:
            cert_part = "MLDSA"
        elif item.pq_hybrid:
            cert_part = "PQ"
        else:
            cert_part = "X25519"
        out.append(("radar" if item.feasible else "warn", left, code(f"{ping_part} · {cert_part}")))
    return out


def target_pick_rows(prefix: str, count: int) -> list[str]:
    total = max(0, min(int(count), 10))
    rows_out: list[str] = []
    if total > 0:
        first = [button(str(idx + 1), f"{prefix}:{idx}", icon="target") for idx in range(0, min(5, total))]
        rows_out.append(row(*first))
    if total > 5:
        second = [button(str(idx + 1), f"{prefix}:{idx}", icon="target") for idx in range(5, total)]
        rows_out.append(row(*second))
    return rows_out


def new_menu(view: XrayView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(muted(t("XR_NEW_REALITY_ONLY_NOTE"))))
    buttons = [
        row(
            button(t("XR_NEW_XHTTP_DEFAULT"), "xr:wiz:net:xhttp", icon="add"),
            button("RAW", "xr:wiz:net:raw", icon="add"),
            button("gRPC", "xr:wiz:net:grpc", icon="add"),
        ),
        back_row("xr:home", view.lang),
    ]
    return screen(t("XR_NEW_TITLE"), t("XR_WIZ_STEP1_SUB"), blocks, buttons, icon="add")


def wiz_scan_screen(view: XrayView, network: str = DEFAULT_NETWORK, results: list[ScanResult] | None = None) -> Any:
    t = view.tr()
    state = view.state
    blocks = banner(view, t)
    rows = results if results is not None else [ScanResult.from_dict(item) for item in state.scan_results]
    top_items = top_fastest_targets(rows, limit=10, fallback_defaults=True)
    blocks.append(table(compact_target_rows(top_items), (t("XR_WIZ_COL_TARGET"), t("XR_WIZ_COL_PING"))))
    buttons = target_pick_rows("xr:wiz:pick", len(top_items))
    if view.vps_subnet:
        buttons.append(
            row(
                button(t("XR_WIZ_FAST_BTN"), "xr:wiz:scan:fast", icon="scan"),
                button(t("XR_SUBSCAN_VPS_BTN"), "xr:wiz:scan:vps", icon="radar"),
            )
        )
    else:
        buttons.append(row(button(t("XR_WIZ_FAST_BTN"), "xr:wiz:scan:fast", icon="scan")))
    buttons.append(input_row(t("XR_WIZ_MANUAL_BTN"), "xr_subnet_cidr", "wiz", view.lang))
    buttons.append(back_row("xr:new", view.lang))
    title = f"{t('XR_WIZ_STEP2_TITLE')} · {transport_title(network)}"
    return screen(title, t("XR_WIZ_STEP2_SUB"), blocks, buttons, icon="scan")


def compatible_reality_kinds(result: ScanResult | None) -> list[str]:
    if result is None:
        return ["reality"]
    out = [kind for kind, ok, _ in security_fits(result) if ok and kind.startswith("reality")]
    return out or ["reality"]


def wiz_sec_screen(view: XrayView, network: str, result: ScanResult, ctx: str = "wiz") -> Any:
    t = view.tr()
    blocks = banner(view, t)
    host = result.host or result.target.rsplit(":", 1)[0]
    port = int(result.port or 443)
    sni = (result.server_names[0] if result.server_names else "") or host
    dest = f"{host}:{port}" if ":" not in host else f"[{host}]:{port}"
    dest_view = f"{dest} ({result.latency_ms} ms)" if result.latency_ms > 0 else dest
    chain_bytes = int(result.cert_chain_bytes or 0)
    chain_view = (
        t("XR_WIZ_MLDSA_OK", size=chain_bytes)
        if result.ml_dsa_ready
        else t("XR_WIZ_MLDSA_SHORT", size=chain_bytes)
    )
    pairs = [
        ("route", t("XR_CUSTOM_NETWORK"), code(transport_title(network))),
        ("target", t("XR_SUBSCAN_SELECTED"), code(f"{dest_view} · {sni}")),
        ("shield", t("XR_WIZ_CHAIN_ROW"), code(chain_view)),
    ]
    blocks.append(table(pairs, (t("UI_PARAM"), t("UI_VALUE"))))
    kinds = compatible_reality_kinds(result)
    buttons: list[str] = []
    action_prefix = "xr:wiz:make" if ctx == "wiz" else f"xr:subscan:sec:{ctx}"
    for start in range(0, len(kinds), 2):
        chunk = kinds[start : start + 2]
        buttons.append(
            row(
                *[
                    button(
                        security_label(kind, view.lang),
                        f"{action_prefix}:{kind}",
                        icon=SECURITY_ICONS.get(kind, "lock"),
                    )
                    for kind in chunk
                ]
            )
        )
    back_to = "xr:wiz:back" if ctx == "wiz" else f"xr:subscan:{ctx}"
    buttons.append(back_row(back_to, view.lang))
    return screen(t("XR_WIZ_STEP3_TITLE"), t("XR_WIZ_STEP3_SUB"), blocks, buttons, icon="shield")


def custom_menu(view: XrayView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    network = grab(view, "network") or DEFAULT_NETWORK
    port_val = grab(view, "port")
    cur_dest = view.picked_dest or DEFAULT_DEST
    cur_sni = view.picked_sni or DEFAULT_SNI
    blocks.append(
        table(
            [
                ("settings", t("XR_CUSTOM_NETWORK"), code(network)),
                ("shield", t("XR_CUSTOM_SECURITY"), code("reality")),
                ("plug", t("XR_CUSTOM_PORT"), code(port_val)),
                ("target", field_label("dest", view.lang), code(cur_dest)),
                ("world", field_label("sni", view.lang), code(cur_sni)),
            ],
            (t("UI_PARAM"), t("UI_VALUE")),
        )
    )
    fields = relevant_fields("reality", network if network in NETWORKS else DEFAULT_NETWORK)
    names = ", ".join(code(field_label(item, view.lang)) for item in fields) or muted(t("XR_CUSTOM_NOTHING"))
    blocks.append(f"<p>{t('XR_CUSTOM_NEEDS', fields=names)}</p>")
    buttons = [
        row(button(t("XR_SUBSCAN_BTN"), "xr:subscan:custom", icon="radar")),
        row(button(t("XR_CUSTOM_NETWORK"), "xr:cyc:network", icon="settings"), button(t("UI_CREATE"), "xr:create", icon="add")),
        input_row(t("XR_CUSTOM_PORT"), "xr_port", "-", view.lang),
        back_row("xr:new", view.lang),
    ]
    return screen(t("XR_CUSTOM_TITLE"), t("XR_CUSTOM_SUBTITLE"), blocks, buttons, icon="tools")


def subnet_scan_screen(view: XrayView, results: list[ScanResult] | None = None, ctx: str = "new") -> Any:
    t = view.tr()
    state = view.state
    blocks = banner(view, t)
    cur_dest = view.picked_dest or DEFAULT_DEST
    cur_sni = view.picked_sni or DEFAULT_SNI
    if ctx.isdigit():
        found_inb = state.inbound(ctx)
        if found_inb is not None:
            cur_dest = found_inb.dest
            cur_sni = found_inb.sni
    meta_pairs = [
        ("target", t("XR_SUBSCAN_SELECTED"), code(f"{cur_dest} ({cur_sni})")),
    ]
    if view.last_subnet:
        meta_pairs.append(("radar", t("XR_SUBSCAN_LAST"), code(view.last_subnet)))
    elif view.vps_subnet:
        meta_pairs.append(("world", "VPS /24", code(view.vps_subnet)))
    blocks.append(table(meta_pairs, (t("UI_PARAM"), t("UI_VALUE"))))
    raw_rows = results if results is not None else [ScanResult.from_dict(item) for item in state.scan_results]
    indexed_good = [(idx, item) for idx, item in enumerate(raw_rows) if item is not None and item.feasible]
    indexed_good.sort(key=lambda pair: (pair[1].latency_ms if pair[1].latency_ms > 0 else 10 ** 9, pair[1].target))
    top_pairs = indexed_good[:10]
    buttons: list[str] = []
    if top_pairs:
        blocks.append(table(compact_target_rows([pair[1] for pair in top_pairs]), (t("XR_WIZ_COL_TARGET"), t("XR_WIZ_COL_PING"))))
        first_row = [button(str(pos + 1), f"xr:subscan:pick:{ctx}:{orig_idx}", icon="target") for pos, (orig_idx, _) in enumerate(top_pairs[:5])]
        buttons.append(row(*first_row))
        if len(top_pairs) > 5:
            second_row = [button(str(pos + 6), f"xr:subscan:pick:{ctx}:{orig_idx}", icon="target") for pos, (orig_idx, _) in enumerate(top_pairs[5:10])]
            buttons.append(row(*second_row))
    else:
        blocks.append(quote(muted(t("XR_SUBSCAN_EMPTY"))))
    if view.vps_subnet:
        buttons.append(
            row(
                button(t("XR_SUBSCAN_VPS_BTN"), f"xr:subscan:vps:{ctx}", icon="radar"),
                button(t("XR_SUBSCAN_CAND_BTN"), f"xr:subscan:cand:{ctx}", icon="scan"),
            )
        )
    else:
        buttons.append(row(button(t("XR_SUBSCAN_CAND_BTN"), f"xr:subscan:cand:{ctx}", icon="scan")))
    buttons.append(input_row(t("XR_SUBSCAN_INPUT_BTN"), "xr_subnet_cidr", ctx, view.lang))
    back_to = "xr:custom" if ctx == "custom" else (f"xr:in:{ctx}" if ctx.isdigit() else "xr:home")
    buttons.append(back_row(back_to, view.lang))
    return screen(t("XR_SUBSCAN_TITLE"), t("XR_SUBSCAN_SUBTITLE"), blocks, buttons, icon="scan")


def grab(view: XrayView, key: str) -> str:
    return str(view.draft.get(key, ""))


FIELD_ICONS = {
    "dest": "target",
    "sni": "world",
    "short_id": "tag",
    "mldsa65": "star",
    "service": "module",
    "path": "route",
    "host_header": "world",
    "mode": "route",
    "alpn": "shield",
    "cert_file": "file",
    "key_file": "key",
    "fingerprint": "world",
    "spider_x": "compass",
}


def field_pairs(inbound: XrayInbound, names: tuple[str, ...], lang: str) -> list[tuple[str, str]]:
    data = {
        "dest": inbound.dest,
        "sni": inbound.sni,
        "short_id": (inbound.short_ids or [""])[0],
        "spider_x": inbound.spider_x,
        "fingerprint": inbound.fingerprint,
        "mldsa65": None,
        "service": inbound.service_name,
        "path": inbound.path,
        "host_header": inbound.host_header,
        "mode": xhttp_mode_label(inbound.xhttp_mode or "auto", lang),
        "alpn": ", ".join(inbound.alpn),
        "cert_file": inbound.cert_file,
        "key_file": inbound.key_file,
    }
    out: list[tuple[str, str, str]] = []
    for name in names:
        if name == "mldsa65":
            value = i18n.t("UI_ON", lang) if inbound.mldsa65_seed else i18n.t("UI_OFF", lang)
        else:
            value = str(data.get(name) or i18n.t("UI_NONE", lang))
        out.append((FIELD_ICONS.get(name, "tag"), field_label(name, lang), code(value)))
    return out



def xhttp_mode_label(mode: str, lang: str) -> str:
    return i18n.t(XHTTP_MODE_LABELS.get(mode, "XR_XHTTP_MODE_AUTO"), lang)


def xhttp_mode_hint(mode: str, lang: str) -> str:
    return i18n.t(XHTTP_MODE_HINTS.get(mode, "XR_XHTTP_MODE_AUTO_HINT"), lang)


def xhttp_option_label(key: str, lang: str) -> str:
    label_key = XHTTP_OPTION_LABELS.get(key, "")
    if not label_key:
        for wire_key, _kind, _section, candidate in XHTTP_INPUT_FIELDS.values():
            if wire_key == key:
                label_key = candidate
                break
    if not label_key and key == "sessionIDTable":
        label_key = "FLD_XHTTP_SESSION_TABLE"
    if not label_key and key == "sessionIDLength":
        label_key = "FLD_XHTTP_SESSION_LENGTH"
    return i18n.t(label_key, lang) if label_key else str(key)


def xhttp_choice_label(key: str, value: str, lang: str) -> str:
    if key == "uplinkDataPlacement":
        data_labels = {
            "auto": "XR_XHTTP_DATA_AUTO",
            "body": "XR_XHTTP_DATA_BODY",
            "header": "XR_XHTTP_DATA_HEADER",
            "cookie": "XR_XHTTP_DATA_COOKIE",
        }
        return i18n.t(data_labels.get(value, "XR_XHTTP_DATA_AUTO"), lang)
    label_key = XHTTP_CHOICE_LABELS.get(value)
    return i18n.t(label_key, lang) if label_key else str(value)


def _xhttp_raw_value(options: dict[str, Any], key: str) -> Any:
    if key.startswith("xmux."):
        return (options.get("xmux") or {}).get(key.split(".", 1)[1])
    return options.get(key)


def xhttp_display_value(
    options: dict[str, Any],
    key: str,
    lang: str,
    default: Any = None,
) -> str:
    raw = _xhttp_raw_value(options, key)
    if key in {"xPaddingObfsMode", "noGRPCHeader", "noSSEHeader"}:
        return i18n.t("UI_ON" if bool(raw) else "UI_OFF", lang)
    if raw in (None, ""):
        if key == "sessionIDTable":
            return "%s · %s" % (i18n.t("XR_XHTTP_SESSION_UUID", lang), i18n.t("XR_XHTTP_DEFAULT", lang))
        if key in {"headers", "downloadSettings", "h2Params", "sessionIDLength"}:
            return i18n.t("UI_NOT_SET", lang)
        if default is not None:
            shown = xhttp_choice_label(key, str(default), lang)
            return "%s · %s" % (shown, i18n.t("XR_XHTTP_DEFAULT", lang))
        return i18n.t("XR_XHTTP_DEFAULT", lang)
    if isinstance(raw, dict):
        shown = json.dumps(raw, ensure_ascii=False, separators=(",", ":"))
    elif key in {"xPaddingPlacement", "xPaddingMethod", "sessionIDPlacement", "seqPlacement", "uplinkHTTPMethod", "uplinkDataPlacement"}:
        shown = xhttp_choice_label(key, str(raw), lang)
    else:
        shown = str(raw)
    if len(shown) > 176:
        shown = shown[:173] + "..."
    return shown


def _xhttp_value_row(options: dict[str, Any], key: str, lang: str, default: Any = None) -> tuple[str, str, str]:
    return "info", xhttp_option_label(key, lang), code(xhttp_display_value(options, key, lang, default))


def _xhttp_input_row(inbound: XrayInbound, field_name: str, lang: str) -> str:
    _wire_key, _kind, _section, label_key = XHTTP_INPUT_FIELDS[field_name]
    ctx = xhttp_input_context(inbound.id, field_name)
    return row(inline_button(i18n.t(label_key, lang), inline.prefill("xr_path", ctx), icon="tag"))


def _xhttp_choice_row(inbound: XrayInbound, key: str, choices: tuple[str, ...], section: str, lang: str) -> str:
    options = normalize_xhttp_options(inbound.xhttp_options)
    current_defaults = {
        "xPaddingPlacement": "queryInHeader",
        "xPaddingMethod": "repeat-x",
        "sessionIDPlacement": "path",
        "seqPlacement": "path",
        "uplinkHTTPMethod": "POST",
        "uplinkDataPlacement": "auto",
    }
    current = options.get(key, current_defaults.get(key, ""))
    buttons = []
    for value in choices:
        label = xhttp_choice_label(key, value, lang)
        if current == value:
            label = "[x] " + label
        data = "xr:xh:%d:set:%s:%s:%s" % (inbound.id, key, value, section)
        buttons.append(button(label, data, icon="ok" if current == value else ""))
    return row(*buttons)


def _xhttp_toggle_row(inbound: XrayInbound, key: str, section: str, lang: str) -> str:
    options = normalize_xhttp_options(inbound.xhttp_options)
    active = bool(options.get(key))
    state = i18n.t("UI_ON" if active else "UI_OFF", lang)
    label = "%s · %s" % (xhttp_option_label(key, lang), state)
    return row(button(label, "xr:xh:%d:toggle:%s::%s" % (inbound.id, key, section), icon="ok" if active else "settings"))


def _xhttp_nav_row(inbound: XrayInbound, section: str, lang: str) -> str:
    index = XHTTP_CONTENT_SECTIONS.index(section)
    previous = XHTTP_CONTENT_SECTIONS[(index - 1) % len(XHTTP_CONTENT_SECTIONS)]
    following = XHTTP_CONTENT_SECTIONS[(index + 1) % len(XHTTP_CONTENT_SECTIONS)]
    prev_label = i18n.t(XHTTP_SECTION_LABELS[previous], lang)
    next_label = i18n.t(XHTTP_SECTION_LABELS[following], lang)
    return row(
        button("< " + prev_label, "xr:xh:%d:open:%s" % (inbound.id, previous), icon="back"),
        button(i18n.t("XR_XHTTP_OVERVIEW", lang), "xr:xh:%d:open:home" % inbound.id, icon="settings"),
        button(next_label + " >", "xr:xh:%d:open:%s" % (inbound.id, following), icon="route"),
    )


def _xhttp_footer(inbound: XrayInbound, lang: str) -> str:
    left = button(i18n.t("XR_BTN_INBOUND", lang), "xr:in:%d" % inbound.id, icon="module")
    if inbound.dirty:
        right = button(i18n.t("XR_BTN_APPLY_CHANGES", lang), "xr:inapply:%d" % inbound.id, icon="refresh")
    else:
        right = button(i18n.t("UI_HOME", lang), "xr:home", icon="home")
    return row(left, right)


def xhttp_settings_screen(view: XrayView, inbound: XrayInbound, section: str = "home") -> Any:
    lang = view.lang
    t = view.tr()
    section = section if section in XHTTP_SECTIONS else "home"
    options = normalize_xhttp_options(inbound.xhttp_options)
    blocks = banner(view, t)
    buttons: list[str] = []
    subtitle = t("XR_XHTTP_SUBTITLE")

    if section == "home":
        blocks.append(quote(muted(t("XR_XHTTP_NOTE"))))
        if inbound.dirty:
            blocks.append(quote(bold(t("XR_XHTTP_PENDING"))))
        blocks.append(
            table(
                [
                    ("route", i18n.t("FIELD_PATH", lang), code(inbound.path or "/")),
                    ("world", i18n.t("FIELD_HOST_HEADER", lang), code(inbound.host_header or i18n.t("UI_NONE", lang))),
                    ("settings", i18n.t("FIELD_MODE", lang), code(xhttp_mode_label(inbound.xhttp_mode or "auto", lang))),
                    _xhttp_value_row(options, "xPaddingBytes", lang, "100-1000"),
                    _xhttp_value_row(options, "sessionIDPlacement", lang, "path"),
                ],
                (t("UI_PARAM"), t("UI_VALUE")),
            )
        )
        blocks.append(quote(muted(xhttp_mode_hint(inbound.xhttp_mode or "auto", lang))))
        blocks.append(quote(muted(t("XR_XHTTP_EMPTY_USES_DEFAULT"))))
        blocks.append(quote(muted(t("XR_XHTTP_NOTE_SHARED"))))
        buttons.append(
            row(
                *[
                    button(
                        ("[x] " if inbound.xhttp_mode == mode else "") + xhttp_mode_label(mode, lang),
                        "xr:xh:%d:set:mode:%s:home" % (inbound.id, mode),
                        icon="ok" if inbound.xhttp_mode == mode else "route",
                    )
                    for mode in XHTTP_MODES
                ]
            )
        )
        buttons.extend(
            [
                row(
                    button(i18n.t(XHTTP_SECTION_LABELS["padding"], lang), "xr:xh:%d:open:padding" % inbound.id, icon="shield"),
                    button(i18n.t(XHTTP_SECTION_LABELS["session"], lang), "xr:xh:%d:open:session" % inbound.id, icon="tag"),
                ),
                row(
                    button(i18n.t(XHTTP_SECTION_LABELS["uplink"], lang), "xr:xh:%d:open:uplink" % inbound.id, icon="route"),
                    button(i18n.t(XHTTP_SECTION_LABELS["pool"], lang), "xr:xh:%d:open:pool" % inbound.id, icon="settings"),
                ),
                row(
                    button(i18n.t(XHTTP_SECTION_LABELS["server"], lang), "xr:xh:%d:open:server" % inbound.id, icon="server"),
                    button(i18n.t(XHTTP_SECTION_LABELS["client"], lang), "xr:xh:%d:open:client" % inbound.id, icon="link"),
                ),
            ]
        )
        buttons.append(_xhttp_footer(inbound, lang))
        return screen(t("XR_XHTTP_TITLE"), subtitle, blocks, buttons, icon="xray")

    subtitle = i18n.t(XHTTP_SECTION_LABELS[section], lang)
    buttons.append(_xhttp_nav_row(inbound, section, lang))
    if section == "padding":
        blocks.append(table([
            _xhttp_value_row(options, "xPaddingBytes", lang, "100-1000"),
            _xhttp_value_row(options, "xPaddingObfsMode", lang),
            _xhttp_value_row(options, "xPaddingPlacement", lang, "queryInHeader"),
            _xhttp_value_row(options, "xPaddingMethod", lang, "repeat-x"),
            _xhttp_value_row(options, "xPaddingKey", lang, "x_padding"),
            _xhttp_value_row(options, "xPaddingHeader", lang, "X-Padding"),
        ], (t("UI_FIELD"), t("UI_VALUE"))))
        blocks.append(quote(muted(t("XR_XHTTP_NOTE_PADDING"))))
        blocks.append(quote(muted(t("XR_XHTTP_NOTE_SHARED"))))
        buttons.extend([
            _xhttp_input_row(inbound, "padding_bytes", lang),
            _xhttp_toggle_row(inbound, "xPaddingObfsMode", section, lang),
            _xhttp_choice_row(inbound, "xPaddingPlacement", XHTTP_PADDING_PLACEMENTS, section, lang),
            _xhttp_choice_row(inbound, "xPaddingMethod", XHTTP_PADDING_METHODS, section, lang),
            _xhttp_input_row(inbound, "padding_key", lang),
            _xhttp_input_row(inbound, "padding_header", lang),
        ])
    elif section == "session":
        blocks.append(table([
            _xhttp_value_row(options, "sessionIDPlacement", lang, "path"),
            _xhttp_value_row(options, "sessionIDKey", lang),
            _xhttp_value_row(options, "sessionIDTable", lang),
            _xhttp_value_row(options, "sessionIDLength", lang),
            _xhttp_value_row(options, "seqPlacement", lang, "path"),
            _xhttp_value_row(options, "seqKey", lang),
        ], (t("UI_FIELD"), t("UI_VALUE"))))
        blocks.append(quote(muted(t("XR_XHTTP_NOTE_SESSION"))))
        blocks.append(quote(muted(t("XR_XHTTP_NOTE_SHARED"))))
        buttons.extend([
            _xhttp_choice_row(inbound, "sessionIDPlacement", XHTTP_META_PLACEMENTS, section, lang),
            _xhttp_choice_row(inbound, "seqPlacement", XHTTP_META_PLACEMENTS, section, lang),
            _xhttp_input_row(inbound, "session_key", lang),
            row(
                inline_button(i18n.t("FLD_XHTTP_SESSION_TABLE", lang), inline.prefill("xr_path", xhttp_input_context(inbound.id, "session_table")), icon="tag"),
                button(i18n.t("XR_XHTTP_PRESET_BASE62", lang), "xr:xh:%d:set:sessionIDTable:Base62:session" % inbound.id, icon="key"),
            ),
            _xhttp_input_row(inbound, "session_length", lang),
            _xhttp_input_row(inbound, "seq_key", lang),
        ])
    elif section == "uplink":
        blocks.append(table([
            _xhttp_value_row(options, "uplinkHTTPMethod", lang, "POST"),
            _xhttp_value_row(options, "uplinkDataPlacement", lang, "auto"),
            _xhttp_value_row(options, "uplinkDataKey", lang),
            _xhttp_value_row(options, "uplinkChunkSize", lang),
            _xhttp_value_row(options, "scMinPostsIntervalMs", lang, 30),
            _xhttp_value_row(options, "noGRPCHeader", lang),
        ], (t("UI_FIELD"), t("UI_VALUE"))))
        blocks.append(quote(muted(t("XR_XHTTP_NOTE_UPLINK"))))
        buttons.extend([
            _xhttp_choice_row(inbound, "uplinkHTTPMethod", XHTTP_UPLINK_METHODS, section, lang),
            _xhttp_choice_row(inbound, "uplinkDataPlacement", XHTTP_UPLINK_DATA_PLACEMENTS, section, lang),
            _xhttp_input_row(inbound, "uplink_data_key", lang),
            _xhttp_input_row(inbound, "uplink_chunk_size", lang),
            _xhttp_input_row(inbound, "sc_min_posts_interval_ms", lang),
            _xhttp_toggle_row(inbound, "noGRPCHeader", section, lang),
        ])
    elif section == "pool":
        defaults = {
            "xmux.maxConnections": 3,
            "xmux.maxConcurrency": None,
            "xmux.cMaxReuseTimes": None,
            "xmux.hMaxRequestTimes": "600-900",
            "xmux.hMaxReusableSecs": "1800-3000",
            "xmux.hKeepAlivePeriod": None,
        }
        pool_rows = [_xhttp_value_row(options, key, lang, default) for key, default in defaults.items()]
        blocks.append(table(pool_rows, (t("UI_FIELD"), t("UI_VALUE"))))
        blocks.append(quote(muted(t("XR_XHTTP_NOTE_POOL"))))
        blocks.append(quote(muted(t("XR_XHTTP_POOL_DEFAULT"))))
        buttons.extend([
            _xhttp_input_row(inbound, "xmux_max_connections", lang),
            _xhttp_input_row(inbound, "xmux_max_concurrency", lang),
            _xhttp_input_row(inbound, "xmux_c_max_reuse_times", lang),
            _xhttp_input_row(inbound, "xmux_h_max_request_times", lang),
            _xhttp_input_row(inbound, "xmux_h_max_reusable_secs", lang),
            _xhttp_input_row(inbound, "xmux_h_keep_alive_period", lang),
        ])
    elif section == "server":
        blocks.append(table([
            _xhttp_value_row(options, "scMaxEachPostBytes", lang, 1_000_000),
            _xhttp_value_row(options, "scMaxBufferedPosts", lang, 30),
            _xhttp_value_row(options, "scStreamUpServerSecs", lang, "20-80"),
            _xhttp_value_row(options, "serverMaxHeaderBytes", lang, 8192),
            _xhttp_value_row(options, "h2Params", lang),
            _xhttp_value_row(options, "noSSEHeader", lang),
        ], (t("UI_FIELD"), t("UI_VALUE"))))
        blocks.append(quote(muted(t("XR_XHTTP_NOTE_SERVER"))))
        blocks.append(quote(muted(t("XR_XHTTP_NOTE_JSON"))))
        buttons.extend([
            _xhttp_input_row(inbound, "sc_max_each_post_bytes", lang),
            _xhttp_input_row(inbound, "sc_max_buffered_posts", lang),
            _xhttp_input_row(inbound, "sc_stream_up_server_secs", lang),
            _xhttp_input_row(inbound, "server_max_header_bytes", lang),
            _xhttp_input_row(inbound, "h2_params", lang),
            _xhttp_toggle_row(inbound, "noSSEHeader", section, lang),
        ])
    elif section == "client":
        blocks.append(table([
            _xhttp_value_row(options, "headers", lang),
            _xhttp_value_row(options, "downloadSettings", lang),
        ], (t("UI_FIELD"), t("UI_VALUE"))))
        blocks.append(quote(muted(t("XR_XHTTP_NOTE_CLIENT"))))
        blocks.append(quote(muted(t("XR_XHTTP_NOTE_JSON"))))
        buttons.extend([
            _xhttp_input_row(inbound, "headers", lang),
            _xhttp_input_row(inbound, "download_settings", lang),
        ])
    buttons.append(_xhttp_footer(inbound, lang))
    return screen(t("XR_XHTTP_TITLE"), subtitle, blocks, buttons, icon="xray")


def inbound_screen(view: XrayView, inbound: XrayInbound) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    if not inbound.enable and not view.error:
        blocks.append(quote(bold(t("XR_INBOUND_READY_NOTE"))))
    elif inbound.enable and inbound.dirty and not view.error:
        blocks.append(quote(bold(t("XR_INBOUND_DIRTY_NOTE"))))
    route_status = view.network_route_status.get(inbound.id)
    if route_status in {"mismatch", "blocked", "unverified"}:
        message = {"mismatch": t("XR_NETWORK_RUNTIME_MISMATCH"), "blocked": t("XR_NETWORK_RUNTIME_BLOCKED"), "unverified": t("XR_NETWORK_RUNTIME_UNKNOWN")}[route_status]
        blocks.append(quote(bold(message)))
    blocks.append(f"<h3>{bold(inbound.remark)}</h3>")
    blocks.append(table(summary(inbound, view.lang), (t("UI_PARAM"), t("UI_VALUE"))))
    fields = relevant_fields(inbound.security, inbound.network)
    blocks.append(heading(t("XR_INBOUND_RELEVANT"), 4))
    blocks.append(table(field_pairs(inbound, fields, view.lang), (t("UI_FIELD"), t("UI_VALUE"))))
    rest = tuple(item for item in ALL_FIELDS if item not in fields)
    if rest:
        blocks.append(details(t("XR_INBOUND_REST"), table(field_pairs(inbound, rest, view.lang), (t("UI_FIELD"), t("UI_VALUE")))))
    raw_state = getattr(view.state, "xray", view.state)
    host = raw_state.address(getattr(view, "address", ""))
    direct_link = ""
    if host:
        try:
            direct_link = inbound_link(inbound, host, inbound.port)
        except XrayError:
            direct_link = ""
    copy_btn = ""
    if direct_link:
        blocks.append(long_block(t("XR_LINKS_TITLE"), direct_link))
        copy_btn = copy_row(t("SUB_COPY"), direct_link, icon="copy") or ""
    buttons = []
    if not inbound.enable:
        buttons.append(row(button(t("XR_BTN_START_INBOUND"), f"xr:instart:{inbound.id}", icon="ok")))
    elif inbound.dirty:
        buttons.append(
            row(
                button(t("XR_BTN_APPLY_CHANGES"), f"xr:inapply:{inbound.id}", icon="refresh"),
                button(t("XR_BTN_STOP_INBOUND"), f"xr:instop:{inbound.id}", icon="stop"),
            )
        )
    else:
        buttons.append(row(button(t("XR_BTN_STOP_INBOUND"), f"xr:instop:{inbound.id}", icon="stop")))
    if copy_btn:
        buttons.append(copy_btn)
    buttons.extend(
        [
            row(
                inline_button(t("XR_BTN_PORT"), inline.prefill("xr_port", str(inbound.id)), icon="plug"),
                inline_button(t("XR_BTN_NAME"), inline.prefill("xr_remark", str(inbound.id)), icon="tag"),
            ),
            row(button(t("XR_SUBSCAN_BTN"), f"xr:subscan:{inbound.id}", icon="radar")),
            field_row(inbound, view.lang),
        ]
    )
    if inbound.network == "xhttp":
        buttons.append(row(button(t("XR_XHTTP_TITLE"), f"xr:xh:{inbound.id}:open:home", icon="settings"), button(t("XR_NETWORK_TITLE"), f"xr:net:{inbound.id}", icon="route")))
    else:
        buttons.append(row(button(t("XR_NETWORK_TITLE"), f"xr:net:{inbound.id}", icon="route")))
    if inbound.security == "reality":
        buttons.append(row(button(t("XR_BTN_REALITY_KEYS"), f"xr:keys:{inbound.id}", icon="key"), button(t("XR_BTN_MLDSA"), f"xr:mldsa:{inbound.id}", icon="shield")))
    buttons.extend(
        [
            row(button(t("XR_ENC_TITLE"), f"xr:enc:{inbound.id}", icon="lock"), button(t("UI_DELETE"), f"xr:del:{inbound.id}", icon="delete")),
            back_row("xr:list", view.lang),
        ]
    )
    return screen(t("XR_INBOUND_TITLE"), t("XR_INBOUND_SUBTITLE", ident=inbound.id), blocks, buttons, icon="module")


def field_row(inbound: XrayInbound, lang: str) -> str:
    names = [name for name in relevant_fields(inbound.security, inbound.network) if name in FIELD_BUTTONS]
    if not names:
        return ""
    manual = row(*[inline_button(field_label(name, lang), inline.prefill(FIELD_BUTTONS[name], str(inbound.id)), icon="tag") for name in names[:2]])
    picks = [inline_button(i18n.t("BTN_LIST", lang), inline.list_query(FIELD_BUTTONS[name], str(inbound.id)), icon="compass") for name in names if inline.has_options(FIELD_BUTTONS[name])]
    return manual + row(*picks[:2] if picks else [])


def network_screen(view: XrayView, inbound: XrayInbound) -> Any:
    runtime = view.network_route_status.get(inbound.id, "staged" if inbound.socks5.enabled and not inbound.enable else "")
    health = view.state.subscription_route_health(inbound) if inbound.enable else None
    if runtime in {"mismatch", "unverified", "staged"} or runtime == "blocked" and getattr(health, "mode", "") != "off":
        health = None
    elif inbound.socks5.enabled and getattr(health, "mode", "") == "proxy" and runtime != "verified":
        health = None
    elif inbound.socks5.enabled and getattr(health, "mode", "") == "direct" and runtime not in {"fallback", "direct-fallback"}:
        health = None
    return network_screens.route_screen(
        view, inbound.socks5, prefix=f"xr:net:{inbound.id}",
        subtitle=view.tr()("XR_NETWORK_SUBTITLE", ident=inbound.id),
        back=f"xr:in:{inbound.id}", runtime=runtime, health=health,
    )

def socks5_settings_screen(view: XrayView, inbound: XrayInbound, config: Any = None, *, auth: bool = False, context: str = "") -> Any:
    return network_screens.settings_screen(
        view, config or inbound.socks5, prefix=f"xr:net:{inbound.id}",
        input_prefix="xr", context=context or f"{inbound.id}:socks5",
        subtitle=inbound.remark, auth=auth,
    )


def links_screen(view: XrayView, inbound: XrayInbound, address: str, links: list[tuple[str, str]]) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(f"<p>{t('XR_LINKS_ADDRESS', address=code(address or t('UI_NOT_SET')))}</p>")
    if not address:
        blocks.append(quote(bold(t("XR_LINKS_NO_ADDRESS"))))
    if not links:
        blocks.append(quote(bold(t("XR_LINKS_EMPTY"))))
    copyable = []
    qr_actions = []
    for index, (name, link) in enumerate(links[:MAX_LINKS]):
        button_html = copy_row(t("XR_LINKS_COPY", name=name), link)
        if button_html:
            copyable.append(button_html)
        if link:
            qr_actions.append(row(button(t("XR_LINKS_QR", name=name), f"xr:qr:{inbound.id}:{index}", icon="scan")))
        blocks.append(long_block(name, link))
    buttons = [
        *copyable,
        *qr_actions,
        row(button(t("UI_REFRESH"), f"xr:link:{inbound.id}", icon="refresh")),
        back_row(f"xr:in:{inbound.id}", view.lang),
    ]
    return screen(t("XR_LINKS_TITLE"), inbound.remark, blocks, buttons, icon="link")


def mldsa_screen(view: XrayView, inbound: XrayInbound) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    pairs = [
        ("settings", t("XR_MLDSA_SECURITY"), code(inbound.security)),
        ("key", t("XR_MLDSA_SEED_SET"), code(i18n.t("UI_YES" if inbound.mldsa65_seed else "UI_NO", view.lang))),
        ("info", t("XR_MLDSA_VERIFY"), code(inbound.mldsa65_verify[:24] + "..." if inbound.mldsa65_verify else t("UI_NONE"))),
        ("shield", t("XR_MLDSA_CHAIN"), code(t("XR_MLDSA_CHAIN_VALUE"))),
    ]
    blocks.append(table(pairs, (t("UI_FIELD"), t("UI_VALUE"))))
    blocks.append(quote(muted(t("XR_MLDSA_NOTE"))))
    buttons = [
        input_row(t("XR_MLDSA_SEED"), "xr_mldsa65_seed", str(inbound.id), view.lang),
        input_row(t("XR_MLDSA_VERIFY_BTN"), "xr_mldsa65_verify", str(inbound.id), view.lang),
        row(button(t("UI_GENERATE"), f"xr:mldsa:{inbound.id}:gen", icon="star"), button(t("UI_REMOVE"), f"xr:mldsa:{inbound.id}:clear", icon="delete")),
        back_row(f"xr:in:{inbound.id}", view.lang),
    ]
    return screen(t("XR_MLDSA_TITLE"), inbound.remark, blocks, buttons, icon="key")


def size_text(value: int) -> str:
    number = float(max(int(value or 0), 0))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if number < 1024 or unit == "TB":
            return ("%d %s" % (number, unit)) if unit == "B" else ("%.1f %s" % (number, unit))
        number /= 1024.0
    return "0 B"


TAILSCALE_NEW_LINUX_URL = "https://login.tailscale.com/admin/machines/new-linux"
TAILSCALE_MACHINES_URL = "https://login.tailscale.com/admin/machines"


def tailscale_guide_block(t: i18n.Translator, open_: bool = False) -> str:
    body = f"<p>{t('TS_GUIDE_INTRO')}</p>"
    return details(t("TS_GUIDE_TITLE"), body, open_=open_)


def subscription_endpoint_alert(view: XrayView, before: tuple[str, ...], after: tuple[str, ...], reason: str = "") -> Any:
    t = view.tr()
    old_public, old_host, old_tailnet, _old_tag = tuple(list(before) + [""] * 4)[:4]
    new_public, new_host, new_tailnet, new_tag = tuple(list(after) + [""] * 4)[:4]
    title = t("SUB_ENDPOINT_CHANGED_TITLE")
    rows = [
        ("world", t("SUB_ENDPOINT_PUBLIC"), code(new_public or t("UI_NOT_SET"))),
        ("link", t("SUB_ENDPOINT_HOST"), code(new_host or t("UI_NOT_SET"))),
        ("world", t("SUB_ENDPOINT_TAILSCALE"), code(new_tailnet or t("UI_NOT_SET"))),
        ("tag", t("SUB_ENDPOINT_TAG"), code(new_tag or t("UI_NOT_SET"))),
    ]
    changed_from = ", ".join(item for item in (old_public, old_host, old_tailnet) if item) or t("UI_NOT_SET")
    blocks = [
        quote(bold(title)),
        quote(muted(t("SUB_ENDPOINT_CHANGED_BODY", previous=changed_from, reason=reason or "restart"))),
        table(rows, (t("UI_PARAM"), t("UI_VALUE"))),
    ]
    buttons = [row(button(t("NAV_SUBS"), "xr:subs", icon="link")), back_row("nav:home", view.lang)]
    return screen(title, "", blocks, buttons, icon="link")


def tailscale_expiry_alert(view: XrayView, stage: str, days: int) -> Any:
    t = view.tr()
    state = view.state
    if stage == "expired":
        title = t("TS_EXPIRY_ALERT_TITLE_EXPIRED")
    elif stage == "7d":
        title = t("TS_EXPIRY_ALERT_TITLE_7D", days=days)
    else:
        title = t("TS_EXPIRY_ALERT_TITLE_30D", days=days)
    host = state.tunnel_host.split(":", 1)[0] or state.public_base() or "-"
    date_label = str(state.tunnel_key_expiry or "")[:10] or "-"
    body_text = t("TS_EXPIRY_ALERT_BODY", host=host, date=date_label)
    blocks = [quote(bold(title)), f"<p>{muted(body_text)}</p>"]
    buttons = [
        row(link_button(t("TS_MACHINES_BTN"), TAILSCALE_MACHINES_URL, icon="shield")),
        row(link_button(t("TS_ROTATE_KEY_BTN"), TAILSCALE_NEW_LINUX_URL, icon="key")),
        row(button(t("NAV_SUBS"), "xr:subs", icon="link")),
        back_row("nav:home", view.lang),
    ]
    return screen(title, "", blocks, buttons, icon="clock")


def approval_prompt_text(t: i18n.Translator, approval_url: str) -> str:
    low = str(approval_url or "").lower()
    if "/f/serve" in low:
        return t("TAILSCALE_SERVE_ENABLE_NOTE")
    if "/admin/dns" in low:
        return t("TAILSCALE_DNS_ENABLE_NOTE")
    return t("TAILSCALE_FUNNEL_ENABLE_NOTE")


def subs_screen(view: XrayView, rows_data: list[tuple[str, str, str]]) -> Any:
    t = view.tr()
    state = view.state
    blocks = banner(view, t)
    core_known = bool(view.core)
    xray_missing = bool(core_known and not view.installed)
    enabled_inbounds = [item for item in state.inbounds if item.enable]
    approval_url = str(getattr(state, "tunnel_approval_url", "") or "").strip()
    domain_ok = bool(state.tunnel_enabled and not state.tunnel_expired and state.public_base())
    invalid_host = bool(state.tunnel_host and not canonical_tunnel_host(state.tunnel_host))
    if invalid_host:
        blocks.append(quote(bold(t("DOM_HOST_BAD"))))
    has_live_node = bool(state.tunnel_key_expiry and not state.tunnel_expired)
    ready = bool(domain_ok or view.key_mask or state.tunnel_expired or state.tunnel_key_expiry or approval_url)
    if not ready:
        if xray_missing:
            blocks.append(quote(bold(t("XR_SUBS_NO_XRAY_NOTE"))))
        blocks.append(quote(muted(t("XR_SUBS_NO_DOMAIN"))))
        blocks.append(quote(bold(t("SUBS_PROVIDER_REQUIRED"))))
        blocks.append(tailscale_guide_block(t, open_=True))
        buttons = []
        if xray_missing:
            buttons.append(row(button(t("XR_SUBS_INSTALL_XRAY"), "xr:core:install", icon="box")))
        buttons.append(row(link_button(t("TAILSCALE_CONSOLE_BTN"), TAILSCALE_NEW_LINUX_URL, icon="world")))
        buttons.append(row(link_button(t("TAILSCALE_DNS_BTN"), "https://console.tailscale.com/admin/dns", icon="world")))
        buttons.append(input_row(t("DOM_KEY_INPUT"), "xr_tunnel_key", "-", view.lang))
        if invalid_host:
            buttons.append(input_row(t("FLD_XR_TUNNEL_HOST"), "xr_tunnel_host", "-", view.lang))
        buttons.append(row(button(t("DOM_UP"), "xr:dom:up", icon="world")))
        buttons.extend(
            [
                input_row(t("FLD_XR_SUB_TITLE"), "xr_sub_tag", "-", view.lang),
                row(button(t("XR_SUB_NAME_AUTO"), "xr:subs:skip_tag", icon="ok")),
                back_row("xr:home", view.lang),
            ]
        )
        return screen(t("XR_SUBS_TITLE"), t("XR_SUBS_SUBTITLE"), blocks, buttons, icon="link")
    if state.tunnel_expired and not view.error:
        blocks.append(quote(bold(t("TAILNET_EXPIRED_NOTE"))))
    elif approval_url and not domain_ok and not view.error:
        blocks.append(quote(bold(approval_prompt_text(t, approval_url))))
    else:
        exp_stage, exp_days = tailnet_expiry_stage(state.tunnel_key_expiry, state.tunnel_expired)
        if exp_stage == "7d":
            blocks.append(quote(bold(t("TS_EXPIRY_ALERT_TITLE_7D", days=exp_days))))
        elif exp_stage == "30d":
            blocks.append(quote(bold(t("TS_EXPIRY_ALERT_TITLE_30D", days=exp_days))))
    bundle = view.bundle
    links = [item for item in (bundle.links if bundle is not None else []) if str(item).startswith("vless://")]
    pairs = [
        ("link", t("XR_SUBS_ENABLED"), code(i18n.t("UI_YES" if state.sub_enabled else "UI_NO", view.lang))),
        ("world", t("DOM_TITLE"), code(state.public_base() or t("UI_NOT_SET"))),
        ("plug", t("XR_SUBS_LOCAL_PORT"), code("127.0.0.1:%d" % int(state.sub_port or 0))),
        ("tag", t("FLD_XR_SUB_TITLE"), code(bundle.title if bundle is not None else "OBHOD")),
    ]
    if state.tunnel_key_expiry or state.tunnel_expired:
        pairs.append(("clock", t("TAILNET_EXPIRY"), code(tailnet_expiry_label(state.tunnel_key_expiry, state.tunnel_expired, view.lang))))
    if getattr(state, "tunnel_tags", ""):
        pairs.append(("tag", t("TAILSCALE_TAGS_ROW"), code(state.tunnel_tags)))
    if getattr(state, "tunnel_address", ""):
        pairs.append(("world", t("SUB_ENDPOINT_TAILSCALE"), code(state.tunnel_address)))
    pairs.append(("info", t("XR_HOME_INBOUNDS"), code(len(enabled_inbounds))))
    blocks.append(table(pairs, (t("UI_PARAM"), t("UI_VALUE"))))
    if domain_ok:
        blocks.append(quote(muted(t("XR_SUBS_PERMANENT_NOTE"))))
    copy_btn = ""
    json_copy_btn = ""
    setup_btn = ""
    if xray_missing and len(enabled_inbounds) == 0:
        blocks.append(quote(bold(t("XR_SUBS_NO_XRAY_NOTE"))))
        setup_btn = row(button(t("XR_SUBS_INSTALL_XRAY"), "xr:core:install", icon="box"))
    elif len(state.inbounds) == 0:
        blocks.append(quote(bold(t("XR_SUBS_NO_INBOUNDS_NOTE"))))
        setup_btn = row(button(t("XR_SUBS_CREATE_INBOUND"), "xr:new", icon="add"))
    elif len(enabled_inbounds) == 0:
        blocks.append(quote(bold(t("XR_SUBS_INBOUNDS_OFF_NOTE"))))
        setup_btn = row(button(t("XR_BTN_INBOUNDS_LIST"), "xr:list", icon="folder"))
    elif domain_ok:
        host = state.address(view.address)
        if bundle is not None:
            url = subs.url_of(bundle, host, state.sub_port, state.public_base())
        else:
            sub_id, sub_key = state.ensure_sub_all()
            url = f"{state.public_base().rstrip('/')}/{sub_id}/{sub_key}"
        text_count = len(subs.keep_links(links))
        config_count = len(state.client_configs(host)) if host else 0
        json_required = config_count > text_count
        if url and (text_count or not json_required):
            blocks.append(long_block(t("XR_SUBS_JSON_TITLE"), url))
            copy_btn = copy_row(t("SUB_COPY"), url, icon="copy")
        if url and json_required:
            blocks.append(quote(bold(t("XR_SUBS_JSON_ONLY_NOTE", text=text_count, configs=config_count))))
            json_url = url + "/json"
            blocks.append(long_block(t("XR_SUBS_JSON_EXPLICIT"), json_url))
            json_copy_btn = copy_row(t("XR_SUBS_JSON_COPY"), json_url, icon="copy")
        if not host and not links:
            blocks.append(quote(muted(t("XR_SUBS_NO_IP_NOTE"))))
    if not domain_ok and not has_live_node:
        blocks.append(tailscale_guide_block(t, open_=bool(state.tunnel_expired)))
    buttons = []
    if setup_btn:
        buttons.append(setup_btn)
    if copy_btn:
        buttons.append(copy_btn)
    if json_copy_btn:
        buttons.append(json_copy_btn)
    has_approve_btn = bool(approval_url and approval_url.startswith("https://") and not domain_ok)
    if has_approve_btn:
        buttons.append(row(link_button(t("TAILSCALE_APPROVE_BTN"), approval_url, icon="ok")))
    if domain_ok:
        buttons.append(row(button(t("DOM_OFF"), "xr:dom:off", icon="stop")))
    elif not state.tunnel_expired:
        buttons.append(row(button(t("DOM_UP"), "xr:dom:up", icon="world")))
    if not has_approve_btn and not domain_ok:
        buttons.append(row(link_button(t("TAILSCALE_CONSOLE_BTN"), TAILSCALE_NEW_LINUX_URL, icon="world")))
    if invalid_host:
        buttons.append(input_row(t("FLD_XR_TUNNEL_HOST"), "xr_tunnel_host", "-", view.lang))
    if not domain_ok:
        buttons.append(input_row(t("DOM_KEY_INPUT"), "xr_tunnel_key", "-", view.lang))
        buttons.append(row(link_button(t("TAILSCALE_DNS_BTN"), "https://console.tailscale.com/admin/dns", icon="world")))
    if not domain_ok:
        blocks.append(quote(bold(t("SUBS_PROVIDER_REQUIRED"))))
    buttons.append(input_row(t("FLD_XR_SUB_TITLE"), "xr_sub_tag", "-", view.lang))
    buttons.append(row(button(t("XR_SUB_NAME_AUTO"), "xr:subs:skip_tag", icon="ok")))
    buttons.append(back_row("xr:home", view.lang))
    return screen(t("XR_SUBS_TITLE"), t("XR_SUBS_SUBTITLE"), blocks, buttons, icon="link")


def cloudflared_screen(view: XrayView, state: Any) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    installed = bool(getattr(state, "installed", False))
    active = bool(getattr(state, "active", False))
    rows = [
        ("ok" if installed else "stop", t("CLOUDFLARED_STATUS"), code(t("UI_ON") if installed else t("UI_OFF"))),
        ("box", t("CLOUDFLARED_VERSION"), code(str(getattr(state, "version", "") or t("UI_NOT_SET")))),
        ("shield", t("CLOUDFLARED_FALLBACK"), code(t("CLOUDFLARED_FALLBACK_USED", version=getattr(state, "fallback_version", "") or "2026.11.1") if getattr(state, "fallback", False) else t("CLOUDFLARED_FALLBACK_READY", version=getattr(state, "pinned", "2026.11.1")))),
        ("speed", t("CLOUDFLARED_SERVICE"), code(t("STATUS_RUNNING") if active else t("STATUS_STOPPED"))),
        ("link", t("CLOUDFLARED_URL"), code(str(getattr(state, "url", "") or t("UI_NOT_SET")))),
    ]
    blocks.append(table(rows, (t("UI_PARAM"), t("UI_VALUE"))))
    blocks.append(quote(muted(t("CLOUDFLARED_NOTE"))))
    if view.error:
        blocks.append(quote(bold(view.error)))
    buttons = []
    if not installed:
        buttons.append(row(button(t("CLOUDFLARED_INSTALL"), "xr:cf:install", icon="box")))
    elif active:
        buttons.append(row(button(t("CLOUDFLARED_REFRESH"), "xr:cf:logs", icon="refresh"), button(t("CLOUDFLARED_STOP"), "xr:cf:down", icon="stop")))
    else:
        buttons.append(row(button(t("CLOUDFLARED_START"), "xr:cf:up", icon="tunnel"), button(t("CLOUDFLARED_REFRESH"), "xr:cf:status", icon="refresh")))
    if installed:
        buttons.append(row(button(t("CLOUDFLARED_REMOVE"), "xr:cf:remove", icon="delete")))
    buttons.append(back_row("xr:home", view.lang))
    return screen(t("CLOUDFLARED_TITLE"), t("CLOUDFLARED_SUBTITLE"), blocks, buttons, icon="tunnel")


def core_screen(view: XrayView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    core = view.core
    if core:
        pairs = [
            ("xray", t("XR_CORE_INSTALLED"), code(i18n.t("UI_YES" if core.get("installed") else "UI_NO", view.lang))),
            ("tag", t("XR_CORE_VERSION"), code(core.get("version", "") or t("UI_NONE"))),
            ("xray", t("XR_CORE_SERVICE"), code(core.get("service", "") or t("UI_NONE"))),
            ("xray", t("XR_CORE_INBOUNDS"), code(core.get("inbounds", 0))),
            ("xray", t("XR_CORE_LISTENING"), code(", ".join(str(item) for item in core.get("listening") or []) or t("UI_NONE"))),
        ]
        blocks.append(table(pairs, (t("UI_PARAM"), t("UI_VALUE"))))
    else:
        blocks.append(quote(muted(t("XR_CORE_UNKNOWN"))))
    buttons = [
        row(button(t("XR_CORE_INSTALL"), "xr:core:install", icon="box"), button(t("XR_CORE_APPLY"), "xr:core:apply", icon="save")),
        row(button(t("XR_CORE_RESTART"), "xr:core:restart", icon="restart"), button(t("XR_CORE_STOP"), "xr:core:stop", icon="stop")),
        row(button(t("XR_CORE_PURGE"), "xr:core:purge", icon="delete"), button(t("UI_REFRESH"), "xr:check", icon="scan")),
        version_row(view.state.version, view.lang, view.state.pinned()),
        back_row("xr:home", view.lang),
    ]
    return screen(t("XR_CORE_TITLE"), t("XR_CORE_SUBTITLE"), blocks, buttons, icon="xray")


def version_row(current: str = "", lang: str = i18n.DEFAULT_LANGUAGE, pinned: str = "") -> str:
    t = i18n.translator(lang)
    return row(
        button(t("XR_VERSION_LATEST"), "xr:core:ver:latest", icon="update"),
        button(t("XR_VERSION_PINNED", version=pinned), "xr:core:ver:pin", icon="pin"),
    )


def scan_screen(view: XrayView, results: list[ScanResult] | None = None) -> Any:
    t = view.tr()
    state = view.state
    blocks = banner(view, t)
    rows = results if results is not None else [ScanResult.from_dict(item) for item in state.scan_results]
    blocks.append(f"<p>{t('XR_SCAN_TARGETS', count=code(len(state.scan_targets)))}</p>")
    blocks.append(f"<p>{t('XR_SCAN_PROBE', sni=code(state.scan_sni or t('UI_NONE')), xver=code(state.scan_xver))}</p>")
    blocks.append(pre("\n".join(state.scan_targets[:12]) or t("UI_NONE")))
    mismatch_btn = ""
    if rows:
        pairs = []
        for item in rows[:10]:
            mark = t("XR_SCAN_FEASIBLE") if item.feasible else t("XR_SCAN_INFEASIBLE")
            name = (item.server_names[0] if item.server_names else "") or item.host or item.target
            group = item.pq_group or t("XR_SCAN_NO_PQ")
            pairs.append(("radar" if item.feasible else "warn", item.target, t("XR_SCAN_ROW", mark=mark, latency=item.latency_ms, group=group, name=name)))
        blocks.append(table(pairs, (t("XR_SCAN_TARGET"), t("XR_SCAN_RESULT"))))
        best = next((item for item in rows if item.feasible), None)
        focus = best or rows[0]
        if best is not None:
            blocks.append(quote(muted(t("XR_SCAN_BEST", target=best.target, latency=best.latency_ms))))
        blocks.append(fit_table(t, focus))
        blocks.append(quote(muted(group_line(t, focus))))
        inbound = next((item for item in state.inbounds if item.security in {"reality", "tls"}), None)
        if inbound is not None:
            kind = inbound.security_kind()
            ok, _ = security_fit(focus, kind)
            blocks.append(
                table(
                    [
                        ("shield", t("XR_SEC_CURRENT"), code(security_label(kind, view.lang))),
                        ("info", t("XR_SEC_TARGET"), code(focus.target)),
                        ("lock" if ok else "warn", t("XR_SCAN_FIT"), t("XR_SCAN_FIT_YES") if ok else t("XR_SCAN_FIT_NO")),
                    ],
                    (t("XR_SCAN_FIT"), t("UI_VALUE")),
                )
            )
            if not ok:
                blocks.append(quote(muted_html(t("XR_SCAN_MISMATCH_BODY", target=bold(focus.target), security=bold(security_label(kind, view.lang))))))
                blocks.append(quote(muted(t("XR_SCAN_MISMATCH_SUBTITLE"))))
                mismatch_btn = row(button(t("XR_SCAN_SWITCH_OPEN"), f"xr:scan:fit:{rows.index(focus)}", icon="warn"))
    else:
        blocks.append(quote(muted(t("XR_SCAN_EMPTY"))))
    buttons = [
        row(button(t("XR_SCAN_RUN"), "xr:scan:run", icon="radar"), button(t("XR_SCAN_MY_TARGETS"), "xr:scan:targets", icon="target")),
        input_row(t("XR_SCAN_OWN_TARGET"), "xr_scan_manual", "-", view.lang),
        row(button(t("XR_SCAN_RESET"), "xr:scan:reset", icon="refresh")),
        input_row(t("SET_SCAN_SNI"), "xr_scan_sni", "-", view.lang),
        input_row(t("SET_SCAN_XVER"), "xr_scan_xver", "-", view.lang),
    ]
    if mismatch_btn:
        buttons.insert(1, mismatch_btn)
    if rows:
        buttons.insert(1, row(*[button(t("XR_SCAN_USE", target=item.target), f"xr:scan:use:{index}", icon="ok") for index, item in enumerate(rows[:3])]))
    buttons.append(back_row("xr:home", view.lang))
    return screen(t("XR_SCAN_TITLE"), t("XR_SCAN_SUBTITLE"), blocks, buttons, icon="scan")


SECURITY_LABELS = {
    "reality": "XR_SEC_KIND_REALITY",
    "reality-x25519mlkem768": "XR_SEC_KIND_REALITY_PQ",
    "reality-p256mlkem768": "XR_SEC_KIND_REALITY_P256",
    "reality-mldsa65": "XR_SEC_KIND_REALITY_MLDSA",
    "reality-mldsa65-x25519mlkem768": "XR_SEC_KIND_REALITY_MLDSA_PQ",
    "tls": "XR_SEC_KIND_TLS",
    "tls-x25519mlkem768": "XR_SEC_KIND_TLS_PQ",
    "tls-p256mlkem768": "XR_SEC_KIND_TLS_P256",
}
SECURITY_ICONS = {
    "reality": "lock",
    "reality-x25519mlkem768": "shield",
    "reality-p256mlkem768": "shield",
    "reality-mldsa65": "star",
    "reality-mldsa65-x25519mlkem768": "star",
    "tls": "world",
    "tls-x25519mlkem768": "world",
    "tls-p256mlkem768": "world",
}


def security_label(kind: str, lang: str = i18n.DEFAULT_LANGUAGE) -> str:
    try:
        name = canonical_kind(kind)
    except ValueError:
        name = "reality"
    return i18n.t(SECURITY_LABELS.get(name, "XR_SEC_KIND_REALITY"), lang)


def group_line(t: Any, result: ScanResult) -> str:
    names = result.pq_group_names()
    return t("XR_SCAN_GROUPS", groups=", ".join(names)) if names else t("XR_SCAN_GROUPS_NONE")


def fit_table(t: Any, result: ScanResult) -> Any:
    rows = [
        (
            SECURITY_ICONS[kind],
            t(SECURITY_LABELS[kind]),
            t("XR_SCAN_FIT_YES") if ok else (f"{t('XR_SCAN_FIT_NO')} ({note})" if note else t("XR_SCAN_FIT_NO")),
        )
        for kind, ok, note in security_fits(result)
    ]
    return table(rows, (t("XR_SCAN_FIT"), t("UI_VALUE")))


def scan_mismatch_screen(view: XrayView, result: ScanResult, inbound: XrayInbound, index: int = 0) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    current = inbound.security_kind()
    ok, note = security_fit(result, current)
    blocks.append(quote(bold(t("XR_SCAN_MISMATCH_BODY", target=result.target, security=security_label(current, view.lang)))))
    blocks.append(
        table(
            [
                ("target", t("XR_SEC_TARGET"), code(result.target)),
                ("shield", t("XR_SEC_CURRENT"), code(security_label(current, view.lang))),
                ("info", t("XR_SCAN_FIT"), muted(note)),
            ],
            (t("XR_SEC_TITLE"), t("UI_VALUE")),
        )
    )
    if kind_has_mldsa(current) and not result.ml_dsa_ready:
        blocks.append(quote(muted_html(t("XR_SCAN_MISMATCH_CHAIN", length=bold(result.cert_chain_bytes), min=bold(ML_DSA65_CHAIN_MIN)))))
    blocks.append(quote(muted(group_line(t, result))))
    blocks.append(f"<p>{bold(t('XR_SCAN_MISMATCH_FITS'))}</p>")
    blocks.append(fit_table(t, result))
    blocks.append(quote(muted(t("XR_SCAN_MISMATCH_NOTE"))))
    available = [kind for kind, ok, _ in security_fits(result) if ok and kind != current]
    buttons = []
    if available:
        for start in range(0, len(available), 2):
            buttons.append(
                row(*[button(t("XR_SCAN_SWITCH", security=security_label(kind, view.lang)), f"xr:scan:sec:{kind}:{index}", icon=SECURITY_ICONS[kind]) for kind in available[start : start + 2]])
            )
    else:
        blocks.append(quote(muted(t("XR_SCAN_SEC_NOTHING"))))
    buttons.append(back_row("xr:scan", view.lang))
    return screen(t("XR_SCAN_MISMATCH_TITLE"), t("XR_SCAN_MISMATCH_SUBTITLE"), blocks, buttons, icon="warn")


def domain_screen(view: XrayView, tunnel: Any = None, key_mask: str = "") -> Any:
    t = view.tr()
    state = view.state
    mask = key_mask or view.key_mask
    if not mask and not state.tunnel_enabled and not state.tunnel_expired and tunnel is None:
        return subs_screen(view, [])
    blocks = banner(view, t)
    expired = bool(getattr(tunnel, "expired", False)) if tunnel is not None else bool(state.tunnel_expired)
    expiry_raw = str(getattr(tunnel, "key_expiry", "") or state.tunnel_key_expiry)
    if expired:
        blocks.append(quote(bold(t("TAILNET_EXPIRED_NOTE"))))
    state_name = t("DOM_STATE_ON") if state.tunnel_enabled and not expired and state.tunnel_host else t("DOM_STATE_OFF")
    pairs = [
        ("world", t("DOM_STATE"), code(state_name)),
        ("link", t("DOM_HOST"), code(state.public_base() or state.tunnel_host or t("UI_NONE"))),
        ("key", t("DOM_KEY_SET"), code(mask or t("UI_NOT_SET"))),
    ]
    if expiry_raw or expired:
        pairs.append(("clock", t("TAILNET_EXPIRY"), code(tailnet_expiry_label(expiry_raw, expired, view.lang))))
    if tunnel is not None and getattr(tunnel, "url", ""):
        pairs.append(("world", t("DOM_URL"), code(tunnel.url)))
    blocks.append(table(pairs, (t("DOM_TITLE"), t("UI_VALUE"))))
    blocks.append(tailscale_guide_block(t, open_=False))
    approval_url = str(getattr(state, "tunnel_approval_url", "") or "").strip()
    buttons = []
    if approval_url and approval_url.startswith("https://"):
        buttons.append(row(link_button(t("TAILSCALE_APPROVE_BTN"), approval_url, icon="ok")))
    if state.tunnel_host and not canonical_tunnel_host(state.tunnel_host):
        buttons.append(input_row(t("FLD_XR_TUNNEL_HOST"), "xr_tunnel_host", "-", view.lang))
    buttons.extend(
        [
            row(button(t("DOM_UP"), "xr:dom:up", icon="world"), button(t("DOM_OFF"), "xr:dom:off", icon="stop")),
            row(link_button(t("TAILSCALE_CONSOLE_BTN"), TAILSCALE_NEW_LINUX_URL, icon="world")),
            row(link_button(t("TAILSCALE_DNS_BTN"), "https://console.tailscale.com/admin/dns", icon="world")),
            *([] if state.tunnel_enabled and not expired else [input_row(t("DOM_KEY_INPUT"), "xr_tunnel_key", "-", view.lang)]),
            back_row("xr:home", view.lang),
        ]
    )
    return screen(t("DOM_TITLE"), t("DOM_SUBTITLE"), blocks, buttons, icon="world")


def encryption_screen(view: XrayView, inbound: XrayInbound | None) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    if inbound is None:
        blocks.append(quote(muted(t("XR_CHECK_MISSING"))))
        buttons = [back_row("xr:home", view.lang)]
        return screen(t("XR_ENC_TITLE"), t("XR_ENC_SUBTITLE"), blocks, buttons, icon="lock")
    enc = inbound.encryption
    active = "%s/%s" % (enc.mode, enc.auth_kind())
    pairs = [
        ("lock", t("XR_ENC_HANDSHAKE"), code(enc.label())),
        ("key", t("XR_ENC_AUTH"), code(enc.auth_kind())),
        ("tag", t("XR_ENC_MODE"), code(enc.mode)),
        ("clock", t("XR_ENC_TICKET"), code(enc.ticket)),
        ("shield", t("XR_ENC_PADDING"), code(enc.padding or t("UI_NONE"))),
        ("save", t("XR_ENC_PRIVATE"), code("%d chars" % len(enc.private_key or ""))),
        ("world", t("XR_ENC_PUBLIC"), code("%d chars" % len(enc.public_key or ""))),
    ]
    blocks.append(table(pairs, (t("XR_ENC_TITLE"), t("UI_VALUE"))))
    rows = []
    for combo in VLESS_COMBOS:
        mark = "ok" if combo == active else "info"
        rows.append((mark, combo.split("/")[0], code(combo if combo != active else combo + " " + t("XR_ENC_ACTIVE"))))
    blocks.append(table(rows, (t("XR_ENC_COMBO"), t("XR_ENC_KIND"))))
    blocks.append(quote(muted(t("XR_ENC_NOTE"))))
    buttons = []
    for combo in VLESS_COMBOS:
        mode, auth = combo.split("/")
        buttons.append(button("%s" % combo, "xr:enc:%s:%s/%s" % (inbound.id, mode, auth), icon="key" if combo == active else ""))
    rows_out = [row(buttons[index], buttons[index + 1]) for index in range(0, len(buttons), 2)]
    rows_out.append(back_row(f"xr:in:{inbound.id}", view.lang))
    return screen(t("XR_ENC_TITLE"), t("XR_ENC_SUBTITLE"), blocks, rows_out, icon="lock")


def target_check_screen(view: XrayView, inbound: XrayInbound, result: ScanResult | None = None) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    if inbound is None or result is None:
        blocks.append(quote(muted(t("XR_CHECK_MISSING"))))
        buttons = [back_row("xr:home", view.lang)]
        return screen(t("XR_CHECK_TITLE"), t("XR_CHECK_SUBTITLE"), blocks, buttons, icon="scan")
    kind = inbound.security_kind()
    label = security_label(kind, view.lang)
    ok, note = security_fit(result, kind)
    head = t("XR_CHECK_OK", security=code(label)) if ok else t("XR_CHECK_BAD", security=code(label))
    blocks.append(f"<p>{bold_html(head)}</p>")
    blocks.append(
        table(
            [
                ("target", t("XR_SEC_TARGET"), code(result.target)),
                ("shield", t("XR_SEC_CURRENT"), code(label)),
                ("lock" if ok else "warn", t("XR_SCAN_FIT"), t("XR_SCAN_FIT_YES") if ok else t("XR_SCAN_FIT_NO")),
                ("info", t("UI_HINT"), muted(note)),
                ("tag", t("XR_MLDSA_CHAIN"), code("%d / %d" % (result.cert_chain_bytes, ML_DSA65_CHAIN_MIN))),
                ("world", t("XR_CHECK_PROBE"), code(result.tls_version or t("UI_NONE"))),
            ],
            (t("XR_CHECK_TITLE"), t("UI_VALUE")),
        )
    )
    blocks.append(quote(muted(group_line(t, result))))
    blocks.append(quote(muted(t("XR_CHECK_NOTE"))))
    buttons = [
        row(button(t("XR_CHECK_BTN"), f"xr:fit:{inbound.id}", icon="scan"), button(t("XR_SCAN_SWITCH_OPEN"), "xr:scan", icon="warn")),
        back_row(f"xr:in:{inbound.id}", view.lang),
    ]
    return screen(t("XR_CHECK_TITLE"), t("XR_CHECK_SUBTITLE"), blocks, buttons, icon="scan")


def scan_targets_screen(view: XrayView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(muted(t("XR_TARGETS_NOTE"))))
    blocks.append(pre("\n".join(view.state.scan_targets) or t("UI_NONE")))
    blocks.append(f"<p>{t('XR_TARGETS_CANDIDATES', count=code(len(view.state.candidates())))}</p>")
    blocks.append(pre("\n".join(view.state.candidates()[:12])))
    buttons = [
        input_row(t("XR_TARGETS_EDIT"), "xr_scan_targets", "-", view.lang),
        input_row(t("XR_TARGETS_EDIT_CANDIDATES"), "xr_scan_candidates", "-", view.lang),
        row(button(t("XR_TARGETS_DEFAULT"), "xr:scan:reset", icon="refresh"), button(t("NAV_SCANNER"), "xr:scan", icon="scan")),
        back_row("xr:home", view.lang),
    ]
    return screen(t("XR_TARGETS_TITLE"), t("XR_TARGETS_SUBTITLE"), blocks, buttons, icon="target")


def input_screen(view: XrayView, ident: str, ctx: str = "", back: str = "xr:home") -> Any:
    from . import inline

    t = view.tr()
    item = inline.field(ident)
    blocks = banner(view, t)
    blocks.append(
        table(
            [("tag", t("UI_FIELD"), code(item.label(view.lang))), ("info", t("UI_HINT"), muted(item.hint(view.lang)))],
            (t("UI_FIELD"), t("UI_VALUE")),
        )
    )
    if item.example:
        blocks.append(f"<p>{t('PROMPT_EXAMPLE', example=code(item.example))}</p>")
    blocks.append(quote(muted(t("XR_INPUT_NOTE"))))
    buttons = [
        input_row(t("PROMPT_INPUT"), ident, ctx or "-", view.lang),
        back_row(back, view.lang),
    ]
    return screen(t("PROMPT_TITLE"), item.label(view.lang), blocks, buttons, icon="file")


def confirm_screen(view: XrayView, title: str, body: str, action: str, back: str = "xr:home") -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(bold(body)))
    buttons = [row(button(t("UI_CONFIRM"), action, icon="ok"), button(t("UI_BACK"), back, icon="back"))]
    return screen(title, t("UI_ACTION_IRREVERSIBLE"), blocks, buttons, icon="warn")


def logs_screen(view: XrayView, lines: list[str], tail: int) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(f"<p>{t('LOGS_LAST', count=code(tail))}</p>")
    blocks.append(pre("\n".join(lines) or t("UI_EMPTY")))
    buttons = [
        row(button("50", "xr:logs:50", icon="logs"), button("200", "xr:logs:200", icon="logs"), button("500", "xr:logs:500", icon="logs")),
        row(button(t("UI_REFRESH"), f"xr:logs:{tail}", icon="refresh"), button(t("NAV_CORE"), "xr:core", icon="xray")),
        back_row("xr:home", view.lang),
    ]
    return screen(t("XR_LOGS_TITLE"), t("XR_LOGS_SUBTITLE"), blocks, buttons, icon="logs")


def busy_screen(title: str, lang: str = i18n.DEFAULT_LANGUAGE, steps: list[str] | None = None) -> Any:
    t = i18n.translator(lang)
    blocks = [quote(muted(title))] if title else []
    if steps:
        blocks.append(bullet_list([muted(item) for item in steps]))
    return screen(t("XR_TITLE"), "", blocks, [], icon="xray")


def default_targets() -> list[str]:
    from .scan import DEFAULT_CANDIDATES

    return list(DEFAULT_CANDIDATES)


def stat_line(inbound: XrayInbound) -> str:
    return f"{inbound.protocol} {inbound.port} {inbound.network} {inbound.security}"


