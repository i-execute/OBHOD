from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from typing import Any

from .. import antiddos, ipscan
from ..ui import MAX_CALLBACK, button, button_cell, code, details, input_row, muted, pre, quote, row, screen, table
from .base import DbgView, back_row, banner


def ddos_level(t: Any, status: Any) -> str:
    level = "ok"
    try:
        level = str(status.level() if status is not None else "ok")
    except Exception:
        level = "ok"
    return t({"ok": "DDOS_LEVEL_OK", "warn": "DDOS_LEVEL_WARN", "bad": "DDOS_LEVEL_BAD"}.get(level, "DDOS_LEVEL_OK"))


def ddos_exposure_text(t: Any, findings: Any) -> str:
    code = ""
    try:
        code = antiddos.exposure_hint(findings or [])
    except Exception:
        code = ""
    return t({"panel": "DDOS_EXPOSURE_PANEL", "core_api": "DDOS_EXPOSURE_CORE_API", "datastore": "DDOS_EXPOSURE_DATASTORE",
              "risky": "DDOS_EXPOSURE_RISKY", "proxy": "DDOS_EXPOSURE_PROXY", "unexpected": "DDOS_EXPOSURE_UNEXPECTED",
              "freeturn_peer": "DDOS_EXPOSURE_FREETURN"}.get(code, "DDOS_EXPOSURE_EMPTY"))


def _compact_entries(entries: list[str], cap: int = 4) -> str:
    if not entries:
        return "-"
    shown = ", ".join(entries[:cap])
    if len(entries) > cap:
        return "%s (+%d)" % (shown, len(entries) - cap)
    return shown


DDOS_IPS_PAGE_SIZE = 6


def _ddos_reason_label(t: Any, reason: str) -> str:
    key = {
        "syn": "DDOS_RSN_SYN",
        "conn": "DDOS_RSN_CONN",
        "udp": "DDOS_RSN_UDP",
        "icmp": "DDOS_RSN_ICMP",
        "scan": "DDOS_RSN_SCAN",
        "manual": "DDOS_RSN_MANUAL",
        "unbanned": "DDOS_RSN_UNBANNED",
    }.get(str(reason or ""), "DDOS_RSN_MANUAL")
    return t(key)


def _ddos_cb_token(address: str, index: int) -> str:
    return str(address or "").strip()


def _ddos_ipscan_callback(address: str, page: int) -> str:
    target = ipscan.ip_target(address)
    callback = f"dbg:dd:ipscan:{max(int(page), 0)}:{target}"
    return callback if target and len(callback.encode("utf-8")) <= MAX_CALLBACK else ""


def ddos_screen(view: DbgView) -> Any:
    t = view.tr()
    status = view.ddos
    blocks = banner(view, t)
    if status is None:
        blocks.append(f"<p>{muted(t('DDOS_EMPTY'))}</p>")
        if view.ddos_exposure is not None:
            blocks.append(table([("scan", t("DDOS_EXPOSURE"), ddos_exposure_text(t, view.ddos_exposure))], (t("DDOS_EXPOSURE"), t("UI_VALUE"))))
        buttons = [
            row(button(t("DDOS_BTN_PROBE"), "dbg:dd:probe", icon="scan"), button(t("DDOS_BTN_REFRESH"), "dbg:dd:refresh", icon="refresh")),
            row(button(t("DDOS_LOGS"), "dbg:dd:logs", icon="file"), button(t("DDOS_FW_DIAG"), "dbg:dd:fwdiag", icon="scan")),
            back_row(t, "nav:protect"),
        ]
        return screen(t("DDOS_TITLE"), t("DDOS_SUBTITLE"), blocks, buttons, icon="shield")
    level = "ok"
    try:
        level = str(status.level())
    except Exception:
        level = "ok"
    mark = {"ok": "shield", "warn": "warn", "bad": "fail"}.get(level, "shield")
    policy = status.policy
    rkn_on = bool(getattr(status, "rkn_enabled", policy.rkn_enabled) and status.enabled and status.table)
    v4_count = int(getattr(status, "rkn_v4_count", 0) or 0)
    v6_count = int(getattr(status, "rkn_v6_count", 0) or 0)
    records = status.ip_records()
    blocked_total = status.blocked_count()
    table_unknown = getattr(status, "table_inspection", "not_checked") == "unknown"
    if table_unknown:
        active_state = t("DDOS_FW_UNKNOWN")
    elif status.enabled and status.table:
        active_state = t("UI_ON") + " · " + ddos_level(t, status)
    elif status.table:
        active_state = t("UI_OFF") + " · " + t("DDOS_FW_PRESENT")
    else:
        active_state = t("UI_OFF")
    rkn_state = t("DDOS_FW_UNKNOWN") if table_unknown else (("%s · %d IPv4, %d IPv6" % (t("UI_ON"), v4_count, v6_count)) if rkn_on else t("UI_OFF"))
    live_rkn = getattr(status, "live_rkn_consistency", "not_checked")
    if status.table and live_rkn != "matched":
        rkn_state = t("DDOS_RKN_LIVE_MISMATCH_STATE") if live_rkn == "mismatch" else t("DDOS_FW_UNKNOWN")
    total_drops = int(status.dropped())
    rkn_drops = int(status.rkn_dropped())
    flood_drops = max(0, total_drops - rkn_drops)
    state_rows = [
        (mark, t("DDOS_STATE"), code(active_state)),
        ("shield", t("DDOS_BACKEND"), code("nftables" if status.table else "-")),
        ("shield", t("DDOS_RKN_STATE"), code(rkn_state)),
        ("bell", t("DDOS_ALERTS"), code(t("UI_ON") if view.ddos_alerts else t("UI_OFF"))),
        ("speed", t("DDOS_TRAFFIC"), code(t("DDOS_TRAFFIC_VAL", pps=status.pps, conns=status.connections))),
        ("stop", t("DDOS_DROPS"), code(t("DDOS_DROPS_VAL", total=total_drops, rkn=rkn_drops, flood=flood_drops))),
        ("plug", t("DDOS_PORTS"), code(",".join(str(item) for item in policy.ports))),
    ]
    if not records:
        state_rows.append(("ok", t("DDOS_BLOCKED_IPS"), code("0")))
    blocks.append(table(state_rows, (t("DDOS_TITLE"), t("UI_VALUE"))))
    if policy.freeturn_ports:
        blocks.append(quote(muted(t("DDOS_FREETURN_DYNAMIC_NOTE"))))
    if table_unknown:
        blocks.append(quote(t("DDOS_TABLE_UNKNOWN")))
    elif status.table and not status.enabled:
        blocks.append(quote(t("DDOS_TABLE_UNEXPECTED")))
    elif status.table and not status.installed:
        blocks.append(quote(t("DDOS_TABLE_UNMANAGED")))
    if view.ddos_bot_mismatch:
        blocks.append(quote(t("DDOS_BOT_POLICY_MISMATCH")))
    transaction = getattr(status, "transaction_state", "none")
    if transaction in ("automatic", "manual"):
        blocks.append(quote(t("DDOS_WAL_PENDING")))
    elif transaction != "none":
        blocks.append(quote(t("DDOS_WAL_INVALID")))
    consistency = getattr(status, "saved_policy_consistency", "not_checked")
    if status.enabled and consistency == "mismatch":
        blocks.append(quote(t("DDOS_SAVED_MISMATCH")))
    elif status.enabled and consistency == "unknown":
        blocks.append(quote(t("DDOS_SAVED_UNKNOWN")))
    live_rates = getattr(status, "live_rate_consistency", "not_checked")
    if status.enabled and status.table and live_rates == "mismatch":
        blocks.append(quote(t("DDOS_LIVE_RATE_MISMATCH")))
    elif status.enabled and status.table and live_rates == "unknown":
        blocks.append(quote(t("DDOS_LIVE_RATE_UNKNOWN")))
    if status.table and live_rkn == "mismatch":
        blocks.append(quote(t("DDOS_RKN_LIVE_MISMATCH")))
    elif status.table and live_rkn != "matched":
        blocks.append(quote(t("DDOS_RKN_LIVE_UNKNOWN")))
    elif rkn_on:
        blocks.append(quote(muted(t("DDOS_RKN_COUNTS_CACHE"))))
    if records:
        ip_rows = [
            ("stop" if rec.blocked else "ok", code(rec.address), _ddos_reason_label(t, rec.reason))
            for rec in records[:6]
        ]
        blocks.append(table(ip_rows, (t("DDOS_IPS_TITLE"), t("DDOS_COL_STATUS"))))
    if view.ddos_exposure is not None:
        findings = view.ddos_exposure
        rows = [(item.severity if item.severity in {"warn", "bad"} else "info", ddos_exposure_text(t, [item]), code("%d/%s" % (item.port, item.proto))) for item in findings[:8]]
        if not rows:
            rows = [("ok", t("DDOS_EXPOSURE_EMPTY"), code("-"))]
        blocks.append(table(rows, (t("DDOS_EXPOSURE"), t("UI_VALUE"))))
    if status.notice:
        blocks.append(quote(muted(str(status.notice)[:120])))
    rkn_btn_label = t("DDOS_BTN_RKN_ON") if rkn_on else t("DDOS_BTN_RKN_OFF")
    ntf_btn_label = t("DDOS_BTN_NTF_ON") if view.ddos_alerts else t("DDOS_BTN_NTF_OFF")
    inspectable = not table_unknown and not (status.table and not status.installed)
    editable = inspectable and transaction == "none"
    buttons = [
        row(button(t("DDOS_BTN_REFRESH"), "dbg:dd:refresh", icon="refresh"), button(t("UI_BACK"), "nav:protect", icon="back")),
        row(button(t("DDOS_BTN_PROBE"), "dbg:dd:probe", icon="scan"), button(t("DDOS_FW_DIAG"), "dbg:dd:fwdiag", icon="scan"), button(t("DDOS_LOGS"), "dbg:dd:logs", icon="file")),
    ]
    if editable:
        buttons.extend([
            row(button(t("DDOS_BTN_IPS", count=blocked_total), "dbg:dd:ips", icon="target"), button(rkn_btn_label, "dbg:dd:rkn", icon="shield"), button(ntf_btn_label, "dbg:dd:ntf", icon="bell")),
            row(button(t("DDOS_BTN_RKN_SYNC"), "dbg:dd:rkn_sync", icon="refresh"), button(t("DDOS_SOURCES"), "dbg:dd:src", icon="world")),
        ])
        maintenance: list[Any] = []
        if view.ddos_bot_mismatch and len(getattr(status, "policy_sha256", "")) == 64:
            maintenance.append(button(t("DDOS_ADOPT"), "dbg:dd:adopt_policy", icon="save"))
        if status.enabled and status.installed and getattr(status, "reconcile_fingerprint", ""):
            maintenance.append(button(t("DDOS_RECONCILE"), "dbg:dd:reconcile", icon="refresh"))
        if maintenance:
            buttons.append(row(*maintenance))
        if status.installed and status.enabled and status.table and not view.ddos_bot_mismatch:
            buttons.append(row(button(t("DDOS_BTN_REMOVE"), "dbg:dd:remove", icon="delete")))
        elif not status.table and not status.installed and not view.ddos_bot_mismatch:
            buttons.append(row(button(t("DDOS_BTN_INSTALL"), "dbg:dd:install", icon="shield")))
        elif status.installed and not status.enabled and not status.table and not view.ddos_bot_mismatch:
            buttons.append(row(button(t("DDOS_BTN_INSTALL"), "dbg:dd:install", icon="shield")))
    elif inspectable and transaction in ("automatic", "manual") and len(getattr(status, "transaction_digest", "")) == 64:
        buttons.append(row(button(t("DDOS_WAL_RECOVER"), "dbg:dd:wal_recover", icon="refresh")))
    return screen(t("DDOS_TITLE"), t("DDOS_SUBTITLE"), blocks, buttons, icon="shield")



def ddos_remove_screen(view: DbgView, token: str) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(t("DDOS_REMOVE_NOTE")))
    buttons = [row(button(t("DDOS_REMOVE_CONFIRM"), "dbg:dd:remove_do:" + token, icon="delete"), button(t("UI_BACK"), "dbg:dd", icon="back"))]
    return screen(t("DDOS_BTN_REMOVE"), t("DDOS_SUBTITLE"), blocks, buttons, icon="warn")


def ddos_reconcile_screen(view: DbgView, status: antiddos.Status, token: str) -> Any:
    t = view.tr()
    p = status.policy
    blocks = banner(view, t)
    blocks.append(quote(t("DDOS_RECONCILE_NOTE")))
    blocks.append(table([
        ("plug", t("DDOS_PORTS"), code(",".join(str(item) for item in p.ports))),
        ("shield", t("DDOS_RKN_STATE"), code(t("UI_ON") if p.rkn_enabled else t("UI_OFF"))),
        ("speed", "SYN / UDP", code("%d/%d · %d/%d" % (p.syn_rate, p.syn_burst, p.udp_rate, p.udp_burst))),
        ("file", "SHA-256", code(status.reconcile_fingerprint[:16])),
    ], (t("UI_PARAM"), t("UI_VALUE"))))
    buttons = [row(button(t("DDOS_RECONCILE_CONFIRM"), "dbg:dd:reconcile_do:" + token, icon="save"), button(t("UI_BACK"), "dbg:dd", icon="back"))]
    return screen(t("DDOS_RECONCILE"), t("DDOS_SUBTITLE"), blocks, buttons, icon="warn")


def ddos_adopt_screen(view: DbgView, status: antiddos.Status, token: str) -> Any:
    t = view.tr()
    p = status.policy
    blocks = banner(view, t)
    blocks.append(quote(t("DDOS_ADOPT_NOTE")))
    blocks.append(table([
        ("plug", t("DDOS_PORTS"), code(",".join(str(item) for item in p.ports))),
        ("shield", t("DDOS_RKN_STATE"), code(t("UI_ON") if p.rkn_enabled else t("UI_OFF"))),
        ("speed", "SYN / UDP", code("%d/%d · %d/%d" % (p.syn_rate, p.syn_burst, p.udp_rate, p.udp_burst))),
        ("file", "SHA-256", code(status.policy_sha256[:16])),
    ], (t("UI_PARAM"), t("UI_VALUE"))))
    buttons = [row(button(t("DDOS_ADOPT_CONFIRM"), "dbg:dd:adopt_do:" + token, icon="save"), button(t("UI_BACK"), "dbg:dd", icon="back"))]
    return screen(t("DDOS_ADOPT"), t("DDOS_SUBTITLE"), blocks, buttons, icon="warn")


def ddos_wal_screen(view: DbgView, status: antiddos.Status, token: str) -> Any:
    t = view.tr()
    p = status.transaction_policy
    blocks = banner(view, t)
    blocks.append(quote(t("DDOS_WAL_CONFIRM_NOTE")))
    blocks.append(table([
        ("plug", t("DDOS_PORTS"), code(",".join(str(item) for item in p.ports))),
        ("shield", t("DDOS_RKN_STATE"), code(t("UI_ON") if p.rkn_enabled else t("UI_OFF"))),
        ("speed", "SYN / UDP", code("%d/%d · %d/%d" % (p.syn_rate, p.syn_burst, p.udp_rate, p.udp_burst))),
        ("file", "SHA-256", code(status.transaction_digest[:16])),
    ], (t("UI_PARAM"), t("UI_VALUE"))))
    buttons = [row(button(t("DDOS_WAL_CONFIRM"), "dbg:dd:wal_do:" + token, icon="save"), button(t("UI_BACK"), "dbg:dd", icon="back"))]
    return screen(t("DDOS_WAL_RECOVER"), t("DDOS_SUBTITLE"), blocks, buttons, icon="warn")


def ddos_sources_screen(view: DbgView, policy: antiddos.Policy, page: int = 0, cache: dict[str, Any] | None = None) -> Any:
    t = view.tr()
    entries = [(name, url, False) for name, url in antiddos.RKN_SOURCES]
    entries.extend(("custom_%d" % (idx + 1), url, True) for idx, url in enumerate(policy.custom_sources) if all(url != base[1] for base in antiddos.RKN_SOURCES))
    pages = max(1, (len(entries) + 2) // 3)
    page = max(0, min(page, pages - 1))
    blocks = banner(view, t)
    blocks.append(quote(muted(t("DDOS_SOURCES_NOTE"))))
    buttons = []
    for name, url, custom in entries[page * 3:page * 3 + 3]:
        enabled = url not in policy.disabled_sources
        state = t("UI_ON") if enabled else t("UI_OFF")
        short_url = url.split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
        source_rows = [("world", name + " · " + state, code(short_url[:36] or url[:36]))]
        saved = (cache or {}).get(url, {})
        if isinstance(saved, dict):
            count = len(saved.get("v4") or []) + len(saved.get("v6") or [])
            try:
                stamp = datetime.fromtimestamp(int(saved.get("updated_at") or 0), timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if saved.get("updated_at") else "-"
            except (TypeError, ValueError, OverflowError, OSError):
                stamp = "-"
            source_rows.append(("clock", t("DDOS_SOURCE_CACHE"), code("%d · %s" % (count, stamp))))
            if saved.get("error"):
                source_rows.append(("warn", t("DDOS_SOURCE_ERROR"), code(str(saved["error"])[:80])))
        blocks.append(table(source_rows, (t("DDOS_SOURCES"), t("UI_VALUE"))))
        blocks.append(details(t("DDOS_SOURCE_URL"), pre(url)))
        key = sha256(url.encode("utf-8")).hexdigest()[:12]
        controls = [button((t("DDOS_SOURCE_DISABLE") if enabled else t("DDOS_SOURCE_ENABLE")) + " · " + name, "dbg:dd:src:t:" + key, icon="shield")]
        if custom:
            controls.append(button(t("DDOS_SOURCE_REMOVE") + " · " + name, "dbg:dd:src:d:" + key, icon="delete"))
        buttons.append(row(*controls))
    buttons.append(row(button("<", "dbg:dd:src:p:%d" % max(0, page - 1), icon="back"), button("%d / %d" % (page + 1, pages), "dbg:dd:src:p:%d" % page, icon="file"), button(">", "dbg:dd:src:p:%d" % min(pages - 1, page + 1), icon="route")))
    buttons.append(input_row(t("DDOS_SOURCE_ADD"), "dbg_rkn_source", "-", view.lang))
    buttons.append(back_row(t, "dbg:dd"))
    return screen(t("DDOS_SOURCES"), t("DDOS_SUBTITLE"), blocks, buttons, icon="world")


def ddos_schedule_screen(view: DbgView, schedule: dict[str, Any]) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    mode = {"hours": t("DDOS_SCHEDULE_HOURS"), "calendar": t("DDOS_SCHEDULE_CALENDAR"), "off": t("UI_OFF")}.get(str(schedule.get("mode", "unknown")), t("DDOS_SCHEDULE_UNKNOWN"))
    value = str(schedule.get("value", ""))[:160]
    active = (t("UI_ON") if schedule.get("active") is True else t("UI_OFF")) if schedule.get("active_known") is True else t("DDOS_SCHEDULE_UNKNOWN")
    confirmation = t("DDOS_SCHEDULE_CONFIRMED") if schedule.get("confirmed") is True else t("DDOS_SCHEDULE_ABSENT") if schedule.get("absent") is True else t("DDOS_SCHEDULE_UNKNOWN")
    blocks.append(table([("clock", t("DDOS_SCHEDULE"), code(mode + (" " + value if value else ""))), ("shield", t("DDOS_TIMER_STATE"), code(active)), ("check", t("DDOS_SCHEDULE_PROOF"), code(confirmation))], (t("DDOS_TITLE"), t("UI_VALUE"))))
    blocks.append(quote(muted(t("DDOS_SCHEDULE_NOTE"))))
    buttons = [input_row(t("DDOS_SCHEDULE_CHANGE"), "dbg_rkn_schedule", "-", view.lang), row(button(t("DDOS_SCHEDULE_12"), "dbg:dd:sched12", icon="clock"), button("06:00 MSK", "dbg:dd:sched6", icon="clock"), button(t("DDOS_SCHEDULE_OFF"), "dbg:dd:schedoff", icon="stop")), row(button(t("DDOS_BTN_REFRESH"), "dbg:dd:schedule", icon="refresh")), back_row(t, "dbg:dd")]
    return screen(t("DDOS_SCHEDULE"), t("DDOS_SUBTITLE"), blocks, buttons, icon="clock")


def ddos_exceptions_screen(view: DbgView, policy: antiddos.Policy) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(muted(t("DDOS_EXCEPTION_NOTE"))))
    blocks.append(pre("\n".join(policy.rkn_exceptions)[:3000] or "-"))
    buttons = [input_row(t("DDOS_EXCEPTION_EDIT"), "dbg_rkn_exception", "-", view.lang), back_row(t, "dbg:dd")]
    return screen(t("DDOS_EXCEPTIONS"), t("DDOS_SUBTITLE"), blocks, buttons, icon="key")


def ddos_logs_screen(view: DbgView, text: str, kind: str = "v4", logging_enabled: bool = True, live: bool = False, stream: bool = False) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(muted(t("DDOS_LOGS_NOTE") if kind in ("service", "update") else (t("DDOS_TOP_NOTE") if kind == "top" else t("DDOS_PACKET_LOG_NOTE")))))
    if live:
        blocks.append(quote(muted(t("DDOS_STREAM_NOTE" if stream else "DDOS_LIVE_NOTE"))))
    blocks.append(pre(text[-3000:] or "-"))
    state = t("UI_ON") if logging_enabled else t("UI_OFF")
    buttons = [
        row(button("IPv4", "dbg:dd:logs:v4", icon="file"), button("IPv6", "dbg:dd:logs:v6", icon="file"), button(t("DDOS_TOP"), "dbg:dd:logs:top", icon="target")),
        row(button(t("DDOS_SERVICE_LOGS"), "dbg:dd:logs:service", icon="file"), button(t("DDOS_UPDATE_LOGS"), "dbg:dd:logs:update", icon="file"), button(t("DDOS_FW_DIAG"), "dbg:dd:fwdiag", icon="scan")),
        row(button(t("DDOS_LOG_SWITCH", state=state), "dbg:dd:log_toggle", icon="shield"), button(t("DDOS_EXCEPTIONS"), "dbg:dd:exceptions", icon="key"), button(t("DDOS_SCHEDULE"), "dbg:dd:schedule", icon="clock")),
        row(button(t("DDOS_BTN_REFRESH"), "dbg:dd:logs:" + kind, icon="refresh"), button(t("DDOS_LIVE_STOP" if live else "DDOS_LIVE_START"), "dbg:dd:" + ("live_stop:" if live else "live:") + kind, icon="clock")),
        back_row(t, "dbg:dd"),
    ]
    if kind == "top":
        buttons.insert(-1, row(button(t("DDOS_STATS_RESET"), "dbg:dd:stats_reset", icon="delete")))
    return screen(t("DDOS_LOGS"), t("DDOS_SUBTITLE"), blocks, buttons, icon="file")


def ddos_firewall_diag_screen(view: DbgView, data: dict[str, Any]) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(muted(t("DDOS_FW_DIAG_NOTE"))))
    rows_data = []
    for name, label in (("backend", "OBHOD"), ("ufw", "UFW"), ("firewalld", "firewalld"), ("nft", "nft"), ("iptables", "iptables"), ("ip6tables", "ip6tables"), ("ipset", "ipset")):
        value = str(data.get(name, "unknown"))[:100]
        value = {"active": t("DDOS_FW_ACTIVE"), "inactive": t("DDOS_FW_INACTIVE"), "unknown": t("DDOS_FW_UNKNOWN"), "unavailable": t("DDOS_FW_UNAVAILABLE")}.get(value, value)
        rows_data.append(("shield", label, code(value)))
    upstream = data.get("upstream_state_present")
    upstream_text = t("DDOS_FW_UNKNOWN") if upstream is None else t("UI_ON") if upstream else t("UI_OFF")
    rows_data.append(("warn" if upstream else "info", "rkn-guard", code(upstream_text)))
    for key, label in (("upstream_nft_table", "rkn nft table"), ("upstream_iptables_nft", "rkn iptables-nft"), ("upstream_ip6tables_nft", "rkn ip6tables-nft"), ("upstream_iptables_legacy", "rkn iptables-legacy"), ("upstream_ip6tables_legacy", "rkn ip6tables-legacy")):
        value = data.get(key, "unknown")
        text = {"present": t("DDOS_FW_PRESENT"), "absent": t("DDOS_FW_ABSENT"), "unknown": t("DDOS_FW_UNKNOWN"), "unavailable": t("DDOS_FW_UNAVAILABLE")}.get(value, t("DDOS_FW_UNKNOWN"))
        rows_data.append(("warn" if value == "present" else "info", label, code(text)))
    blocks.append(table(rows_data, (t("DDOS_BACKEND"), t("UI_VALUE"))))
    if any(data.get(key) == "present" for key in ("upstream_nft_table", "upstream_iptables_nft", "upstream_ip6tables_nft", "upstream_iptables_legacy", "upstream_ip6tables_legacy")):
        blocks.append(quote(t("DDOS_FW_UPSTREAM_PRESENT")))
    if data.get("conflict"):
        blocks.append(quote(muted(t("DDOS_FW_CONFLICT"))))
    buttons = [
        row(button(t("DDOS_UPSTREAM_TITLE"), "dbg:dd:upstream", icon="file")),
        row(button(t("DDOS_BTN_REFRESH"), "dbg:dd:fwdiag", icon="refresh")),
        back_row(t, "dbg:dd"),
    ]
    return screen(t("DDOS_FW_DIAG"), t("DDOS_SUBTITLE"), blocks, buttons, icon="scan")


def ddos_upstream_screen(view: DbgView, data: dict[str, Any], confirm: bool = False) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(muted(t("DDOS_UPSTREAM_NOTE"))))
    if confirm:
        blocks.append(quote(muted(t("DDOS_UPSTREAM_CONFIRM_NOTE"))))
        buttons = [row(button(t("DDOS_UPSTREAM_CONFIRM"), "dbg:dd:upstream_install", icon="save")), back_row(t, "dbg:dd:upstream")]
    else:
        if "installed" not in data:
            state = t("DDOS_FW_UNKNOWN")
        elif not data.get("installed"):
            state = t("DDOS_UPSTREAM_MISSING")
        elif data.get("verified"):
            state = t("DDOS_UPSTREAM_VERIFIED")
        else:
            state = t("DDOS_UPSTREAM_INVALID")
        version = str(data.get("version", "") or data.get("expected_version", "v3.0.0"))[:40]
        arch = str(data.get("architecture", "-"))[:24]
        blocks.append(table([("shield", t("DDOS_STATE"), code(state)), ("file", t("DDOS_UPSTREAM_VERSION"), code(version)), ("info", t("DDOS_UPSTREAM_ARCH"), code(arch))], (t("DDOS_UPSTREAM_TITLE"), t("UI_VALUE"))))
        buttons = [
            row(button(t("DDOS_UPSTREAM_INSTALL"), "dbg:dd:upstream_confirm", icon="save")),
            row(button(t("DDOS_BTN_REFRESH"), "dbg:dd:upstream", icon="refresh"), button(t("DDOS_FW_DIAG"), "dbg:dd:fwdiag", icon="scan")),
            back_row(t, "dbg:dd"),
        ]
    return screen(t("DDOS_UPSTREAM_TITLE"), t("DDOS_SUBTITLE"), blocks, buttons, icon="file")


def ddos_stats_reset_screen(view: DbgView) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(muted(t("DDOS_STATS_RESET_NOTE"))))
    buttons = [
        row(button(t("DDOS_STATS_RESET_CONFIRM"), "dbg:dd:stats_reset_confirm", icon="delete")),
        back_row(t, "dbg:dd:logs:top"),
    ]
    return screen(t("DDOS_STATS_RESET"), t("DDOS_SUBTITLE"), blocks, buttons, icon="shield")


def ddos_ips_screen(view: DbgView) -> Any:
    t = view.tr()
    status = view.ddos
    blocks = banner(view, t)
    records = status.ip_records() if status is not None else []
    blocked_total = sum(1 for item in records if item.blocked)
    unbanned_total = sum(1 for item in records if not item.blocked)
    max_page = max(0, (len(records) - 1) // DDOS_IPS_PAGE_SIZE) if records else 0
    page = max(0, min(int(view.ddos_page or 0), max_page))
    start = page * DDOS_IPS_PAGE_SIZE
    slice_records = list(enumerate(records[start : start + DDOS_IPS_PAGE_SIZE], start=start))
    if slice_records:
        rows = []
        for idx, rec in slice_records:
            controls: list[Any] = []
            token = _ddos_cb_token(rec.address, idx)
            action = "ub" if rec.blocked else "rb"
            callback = f"dbg:dd:{action}:{page}:{token}"
            if token and len(callback.encode("utf-8")) <= MAX_CALLBACK:
                if rec.blocked:
                    controls.append(button(t("DDOS_BTN_UNBAN_IP", ip=rec.address), callback, icon="unlock"))
                else:
                    controls.append(button(t("DDOS_BTN_REBAN_IP", ip=rec.address), callback, style="danger", icon="stop"))
            scan_callback = _ddos_ipscan_callback(rec.address, page)
            if scan_callback:
                controls.append(button(t("IPSCAN_BTN_SCAN_IP", ip=rec.address), scan_callback, icon="radar"))
            rows.append(
                (
                    "stop" if rec.blocked else "ok",
                    code(rec.address),
                    _ddos_reason_label(t, rec.reason),
                    button_cell(*controls) if controls else code("-"),
                )
            )
    else:
        rows = [("ok", muted(t("DDOS_IPS_EMPTY")), code("-"), code("-"))]
    blocks.append(table(rows, (t("DDOS_IPS_TITLE"), t("DDOS_COL_STATUS"), t("DDOS_COL_ACTION"))))
    buttons: list[Any] = []
    if max_page > 0:
        nav_btns: list[Any] = []
        if page > 0:
            nav_btns.append(button(t("DDOS_PAGE_PREV", cur=page, total=max_page + 1), f"dbg:dd:ips:{page - 1}", icon="back"))
        if page < max_page:
            nav_btns.append(button(t("DDOS_PAGE_NEXT", cur=page + 2, total=max_page + 1), f"dbg:dd:ips:{page + 1}", icon="route"))
        if nav_btns:
            buttons.append(row(*nav_btns))
    buttons.append(input_row(t("DDOS_BTN_BAN"), "dbg_ddos_ban", "-", view.lang, style="danger"))
    buttons.append(input_row(t("DDOS_BTN_ALLOW"), "dbg_ddos_allow", "-", view.lang))
    buttons.append(row(button(t("DDOS_BTN_REFRESH"), f"dbg:dd:ips:{page}", icon="refresh")))
    buttons.append(back_row(t, "dbg:dd"))
    subtitle = t("DDOS_IPS_SUB", blocked=blocked_total, unbanned=unbanned_total)
    return screen(t("DDOS_IPS_TITLE"), subtitle, blocks, buttons, icon="shield")
