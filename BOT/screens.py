from __future__ import annotations

from typing import Any

from . import cores, i18n, xscreens
from .ui import (
    bold,
    bullet_list,
    button,
    code,
    input_row,
    fitted,
    details,
    heading,
    inline_button,
    muted,
    pre,
    quote,
    row,
    screen,
    table,
)


from .screen_parts.common import View, back_row, banner, ui_icons_on, yes_no as yes_no
from .screen_parts.updates import (
    update_screen as update_screen,
    update_confirm_screen as update_confirm_screen,
    update_result_screen as update_result_screen,
    service_state_label as service_state_label,
    update_stage_labels as update_stage_labels,
    update_live_blocks as update_live_blocks,
    update_step_block as update_step_block,
    update_final_block as update_final_block,
    update_cumulative_screen as update_cumulative_screen,
    update_progress_screen as update_progress_screen,
    update_already_screen as update_already_screen,
    update_handoff_screen as update_handoff_screen,
    update_failed_screen as update_failed_screen,
    update_verified_screen as update_verified_screen,
)


__all__ = [
    "View",
    "back_row",
    "banner",
    "ui_icons_on",
    "yes_no",
    "update_screen",
    "update_confirm_screen",
    "update_result_screen",
    "service_state_label",
    "update_stage_labels",
    "update_live_blocks",
    "update_step_block",
    "update_final_block",
    "update_cumulative_screen",
    "update_progress_screen",
    "update_already_screen",
    "update_handoff_screen",
    "update_failed_screen",
    "update_verified_screen",
    "ssh_line",
    "core_line",
    "core_rows",
    "home",
    "emoji_button",
    "home_line",
    "stuck_screen",
    "quick_screen",
    "language_screen",
    "ssh_settings",
    "settings",
    "ban_screen",
    "sshd_screen",
    "body_text",
    "help_screen",
    "denied",
    "error_screen",
    "busy_screen",
    "prompt",
    "confirm",
    "logs_screen",
    "subscription_hint",
]


def ssh_line(view: View, t: i18n.Translator) -> str:
    cfg = view.state.ssh
    mark = t("HOME_SSH_READY") if cfg.is_ready() else t("HOME_SSH_NOT_READY")
    return bold(t("HOME_SSH_LOCAL", port=cfg.port)) + " " + muted(mark)


def core_line(view: View, t: i18n.Translator) -> str:
    if not view.core:
        return muted(t("HOME_CORE_UNKNOWN"))
    if not view.installed:
        return muted(t("HOME_CORE_MISSING"))
    state = t("HOME_CORE_RUNNING") if view.running else t("HOME_CORE_STOPPED")
    ports = ", ".join(str(item) for item in view.core.get("listening") or []) or t("UI_NONE")
    version = str(view.core.get("version", "") or "")
    return bold(t("HOME_CORE_STATE", version=version, state=state)) + " " + muted(t("HOME_CORE_PORTS", ports=ports))


def core_rows(view: View, t: i18n.Translator) -> list[tuple[str, str, str]]:
    cards = cores.snapshot(view.state, view.core, view.ft_clients)
    rows: list[tuple[str, str, str]] = []
    for card in cards:
        rows.append((card.icon, card.label(t), card.detail(t)))
    return rows


def home(view: View) -> Any:
    t = view.tr()
    state = view.state
    xray = state.xray
    blocks = banner(view, t)
    blocks.append(table(core_rows(view, t), (t("HOME_SUMMARY_TITLE"), t("HOME_CORE_TABLE2"))))
    facts = [
        ("info", t("HOME_HOSTNAME"), code(str(getattr(state, "hostname", "") or t("UI_NOT_SET")))),
        ("info", t("HOME_LABEL_INBOUNDS"), code(len(xray.inbounds))),
        ("link", t("HOME_LABEL_SUBS"), code(t("UI_ON") if xray.sub_enabled else t("UI_OFF"))),
        ("shield", t("HOME_LABEL_FAIL2BAN"), code(t("UI_ON") if xray.fail2ban_enabled else t("UI_OFF"))),
    ]
    if xray.inbounds:
        facts.extend(("xray", f"{item.id} {item.remark}", code(f"{item.port} {item.network} {item.security}")) for item in xray.inbounds)
    blocks.append(details(t("HOME_DETAILS"), table(facts, (t("UI_PARAM"), t("UI_VALUE")))))
    buttons = [row(button(card.label(t), card.route, icon=card.icon)) for card in cores.snapshot(state, view.core, view.ft_clients)]
    buttons.append(row(button(t("TOOLS_TITLE"), "nav:tools", icon="tools"), button(t("NAV_PROTECTION"), "nav:protect", icon="shield")))
    buttons.append(row(button(t("NAV_SETTINGS"), "nav:settings", icon="settings"), button(t("NAV_UPDATE"), "upd:show", icon="update")))
    buttons.append(row(button(t("NAV_HELP"), "nav:help", icon="docs"), button(t("UI_REFRESH"), "nav:home", icon="refresh")))
    return screen(t("HOME_TITLE"), t("HOME_SUBTITLE"), blocks, buttons, icon="home")


def emoji_button(t: i18n.Translator, view: View) -> Any:
    label = t("NAV_EMOJI_ON") if view.emoji_on else t("NAV_EMOJI_OFF")
    return button(label, "nav:emoji", icon="star")


def home_line(view: View, t: i18n.Translator) -> str:
    cards = cores.snapshot(view.state, view.core, view.ft_clients)
    running = cores.running_count(cards)
    installed = cores.installed_count(cards)
    return bold(t("HOME_SUMMARY_RUNNING")) + " " + code(running) + " " + muted(t("HOME_SUMMARY_INSTALLED") + " " + str(installed))


def stuck_screen(view: View, route: str, seconds: int = 240) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(quote(bold(t("STUCK_TITLE"))))
    blocks.append(f"<p>{t('STUCK_BODY', seconds=code(seconds), route=code(route[:48]))}</p>")
    blocks.append(quote(muted(t("STUCK_HINT"))))
    buttons = [row(button(t("UI_REFRESH"), route, icon="refresh")), back_row(t, "nav:home")]
    return screen(t("STUCK_TITLE"), t("HOME_SUBTITLE"), blocks, buttons, icon="warn")


def quick_screen(view: View) -> Any:
    t = view.tr()
    xray = view.state.xray
    blocks = banner(view, t)
    blocks.append(quote(muted(t("HOME_SUMMARY_ACTIVE"))))
    facts = [
        ("xray", t("HOME_LABEL_INBOUNDS"), code(len(xray.inbounds))),
        ("link", t("HOME_LABEL_SUBS"), code(t("UI_ON") if xray.sub_enabled else t("UI_OFF"))),
        ("shield", t("HOME_LABEL_FAIL2BAN"), code(t("UI_ON") if xray.fail2ban_enabled else t("UI_OFF"))),
        ("info", t("HOME_LABEL_PROTOCOL"), code(xray.protocol_label())),
    ]
    blocks.append(table(facts, (t("UI_PARAM"), t("UI_VALUE"))))
    blocks.append(quote(muted(t("HOME_EMOJI_NOTE"))))
    buttons = [
        row(button(t("NAV_UPDATE"), "upd:show", icon="update"), button(t("NAV_FAIL2BAN"), "nav:ban", icon="shield")),
        row(button(t("NAV_SSHD"), "nav:sshd", icon="lock"), button(t("NAV_LANGUAGE"), "nav:lang", icon="language")),
        row(emoji_button(t, view)),
        back_row(t, "nav:home"),
    ]
    return screen(t("NAV_QUICK"), t("HOME_SUBTITLE"), blocks, buttons, icon="star")


def language_screen(view: View) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(table([("language", t("LANG_CURRENT"), code(t("LANG_NAME")))], (t("UI_PARAM"), t("UI_VALUE"))))
    blocks.append(quote(muted(t("LANG_NOTE"))))
    buttons = [row(*[button(i18n.t("LANG_NAME", item), f"lang:set:{item}", icon="language") for item in i18n.LANGUAGES])]
    buttons.append(back_row(t, "nav:settings"))
    return screen(t("LANG_TITLE"), t("LANG_SUBTITLE"), blocks, buttons, icon="language")


def ssh_settings(view: View) -> Any:
    t = view.tr()
    cfg = view.state.ssh
    blocks = banner(view, t)
    pairs = [
        ("lock", t("SSH_LABEL_MODE"), code(t("SSH_LOCAL_MODE"))),
        ("lock", t("SSH_LABEL_PORT"), code(cfg.port)),
    ]
    if view.sshd is not None:
        pairs.extend(
            [
                ("logs", t("SSHD_PASSWORD_LOGIN"), code(view.sshd.password_authentication)),
                ("lock", t("SSHD_ROOT"), code(view.sshd.permit_root_login)),
                ("key", t("SSHD_KEYS"), code(t("SSHD_KEYS_VALUE", count=view.sshd.keys, user=view.sshd.key_user or "root"))),
            ]
        )
    blocks.append(table(pairs, (t("UI_FIELD"), t("UI_VALUE"))))
    blocks.append(quote(muted(t("SSH_NO_PASSWORD"))))
    buttons = [
        input_row(t("SSH_LABEL_PORT"), "ssh_new_port", "-", view.lang),
        input_row(t("SSHD_NOTICE_KEY"), "ssh_pubkey", "-", view.lang),
        row(button(t("SSHD_BTN_CHECK"), "sshd:status", icon="info"), button(t("SSHD_PW_OFF"), "sshd:auth:no", icon="lock")),
        back_row(t, "nav:protect"),
    ]
    return screen(t("SSH_TITLE"), t("SSH_SUBTITLE"), blocks, buttons, icon="key")


def settings(view: View) -> Any:
    t = view.tr()
    xray = view.state.xray
    blocks = banner(view, t)
    pairs = [
        ("star", t("SET_EMOJI"), code(t("SET_EMOJI_ON") if view.emoji_on else t("SET_EMOJI_OFF"))),
        ("link", t("SET_SUB_PATH"), code(xray.sub_path_pattern())),
        ("tag", t("SET_CORE_VERSION"), code(xray.version)),
    ]
    blocks.append(table(pairs, (t("UI_FIELD"), t("UI_VALUE"))))
    target = next((item for item in xray.inbounds if item.security in {"reality", "tls"}), None)
    extra_pairs = [
        ("logs", t("SET_LOG_LEVEL"), code(xray.log_level)),
        ("world", t("SET_API_PORT"), code(xray.api_port)),
        ("world", t("SET_DNS"), code(xray.dns_csv() or t("UI_NONE"))),
        ("logs", t("FLD_XR_ACCESS_LOG"), code(xray.access_log)),
        ("shield", t("FLD_XR_MASK_ADDRESS"), code(xray.mask_address or "off")),
        ("target", t("SET_CHECK_TARGET"), code(target.dest if target else t("UI_NOT_SET"))),
        ("shield", t("XR_SEC_CURRENT"), code(xscreens.security_label(target.security_kind(), view.lang) if target else t("UI_NONE"))),
    ]
    blocks.append(details(t("HOME_DETAILS"), table(extra_pairs, (t("UI_FIELD"), t("UI_VALUE")))))
    buttons = []
    if target is not None:
        buttons.append(row(button(t("XR_CHECK_BTN"), "xr:fit:" + str(target.id), icon="scan")))
    buttons.extend(
        [
            row(button(t("NAV_LANGUAGE"), "nav:lang", icon="language"), emoji_button(t, view)),
            input_row(t("SET_API_PORT"), "xr_api_port", "-", view.lang),
            input_row(t("SET_DNS"), "xr_dns_servers", "-", view.lang),
            input_row(t("FLD_XR_ACCESS_LOG"), "xr_access_log", "-", view.lang),
            input_row(t("FLD_XR_MASK_ADDRESS"), "xr_mask_address", "-", view.lang),
            back_row(t, "nav:home"),
        ]
    )
    return screen(t("SET_TITLE"), t("SET_SUBTITLE"), blocks, buttons, icon="settings")


def ban_screen(view: View) -> Any:
    t = view.tr()
    xray = view.state.xray
    blocks = banner(view, t)
    ban = view.ban
    pairs = [
        ("shield", t("FB_ENABLED_BOT"), code(yes_no(view.lang, xray.fail2ban_enabled))),
        ("shield", t("FB_JAIL"), code(xray.fail2ban_jail)),
        ("clock", t("FB_BANTIME"), code(t("FB_MINUTES", value=xray.fail2ban_bantime))),
        ("clock", t("FB_SSH_BANTIME"), code(xray.fail2ban_ssh_bantime)),
        ("clock", t("FB_SSH_MAXRETRY"), code(str(xray.fail2ban_ssh_maxretry))),
        ("shield", t("FB_IGNOREIP"), code(xray.fail2ban_ignoreip)),
    ]
    if ban is not None:
        pairs.extend(
            [
                ("shield", t("FB_SERVER"), code(yes_no(view.lang, ban.installed))),
                ("shield", t("FB_JAIL_ACTIVE"), code(yes_no(view.lang, ban.active))),
                ("shield", t("FB_JAILS"), code(", ".join(ban.jails) or t("UI_NONE"))),
                ("shield", t("FB_SUB_JAIL"), code(ban.sub_jail)),
                ("shield", t("FB_CHAIN"), code(ban.chain)),
                ("shield", t("FB_RULES"), code(len(ban.chain_rules))),
            ]
        )
    blocks.append(table(pairs, (t("UI_PARAM"), t("UI_VALUE"))))
    if ban is not None:
        blocks.append(f"<p>{t('FB_BANNED', ips=code(', '.join(ban.banned) or t('UI_NONE')))}</p>")
        blocks.append(f"<p>{t('FB_BANNED_SSH', ips=code(', '.join(ban.ssh_banned) or t('UI_NONE')))}</p>")
        blocks.append(f"<p>{t('FB_BANNED_SUB', ips=code(', '.join(ban.sub_banned) or t('UI_NONE')))}</p>")
        if ban.chain_rules:
            blocks.append(pre("\n".join(ban.chain_rules[:12])))
    blocks.append(
        details(
            t("FB_HOW_TITLE"),
            bullet_list(
                [
                    t("FB_HOW_LOG", path=code(xray.access_log)),
                    t("FB_HOW_LINE", line=code("[LIMIT_IP] Email = ... || Disconnecting OLD IP = ... || Timestamp = ...")),
                    t("FB_HOW_LIMITS"),
                    t("FB_HOW_PORTS"),
                ]
            ),
        )
    )
    buttons = [
        row(button(t("FB_BTN_ENABLE"), "fb:install", icon="shield"), button(t("FB_BTN_CHECK"), "fb:status", icon="info")),
        input_row(t("FB_BANTIME"), "xr_bantime", "-", view.lang),
        input_row(t("FB_IP_FIELD"), "xr_ban_ip", "-", view.lang),
        input_row(t("SET_SSH_BANTIME"), "xr_ssh_bantime", "-", view.lang),
        input_row(t("SET_SSH_MAXRETRY"), "xr_ssh_maxretry", "-", view.lang),
        input_row(t("SET_IGNOREIP"), "xr_ignoreip", "-", view.lang),
        row(button(t("FB_BTN_RESET"), "fb:reset", icon="restart"), button(t("FB_BTN_DISABLE"), "fb:remove", icon="delete")),
        back_row(t, "nav:protect"),
    ]
    return screen(t("FB_TITLE"), t("FB_SUBTITLE"), blocks, buttons, icon="shield")


def sshd_screen(view: View) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    item = view.sshd
    if item is None:
        blocks.append(quote(muted(t("SSHD_NOT_READ"))))
    else:
        pairs = [
            ("lock", t("SSHD_PORTS"), code(", ".join(str(port) for port in item.ports))),
            ("lock", t("SSHD_ROOT"), code(item.permit_root_login)),
            ("logs", t("SSHD_PASSWORD_LOGIN"), code(item.password_authentication)),
            ("shield", t("FB_JAIL"), code(t("SSHD_RISK_OFF") if item.password_authentication == "no" else t("SSHD_RISK_ON"))),
            ("key", t("SSHD_KEY_LOGIN"), code(item.pubkey_authentication)),
            ("lock", t("SSHD_SERVICE"), code(item.service)),
            ("lock", t("SSHD_BINARY"), code(yes_no(view.lang, item.sshd))),
            ("lock", t("SSHD_CONFIG"), code(item.config)),
            ("key", t("SSHD_KEYS"), code(t("SSHD_KEYS_VALUE", count=item.keys, user=item.key_user or "root"))),
        ]
        blocks.append(table(pairs, (t("UI_FIELD"), t("UI_VALUE"))))
        state = t("SSHD_CREATED") if item.dropin_exists else t("SSHD_NOT_CREATED")
        blocks.append(f"<p>{t('SSHD_DROPIN', path=code(item.dropin), state=muted(state))}</p>")
        blocks.append(heading(t("SSHD_KEYS_TITLE"), 3))
        if item.key_list:
            rows = []
            for index, key in enumerate(item.key_list, 1):
                name = key.get("comment") or t("UI_NONE")
                rows.append((t("SSHD_KEY_ROW", count=index, kind=key.get("type", ""), comment=name), key.get("fingerprint") or t("SSHD_KEY_BYTES", bytes=int(key.get("bytes", 0)))))
            blocks.append(table(rows, (t("SSHD_KEYS"), t("UI_VALUE"))))
            blocks.append(f"<p>{muted(t('SSHD_PW_READY', count=len(item.key_list)))}</p>")
        else:
            blocks.append(quote(bold(t("SSHD_KEYS_EMPTY", path=item.key_path or "~/.ssh/authorized_keys", user=item.key_user or "root"))))
            blocks.append(f"<p>{muted(t('SSHD_KEYS_HINT'))}</p>")
    buttons = [
        row(button(t("SSHD_BTN_CHECK"), "sshd:status", icon="info"), button(t("SSHD_REMOVE"), "sshd:remove", icon="delete")),
        input_row(t("SSHD_NEW_PORT"), "ssh_new_port", "-", view.lang),
        input_row(t("SSHD_PUBKEY"), "ssh_pubkey", "-", view.lang),
        row(button(t("SSHD_PW_OFF"), "sshd:auth:no", icon="lock"), button(t("SSHD_PW_ON"), "sshd:auth:yes", icon="unlock")),
        row(button(t("SSHD_ROOT_KEY"), "sshd:root:prohibit-password", icon="key"), button(t("SSHD_ROOT_OFF"), "sshd:root:no", icon="lock")),
        back_row(t, "nav:protect"),
    ]
    return screen(t("SSHD_TITLE"), t("SSHD_SUBTITLE"), blocks, buttons, icon="lock")


def body_text(value: object) -> str:
    return code(str(value or ""))


def help_screen(view: View) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(heading(t("HELP_FLOW_TITLE"), 3))
    blocks.append(bullet_list([t("HELP_FLOW_1"), t("HELP_FLOW_2"), t("HELP_FLOW_3"), t("HELP_FLOW_4"), t("HELP_FLOW_5"), t("HELP_FLOW_6")]))
    blocks.append(
        details(
            t("HELP_WHAT_TITLE"),
            bullet_list(
                [
                    t("HELP_WHAT_1", protocol=code("vless"), networks=" ".join(code(item) for item in ("raw", "grpc", "xhttp"))),
                    t("HELP_WHAT_2", security=" ".join(code(item) for item in ("reality", "tls", "none"))),
                    t("HELP_WHAT_3", encryption=code("mlkem768x25519plus"), signature=code("ml-dsa-65")),
                    t("HELP_WHAT_4"),
                    t("HELP_WHAT_5", path=code("/<64>/<64>")),
                    t("HELP_WHAT_6"),
                    t("HELP_WHAT_7"),
                    t("HELP_WHAT_8"),
                    t("HELP_WHAT_9"),
                    t("HELP_WHAT_10"),
                ]
            ),
        )
    )
    blocks.append(details(t("INL_HINT_TITLE"), bullet_list([t("INL_HINT_1"), t("INL_HINT_2"), t("INL_HINT_3"), t("INL_HINT_4")])))
    blocks.append(f"<p>{muted(t('INL_STATUS_ON'))} {muted(t('INL_STATUS_OWNER'))}</p>")
    buttons = [
        row(button(t("NAV_XRAY"), "xr:home", icon="xray"), button(t("NAV_FREETURN"), "ft:home", icon="tunnel")),
        row(button(t("TOOLS_TITLE"), "nav:tools", icon="tools"), button(t("NAV_PROTECTION"), "nav:protect", icon="shield")),
        back_row(t, "nav:home"),
    ]
    return screen(t("HELP_TITLE"), t("HELP_SUBTITLE"), blocks, buttons, icon="docs")


def denied(lang: str = i18n.DEFAULT_LANGUAGE) -> Any:
    t = i18n.translator(lang)
    return screen(t("DENIED_TITLE"), "", [quote(bold(t("DENIED_BODY")))], [], icon="stop")


def error_screen(view: View, title: str, message: str) -> Any:
    t = view.tr()
    blocks = [quote(bold(message))]
    buttons = [back_row(t, "nav:home")]
    return screen(title, t("UI_ACTION_FAILED"), blocks, buttons, icon="fail")


def busy_screen(title: str, lang: str = i18n.DEFAULT_LANGUAGE, steps: list[str] | None = None) -> Any:
    t = i18n.translator(lang)
    blocks = [quote(muted(title))] if title else []
    if steps:
        blocks.append(bullet_list([muted(item) for item in steps]))
    return screen(t("BUSY_TITLE"), "", blocks, [], icon="clock")


def prompt(ident: str, lang: str = i18n.DEFAULT_LANGUAGE, error: str = "") -> Any:
    from . import inline

    t = i18n.translator(lang)
    item = inline.field(ident)
    blocks: list[str] = []
    if error:
        blocks.append(quote(bold(error)))
    blocks.append(
        table(
            [
                ("tag", t("UI_FIELD"), code(item.label(lang))),
                ("info", t("UI_HINT"), muted(item.hint(lang))),
            ],
            (t("UI_FIELD"), t("UI_VALUE")),
        )
    )
    if item.example:
        blocks.append(f"<p>{t('PROMPT_EXAMPLE', example=code(item.example))}</p>")
    buttons = [row(inline_button(t("PROMPT_INPUT"), inline.prefill(ident), icon="tag"), button(t("UI_BACK"), "nav:home", icon="back"))]
    return screen(t("PROMPT_TITLE"), item.label(lang), blocks, buttons, icon="file")


def confirm(title: str, body: str, action: str, lang: str = i18n.DEFAULT_LANGUAGE, back: str = "nav:home") -> Any:
    t = i18n.translator(lang)
    blocks = [quote(bold(body))]
    buttons = [row(button(t("UI_CONFIRM"), action, icon="ok"), button(t("UI_BACK"), back, icon="back"))]
    return screen(title, t("UI_ACTION_IRREVERSIBLE"), blocks, buttons, icon="warn")


def logs_screen(view: View, lines: list[str], tail: int) -> Any:
    t = view.tr()
    blocks = banner(view, t)
    blocks.append(f"<p>{t('LOGS_LAST', count=code(tail))}</p>")
    blocks.append(pre("\n".join(lines) or t("UI_EMPTY")))
    buttons = [
        row(button("50", "xr:logs:50", icon="logs"), button("200", "xr:logs:200", icon="logs"), button("500", "xr:logs:500", icon="logs")),
        row(button(t("UI_REFRESH"), f"xr:logs:{tail}", icon="refresh")),
        back_row(t, "xr:home"),
    ]
    return screen(t("LOGS_TITLE"), t("LOGS_SUBTITLE"), blocks, buttons, icon="logs")


def subscription_hint(path: str, url: str, lang: str = i18n.DEFAULT_LANGUAGE) -> Any:
    t = i18n.translator(lang)
    copy_html, long_html = fitted(t("SUB_COPY"), url, lang)
    blocks = [f"<p>{t('SUB_LABEL_PATH', path=code(path))}</p>"]
    blocks.append(copy_html and pre(url) or long_html)
    blocks.append(quote(muted(t("SUB_NOTE"))))
    buttons = [copy_html, back_row(t, "nav:home")]
    return screen(t("SUB_TITLE"), t("SUB_SUBTITLE"), blocks, buttons, icon="link")
