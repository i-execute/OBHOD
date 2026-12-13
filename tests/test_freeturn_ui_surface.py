from __future__ import annotations

import re
from html import unescape

import pytest

from BOT import ftscreens, i18n, traffic
from BOT.freeturn import FtClient, FtConfig, FtState
from BOT.ui import MAX_BUTTONS, MAX_CALLBACK, count_buttons


CALLBACK_RE = re.compile(r'<tg-button type="callback_data"[^>]* data="([^"]+)"')


def callback_data(html: str) -> list[str]:
    return [unescape(item) for item in CALLBACK_RE.findall(html)]


@pytest.mark.parametrize("lang", ("en", "ru", "zh"))
def test_client_details_keep_long_sensitive_payloads_in_bounded_pages(lang: str) -> None:
    view = ftscreens.FtView(
        state=FtState(installed=True),
        draft=FtConfig(),
        clients=[FtClient(name="owner", owner=True, ip="10.13.13.2")],
        lang=lang,
        link="freeturn://" + "&" * 4096,
        conf="[Interface]\n" + "<" * 4096,
        vk_join_link="https://example.test/" + "x" * 3000,
    )

    overview = ftscreens.client_screen(view, "owner").to_html()
    assert len(overview) <= 4096
    assert count_buttons(overview) <= MAX_BUTTONS
    actions = callback_data(overview)
    for data in (
        "ft:cl:owner:link",
        "ft:cl:owner:conf",
        "ft:cl:owner:vk",
        "ft:cl:owner",
        "ft:cl:owner:t",
        "ft:tr:1",
        "ft:clients:1",
        "ft:rm:owner",
    ):
        assert data in actions
    assert i18n.t("FT_BTN_OPEN_LINK", lang) in overview
    assert i18n.t("FT_BTN_OPEN_CONF", lang) in overview
    assert i18n.t("FT_BTN_REFRESH_CLIENT", lang) in overview

    for kind in ("link", "conf", "vk"):
        payload = ftscreens.client_payload_screen(view, "owner", kind, 0).to_html()
        assert len(payload) <= 4096
        assert count_buttons(payload) <= MAX_BUTTONS
        assert "ft:cl:owner:%s:2" % kind in callback_data(payload)

    for data in callback_data(overview):
        assert len(data.encode("utf-8")) <= MAX_CALLBACK


@pytest.mark.parametrize("lang", ("en", "ru", "zh"))
def test_freeturn_home_and_client_list_expose_clear_text_actions_within_budget(lang: str) -> None:
    clients = [FtClient(name="owner", owner=True)] + [FtClient(name="phone%d" % index) for index in range(5)]
    view = ftscreens.FtView(state=FtState(installed=True), draft=FtConfig(), clients=clients, lang=lang)

    home = ftscreens.home(view).to_html()
    assert count_buttons(home) <= MAX_BUTTONS
    assert i18n.t("FT_BTN_STATUS", lang) in home
    assert i18n.t("FT_BTN_TRAFFIC", lang) in home
    assert i18n.t("FT_FW_TITLE", lang) in home
    assert {"ft:check", "ft:tr", "ft:fw"} <= set(callback_data(home))

    listed = ftscreens.clients_screen(view).to_html()
    assert count_buttons(listed) <= MAX_BUTTONS
    assert i18n.t("FT_BTN_REFRESH_CLIENTS", lang) in listed
    assert i18n.t("FT_BTN_CLIENT_DETAILS", lang) in listed
    assert {"ft:clients:1", "ft:tr:1", "ft:share", "ft:cl:owner"} <= set(callback_data(listed))


@pytest.mark.parametrize("lang", ("en", "ru", "zh"))
def test_client_overview_budgets_combined_short_values(lang: str) -> None:
    view = ftscreens.FtView(
        state=FtState(installed=True),
        draft=FtConfig(),
        clients=[FtClient(name="owner", owner=True)],
        lang=lang,
        link="freeturn://" + "a" * 244,
        conf="x" * 400,
        vk_join_link="https://example.test/" + "x" * 379,
    )

    html = ftscreens.client_screen(view, "owner").to_html()
    assert len(html) <= 4096
    assert count_buttons(html) <= MAX_BUTTONS


def test_untrusted_client_names_are_visible_but_never_become_callback_payloads() -> None:
    unsafe = "bad:name"
    view = ftscreens.FtView(
        state=FtState(installed=True),
        draft=FtConfig(),
        clients=[FtClient(name=unsafe)],
        usage=[traffic.Usage(name=unsafe)],
    )

    clients = ftscreens.clients_screen(view).to_html()
    traffic_html = ftscreens.traffic_screen(view).to_html()
    assert unsafe in clients and unsafe in traffic_html
    assert all(unsafe not in item for item in callback_data(clients))
    assert all(unsafe not in item for item in callback_data(traffic_html))
