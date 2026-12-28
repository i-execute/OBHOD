from __future__ import annotations

import pytest

from BOT import ftscreens, i18n, xscreens
from BOT.ftpanel import FtPanel
from BOT.socks5 import Socks5Config
from BOT.xray import new_inbound
from tests.fakes import FakeFtControl, make_bot


@pytest.mark.parametrize("language", i18n.LANGUAGES)
@pytest.mark.parametrize("allowed", (False, True))
def test_fallback_is_explicit_and_scoped_to_proxy_screen(tmp_path, language, allowed):
    bot = make_bot(tmp_path)
    bot.state.language = language
    inbound = new_inbound("vless", 23001, "raw", "none")
    bot.state.xray.add(inbound)
    inbound.socks5 = Socks5Config(True, "relay.example", 1080)
    inbound.socks5.fallback_enabled = allowed
    t = i18n.translator(language)
    action = "fallback-off" if allowed else "fallback-on"
    label = t("XR_NETWORK_FALLBACK_DISABLE" if allowed else "XR_NETWORK_FALLBACK_ENABLE")
    route = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    assert f"xr:net:{inbound.id}:{action}" in route
    assert label in route
    assert t("XR_NETWORK_FALLBACK") in route
    draft = xscreens.socks5_settings_screen(bot.xray.view(), inbound, inbound.socks5, context=f"{inbound.id}:socks5:12345678").to_html()
    assert f"xr:net:{inbound.id}:{action}:12345678" in draft
    assert t("XR_SOCKS5_TEST_SAVE") in draft
    inbound.socks5.enabled = False
    assert action not in xscreens.network_screen(bot.xray.view(), inbound).to_html()
    ft = FtPanel(bot, FakeFtControl())
    ft.state.config.socks5 = Socks5Config(True, "relay.example", 1080)
    ft.state.config.socks5.fallback_enabled = allowed
    ft.state.config.egress = "proxy"
    page = ftscreens.network_screen(ft.view()).to_html()
    assert f"ft:net:{action}" in page
    assert label in page
    assert f"ft:net:{action}:12345678" in ftscreens.socks5_settings_screen(ft.view(), ft.state.config.socks5, context="ft:socks5:12345678").to_html()
