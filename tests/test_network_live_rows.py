from __future__ import annotations

import time
from types import SimpleNamespace

import pytest

from BOT import ftscreens, i18n, xscreens
from BOT.proxy_health import EgressIdentity, RouteHealth
from BOT.socks5 import Socks5Config
from BOT.xray import new_inbound
from tests.fakes import make_bot


ENDPOINT = "198.51.100.40"
PROXY_IP = "8.8.8.8"
DIRECT_IP = "1.1.1.1"
STALE_IP = "203.0.113.99"
SECRET = "qa-secret-never-render"
DE = "\U0001f1e9\U0001f1ea"
NL = "\U0001f1f3\U0001f1f1"


def health(mode, status, *, ip="", country="", fallback=False, udp=None, expires=None):
    egress = EgressIdentity(ip, country) if ip else None
    return RouteHealth(
        mode=mode, status=status, egress=egress, fallback_enabled=fallback,
        desired_mode=mode, valid_until=expires if expires is not None else time.monotonic() + 120,
        udp_ok=udp,
    )


def xray_setup(tmp_path, language, monkeypatch):
    bot = make_bot(tmp_path)
    bot.state.language = language
    bot.current_egress_ip = STALE_IP
    inbound = new_inbound("vless", 23001, "raw", "none")
    inbound.enable = True
    inbound.make_client("owner")
    inbound.socks5 = Socks5Config(True, ENDPOINT, 1080, "qa-user", SECRET)
    bot.state.xray.add(inbound)
    monkeypatch.setattr(bot.xray, "refresh_network_status_view", lambda: None)
    bot.xray.network_route_status[inbound.id] = "verified"
    return bot, inbound


@pytest.mark.parametrize("language", i18n.LANGUAGES)
def test_xray_live_egress_and_udp_rows_follow_verified_route_only(tmp_path, language, monkeypatch):
    bot, inbound = xray_setup(tmp_path, language, monkeypatch)
    t = i18n.translator(language)
    state = bot.state.xray
    unknown = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    assert t("XR_NETWORK_LIVE_UNKNOWN") in unknown
    assert t("XR_NETWORK_PUBLIC_IP") not in unknown
    assert STALE_IP not in unknown
    state.update_subscription_route(inbound.id, health("proxy", "up", ip=PROXY_IP, country="DE", udp=False))
    page = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    for value in (t("XR_NETWORK_ROUTE"), t("XR_NETWORK_LIVE_EXIT"), t("XR_NETWORK_PUBLIC_IP"), t("XR_NETWORK_LIVE_COUNTRY"), t("XR_NETWORK_LIVE_UDP"), t("XR_NETWORK_LIVE_UDP_FAILED"), "[PROXY ON]", PROXY_IP, "DE " + DE, ENDPOINT):
        assert value in page
    assert SECRET not in page and STALE_IP not in page
    bot.xray.network_route_status[inbound.id] = "mismatch"
    rejected = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    assert PROXY_IP not in rejected and DE not in rejected and t("XR_NETWORK_LIVE_UNKNOWN") in rejected
    bot.xray.network_route_status[inbound.id] = "verified"
    inbound.socks5.host = "198.51.100.41"
    changed = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    assert PROXY_IP not in changed and DE not in changed and t("XR_NETWORK_LIVE_UNKNOWN") in changed
    inbound.socks5.fallback_enabled = True
    inbound.socks5.active_mode = "direct"
    bot.xray.network_route_status[inbound.id] = "fallback"
    state.update_subscription_route(inbound.id, health("direct", "down", ip=DIRECT_IP, country="NL", fallback=True, udp=False))
    direct = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    assert "[PROXY OFF]" in direct and DIRECT_IP in direct and "NL " + NL in direct
    assert PROXY_IP not in direct and STALE_IP not in direct
    state.update_subscription_route(inbound.id, health("direct", "down", ip=DIRECT_IP, country="NL", fallback=True, expires=time.monotonic() - 1))
    stale = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    assert DIRECT_IP not in stale and NL not in stale and t("XR_NETWORK_LIVE_UNKNOWN") in stale
    inbound.socks5.active_mode = "off"
    bot.xray.network_route_status[inbound.id] = "blocked"
    state.update_subscription_route(inbound.id, health("off", "down", fallback=True))
    blocked = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    assert "[OFF]" in blocked and t("XR_NETWORK_PUBLIC_IP") not in blocked and NL not in blocked


@pytest.mark.parametrize("language", i18n.LANGUAGES)
def test_direct_config_never_uses_legacy_address_as_verified_ip(tmp_path, language, monkeypatch):
    bot, inbound = xray_setup(tmp_path, language, monkeypatch)
    inbound.socks5.enabled = False
    bot.xray.network_route_status.clear()
    result = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    assert STALE_IP not in result and DIRECT_IP not in result
    assert i18n.t("XR_NETWORK_PUBLIC_IP", language) not in result
    bot.state.xray.update_subscription_route(inbound.id, health("direct", "up", ip=DIRECT_IP, country="NL"))
    result = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    assert "[PROXY OFF]" in result and DIRECT_IP in result and STALE_IP not in result and NL in result


@pytest.mark.parametrize("language", i18n.LANGUAGES)
def test_freeturn_live_rows_use_runtime_accessor_and_hide_stale_or_partial_identity(tmp_path, language, monkeypatch):
    bot = make_bot(tmp_path)
    bot.state.language = language
    t = i18n.translator(language)
    ft = bot.freeturn
    ft.state.installed = True
    ft.state.running = True
    ft.state.config.socks5 = Socks5Config(True, ENDPOINT, 1080, "qa-user", SECRET)
    ft.state.config.egress = "proxy"
    ft.state.config.socks5.udp_supported = True
    current = [health("proxy", "up", ip=PROXY_IP, country="DE", udp=False)]
    monkeypatch.setattr(bot.proxy_health_runtime, "ft_snapshot", lambda: current[0], raising=False)
    page = ftscreens.network_screen(ft.view(), address=STALE_IP).to_html()
    assert "[PROXY ON]" in page and PROXY_IP in page and "DE " + DE in page
    assert t("XR_NETWORK_LIVE_UDP") in page and t("XR_NETWORK_LIVE_UDP_FAILED") in page
    assert ENDPOINT in page and SECRET not in page and STALE_IP not in page
    current[0] = health("proxy", "up", ip=PROXY_IP, country="DE", expires=time.monotonic() - 1)
    stale = ftscreens.network_screen(ft.view(), address=STALE_IP).to_html()
    assert t("XR_NETWORK_LIVE_UNKNOWN") in stale and PROXY_IP not in stale and DE not in stale
    current[0] = health("direct", "down", ip=DIRECT_IP, country="NL", fallback=True)
    unauthorized = ftscreens.network_screen(ft.view()).to_html()
    assert DIRECT_IP not in unauthorized and NL not in unauthorized
    ft.state.config.socks5.fallback_enabled = True
    ft.state.config.socks5.active_mode = "direct"
    direct = ftscreens.network_screen(ft.view()).to_html()
    assert "[PROXY OFF]" in direct and DIRECT_IP in direct and NL in direct
    current[0] = SimpleNamespace(mode="direct", status="up", fallback_enabled=True,
        egress=SimpleNamespace(ip="10.0.0.1", country="NL"), valid_until=time.monotonic() + 120, udp_ok=None)
    private = ftscreens.network_screen(ft.view()).to_html()
    assert "10.0.0.1" not in private and NL not in private
