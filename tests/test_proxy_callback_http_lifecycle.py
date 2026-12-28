from __future__ import annotations

import asyncio
import base64
import json
from urllib.parse import unquote, urlsplit

import pytest

from BOT import inline, xscreens, ftscreens
from BOT.proxy_health import EgressIdentity, ProbeResult
from BOT.proxy_health_runtime import ProxyHealthRuntime
from BOT.socks5 import Socks5Config
from BOT.xrayrpc import SubState
from tests.fakes import FakeEvent, make_bot, make_inbound
from tests.test_subscription_http_route_lifecycle import subscription_http as http_fixture

subscription_http = http_fixture


ALIAS = "\u0420\u0443\u0447\u043d\u043e\u0435 \u65e5\u672c"
OLD = "[PROXY ON] \U0001f1e9\U0001f1ea OBHOD "
DIRECT = "[PROXY OFF] \U0001f1f3\U0001f1f1 OBHOD "
OFF = "[OFF] OBHOD "
DOMAIN = "sub-qa.test-tail.ts.net:10000"
PROXY_SECRET = "synthetic-proxy-secret-canary"


class Probe:
    def __init__(self):
        self.online = True
        self.direct_calls = 0
        self.proxy_calls = 0

    async def probe(self, config, **kwargs):
        if config is None:
            self.direct_calls += 1
            return ProbeResult(EgressIdentity("1.1.1.1", "NL"))
        assert config.host == "198.51.100.40"
        assert config.password == PROXY_SECRET
        self.proxy_calls += 1
        return ProbeResult(EgressIdentity("8.8.8.8", "DE"), True) if self.online else None


@pytest.mark.asyncio
async def test_real_callback_runtime_manual_name_and_http_recovery(tmp_path, monkeypatch, subscription_http):
    h = subscription_http
    bot = make_bot(tmp_path / "bot")
    bot.cfg.env_path.write_text("BOT_TOKEN=1:ABC\nAPI_ID=5\nAPI_HASH=" + "a" * 32 + "\nADMIN_ID=7\nUNRELATED=keep\n", encoding="utf-8")
    state = bot.state.xray
    state.sub_enabled = True
    state.tunnel_enabled = True
    state.tunnel_host = DOMAIN
    state.sub_address = "203.0.113.10"
    state.sub_port = bot.state.sub_port = h.port
    inbound = make_inbound(security="none", network="raw", port=23001)
    inbound.socks5 = Socks5Config(True, "198.51.100.40", 1080, "auth", PROXY_SECRET, True, False)
    state.add(inbound)
    bot.xray.network_route_status[inbound.id] = "verified"
    bot.save()
    publications = []

    async def sync(cfg, registry, port, domain):
        assert domain == DOMAIN and port == h.port
        registry = dict(registry, public_base="https://" + domain)
        raw = json.dumps(registry, ensure_ascii=False)
        assert PROXY_SECRET not in raw
        temp = h.path.with_suffix(".callback-atomic")
        temp.write_text(raw, encoding="utf-8")
        temp.chmod(0o600)
        temp.replace(h.path)
        entry = next(iter(registry["entries"].values()))
        publications.append(entry)
        return SubState(installed=True, listening=True, port=port, entries=1)

    monkeypatch.setattr(bot.control, "sub_sync", sync)
    probe = Probe()
    runtime = ProxyHealthRuntime(bot, probe=probe)
    bot.proxy_health_runtime = runtime
    runtime._next_evidence = float("inf")
    assert await bot.subs_sync(force=True)
    first = publications[-1]
    path = first["path"]

    def verify(expected):
        status, headers, raw = h.fetch(path)
        assert status == 200
        title = base64.b64decode(headers["Profile-Title"].split(":", 1)[1]).decode()
        assert title == expected
        links = base64.b64decode(raw).decode().splitlines()
        assert len(links) == 1 and links[0].split("#")[0] == first["links"][0].split("#")[0]
        status, config_headers, raw = h.fetch(path, "/json")
        assert status == 200 and config_headers["Profile-Title"] == headers["Profile-Title"]
        assert json.loads(raw)[0]["remarks"] == unquote(urlsplit(links[0]).fragment)
        status, _, raw = h.fetch(path, "/info")
        assert status == 200 and json.loads(raw)["subTitle"] == expected
        assert json.loads(raw)["subUrl"] == "https://" + DOMAIN + path
        assert all(entry["path"] == path for entry in publications)

    async def callback(action, chat_id=7):
        await bot.on_callback(FakeEvent(data=f"xr:net:{inbound.id}:{action}", msg_id=19, chat_id=chat_id, from_id=7))
        await bot.idle()

    await runtime.run_once()
    verify(OLD + bot.xray.subscription_tag)
    for language in ("en", "ru", "zh"):
        bot.state.language = language
        page = xscreens.network_screen(bot.xray.view(), inbound).to_html()
        assert "[PROXY ON]" in page and "8.8.8.8" in page and "DE \U0001f1e9\U0001f1ea" in page
        assert bot.xray.tr()("XR_NETWORK_LIVE_UDP_OK") in page and PROXY_SECRET not in page
    bot.state.language = "en"
    assert not probe.direct_calls
    await callback("fallback-on", chat_id=777)
    assert inbound.socks5.fallback_enabled is False
    original_health = state.subscription_route_health(inbound)
    assert original_health and original_health.valid_until is not None
    await callback("fallback-on")
    assert inbound.socks5.fallback_enabled is True
    verify(OLD + bot.xray.subscription_tag)
    rebound = state.subscription_route_health(inbound)
    assert rebound is not None and rebound.fallback_enabled is True
    assert rebound.valid_until == original_health.valid_until
    assert rebound.egress == original_health.egress
    assert rebound.revision == state.subscription_route_revision(inbound)
    await runtime.run_once()
    verify(OLD + bot.xray.subscription_tag)

    inline.configure("ca" * 32)
    from telethon.tl import types

    query = inline.prefill("xr_sub_tag", "-") + ALIAS
    event = FakeEvent(query=query, from_id=7, chat_id=7)
    event.peer_type = types.InlineQueryPeerTypeSameBotPM()
    await bot.handle_inline(event)
    await bot.on_chosen(FakeEvent(update_type="chosen_inline_result", from_id=7, raw={"chosen_inline_result": {"result_id": event.results[0]["id"], "from": {"id": 7}, "query": query}}))
    assert bot.xray.subscription_tag == ALIAS
    verify(OLD + ALIAS)

    probe.online = False
    await runtime.run_once()
    await runtime.run_once()
    assert inbound.socks5.effective_mode == "direct" and probe.direct_calls
    verify(DIRECT + ALIAS)
    page = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    assert "[PROXY OFF]" in page and "1.1.1.1" in page and "8.8.8.8" not in page
    persisted = bot.store.load().xray.inbound(inbound.id)
    assert persisted.socks5.active_mode == "direct" and persisted.socks5.fallback_enabled

    await callback("fallback-off")
    assert inbound.socks5.effective_mode == "off" and not inbound.socks5.fallback_enabled
    verify(OFF + ALIAS)
    page = xscreens.network_screen(bot.xray.view(), inbound).to_html()
    assert bot.xray.tr()("XR_NETWORK_RUNTIME_BLOCKED") in page and "1.1.1.1" not in page
    for _ in range(3):
        await runtime.run_once()
        verify(OFF + ALIAS)
    direct_after = probe.direct_calls
    assert bot.store.load().xray.inbound(inbound.id).socks5.effective_mode == "off"

    probe.online = True
    await runtime.run_once()
    verify(OFF + ALIAS)
    await runtime.run_once()
    assert inbound.socks5.effective_mode == "proxy"
    verify(OLD + ALIAS)
    assert probe.direct_calls == direct_after
    assert "OBHOD_TAG=" + ALIAS + "\n" in bot.cfg.env_path.read_text(encoding="utf-8")
    assert "[PROXY" not in bot.cfg.env_path.read_text(encoding="utf-8")
    assert all(PROXY_SECRET not in str(item) for item in bot.rendered + bot.sent)


@pytest.mark.asyncio
async def test_freeturn_callback_health_fallback_does_not_change_xray_subscription(tmp_path):
    from BOT.proxy_health_runtime import FT_ROUTE
    from tests.test_proxy_health_transactions import ft_panel

    bot, panel, control = ft_panel(tmp_path)
    panel.state.config.socks5.fallback_enabled = False
    panel.draft.socks5.fallback_enabled = False
    bot.save()

    class FtProbe(Probe):
        async def probe(self, config, **kwargs):
            if config is not None:
                assert config.host == "relay.example.test"
                assert kwargs.get("udp_associate") is True
                self.proxy_calls += 1
                return ProbeResult(EgressIdentity("8.8.8.8", "DE"), True) if self.online else None
            self.direct_calls += 1
            return ProbeResult(EgressIdentity("1.1.1.1", "NL"))

    probe = FtProbe()
    runtime = ProxyHealthRuntime(bot, probe=probe)
    bot.proxy_health_runtime = runtime
    runtime._next_evidence = float("inf")
    await bot.refresh_turn_listener_scope()
    xray_before = bot.state.xray.to_dict()

    async def callback(action, chat_id=7):
        await bot.on_callback(FakeEvent(data=f"ft:net:{action}", msg_id=19, chat_id=chat_id, from_id=7))
        await bot.idle()

    assert (await runtime.run_once())[FT_ROUTE].mode == "proxy"
    await callback("fallback-on", chat_id=777)
    assert panel.state.config.socks5.fallback_enabled is False
    await callback("fallback-on")
    assert panel.state.config.socks5.fallback_enabled
    await runtime.run_once()
    probe.online = False
    await runtime.run_once()
    result = (await runtime.run_once())[FT_ROUTE]
    assert result.mode == "direct" and result.egress.country == "NL"
    assert runtime.ft_health is not None and runtime.ft_health.mode == "direct"
    assert panel.state.config.effective_egress == "direct"
    assert panel.state.egress_status["ipv4_only"] is True
    assert control.calls == ["direct"]
    for language in ("en", "ru", "zh"):
        bot.state.language = language
        page = ftscreens.network_screen(panel.view()).to_html()
        assert "[PROXY OFF]" in page and "1.1.1.1" in page and "NL \U0001f1f3\U0001f1f1" in page
        assert "8.8.8.8" not in page
    bot.state.language = "en"
    await callback("fallback-off")
    assert not panel.state.config.socks5.fallback_enabled
    assert panel.state.config.effective_egress == "off" and panel.state.egress_status["mode"] == "blocked"
    await runtime.run_once()
    assert runtime.ft_health.mode == "off" and runtime.ft_health.egress is None
    direct_calls = probe.direct_calls
    probe.online = True
    assert (await runtime.run_once())[FT_ROUTE].mode == "off"
    assert (await runtime.run_once())[FT_ROUTE].mode == "proxy"
    assert runtime.ft_health.egress.country == "DE"
    assert probe.direct_calls == direct_calls
    assert control.calls == ["direct", "block", "proxy"]
    assert bot.state.xray.to_dict() == xray_before
    assert not [call for call in bot.control.calls if call[0] == "sub-sync"]


@pytest.mark.asyncio
async def test_stale_health_probe_cannot_apply_revoked_fallback_policy(tmp_path):
    import asyncio

    bot = make_bot(tmp_path)
    state = bot.state.xray
    inbound = make_inbound(security="none", network="raw", port=23001)
    inbound.socks5 = Socks5Config(True, "198.51.100.40", 1080, "auth", PROXY_SECRET, True, True)
    state.add(inbound)
    bot.xray.network_route_status[inbound.id] = "verified"
    bot.save()

    class PausedProbe(Probe):
        def __init__(self):
            super().__init__()
            self.paused = False
            self.entered = asyncio.Event()
            self.release = asyncio.Event()

        async def probe(self, config, **kwargs):
            if config is not None and self.paused:
                self.entered.set()
                await asyncio.wait_for(self.release.wait(), 2)
            return await super().probe(config, **kwargs)

    probe = PausedProbe()
    runtime = ProxyHealthRuntime(bot, probe=probe)
    bot.proxy_health_runtime = runtime
    runtime._next_evidence = float("inf")
    await runtime.run_once()
    probe.online = False
    await runtime.run_once()
    probe.paused = True
    second_failure = asyncio.create_task(runtime.run_once())
    await asyncio.wait_for(probe.entered.wait(), 2)
    try:
        await bot.on_callback(FakeEvent(data=f"xr:net:{inbound.id}:fallback-off", msg_id=19, chat_id=7, from_id=7))
        await bot.idle()
        assert not inbound.socks5.fallback_enabled
    finally:
        probe.release.set()
    await asyncio.wait_for(second_failure, 3)
    assert inbound.socks5.effective_mode != "direct"
    assert probe.direct_calls == 0
    assert not [call for call in bot.control.calls if call[0] == "inbound-apply"]
    assert str(inbound.id) not in state.subscription_routes
    probe.paused = False
    await runtime.run_once()
    await runtime.run_once()
    assert inbound.socks5.effective_mode == "off"
    assert not inbound.socks5.fallback_enabled
    assert bot.store.load().xray.inbound(inbound.id).socks5.effective_mode == "off"
    assert probe.direct_calls == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled", [False, True])
async def test_stale_healthy_probe_preserves_fresh_policy_snapshot(tmp_path, subscription_http, enabled):
    h = subscription_http
    bot = make_bot(tmp_path / "bot")
    state = bot.state.xray
    state.sub_enabled = state.tunnel_enabled = True
    state.tunnel_host = DOMAIN
    state.sub_address = "203.0.113.10"
    state.sub_port = bot.state.sub_port = h.port
    inbound = make_inbound(security="none", network="raw", port=23001)
    inbound.socks5 = Socks5Config(True, "198.51.100.40", 1080, fallback_enabled=enabled)
    state.add(inbound)
    bot.xray.network_route_status[inbound.id] = "verified"
    bot.save()
    published = []

    async def sync(cfg, registry, port, domain):
        registry = dict(registry, public_base="https://" + domain)
        temp = h.path.with_suffix(".stale-probe")
        temp.write_text(json.dumps(registry), encoding="utf-8")
        temp.chmod(0o600)
        temp.replace(h.path)
        published.append(next(iter(registry["entries"].values())))
        return SubState(installed=True, listening=True, port=port, entries=1)

    bot.control.sub_sync = sync

    def assert_http_on():
        status, headers, _ = h.fetch(published[0]["path"])
        assert status == 200
        title = base64.b64decode(headers["Profile-Title"].split(":", 1)[1]).decode()
        assert title.startswith(OLD)

    pause = False
    entered = asyncio.Event()
    release = asyncio.Event()

    class PausedProbe:
        async def probe(self, config, **kwargs):
            assert config is not None
            if pause:
                entered.set()
                await asyncio.wait_for(release.wait(), 2)
            return ProbeResult(EgressIdentity("8.8.8.8", "DE"), True)

    runtime = ProxyHealthRuntime(bot, probe=PausedProbe())
    runtime._next_evidence = float("inf")
    bot.proxy_health_runtime = runtime
    await runtime.run_once()
    assert_http_on()
    before = state.subscription_route_health(inbound)
    assert before and before.mode == "proxy" and before.status == "up"
    pause = True
    old_cycle = asyncio.create_task(runtime.run_once())
    await asyncio.wait_for(entered.wait(), 2)
    try:
        action = "fallback-off" if enabled else "fallback-on"
        await bot.on_callback(FakeEvent(data=f"xr:net:{inbound.id}:{action}", msg_id=17, chat_id=7, from_id=7))
        await bot.idle()
        assert inbound.socks5.fallback_enabled is not enabled
        rebound = state.subscription_route_health(inbound)
        assert rebound is not None and rebound.valid_until == before.valid_until
        assert rebound.revision == state.subscription_route_revision(inbound)
        assert_http_on()
    finally:
        release.set()
    await asyncio.wait_for(old_cycle, 3)
    assert_http_on()
    current = state.subscription_route_health(inbound)
    assert current is not None and current.revision == state.subscription_route_revision(inbound)
    assert current.valid_until == before.valid_until
    assert state.subscription_route_label(inbound).status == "[PROXY ON]"
