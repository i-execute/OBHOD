from __future__ import annotations

import asyncio
import base64
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from BOT.proxy_health import EgressIdentity, ProbeResult
from BOT.proxy_health_runtime import ProxyHealthRuntime
from BOT.socks5 import Socks5Config
from BOT.xrayrpc import SubState
from tests.fakes import make_bot, make_inbound
from tests.test_subscription_http_route_lifecycle import subscription_http as http_fixture

subscription_http = http_fixture


@pytest.mark.parametrize("observed", ["mismatch", "unverified", "blocked", "verified", "probe-error"])
@pytest.mark.asyncio
async def test_public_label_follows_completed_route_evidence_before_health_probe(tmp_path, subscription_http, observed):
    h = subscription_http
    bot = make_bot(tmp_path / "bot")
    state = bot.state.xray
    state.sub_enabled = state.tunnel_enabled = True
    state.tunnel_host = "sub-qa.test-tail.ts.net:10000"
    state.sub_address = "203.0.113.10"
    state.sub_port = bot.state.sub_port = h.port
    inbound = make_inbound(security="none", network="raw", port=23001)
    inbound.socks5 = Socks5Config(True, "198.51.100.40", 1080)
    state.add(inbound)
    bot.xray.network_route_status[inbound.id] = "verified"
    bot.save()
    publications = []

    async def sync(cfg, registry, port, domain):
        data = dict(registry, public_base="https://" + domain)
        temporary = h.path.with_suffix(".evidence")
        temporary.write_text(json.dumps(data), encoding="utf-8")
        temporary.chmod(0o600)
        temporary.replace(h.path)
        publications.append(next(iter(data["entries"].values())))
        return SubState(installed=True, listening=True, port=port, entries=1)

    bot.control.sub_sync = sync
    paused = False
    entered = asyncio.Event()
    release = asyncio.Event()

    class Probe:
        async def probe(self, config, **kwargs):
            if paused:
                entered.set()
                await asyncio.wait_for(release.wait(), 2)
            return ProbeResult(EgressIdentity("8.8.8.8", "DE"), True)

    runtime = ProxyHealthRuntime(bot, probe=Probe())
    bot.proxy_health_runtime = runtime
    runtime._next_evidence = float("inf")
    await runtime.run_once()
    path = publications[0]["path"]

    def title():
        status, headers, _ = h.fetch(path)
        assert status == 200
        return base64.b64decode(headers["Profile-Title"].split(":", 1)[1]).decode()

    assert title().startswith("[PROXY ON]")
    previous = state.subscription_route_health(inbound)
    assert previous is not None

    async def refresh_evidence(**kwargs):
        if observed == "probe-error":
            raise RuntimeError("synthetic observation failure")
        bot.xray.network_route_status[inbound.id] = observed
        return True

    bot.xray.reconcile_network_startup = refresh_evidence
    paused = True
    runtime._next_evidence = 0
    old_cycle = asyncio.create_task(runtime.run_once())
    await asyncio.wait_for(entered.wait(), 2)
    try:
        assert bot.xray.network_route_status[inbound.id] == ("unverified" if observed == "probe-error" else observed)
        await bot.subs_sync()
        if observed == "verified":
            assert state.subscription_route_health(inbound) == previous
            assert title().startswith("[PROXY ON]")
            assert len(publications) == 1
        else:
            assert state.subscription_route_health(inbound) is None
            assert title().startswith("[OFF]")
            assert runtime.pending_sync
    finally:
        release.set()
        await asyncio.wait_for(old_cycle, 3)


def test_failed_manual_evidence_refresh_invalidates_cached_proxy_label(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    inbound = make_inbound(security="none", network="raw", port=23001)
    inbound.socks5 = Socks5Config(True, "198.51.100.40", 1080)
    bot.state.xray.add(inbound)
    bot.xray.network_route_status[inbound.id] = "verified"
    snapshot = SimpleNamespace(mode="proxy", status="up", egress=EgressIdentity("8.8.8.8", "DE"), fallback_enabled=False)
    bot.state.xray.update_subscription_route(inbound.id, snapshot)
    monkeypatch.setattr(bot.control, "probe", AsyncMock(side_effect=RuntimeError("synthetic observation failure")))
    assert asyncio.run(bot.xray.reconcile_network_startup(scope=[inbound])) is False
    assert bot.xray.network_route_status[inbound.id] == "unverified"
    assert bot.state.xray.subscription_route_health(inbound) is None
    assert bot.proxy_health_runtime.pending_sync


@pytest.mark.parametrize(
    ("mode", "observed", "retain"),
    [
        ("proxy", "verified", True),
        ("proxy", "blocked", False),
        ("proxy", "fallback", False),
        ("direct", "fallback", True),
        ("direct", "verified", False),
        ("direct", "blocked", False),
        ("off", "blocked", True),
        ("off", "unverified", False),
    ],
)
def test_evidence_cache_invalidation_is_scoped_to_matching_effective_mode(tmp_path, mode, observed, retain):
    bot = make_bot(tmp_path)
    state = bot.state.xray
    first = make_inbound(security="none", network="raw", port=23001)
    second = make_inbound(security="none", network="raw", port=23002)
    first.socks5 = Socks5Config(True, "198.51.100.40", 1080, fallback_enabled=True, active_mode=mode)
    second.socks5 = Socks5Config(True, "198.51.100.41", 1080)
    state.add(first)
    state.add(second)
    bot.xray.network_route_status[first.id] = observed
    bot.xray.network_route_status[second.id] = "mismatch"
    first_health = SimpleNamespace(mode=mode, status="up" if mode == "proxy" else "down", egress=None, fallback_enabled=True)
    second_health = SimpleNamespace(mode="proxy", status="up", egress=EgressIdentity("9.9.9.9", "US"), fallback_enabled=False)
    state.update_subscription_route(first.id, first_health)
    state.update_subscription_route(second.id, second_health)
    bot.xray.invalidate_stale_network_evidence([first])
    assert (state.subscription_route_health(first) is not None) is retain
    assert state.subscription_route_health(second) == second_health
    assert bot.proxy_health_runtime.pending_sync is (not retain)
