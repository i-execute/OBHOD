from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from BOT import subs, xray
from BOT.socks5 import Socks5Config
from tests.fakes import make_bot
from tests.test_subscription_http_route_lifecycle import subscription_http as http_fixture

subscription_http = http_fixture


@pytest.mark.asyncio
async def test_verification_must_recheck_route_snapshot_after_await(subscription_http, tmp_path, monkeypatch):
    h = subscription_http
    bot = make_bot(tmp_path / "bot")
    state = bot.state.xray
    state.sub_enabled = state.tunnel_enabled = True
    state.tunnel_host = "sub-qa.test-tail.ts.net:10000"
    state.sub_port = bot.state.sub_port = h.port
    state.sub_address = "203.0.113.10"
    inbound = xray.new_inbound("vless", 23001, "raw", "none")
    inbound.enable = True
    inbound.make_client("owner")
    inbound.socks5 = Socks5Config(True, "198.51.100.40", 1080)
    state.add(inbound)
    clock = [100.0]
    monkeypatch.setattr(xray, "monotonic", lambda: clock[0])
    state.update_subscription_route(inbound.id, SimpleNamespace(mode="proxy", status="up", egress=SimpleNamespace(ip="8.8.8.8", country="DE"), fallback_enabled=False, valid_until=100.1))
    old = state.sub_registry(state.sub_address, title=bot.xray.subscription_title())
    old["public_base"] = "https://" + state.tunnel_host
    entry = next(iter(old["entries"].values()))
    assert entry["title"].startswith("[PROXY ON]")
    h.path.write_text(json.dumps(old), encoding="utf-8")
    h.path.chmod(0o600)
    original = subs.validate_public_subscription

    def validate(url, links, title):
        clock[0] = 100.2
        return original(f"http://127.0.0.1:{h.port}" + entry["path"], links, title=title)

    monkeypatch.setattr(subs, "validate_public_subscription", validate)
    good, errors = await bot.xray.check_public_subscriptions()
    assert bot.xray.sub_bundle().title.startswith("[OFF]")
    assert good == [] and errors
