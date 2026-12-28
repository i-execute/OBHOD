from __future__ import annotations

from types import SimpleNamespace

import pytest

from BOT import xscreens
from BOT.panel import PanelError
from BOT.xray import XrayState, canonical_tunnel_host, current_funnel_port
from tests.fakes import make_bot, make_inbound


@pytest.mark.parametrize("stored,canonical,port", [
    ("node.tail.ts.net", "node.tail.ts.net", 443),
    ("NODE.TAIL.TS.NET:443", "node.tail.ts.net", 443),
    ("node.tail.ts.net:8443", "node.tail.ts.net:8443", 8443),
    ("node.tail.ts.net:10000", "node.tail.ts.net:10000", 10000),
])
def test_legacy_valid_hosts_keep_canonical_endpoint(stored, canonical, port):
    state = XrayState(tunnel_host=stored, tunnel_enabled=True)
    assert state.public_base() == "https://" + canonical
    assert canonical_tunnel_host(stored) == canonical
    assert current_funnel_port(stored) == port
    assert state.tunnel_host == stored


@pytest.mark.parametrize("invalid", [
    "node.tail.example.org", "node.tail.ts.net.evil.example", "node.tail.ts.net:1234", "node.tail.ts.net:65536",
    "node.tail.ts.net:0443", "node.-tail.ts.net", "node.tail-.ts.net", "https://node.tail.ts.net",
    "node.tail.ts.net/path", "node.tail.ts.net@evil.example", "node.tail.ts.net\nspoof.example", "ts.net",
])
async def test_invalid_legacy_hosts_never_publish_validate_or_repair_without_manual_input(tmp_path, monkeypatch, invalid):
    bot = make_bot(tmp_path)
    state = bot.state.xray
    state.tunnel_host = invalid
    state.tunnel_enabled = True
    state.sub_enabled = True
    state.sub_port = bot.state.sub_port = 29387
    state.sub_address = "203.0.113.10"
    state.add(make_inbound())
    calls = []

    def no_validation(*args, **kwargs):
        calls.append("public-validation")
        raise AssertionError("unsafe publication")

    monkeypatch.setattr("BOT.panel.subs.validate_public_subscription", no_validation)
    assert not state.public_base()
    assert not bot.xray.public_domain()
    assert not canonical_tunnel_host(invalid)
    assert not state.sub_url_host()
    assert not await bot.subs_sync(force=True, install=True)
    assert not await bot.xray.push_subs_live(force=True)
    good, errors = await bot.xray.check_public_subscriptions()
    assert not good and errors
    good, errors = await bot.xray.recover_public_subscriptions()
    assert not good and errors
    assert not await bot.xray.refresh_tunnel_meta()
    await bot.ensure_subs_warm()
    assert not bot.xray.sub_rows()
    assert not calls and not bot.control.calls
    assert state.tunnel_host == invalid
    with pytest.raises(PanelError):
        bot.xray.set_field("xr_tunnel_host", "-", invalid)
    assert state.tunnel_host == invalid
    html = xscreens.subs_screen(bot.xray.view(), bot.xray.sub_rows()).to_html()
    assert bot.xray.tr()("DOM_HOST_BAD") in html


async def test_manual_host_correction_requires_funnel_confirmation_before_publication(tmp_path):
    bot = make_bot(tmp_path)
    state = bot.state.xray
    state.tunnel_host = "old.example.invalid"
    state.tunnel_enabled = True
    state.sub_enabled = True
    state.sub_port = bot.state.sub_port = 29387
    bot.xray.set_field("xr_tunnel_host", "-", "node.tail.ts.net:443")
    assert state.tunnel_host == "node.tail.ts.net"
    assert not state.tunnel_enabled and not state.public_base()
    assert not await bot.subs_sync(force=True, install=True)
    assert not bot.control.calls
    for url in ("http://node.tail.ts.net", "https://node.tail.ts.net:1234", "https://node.example.invalid"):
        result = SimpleNamespace(url=url, funnel=True)
        notice, error = await bot.xray.finalize_tunnel_subs(result, state.sub_port)
        assert not notice and error
    assert not bot.control.calls


async def test_invalid_legacy_host_cannot_trigger_approval_or_refresh_recovery(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    state = bot.state.xray
    state.tunnel_host = "old.example.invalid"
    state.tunnel_enabled = False
    state.tunnel_approval_url = "https://login.tailscale.com/f/serve"
    async def no_wait(_):
        return None
    monkeypatch.setattr("BOT.panel.asyncio.sleep", no_wait)
    bot.xray.start_funnel_autopilot(1, 1, 29387)
    assert bot.xray.funnel_watch_task is None
    await bot.xray.watch_funnel_until_ready(1, 1, 29387)
    await bot.xray.subs_action(1, 1, "")
    notice, error = await bot.xray.finalize_tunnel_subs(SimpleNamespace(url="https://node.tail.ts.net", funnel=True), 29387)
    assert not notice and error
    assert state.tunnel_host == "old.example.invalid"
    assert not bot.control.calls
