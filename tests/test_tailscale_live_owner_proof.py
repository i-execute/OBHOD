from __future__ import annotations

from dataclasses import replace
from unittest.mock import AsyncMock

import pytest

from BOT.xrayrpc import TunnelState, XrayControl
from tests.fakes import make_bot, make_inbound

HOST = "node.test-tail.ts.net"
DOMAIN = HOST + ":8443"
PORT = 29387


def owner(**kwargs):
    return replace(TunnelState(installed=True, backend="Running", hostname=HOST, url="https://" + DOMAIN,
                               funnel=True, backend_port=PORT, https_port=8443), **kwargs)


def prepared(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    state = bot.state.xray
    state.tunnel_enabled = state.sub_enabled = True
    state.tunnel_host = DOMAIN
    state.sub_port = bot.state.sub_port = PORT
    state.sub_address = "203.0.113.10"
    state.add(make_inbound(security="none", network="raw", port=443))
    bot.xray.control = XrayControl()
    status = AsyncMock(return_value=owner())
    monkeypatch.setattr(bot.xray.control, "tunnel_status", status)
    publication = AsyncMock(return_value=True)
    monkeypatch.setattr(bot, "subs_sync", publication)
    checked = []
    def verify(url, links, title):
        checked.append((url, links, title))
        return links
    monkeypatch.setattr("BOT.panel.subs.validate_public_subscription", verify)
    return bot, status, publication, checked


@pytest.mark.parametrize("bad", [
    owner(url="https://unrelated.test-tail.ts.net:8443", hostname="unrelated.test-tail.ts.net"),
    owner(url="https://" + HOST + ":10000", https_port=10000),
    owner(backend_port=PORT + 1), owner(https_port=0), owner(funnel=False), owner(expired=True),
    owner(installed=False), owner(backend="Stopped"), owner(hostname="unrelated.test-tail.ts.net"),
    RuntimeError("sample private failure"),
])
async def test_unconfirmed_owner_never_gets_a_subscription_request(tmp_path, monkeypatch, bad):
    bot, status, publication, checked = prepared(tmp_path, monkeypatch)
    if isinstance(bad, Exception):
        status.side_effect = bad
    else:
        status.return_value = bad
    good, errors = await bot.xray.check_public_subscriptions()
    assert good == [] and errors == [bot.xray.tr()("SUBS_OWNER_UNVERIFIED")]
    good, errors = await bot.xray.recover_public_subscriptions()
    assert good == [] and errors == [bot.xray.tr()("SUBS_OWNER_UNVERIFIED")]
    assert checked == []
    publication.assert_not_awaited()
    assert bot.state.xray.tunnel_host == DOMAIN


async def test_fresh_owner_can_verify_existing_endpoint_exactly(tmp_path, monkeypatch):
    bot, status, publication, checked = prepared(tmp_path, monkeypatch)
    good, errors = await bot.xray.check_public_subscriptions()
    assert good == ["Tailscale"] and not errors
    status.assert_awaited_once()
    assert len(checked) == 1 and checked[0][0].startswith("https://" + DOMAIN + "/")
    assert bot.state.xray.tunnel_host == DOMAIN


async def test_state_change_while_waiting_for_owner_proof_prevents_http(tmp_path, monkeypatch):
    bot, status, publication, checked = prepared(tmp_path, monkeypatch)
    async def stale():
        bot.state.xray.tunnel_host = "new.test-tail.ts.net:8443"
        return owner()
    async def changed(*_):
        return await stale()
    status.side_effect = changed
    good, errors = await bot.xray.check_public_subscriptions()
    assert good == [] and errors == [bot.xray.tr()("SUBS_CHECK_CHANGED")]
    assert not checked


async def test_warmup_refuses_foreign_mapping_or_changed_result(tmp_path, monkeypatch):
    bot, status, publication, checked = prepared(tmp_path, monkeypatch)
    monkeypatch.setattr("BOT.app.os.geteuid", lambda: 0)
    up = AsyncMock(return_value=owner())
    monkeypatch.setattr(bot.xray, "call_tunnel_up", up)
    status.return_value = owner(url="https://unrelated.test-tail.ts.net:8443", hostname="unrelated.test-tail.ts.net")
    await bot.ensure_subs_warm()
    up.assert_not_awaited()
    publication.assert_not_awaited()
    status.return_value = owner()
    up.return_value = owner(url="https://unrelated.test-tail.ts.net:8443", hostname="unrelated.test-tail.ts.net")
    await bot.ensure_subs_warm()
    publication.assert_not_awaited()
    assert bot.state.xray.tunnel_host == DOMAIN
    up.return_value = owner()
    await bot.ensure_subs_warm()
    publication.assert_awaited_once_with(force=True, install=True)


async def test_automatic_refresh_does_not_replace_saved_endpoint(tmp_path, monkeypatch):
    bot, status, publication, checked = prepared(tmp_path, monkeypatch)
    bot.state.xray.tunnel_enabled = False
    status.return_value = owner(url="https://" + HOST + ":10000", https_port=10000)
    await bot.xray.refresh_tunnel_meta()
    assert bot.state.xray.tunnel_host == DOMAIN
    assert not bot.state.xray.tunnel_enabled
    publication.assert_not_awaited()
    assert not checked
