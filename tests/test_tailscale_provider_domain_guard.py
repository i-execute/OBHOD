from __future__ import annotations

import pytest
from BOT import subs
from tests.fakes import make_bot, make_inbound


@pytest.mark.parametrize("domain", ["not.a.tailscale.example", "fixture.tail1234.ts.net:9999", "fixture.tail1234.ts.net:65536"])
@pytest.mark.asyncio
async def test_invalid_provider_domain_never_receives_private_subscription_path(tmp_path, monkeypatch, domain):
    bot = make_bot(tmp_path)
    state = bot.state.xray
    state.sub_enabled = state.tunnel_enabled = True
    state.tunnel_host = domain
    state.sub_address = "203.0.113.10"
    state.add(make_inbound(security="none"))
    calls = []

    def verify(*args, **kwargs):
        calls.append("called")
        return []

    monkeypatch.setattr(subs, "validate_public_subscription", verify)
    good, errors = await bot.xray.check_public_subscriptions()
    assert calls == []
    assert good == []
    assert state.public_base() == ""
    assert bot.xray.public_domain() == ""


@pytest.mark.parametrize("domain", ["fixture.tail1234.ts.net", "fixture.tail1234.ts.net:443", "fixture.tail1234.ts.net:8443", "fixture.tail1234.ts.net:10000"])
@pytest.mark.asyncio
async def test_valid_funnel_domain_can_verify_exact_configured_subscription(tmp_path, monkeypatch, domain):
    bot = make_bot(tmp_path)
    state = bot.state.xray
    state.sub_enabled = state.tunnel_enabled = True
    state.tunnel_host = domain
    state.sub_address = "203.0.113.10"
    state.add(make_inbound(security="none"))
    calls = []

    def verify(url, links, title):
        calls.append((url, len(links), title))
        return links

    monkeypatch.setattr(subs, "validate_public_subscription", verify)
    good, errors = await bot.xray.check_public_subscriptions()
    assert good == ["Tailscale"] and errors == []
    assert len(calls) == 1
    assert calls[0][0].startswith("https://" + domain.removesuffix(":443") + "/") or calls[0][0].startswith("https://" + domain + "/")
    assert calls[0][1] == 1
