from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from BOT import subs
from BOT.panel import XrayPanel
from BOT.xrayrpc import TunnelState, XrayControl
from tests.fakes import make_bot


@pytest.mark.parametrize("language", ["en", "ru", "zh"])
@pytest.mark.parametrize("scenario", ["fake-control", "empty", "verified", "stale"])
def test_finalize_only_claims_public_readiness_after_current_list_verified(tmp_path, monkeypatch, language, scenario):
    bot = make_bot(tmp_path)
    bot.state.language = language
    panel = XrayPanel(bot, bot.control)
    monkeypatch.setattr(panel, "ensure_core_probed", AsyncMock())
    monkeypatch.setattr(bot, "subs_sync", AsyncMock(return_value=True))
    if scenario != "fake-control":
        panel.control = XrayControl()
    link = "vless://fixture"
    bundle = SimpleNamespace(links=[] if scenario == "empty" else [link], title="fixture", public_url=lambda base: base + "/fixture")
    monkeypatch.setattr(panel, "sub_bundle", lambda *args: bundle)
    checked = []
    def verify(url, links, title):
        checked.append((url, links, title))
        if scenario == "stale":
            raise subs.SubError("internal detail", 200)
        return links
    monkeypatch.setattr(subs, "validate_public_subscription", verify)
    tunnel = TunnelState(installed=True, backend="Running", hostname="fixture.tail1234.ts.net", url="https://fixture.tail1234.ts.net:8443", funnel=True, backend_port=34567, https_port=8443)
    if scenario != "fake-control":
        monkeypatch.setattr(panel.control, "tunnel_status", AsyncMock(return_value=tunnel))
    notice, error = asyncio.run(panel.finalize_tunnel_subs(tunnel, 34567))
    assert not error
    assert notice == panel.tr()("DOM_READY" if scenario == "verified" else "DOM_LISTENER_UNVERIFIED")
    assert len(checked) == int(scenario in {"verified", "stale"})
    if checked:
        assert checked[0] == ("https://fixture.tail1234.ts.net:8443/fixture", [link], "fixture")


@pytest.mark.parametrize("language", ["en", "ru", "zh"])
def test_failed_retry_never_claims_verified_and_does_not_expose_exception(tmp_path, monkeypatch, language):
    bot = make_bot(tmp_path)
    bot.state.language = language
    panel = XrayPanel(bot, bot.control)
    panel.state.tunnel_enabled = True
    panel.state.tunnel_host = "fixture.tail1234.ts.net:8443"
    bundle = SimpleNamespace(links=["vless://fixture"], title="fixture", public_url=lambda base: base + "/fixture")
    monkeypatch.setattr(panel, "sub_bundle", lambda *args: bundle)
    monkeypatch.setattr(bot, "subs_sync", AsyncMock(return_value=True))
    secret = "unprintable-private-path"
    def invalid(*args, **kwargs):
        raise subs.SubError(secret, 404)
    monkeypatch.setattr(subs, "validate_public_subscription", invalid)
    monkeypatch.setattr(panel, "call_tunnel_up", AsyncMock(side_effect=RuntimeError(secret)))
    good, errors = asyncio.run(panel.recover_public_subscriptions())
    assert good == []
    assert panel.tr()("SUBS_REPAIR_FAILED") in errors
    assert panel.tr()("SUBS_CHECK_HTTP", label="Tailscale", status=404) in errors
    assert secret not in " ".join(errors)


def test_empty_subscription_has_no_repair_attempt(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    panel = XrayPanel(bot, bot.control)
    panel.state.tunnel_enabled = True
    panel.state.tunnel_host = "fixture.tail1234.ts.net:8443"
    monkeypatch.setattr(panel, "sub_bundle", lambda *args: SimpleNamespace(links=[]))
    refresh = AsyncMock()
    monkeypatch.setattr(bot, "subs_sync", refresh)
    good, errors = asyncio.run(panel.recover_public_subscriptions())
    assert good == []
    assert errors == [panel.tr()("SUBS_VERIFY_NO_LINKS")]
    refresh.assert_not_called()
