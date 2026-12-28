from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from BOT import i18n, inline
from BOT.panel import XrayPanel
from BOT.socks5 import Socks5Config
from BOT.xray import new_inbound
from BOT.xrayrpc import XrayError as RpcError
from tests.fakes import make_bot


SECRET = "unit-test-secret"


def run(coro: object) -> None:
    asyncio.run(coro)


def panel_with_inbound(tmp_path: Path, *, enabled: bool = True) -> tuple[XrayPanel, object, object]:
    bot = make_bot(tmp_path)
    item = new_inbound("vless", 23443, "raw", "none")
    item.enable = enabled
    item.remark = "private-route"
    bot.state.xray.add(item)
    return bot.xray, bot, item


def stage(panel: XrayPanel, inbound: object, config: Socks5Config | None = None) -> str:
    run(panel.route(7, 0, f"xr:net:{inbound.id}:socks5"))
    if config is not None:
        panel.socks5_drafts[inbound.id] = config
    return panel.socks5_context(inbound.id)


def save(panel: XrayPanel, inbound: object) -> None:
    run(panel.route(7, 0, f"xr:net:{inbound.id}:save:{panel.socks5_edits[inbound.id]}"))


@pytest.fixture(autouse=True)
def stable_inline_secret() -> None:
    inline.configure("cd" * 32)


def test_network_and_socks5_screens_never_render_the_password(tmp_path: Path) -> None:
    panel, bot, inbound = panel_with_inbound(tmp_path)
    inbound.socks5 = Socks5Config(True, "proxy.example.net", 1080, "edge-user", SECRET)

    run(panel.route(7, 0, f"xr:net:{inbound.id}"))
    network_html = bot.rendered[-1].build()
    assert "xr:net:1:direct" in network_html
    assert "xr:net:1:socks5" in network_html
    assert SECRET not in network_html

    run(panel.route(7, 0, f"xr:net:{inbound.id}:socks5"))
    settings_html = bot.rendered[-1].build()
    assert SECRET not in settings_html
    assert "configured" in settings_html.lower()


def test_socks5_draft_is_not_saved_until_probe_and_remote_apply_succeed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    panel, bot, inbound = panel_with_inbound(tmp_path)

    async def good_probe(config: Socks5Config, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("BOT.panel.probe_socks5", good_probe)
    ctx = stage(panel, inbound)
    run(panel.apply_input(7, "xr_socks5_host", ctx, "proxy.example.net"))
    run(panel.apply_input(7, "xr_socks5_port", ctx, "1080"))
    run(panel.apply_input(7, "xr_socks5_username", ctx, "edge-user"))
    run(panel.apply_input(7, "xr_socks5_pass", ctx, SECRET))

    assert inbound.socks5.enabled is False
    assert inbound.socks5.password == ""
    assert bot.input_values(ctx)["xr_socks5_pass"] == "set"
    cards = inline.results_for(
        inline.prefill("xr_socks5_pass", ctx),
        current=bot.input_values(ctx),
        lang="en",
    )
    assert SECRET not in str(cards)
    assert i18n.t("XR_SOCKS5_AUTH_VALUE_SET", "en") in str(cards)

    save(panel, inbound)
    assert inbound.socks5.enabled is True
    assert inbound.socks5.password == SECRET
    assert any(call[0] == "inbound-apply" and SECRET in call[2] for call in panel.control.calls)
    assert SECRET not in bot.rendered[-1].build()


def test_remote_apply_failure_keeps_socks5_state_and_redacts_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    panel, bot, inbound = panel_with_inbound(tmp_path)
    draft = Socks5Config(True, "proxy.example.net", 1080, "edge-user", SECRET)
    stage(panel, inbound, draft)

    async def good_probe(config: Socks5Config, **kwargs: object) -> None:
        return None

    async def failed_apply(cfg: object, inbound_id: int, config: str, **kwargs: object) -> object:
        raise RpcError("remote diagnostic echoed " + SECRET)

    monkeypatch.setattr("BOT.panel.probe_socks5", good_probe)
    monkeypatch.setattr(panel.control, "inbound_apply", failed_apply)
    save(panel, inbound)

    assert inbound.socks5.enabled is False
    assert inbound.socks5.password == ""
    html = bot.rendered[-1].build()
    assert SECRET not in html
    assert i18n.t("XR_SOCKS5_ROLLBACK_FAILED", "en") in html


def test_config_test_failure_does_not_commit_disabled_inbound_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    panel, bot, inbound = panel_with_inbound(tmp_path, enabled=False)
    panel.core = {"installed": True}
    panel.control.test_config_valid = False
    draft = Socks5Config(True, "proxy.example.net", 1080, "edge-user", SECRET)
    stage(panel, inbound, draft)

    async def good_probe(config: Socks5Config, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("BOT.panel.probe_socks5", good_probe)
    save(panel, inbound)

    assert inbound.socks5.enabled is False
    assert inbound.socks5.password == ""
    html = bot.rendered[-1].build()
    assert SECRET not in html
    assert "Xray rejected the configuration" in html
    assert any(call[0] == "test-config" and SECRET in call[1] for call in panel.control.calls)


def test_enabled_proxy_does_not_save_when_remote_config_test_is_unavailable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    panel, bot, inbound = panel_with_inbound(tmp_path, enabled=False)
    panel.core = {"installed": True}
    panel.control = object()
    draft = Socks5Config(True, "proxy.example.net", 1080, "edge-user", SECRET)
    stage(panel, inbound, draft)

    async def good_probe(config: Socks5Config, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("BOT.panel.probe_socks5", good_probe)
    save(panel, inbound)

    assert inbound.socks5.enabled is False
    assert inbound.socks5.password == ""
    assert SECRET not in bot.rendered[-1].build()
    assert "Xray rejected the configuration" in bot.rendered[-1].build()


def test_enabled_proxy_does_not_save_when_core_is_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    panel, bot, inbound = panel_with_inbound(tmp_path, enabled=False)
    panel.core = {"installed": False}
    draft = Socks5Config(True, "proxy.example.net", 1080, "edge-user", SECRET)
    stage(panel, inbound, draft)

    async def good_probe(config: Socks5Config, **kwargs: object) -> None:
        return None

    monkeypatch.setattr("BOT.panel.probe_socks5", good_probe)
    save(panel, inbound)

    assert inbound.socks5.enabled is False
    assert inbound.socks5.password == ""
    assert not any(call[0] == "test-config" for call in panel.control.calls)
    assert SECRET not in bot.rendered[-1].build()
