from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from BOT.socks5 import Socks5Config
from BOT.store import StoreError
from BOT.xray import new_inbound
from tests.fakes import make_bot


SECRET = "synthetic-private-route-credential"


def proxy_routes(config: str) -> bool:
    data = json.loads(config)
    return any(item.get("protocol") == "socks" for item in data.get("outbounds", []))


@pytest.mark.parametrize("previous_proxy", [False, True])
@pytest.mark.parametrize("after_write", [False, True])
def test_failed_xray_state_commit_restores_live_and_disk_route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, previous_proxy: bool, after_write: bool) -> None:
    bot = make_bot(tmp_path)
    panel = bot.xray
    inbound = bot.state.xray.add(new_inbound("vless", 23443, "raw", "none"))
    inbound.enable = True
    previous = Socks5Config(True, "proxy.example.test", 1080, "fixture", SECRET) if previous_proxy else Socks5Config()
    inbound.socks5 = previous
    bot.save()
    prior = bot.store.path.read_bytes()
    edit = ""
    if not previous_proxy:
        asyncio.run(bot.route(7, 0, f"xr:net:{inbound.id}:socks5"))
        panel.socks5_drafts[inbound.id] = Socks5Config(True, "proxy.example.test", 1080, "fixture", SECRET)
        edit = getattr(panel, "socks5_edits", {}).get(inbound.id, "")

    async def probe(*args, **kwargs):
        return True

    monkeypatch.setattr("BOT.panel.probe_socks5", probe)
    save = bot.store.save
    fail = True

    def save_once(state):
        nonlocal fail
        if fail:
            fail = False
            if after_write:
                save(state)
            raise StoreError("fixture write failed: " + SECRET)
        save(state)

    monkeypatch.setattr(bot.store, "save", save_once)
    action = "direct" if previous_proxy else "save" + (":" + edit if edit else "")
    asyncio.run(bot.route(7, 0, f"xr:net:{inbound.id}:{action}"))
    assert bot.state.xray.inbound(inbound.id).socks5.enabled is previous_proxy
    assert bot.store.path.read_bytes() == prior or bot.store.load().xray.inbound(inbound.id).socks5.to_dict() == previous.to_dict()
    applied = [call[-1] for call in panel.control.calls if call[0] == "inbound-apply"]
    if previous_proxy:
        assert not applied
    else:
        assert applied and not proxy_routes(applied[-1])
    assert SECRET not in caplog.text
    assert all(SECRET not in rich.build() for rich in bot.sent + bot.rendered)


@pytest.mark.parametrize("previous_proxy", [False, True])
@pytest.mark.parametrize("after_write", [False, True])
def test_failed_freeturn_network_commit_restores_live_and_disk_route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, previous_proxy: bool, after_write: bool) -> None:
    from BOT.ftpanel import FtPanel
    from tests.fakes import FakeFtControl

    bot = make_bot(tmp_path)
    control = FakeFtControl()
    panel = FtPanel(bot, control)
    bot.freeturn = panel
    panel.state.installed = True
    panel.state.config.egress = "proxy" if previous_proxy else "direct"
    previous = Socks5Config(True, "proxy.example.test", 1080, "fixture", SECRET) if previous_proxy else Socks5Config()
    panel.state.config.socks5 = previous
    panel.draft.egress = panel.state.config.egress
    panel.draft.socks5 = Socks5Config.from_dict(previous.to_dict())
    bot.save()
    prior = bot.store.path.read_bytes()
    if not previous_proxy:
        asyncio.run(bot.route(7, 0, "ft:net:socks5"))
        panel.network_draft = Socks5Config(True, "proxy.example.test", 1080, "fixture", SECRET)
        action = "save:" + panel.network_edit
    else:
        action = "direct"

    async def probe(*args, **kwargs):
        return True

    applied = []

    async def set_egress(config):
        applied.append(config.egress)
        return {"mode": config.egress, "ready": True}

    monkeypatch.setattr("BOT.ftpanel.probe_socks5", probe)
    monkeypatch.setattr(control, "set_egress", set_egress, raising=False)
    save = bot.store.save
    fail = True

    def save_once(state):
        nonlocal fail
        if fail:
            fail = False
            if after_write:
                save(state)
            raise StoreError("fixture write failed: " + SECRET)
        save(state)

    monkeypatch.setattr(bot.store, "save", save_once)
    asyncio.run(bot.route(7, 0, "ft:net:" + action))
    expected = "proxy" if previous_proxy else "direct"
    assert bot.state.freeturn.config.egress == expected
    assert bot.store.path.read_bytes() == prior or bot.store.load().freeturn.config.socks5.to_dict() == previous.to_dict()
    if previous_proxy:
        assert not applied
    else:
        assert applied and applied[-1] == expected
    assert SECRET not in caplog.text
    assert all(SECRET not in rich.build() for rich in bot.sent + bot.rendered)
