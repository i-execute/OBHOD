from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from BOT.xrayrpc import XrayControl
from tests.fakes import make_bot


@pytest.mark.parametrize("real_control, root_user", [(True, True), (False, True), (True, False)])
async def test_bot_run_starts_only_real_privileged_route_monitor_and_drains_it(tmp_path, monkeypatch, real_control, root_user):
    bot = make_bot(tmp_path)
    if real_control:
        bot.control = XrayControl()
    monkeypatch.setattr("BOT.app.os.geteuid", lambda: 0 if root_user else 1000)
    started = asyncio.Event()
    stopped = asyncio.Event()
    closed = asyncio.Event()

    async def monitor():
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    async def fake_run():
        if real_control and root_user:
            await asyncio.wait_for(started.wait(), 1)
        else:
            await asyncio.sleep(.01)
            assert not started.is_set()

    async def close():
        closed.set()

    async def boot():
        return SimpleNamespace(run=fake_run, close=close)

    async def nothing(*args, **kwargs):
        pass

    async def no_tracked_job(coro, *_):
        coro.close()

    monkeypatch.setattr(bot.proxy_health_runtime, "run", monitor)
    monkeypatch.setattr(bot, "boot", boot)
    for key in ("verify_update", "refresh_runtime_identity", "check_inline_mode", "register_commands", "notify_start", "turn_scan_start"):
        monkeypatch.setattr(bot, key, nothing)
    monkeypatch.setattr(bot, "track", no_tracked_job)
    await bot.run()
    assert closed.is_set() and bot.closing and bot.proxy_health_runtime.stop_event.is_set()
    if real_control and root_user:
        assert started.is_set() and stopped.is_set() and bot.proxy_health_runtime.task.done()
    else:
        assert bot.proxy_health_runtime.task is None


async def test_notification_tick_restarts_unexpectedly_finished_health_task(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    restarted = asyncio.Event()
    tick = asyncio.Event()

    async def finish():
        return None

    async def monitor():
        restarted.set()
        await asyncio.Event().wait()

    async def poll():
        tick.set()

    monkeypatch.setattr(bot.proxy_health_runtime, "run", monitor)
    bot.proxy_health_runtime.task = asyncio.create_task(finish())
    await bot.proxy_health_runtime.task
    monkeypatch.setattr(bot, "notify_poll", poll)
    task = asyncio.create_task(bot.notify_loop(.01))
    try:
        await asyncio.wait_for(tick.wait(), 1)
        await asyncio.wait_for(restarted.wait(), 1)
    finally:
        task.cancel()
        await task
        await bot.stop_background_tasks()
    assert bot.proxy_health_runtime.task.done()


async def test_protected_freeturn_reconciles_direct_drift_before_telegram_auth(tmp_path, monkeypatch):
    from tests.test_proxy_health_transactions import ft_panel
    bot, panel, control = ft_panel(tmp_path)
    panel.state.config.socks5.fallback_enabled = False
    panel.state.config.socks5.active_mode = "off"
    panel.draft = type(panel.draft).from_dict(panel.state.config.to_dict())
    bot.save()
    bot = make_bot(tmp_path)
    panel = bot.freeturn
    panel.control = control
    assert panel.state.config.socks5.effective_mode == "off"
    assert panel.state.installed
    control.mode = "direct"
    async def unavailable():
        raise RuntimeError("fixture Telegram authentication unavailable")
    monkeypatch.setattr(bot, "boot", unavailable)
    with pytest.raises(RuntimeError, match="fixture Telegram authentication unavailable"):
        await bot.run()
    assert control.mode == "blocked"
    assert panel.state.egress_status == {"mode": "blocked", "ready": False}
    assert control.calls == ["block"]
    assert bot.store.load().freeturn.config.socks5.effective_mode == "off"
