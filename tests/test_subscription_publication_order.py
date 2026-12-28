from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from BOT.socks5 import Socks5Config
from BOT.xrayrpc import SubState
from tests.fakes import make_bot, make_inbound

DOMAIN = "sub-qa.test-tail.ts.net:10000"


def route(mode, status="up", country="DE", fallback=False):
    return SimpleNamespace(
        mode=mode,
        status=status,
        egress=SimpleNamespace(ip="8.8.8.8", country=country),
        fallback_enabled=fallback,
    )


def registry_title(registry):
    return next(iter(registry["entries"].values()))["title"]


def prepared_bot(tmp_path):
    bot = make_bot(tmp_path)
    state = bot.state.xray
    state.sub_enabled = True
    state.sub_port = bot.state.sub_port = 29387
    state.sub_address = "198.51.100.10"
    state.tunnel_enabled = True
    state.tunnel_host = DOMAIN
    inbound = make_inbound(security="none", network="raw", port=443)
    inbound.socks5 = Socks5Config(enabled=True, host="198.51.100.20", port=1080)
    state.add(inbound)
    state.update_subscription_route(inbound.id, route("proxy"))
    return bot, inbound


def ack(port, listening=True, entries=1):
    return SubState(installed=True, listening=listening, service="active" if listening else "inactive", port=port, entries=entries)


async def test_stale_snapshot_must_not_overwrite_newer_proxy_status(tmp_path, monkeypatch):
    bot, inbound = prepared_bot(tmp_path)
    first_started, second_started, release_first = asyncio.Event(), asyncio.Event(), asyncio.Event()
    calls, completed = [], []

    async def sync(cfg, registry, port, domain):
        index = len(calls)
        calls.append((registry, port, domain))
        if index == 0:
            first_started.set()
            await asyncio.wait_for(release_first.wait(), 3)
        else:
            second_started.set()
        completed.append((registry_title(registry), domain))
        return ack(port)

    monkeypatch.setattr(bot.control, "sub_sync", sync)
    old = asyncio.create_task(bot.subs_sync(force=True))
    await asyncio.wait_for(first_started.wait(), 2)
    bot.state.xray.update_subscription_route(inbound.id, route("off", status="down"))
    recent = asyncio.create_task(bot.subs_sync(force=True))
    await asyncio.sleep(.05)
    overlapped = second_started.is_set()
    release_first.set()
    await asyncio.wait_for(asyncio.gather(old, recent), 4)
    assert not overlapped
    assert completed[-1][0].startswith("[OFF] ")
    assert all(domain == DOMAIN for _, domain in completed)
    previous = len(calls)
    await bot.subs_sync(force=False)
    assert len(calls) == previous


async def test_panel_push_must_keep_public_funnel_port(tmp_path, monkeypatch):
    bot, _ = prepared_bot(tmp_path)
    calls = []

    async def sync(cfg, registry, port, domain):
        calls.append((registry_title(registry), port, domain))
        return ack(port)

    monkeypatch.setattr(bot.control, "sub_sync", sync)
    await bot.xray.push_subs_live(force=True)
    assert len(calls) == 1
    assert calls[0][2] == DOMAIN


async def test_domain_change_must_update_metadata_even_if_body_is_same(tmp_path, monkeypatch):
    bot, _ = prepared_bot(tmp_path)
    calls = []

    async def sync(cfg, registry, port, domain):
        calls.append((registry_title(registry), port, domain))
        return ack(port)

    monkeypatch.setattr(bot.control, "sub_sync", sync)
    await bot.subs_sync(force=True)
    bot.state.xray.tunnel_host = "sub-qa.test-tail.ts.net:8443"
    await bot.subs_sync(force=False)
    assert len(calls) == 2
    assert calls[-1][2] == bot.state.xray.tunnel_host


async def test_unhealthy_remote_ack_does_not_prevent_retry(tmp_path, monkeypatch):
    bot, _ = prepared_bot(tmp_path)
    calls = []

    async def sync(cfg, registry, port, domain):
        calls.append((registry_title(registry), port, domain))
        return ack(port, listening=len(calls) > 1)

    monkeypatch.setattr(bot.control, "sub_sync", sync)
    await bot.subs_sync(force=True)
    await bot.subs_sync(force=False)
    assert len(calls) == 2
    await bot.subs_sync(force=False)
    assert len(calls) == 2


async def test_store_failure_prevents_publication(tmp_path, monkeypatch):
    bot, _ = prepared_bot(tmp_path)
    calls = []

    async def sync(cfg, registry, port, domain):
        calls.append((registry_title(registry), port, domain))
        return ack(port)

    def fail():
        raise OSError("synthetic store unavailable")

    monkeypatch.setattr(bot.control, "sub_sync", sync)
    with monkeypatch.context() as scoped:
        scoped.setattr(bot, "save", fail)
        assert not await bot.subs_sync(force=True)
        assert not calls
    assert await bot.subs_sync(force=False)
    assert len(calls) == 1


async def test_cancellation_keeps_publication_serialized_until_old_rpc_finishes(tmp_path, monkeypatch):
    bot, inbound = prepared_bot(tmp_path)
    really_running, finished_other, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
    calls, completed = [], []

    async def sync(cfg, registry, port, domain):
        idx = len(calls)
        calls.append((registry_title(registry), domain))
        if idx == 0:
            really_running.set()
            await asyncio.wait_for(release.wait(), 3)
        else:
            finished_other.set()
        completed.append(calls[idx])
        return ack(port)

    monkeypatch.setattr(bot.control, "sub_sync", sync)
    old = asyncio.create_task(bot.subs_sync(force=True))
    await asyncio.wait_for(really_running.wait(), 2)
    old.cancel()
    bot.state.xray.update_subscription_route(inbound.id, route("off", status="down"))
    recent = asyncio.create_task(bot.subs_sync(force=True))
    await asyncio.sleep(.05)
    overlap = finished_other.is_set()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(old, 3)
    await asyncio.wait_for(recent, 3)
    assert not overlap
    assert len(completed) == 2
    assert completed[-1][0].startswith("[OFF] ")


async def test_stale_domain_changed_while_install_pending_cannot_publish(tmp_path, monkeypatch):
    bot, _ = prepared_bot(tmp_path)
    state = bot.state.xray
    state.sub_enabled = False
    installing, release = asyncio.Event(), asyncio.Event()
    install_domains, sync_domains = [], []

    async def install(cfg, port, domain):
        install_domains.append(domain)
        if len(install_domains) == 1:
            installing.set()
            await asyncio.wait_for(release.wait(), 3)
        return ack(port, listening=False, entries=0)

    async def sync(cfg, registry, port, domain):
        sync_domains.append(domain)
        return ack(port)

    monkeypatch.setattr(bot.control, "sub_install", install)
    monkeypatch.setattr(bot.control, "sub_sync", sync)
    old = asyncio.create_task(bot.subs_sync(force=True, install=True))
    await asyncio.wait_for(installing.wait(), 2)
    newer = "sub-qa.test-tail.ts.net:8443"
    state.tunnel_host = newer
    release.set()
    assert not await asyncio.wait_for(old, 3)
    assert not sync_domains
    assert await bot.subs_sync(force=True, install=True)
    assert sync_domains == [newer]
    assert install_domains == [DOMAIN, newer]
    assert state.sub_enabled


async def test_notification_tick_republishes_expired_route_even_without_health_task(tmp_path, monkeypatch):
    import BOT.xray

    bot, inbound = prepared_bot(tmp_path)
    now = [100.0]
    monkeypatch.setattr(BOT.xray, "monotonic", lambda: now[0])
    verified = route("proxy")
    verified.valid_until = 101.0
    assert bot.state.xray.update_subscription_route(inbound.id, verified) is False
    calls = []
    tick = asyncio.Event()

    async def sync(cfg, registry, port, domain):
        calls.append(registry_title(registry))
        return ack(port)

    async def no_warm():
        pass

    async def poll():
        tick.set()

    monkeypatch.setattr(bot.control, "sub_sync", sync)
    monkeypatch.setattr(bot, "retry_xray_warm", no_warm)
    monkeypatch.setattr(bot, "notify_poll", poll)
    assert await bot.subs_sync()
    assert calls[-1].startswith("[PROXY ON]")
    now[0] = 102.0
    task = asyncio.create_task(bot.notify_loop(.01))
    try:
        await asyncio.wait_for(tick.wait(), 2)
        assert calls[-1].startswith("[OFF]")
    finally:
        task.cancel()
        await task


async def test_restart_reinstalls_subscriber_source_before_sync_and_keeps_secret_path(tmp_path, monkeypatch):
    bot, _ = prepared_bot(tmp_path)
    original_path = bot.xray.sub_bundle().path()
    port = bot.state.xray.sub_port
    host = bot.state.xray.tunnel_host
    calls = []

    async def up(*args):
        calls.append("tunnel")

    async def install(cfg, chosen, domain):
        assert (chosen, domain) == (port, host)
        calls.append("install")
        return ack(chosen)

    async def sync(cfg, registry, chosen, domain):
        assert (chosen, domain) == (port, host)
        assert next(iter(registry["entries"].values()))["path"] == original_path
        calls.append("sync")
        return ack(chosen, listening=calls.count("sync") > 1)

    monkeypatch.setattr(bot.xray, "call_tunnel_up", up)
    monkeypatch.setattr(bot.control, "sub_install", install)
    monkeypatch.setattr(bot.control, "sub_sync", sync)
    await bot.ensure_subs_warm()
    assert calls == ["tunnel", "install", "sync"]
    assert bot.subs_install_pending and not bot.subs_digest
    assert await bot.subs_sync()
    assert calls == ["tunnel", "install", "sync", "install", "sync"]
    assert not bot.subs_install_pending
    assert bot.store.load().xray.ensure_sub_all() == tuple(original_path.split("/")[1:])


@pytest.mark.parametrize("clear_key", [False, True])
async def test_tunnel_stop_drains_inflight_publication_before_disabling_listener(tmp_path, monkeypatch, clear_key):
    from BOT.xrayrpc import TunnelState

    bot, _ = prepared_bot(tmp_path)
    started, release = asyncio.Event(), asyncio.Event()
    remote = {"listening": True, "events": []}

    async def sync(cfg, registry, port, domain):
        started.set()
        await release.wait()
        remote["listening"] = True
        remote["events"].append("sync")
        return ack(port)

    async def down(cfg):
        remote["events"].append("tunnel-down")
        return TunnelState(installed=True, backend="Running")

    async def stop(cfg, port):
        remote["events"].append("sub-stop")
        remote["listening"] = False
        return ack(port, listening=False)

    monkeypatch.setattr(bot.control, "sub_sync", sync)
    monkeypatch.setattr(bot.control, "tunnel_down", down)
    monkeypatch.setattr(bot.control, "sub_stop", stop)
    active = asyncio.create_task(bot.subs_sync(force=True))
    await asyncio.wait_for(started.wait(), 2)
    shutdown = asyncio.create_task(bot.xray.apply_input(1, "xr_tunnel_key", "-", "") if clear_key else bot.xray.tunnel_action(1, 1, "off"))
    try:
        await asyncio.sleep(.05)
        assert not remote["events"]
    finally:
        release.set()
        await asyncio.wait_for(asyncio.gather(active, shutdown), 5)
    assert remote["events"] == ["sync", "tunnel-down", "sub-stop"]
    assert not remote["listening"]
    assert not bot.state.xray.sub_enabled and not bot.state.xray.tunnel_enabled
    assert not bot.subs_digest and not bot.subs_install_pending
    assert not await bot.subs_sync(force=True)


@pytest.mark.parametrize("clear_key", [False, True])
@pytest.mark.parametrize("failure", ["tunnel", "listener", "active"])
async def test_tunnel_stop_never_claims_unconfirmed_cleanup(tmp_path, monkeypatch, clear_key, failure):
    from BOT.xrayrpc import TunnelState, XrayError

    bot, _ = prepared_bot(tmp_path)
    async def down(cfg):
        if failure == "tunnel":
            raise XrayError("synthetic failure")
        return TunnelState(installed=True, backend="Running")

    async def stop(cfg, port):
        if failure == "listener":
            raise XrayError("synthetic failure")
        return ack(port, listening=True)

    monkeypatch.setattr(bot.control, "tunnel_down", down)
    monkeypatch.setattr(bot.control, "sub_stop", stop)
    if clear_key:
        await bot.xray.apply_input(1, "xr_tunnel_key", "-", "")
        html = bot.sent[-1].to_html()
    else:
        await bot.xray.tunnel_action(1, 1, "off")
        html = bot.rendered[-1].to_html()
    assert bot.xray.tr()("DOM_OFF_UNCONFIRMED") in html
    assert bot.xray.tr()("DOM_OFF_DONE") not in html
    assert bot.state.xray.tunnel_enabled == (failure == "tunnel")
    assert bot.state.xray.sub_enabled
