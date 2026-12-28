from __future__ import annotations

import asyncio
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from BOT import network_reconcile
from BOT.socks5 import Socks5Config
from BOT.xray import inbound_routing_tag, new_inbound, socks5_endpoint_fingerprint
from BOT.xrayrpc import CoreState, XrayControl, XrayError, endpoint_proofs
from tests.fakes import make_bot


@pytest.fixture(autouse=True)
def mock_root_identity(monkeypatch):
    monkeypatch.setattr("BOT.network_panel.geteuid", lambda: 0)


def route(inbound: Any, mode: str, *, port: int | None = None) -> dict[str, Any]:
    return {
        "tag": inbound_routing_tag(inbound),
        "port": inbound.port if port is None else port,
        "mode": mode,
        "outbound_id": inbound.id if mode == "proxy" else None,
        "endpoint_fingerprint": socks5_endpoint_fingerprint(inbound.socks5) if mode == "proxy" else "",
        "endpoint_verified": mode == "proxy",
    }


def service(*routes: dict[str, Any], status: str = "active", autostart: bool = True, config: str = "valid", quarantined: bool = False) -> dict[str, Any]:
    return {"status": status, "autostart": autostart, "config": config, "quarantined": quarantined, "routes": list(routes)}


class GuardedControl(XrayControl):
    def __init__(self, bot: Any, evidence: dict[str, Any], *, stop_fails: bool = False) -> None:
        self.bot = bot
        self.evidence = evidence
        self.stop_fails = stop_fails
        self.events: list[tuple[Any, ...]] = []

    async def call(self, *args: Any, **kwargs: Any) -> Any:
        raise AssertionError("all agent operations must use the in-memory fixture")

    def snapshot(self) -> CoreState:
        daemons = self.evidence["daemons"]
        legacy = self.evidence["legacy"]
        statuses = {ident: detail["status"] for ident, detail in daemons.items()}
        ports = [item.port for item in self.bot.state.xray.inbounds if item.enable]
        if self.bot.state.xray.api_enabled:
            ports.append(self.bot.state.xray.api_port)
        return CoreState.from_dict({
            "installed": True, "config_exists": True, "service": legacy["status"] if not daemons else ("active" if "active" in statuses.values() else "inactive"),
            "daemons": statuses, "ports": ports, "listening": ports if "active" in statuses.values() or legacy["status"] == "active" else [],
            "egress": copy.deepcopy(self.evidence),
        })

    async def probe(self, _cfg: Any, expected=None) -> CoreState:
        self.events.append(("probe",))
        state = self.snapshot()
        _, fields = endpoint_proofs(expected)
        self.remember_proof_scope(state.egress, fields)
        return state

    async def inbound_stop(self, _cfg: Any, inbound_id: int) -> CoreState:
        self.events.append(("stop-inbound", inbound_id))
        if self.stop_fails:
            raise XrayError("test durable stop failure", "stop_failed")
        self.evidence["daemons"][str(inbound_id)].update(status="inactive", autostart=False)
        return self.snapshot()

    async def stop(self, _cfg: Any, *, disable: bool = False) -> CoreState:
        self.events.append(("stop-legacy", disable))
        if self.stop_fails:
            raise XrayError("test durable stop failure", "stop_failed")
        self.evidence["legacy"].update(status="inactive", autostart=False, quarantined=disable)
        return self.snapshot()

    async def restart(self, _cfg: Any) -> CoreState:
        self.events.append(("raw-restart",))
        return self.snapshot()

    async def test_config(self, _cfg: Any, config: str) -> tuple[bool, str]:
        self.events.append(("test",))
        json.loads(config)
        return True, "OK"

    async def inbound_apply(self, _cfg: Any, inbound_id: int, config: str, **_kwargs: Any) -> CoreState:
        stored = next(item for item in self.bot.store.load().xray.inbounds if item.id == inbound_id).socks5.enabled
        target = self.evidence["daemons"][str(inbound_id)]
        payload = json.loads(config)
        proxy = any(item.get("protocol") == "socks" for item in payload["outbounds"])
        self.events.append(("apply-inbound", inbound_id, stored, proxy, target["status"], target["autostart"]))
        if proxy:
            raise XrayError("simulated failed new route", "start_failed")
        return self.snapshot()

    async def apply(self, _cfg: Any, config: str, **_kwargs: Any) -> CoreState:
        payload = json.loads(config)
        proxy = any(item.get("protocol") == "socks" for item in payload["outbounds"])
        self.events.append(("apply-legacy", proxy, self.evidence["legacy"]["status"], self.evidence["legacy"]["autostart"]))
        raise XrayError("simulated failed new route", "start_failed")


def setup(tmp_path: Path, *, legacy: bool = False, stop_fails: bool = False):
    bot = make_bot(tmp_path)
    inbound = bot.state.xray.add(new_inbound("vless", 23741, "raw", "none"))
    inbound.enable = True
    inbound.socks5 = Socks5Config(True, "relay.example.invalid", 1080, "test-user", "test-password")
    bot.save()
    absent = service(status="absent", autostart=False, config="missing")
    evidence = {"legacy": service(route(inbound, "direct")) if legacy else absent, "daemons": {} if legacy else {str(inbound.id): service(route(inbound, "direct"))}}
    control = GuardedControl(bot, evidence, stop_fails=stop_fails)
    bot.xray.control = control
    bot.xray.core = {"config_exists": True, "installed": True, "service": "active", "daemons": {str(inbound.id): "active"} if not legacy else {}}

    async def mock_probe(_candidate: Any, **_kwargs: Any) -> None:
        return None

    bot.xray._socks5_probe = mock_probe
    return bot, inbound, control


def test_stale_daemon_with_old_port_but_same_tag_is_quarantined(tmp_path: Path) -> None:
    bot, inbound, _control = setup(tmp_path)
    stale_id = inbound.id + 100
    proof = {"legacy": service(status="absent", autostart=False, config="missing"), "daemons": {
        str(inbound.id): service(route(inbound, "proxy")),
        str(stale_id): service(route(inbound, "direct", port=inbound.port + 1)),
    }}
    statuses, stop_daemons, stop_legacy = network_reconcile.reconciliation(bot.state.xray.inbounds, proof)
    assert statuses == {inbound.id: "mismatch"}
    assert stop_daemons == {stale_id}
    assert not stop_legacy


def test_persisted_proxy_repair_must_not_apply_over_unquarantined_direct(tmp_path: Path) -> None:
    bot, inbound, control = setup(tmp_path, stop_fails=True)
    candidate = Socks5Config(True, "other.example.invalid", 1081)

    error = asyncio.run(bot.xray._commit_socks5_config(inbound, candidate))

    assert error
    assert not any(event[0] == "apply-inbound" for event in control.events)
    assert any(event[0] == "stop-inbound" for event in control.events)
    assert bot.store.load().xray.inbounds[0].socks5.enabled


def test_legacy_restart_refuses_unquarantined_direct_for_persisted_proxy(tmp_path: Path) -> None:
    bot, inbound, control = setup(tmp_path, legacy=True, stop_fails=True)

    asyncio.run(bot.xray.core_action(7, 42, "restart", ""))

    assert not any(event[0] in ("raw-restart", "apply-legacy") for event in control.events)
    assert any(event[0] == "stop-legacy" for event in control.events)
    assert bot.store.load().xray.inbounds[0].socks5.enabled


def test_explicit_direct_persists_owner_selection_before_live_apply(tmp_path: Path) -> None:
    bot, inbound, control = setup(tmp_path)
    error = asyncio.run(bot.xray._commit_socks5_config(inbound, Socks5Config()))

    assert not error
    applied = [event for event in control.events if event[0] == "apply-inbound"]
    assert len(applied) == 1
    assert applied[0][2:4] == (False, False)
    assert not bot.store.load().xray.inbounds[0].socks5.enabled



def test_quarantined_legacy_marker_never_allows_raw_direct_restart(tmp_path: Path) -> None:
    bot, inbound, control = setup(tmp_path, legacy=True)
    control.evidence["legacy"].update(status="inactive", autostart=False, quarantined=True)

    asyncio.run(bot.xray.core_action(7, 42, "restart", ""))

    assert ("raw-restart",) not in control.events
    assert all(event[1:] == (True, "inactive", False) for event in control.events if event[0] == "apply-legacy")
    assert bot.store.load().xray.inbounds[0].socks5.enabled


def test_concurrent_repair_deduplicates_and_only_applies_after_durable_stop(tmp_path: Path) -> None:
    bot, inbound, control = setup(tmp_path)
    candidate = Socks5Config(True, "other.example.invalid", 1081)

    async def run():
        entered = asyncio.Event()
        release = asyncio.Event()
        probes = []

        async def hold(_candidate: Any, **_kwargs: Any) -> None:
            probes.append(1)
            entered.set()
            await release.wait()

        bot.xray._socks5_probe = hold
        first = asyncio.create_task(bot.xray.commit_socks5_config(7, 42, inbound, candidate))
        await asyncio.wait_for(entered.wait(), 2)
        second = asyncio.create_task(bot.xray.commit_socks5_config(7, 43, inbound, candidate))
        await asyncio.wait_for(second, 2)
        release.set()
        await asyncio.wait_for(first, 2)
        assert len(probes) == 1

    asyncio.run(run())

    assert any(event[0] == "stop-inbound" for event in control.events)
    assert all(event[4:] == ("inactive", False) for event in control.events if event[0] == "apply-inbound")
    assert bot.store.load().xray.inbounds[0].socks5.enabled
    assert not bot.xray.socks5_pending



def test_proven_absence_allows_first_deployment_of_saved_proxy(tmp_path: Path) -> None:
    bot, inbound, control = setup(tmp_path)
    inbound.enable = False
    bot.save()
    control.evidence["daemons"] = {}
    control.evidence["legacy"] = service(status="absent", autostart=False, config="missing")

    asyncio.run(bot.xray.require_protected_route_safe([inbound]))

    assert bot.xray.network_route_status[inbound.id] == "blocked"
    assert control.events == [("probe",)]


def test_disabled_saved_proxy_never_raw_restarts_existing_direct_legacy(tmp_path: Path) -> None:
    bot, inbound, control = setup(tmp_path, legacy=True)
    inbound.enable = False
    bot.save()
    control.evidence["legacy"].update(status="inactive", autostart=False)
    assert not control.evidence["legacy"]["quarantined"]

    asyncio.run(bot.xray.core_action(7, 42, "restart", ""))

    assert ("raw-restart",) not in control.events
    assert bot.store.load().xray.inbounds[0].socks5.enabled


def test_transient_failed_quarantine_retries_until_verified_blocked(tmp_path: Path) -> None:
    bot, inbound, control = setup(tmp_path, stop_fails=True)

    async def run():
        await bot.ensure_xray_warm()
        assert not bot.xray_warmed
        assert bot.xray.network_route_status[inbound.id] == "mismatch"

        await bot.retry_xray_warm()
        assert not bot.xray_warmed
        failed_calls = list(control.events)
        control.stop_fails = False
        await bot.retry_xray_warm()
        assert control.events == failed_calls

        bot.quiet_marks["xray_route_warm_retry"] -= 121.0
        async with bot.action_lock():
            await bot.retry_xray_warm()
        assert control.events == failed_calls

        await bot.retry_xray_warm()
        assert bot.xray_warmed
        assert bot.xray.network_route_status[inbound.id] == "blocked"
        assert control.evidence["daemons"][str(inbound.id)]["autostart"] is False
        completed_calls = list(control.events)
        await bot.retry_xray_warm()
        assert control.events == completed_calls

    asyncio.run(run())


def test_startup_cancellation_waits_for_inflight_durable_stop(tmp_path: Path) -> None:
    bot, inbound, control = setup(tmp_path)
    original_stop = control.inbound_stop

    async def run():
        entered = asyncio.Event()
        release = asyncio.Event()

        async def hold_stop(cfg, ident):
            entered.set()
            await release.wait()
            return await original_stop(cfg, ident)

        control.inbound_stop = hold_stop
        task = asyncio.create_task(bot.ensure_xray_warm())
        await asyncio.wait_for(entered.wait(), 2)
        task.cancel()
        await asyncio.sleep(0)
        assert not task.done()
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 2)
        assert not bot.xray_warmed
        assert control.evidence["daemons"][str(inbound.id)]["status"] == "inactive"
        assert control.evidence["daemons"][str(inbound.id)]["autostart"] is False
        await bot.ensure_xray_warm()
        assert bot.xray_warmed

    asyncio.run(run())
