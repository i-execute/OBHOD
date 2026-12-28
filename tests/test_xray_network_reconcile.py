from __future__ import annotations

import asyncio
import copy
from pathlib import Path
from typing import Any

import pytest

from BOT import network_reconcile, xscreens
from BOT.socks5 import Socks5Config
from BOT.xray import inbound_routing_tag, new_inbound, socks5_endpoint_fingerprint
from BOT.xrayrpc import CoreState, XrayControl, endpoint_proofs
from BOT.panel import PanelError
from tests.fakes import make_bot


SECRET = "private-reconciliation-fixture"


def route(inbound: Any, mode: str, *, endpoint: str | None = None) -> dict[str, Any]:
    return {
        "tag": inbound_routing_tag(inbound), "port": inbound.port, "mode": mode,
        "outbound_id": inbound.id if mode == "proxy" else None,
        "endpoint_fingerprint": endpoint or (socks5_endpoint_fingerprint(inbound.socks5) if mode == "proxy" else ""),
        "endpoint_verified": mode == "proxy" and endpoint is None,
    }


def service(*routes: dict[str, Any], status: str = "active", autostart: bool | None = True, config: str = "valid") -> dict[str, Any]:
    return {"status": status, "autostart": autostart, "quarantined": False, "config": config, "routes": list(routes)}


def absent() -> dict[str, Any]:
    return service(status="absent", autostart=None, config="missing")


class Control:
    def __init__(self, evidence: dict[str, Any]) -> None:
        self.evidence = evidence
        self.calls: list[tuple[Any, ...]] = []
        self.fail_stop = False
        self.fail_probe = False

    def state(self) -> CoreState:
        return CoreState.from_dict({"installed": True, "config_exists": True, "service": "active", "egress": copy.deepcopy(self.evidence), "daemons": {ident: item["status"] for ident, item in self.evidence.get("daemons", {}).items()}})

    async def probe(self, _cfg: Any, expected=None) -> CoreState:
        self.calls.append(("probe",))
        if self.fail_probe:
            raise RuntimeError(SECRET)
        state = self.state()
        if isinstance(self, XrayControl):
            _, fields = endpoint_proofs(expected)
            self.remember_proof_scope(state.egress, fields)
        return state

    async def inbound_stop(self, _cfg: Any, ident: int) -> CoreState:
        self.calls.append(("inbound-stop", ident))
        if self.fail_stop:
            raise RuntimeError(SECRET)
        self.evidence["daemons"][str(ident)].update(status="inactive", autostart=False)
        return self.state()

    async def stop(self, _cfg: Any, *, disable: bool = False) -> CoreState:
        self.calls.append(("stop", disable))
        if self.fail_stop:
            raise RuntimeError(SECRET)
        self.evidence["legacy"].update(status="inactive", autostart=False, quarantined=True)
        return self.state()


def fixture(tmp_path: Path):
    bot = make_bot(tmp_path)
    one = bot.state.xray.add(new_inbound("vless", 23001, "raw", "none"))
    two = bot.state.xray.add(new_inbound("vless", 23002, "raw", "none"))
    for item in (one, two):
        item.enable = True
    one.socks5 = Socks5Config(True, "relay.example.test", 1080, "owner-test", SECRET)
    bot.xray.core = {"config_exists": True, "service": "active", "daemons": {str(one.id): "active"}}
    bot.save()
    return bot, one, two


def configure(bot: Any, evidence: dict[str, Any]) -> Control:
    control = Control(evidence)
    bot.xray.control = control
    return control


def check(bot: Any) -> None:
    asyncio.run(bot.ensure_xray_warm())


def test_fresh_probe_quarantines_only_the_bad_daemon(tmp_path: Path) -> None:
    bot, one, two = fixture(tmp_path)
    control = configure(bot, {"legacy": absent(), "daemons": {
        str(one.id): service(route(one, "direct")), str(two.id): service(route(two, "direct")),
    }})
    check(bot)
    assert control.calls == [("probe",), ("inbound-stop", one.id), ("probe",)]
    assert bot.xray.network_route_status == {one.id: "blocked"}
    assert bot.xray.get(one.id).socks5.password == SECRET
    assert bot.xray.get(two.id).enable is True
    assert next(item for item in bot.store.load().xray.inbounds if item.id == one.id).socks5.enabled is True
    html = xscreens.network_screen(bot.xray.view(), one).to_html()
    assert bot.tr()("XR_NETWORK_RUNTIME_BLOCKED") in html and bot.tr()("XR_NETWORK_CONFIGURED") in html
    assert SECRET not in html
    assert bot.tr()("XR_NETWORK_RUNTIME_BLOCKED") in xscreens.inbound_screen(bot.xray.view(), one).to_html()


def test_matching_proxy_and_remote_proxy_under_local_direct(tmp_path: Path) -> None:
    bot, one, two = fixture(tmp_path)
    control = configure(bot, {"legacy": absent(), "daemons": {
        str(one.id): service(route(one, "proxy")), str(two.id): service(route(two, "proxy", endpoint="b" * 64)),
    }})
    check(bot)
    assert control.calls == [("probe",)]
    assert bot.xray.network_route_status == {one.id: "verified", two.id: "mismatch"}
    assert bot.xray.get(two.id).socks5.enabled is False
    assert bot.tr()("XR_NETWORK_ACTIVE") in xscreens.network_screen(bot.xray.view(), one).to_html()
    assert bot.tr()("XR_NETWORK_RUNTIME_MISMATCH") in xscreens.network_screen(bot.xray.view(), two).to_html()


def test_legacy_endpoint_changed_quarantines_shared_service(tmp_path: Path) -> None:
    bot, one, two = fixture(tmp_path)
    control = configure(bot, {"legacy": service(route(one, "proxy", endpoint="a" * 64), route(two, "direct")), "daemons": {}})
    check(bot)
    assert control.calls == [("probe",), ("stop", True), ("probe",)]
    assert bot.xray.network_route_status == {one.id: "blocked"}
    assert all(item.enable for item in bot.state.xray.inbounds)


def test_explicit_legacy_blackhole_needs_no_shared_service_stop(tmp_path: Path) -> None:
    bot, one, two = fixture(tmp_path)
    control = configure(bot, {"legacy": service(route(one, "blocked"), route(two, "direct")), "daemons": {}})
    check(bot)
    assert control.calls == [("probe",)]
    assert bot.xray.network_route_status == {one.id: "blocked"}


def test_safe_daemon_not_quarantined_when_duplicate_legacy_path_unsafe(tmp_path: Path) -> None:
    bot, one, two = fixture(tmp_path)
    control = configure(bot, {"legacy": service(route(one, "direct")), "daemons": {
        str(one.id): service(route(one, "proxy")), str(two.id): service(route(two, "direct")),
    }})
    check(bot)
    assert control.calls == [("probe",), ("stop", True), ("probe",)]
    assert bot.xray.network_route_status == {one.id: "verified"}


@pytest.mark.parametrize("config", ["invalid", "missing", "ambiguous"])
def test_unknown_target_configuration_stops_only_target_daemon(tmp_path: Path, config: str) -> None:
    bot, one, two = fixture(tmp_path)
    control = configure(bot, {"legacy": absent(), "daemons": {
        str(one.id): service(config=config), str(two.id): service(route(two, "direct")),
    }})
    check(bot)
    assert control.calls == [("probe",), ("inbound-stop", one.id), ("probe",)]
    assert bot.xray.network_route_status == {one.id: "blocked"}


def test_failed_stop_remains_explicit_mismatch_no_secret(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    bot, one, _two = fixture(tmp_path)
    control = configure(bot, {"legacy": absent(), "daemons": {str(one.id): service(route(one, "direct"))}})
    control.fail_stop = True
    check(bot)
    assert control.calls == [("probe",), ("inbound-stop", one.id), ("probe",)]
    assert bot.xray.network_route_status == {one.id: "mismatch"}
    assert SECRET not in caplog.text


def test_probe_failed_ignores_stale_cache_and_does_not_guess_stop(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    bot, one, _two = fixture(tmp_path)
    control = configure(bot, {"legacy": absent(), "daemons": {str(one.id): service(route(one, "proxy"))}})
    control.fail_probe = True
    check(bot)
    assert control.calls == [("probe",)]
    assert bot.xray.network_route_status == {one.id: "unverified"}
    assert bot.xray_warmed is False and SECRET not in caplog.text


def test_missing_route_evidence_uses_only_proven_deployment_identity(tmp_path: Path) -> None:
    _bot, one, two = fixture(tmp_path)
    status, daemons, legacy = network_reconcile.reconciliation([one, two], {}, {"daemons": {str(one.id): "active", str(two.id): "active"}, "config_exists": True})
    assert status == {one.id: "mismatch"} and daemons == {one.id} and legacy is False


class ProtectedControl(Control, XrayControl):
    async def inbound_apply(self, *_args: Any, **_kwargs: Any) -> CoreState:
        self.calls.append(("apply",))
        return self.state()

    async def apply(self, *_args: Any, **_kwargs: Any) -> CoreState:
        self.calls.append(("apply",))
        return self.state()

    async def restart(self, *_args: Any, **_kwargs: Any) -> CoreState:
        self.calls.append(("restart",))
        return self.state()


def test_failed_quarantine_prevents_ordinary_inbound_repair(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, one, two = fixture(tmp_path)
    monkeypatch.setattr("BOT.network_panel.geteuid", lambda: 0)
    control = ProtectedControl({"legacy": absent(), "daemons": {str(one.id): service(route(one, "direct")), str(two.id): service(route(two, "direct"))}})
    control.fail_stop = True
    bot.xray.control = control
    with pytest.raises(PanelError):
        asyncio.run(bot.xray.deploy_inbound_daemon(one))
    assert ("inbound-stop", one.id) in control.calls
    assert ("apply",) not in control.calls
    assert ("inbound-stop", two.id) not in control.calls
    assert bot.store.load().xray.inbound(one.id).socks5.enabled


def test_legacy_raw_restart_requires_verified_proxy_even_after_quarantine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, one, two = fixture(tmp_path)
    monkeypatch.setattr("BOT.network_panel.geteuid", lambda: 0)
    control = ProtectedControl({"legacy": service(route(one, "direct"), route(two, "direct")), "daemons": {}})
    bot.xray.control = control
    with pytest.raises(PanelError):
        asyncio.run(bot.xray.require_protected_route_safe(raw_restart=True))
    assert control.calls == [("probe",), ("stop", True), ("probe",)]
    assert bot.xray.network_route_status[one.id] == "blocked"
    asyncio.run(bot.xray.require_protected_route_safe())
    assert control.calls[-1] == ("probe",)


def test_disabled_proxy_blocks_raw_restart_but_verified_absence_allows_apply(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, one, two = fixture(tmp_path)
    one.enable = False
    monkeypatch.setattr("BOT.network_panel.geteuid", lambda: 0)
    control = ProtectedControl({"legacy": service(route(two, "direct"), status="inactive", autostart=False), "daemons": {}})
    bot.xray.control = control
    asyncio.run(bot.xray.require_protected_route_safe())
    assert bot.xray.network_route_status[one.id] == "blocked"
    with pytest.raises(PanelError):
        asyncio.run(bot.xray.require_protected_route_safe(raw_restart=True))
    assert control.calls == [("probe",), ("probe",)]


def test_saved_proxy_reconciles_before_telegram_boot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, one, _two = fixture(tmp_path)
    order = []

    async def reconcile(**_kwargs: Any) -> bool:
        order.append("reconcile")
        return True

    async def boot() -> Any:
        order.append("boot")
        raise RuntimeError("no Telegram in fixture")

    monkeypatch.setattr(bot.xray, "reconcile_network_startup", reconcile)
    monkeypatch.setattr(bot, "boot", boot)
    with pytest.raises(RuntimeError, match="no Telegram"):
        asyncio.run(bot.run())
    assert order == ["reconcile", "boot"]
    assert one.socks5.enabled


@pytest.mark.asyncio
@pytest.mark.parametrize("initial", [True, False])
async def test_fallback_disable_reconciles_direct_drift_without_false_ack(tmp_path, monkeypatch, initial):
    bot, one, two = fixture(tmp_path)
    one.socks5.fallback_enabled = initial
    bot.save()
    bot = make_bot(tmp_path)
    one, two = bot.state.xray.inbounds
    evidence = Control({"legacy": absent(), "daemons": {
        str(one.id): service(route(one, "direct")), str(two.id): service(route(two, "direct")),
    }})
    control = XrayControl()
    bot.xray.control = control
    monkeypatch.setattr("BOT.network_panel.geteuid", lambda: 0)
    monkeypatch.setattr(control, "probe", evidence.probe)
    monkeypatch.setattr(control, "inbound_stop", evidence.inbound_stop)
    monkeypatch.setattr(control, "stop", evidence.stop)
    evidence.fail_stop = True
    assert not await bot.xray.set_network_fallback(one, False)
    assert evidence.evidence["daemons"][str(one.id)]["status"] == "active"
    assert bot.store.load().xray.inbound(one.id).socks5.fallback_enabled is False
    evidence.fail_stop = False
    assert await bot.xray.set_network_fallback(one, False)
    assert evidence.evidence["daemons"][str(one.id)]["status"] == "inactive"
    assert evidence.evidence["daemons"][str(two.id)]["status"] == "active"
    assert [call for call in evidence.calls if call[0] != "probe"] == [("inbound-stop", one.id), ("inbound-stop", one.id)]
