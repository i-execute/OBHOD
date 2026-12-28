from __future__ import annotations

import asyncio
import copy
import json
from types import SimpleNamespace

import pytest

from BOT.proxy_health import EgressIdentity, HealthMonitor, ProbeResult, RouteTarget, country_code, public_ipv4
from BOT.socks5 import Socks5Config
from BOT.proxy_health_runtime import ProxyHealthRuntime
from BOT import network_reconcile
from BOT.xray import XrayState, inbound_daemon_config, new_inbound, fallback_outbound_tag
from Storage.remote.xray_agent import classify_egress_config
from BOT.xrayrpc import parse_egress_route


P = EgressIdentity("8.8.8.8", "DE")
D = EgressIdentity("1.1.1.1", "NL")
SECRET = "not-for-log-private-credential"


class Harness:
    def __init__(self) -> None:
        self.now = 100.0
        self.results = {"a": ProbeResult(P), "b": ProbeResult(P)}
        self.direct_result = ProbeResult(D)
        self.modes = {"a": "proxy", "b": "proxy", "c": "direct"}
        self.fallback = {"a": False, "b": False}
        self.calls = []
        self.emitted = []
        self.direct_calls = 0
        self.commit = True
        self.monitor = HealthMonitor(self.proxy, self.direct, self.apply, self.publish, monotonic=lambda: self.now)

    async def proxy(self, target):
        value = self.results[target.route_id]
        if isinstance(value, Exception):
            raise value
        return value

    async def direct(self):
        self.direct_calls += 1
        return self.direct_result

    async def apply(self, target, mode):
        self.calls.append((target.route_id, mode))
        if self.commit:
            self.modes[target.route_id] = mode
        return self.commit

    async def publish(self, route_id, result):
        self.emitted.append((route_id, result))

    def targets(self, *routes):
        return [RouteTarget(route, object() if route != "c" else None, self.fallback.get(route, False), self.modes[route], True, "rev-" + route) for route in routes]

    async def cycle(self, *routes):
        return await self.monitor.run_once(self.targets(*routes))


@pytest.mark.asyncio
async def test_default_failclosed_and_two_consecutive_recoveries():
    h = Harness()
    initial = await h.cycle("a", "b")
    assert initial["a"].mode == "proxy" and initial["a"].egress == P
    assert h.calls == [] and h.direct_calls == 0
    expiry = initial["a"].valid_until
    h.results["a"] = None
    h.now += 20
    tolerated = (await h.cycle("a", "b"))["a"]
    assert tolerated.mode == "proxy" and tolerated.valid_until == expiry
    h.now += 20
    down = await h.cycle("a", "b")
    assert down["a"].mode == "off" and down["a"].status == "down" and down["a"].egress is None
    assert down["b"].mode == "proxy" and down["b"].egress == P
    assert h.calls == [("a", "off")] and h.direct_calls == 0
    h.results["a"] = ProbeResult(P)
    assert (await h.cycle("a", "b"))["a"].mode == "off"
    recovered = await h.cycle("a", "b")
    assert recovered["a"].mode == "proxy" and recovered["a"].egress == P
    assert h.calls == [("a", "off"), ("a", "proxy")]


@pytest.mark.asyncio
async def test_explicit_direct_fallback_recovery_and_country_switch():
    h = Harness()
    h.fallback["a"] = True
    assert (await h.cycle("a"))["a"].egress == P
    h.results["a"] = None
    await h.cycle("a")
    route = (await h.cycle("a"))["a"]
    assert route.mode == "direct" and route.egress == D and route.status == "down"
    assert h.direct_calls == 1 and h.calls == [("a", "direct")]
    h.direct_result = ProbeResult(None)
    assert (await h.cycle("a"))["a"].egress is None
    h.results["a"] = ProbeResult(None)
    assert (await h.cycle("a"))["a"].mode == "direct"
    h.results["a"] = ProbeResult(P)
    assert (await h.cycle("a"))["a"].mode == "direct"
    assert (await h.cycle("a"))["a"].mode == "proxy"
    assert h.calls == [("a", "direct"), ("a", "proxy")]


@pytest.mark.asyncio
async def test_partial_udp_or_ip_provider_failure_does_not_send_direct():
    h = Harness()
    h.fallback["a"] = True
    await h.cycle("a")
    for _ in range(10):
        h.results["a"] = ProbeResult(EgressIdentity(P.ip), False)
        health = (await h.cycle("a"))["a"]
        assert health.mode == "proxy" and health.status == "up" and health.udp_ok is False and health.egress.country is None
    for _ in range(10):
        h.results["a"] = ProbeResult(None, True)
        health = (await h.cycle("a"))["a"]
        assert health.mode == "proxy" and health.status == "unknown" and health.egress is None
    assert h.calls == [] and h.direct_calls == 0


@pytest.mark.asyncio
async def test_failed_apply_never_claims_direct_egress():
    h = Harness()
    h.fallback["a"] = True
    h.commit = False
    await h.cycle("a")
    h.results["a"] = None
    await h.cycle("a")
    route = (await h.cycle("a"))["a"]
    assert route.mode == "proxy" and route.desired_mode == "direct" and route.transition_failed
    assert route.egress is None and h.direct_calls == 0


@pytest.mark.asyncio
async def test_unverified_restart_and_unauthorized_direct_guard():
    h = Harness()
    target = RouteTarget("a", object(), False, None, False, "revision")
    h.commit = False
    health = (await h.monitor.run_once([target]))["a"]
    assert health.mode == "off" and health.egress is None and health.transition_failed
    assert h.calls == [("a", "off")]
    h.modes["a"] = "direct"
    h.results["a"] = None
    h.calls.clear()
    route = (await h.cycle("a"))["a"]
    assert route.policy_violation and route.egress is None and h.direct_calls == 0
    assert h.calls == [("a", "off"), ("a", "off")]


@pytest.mark.asyncio
async def test_timeout_secret_redaction_duplicate_and_deleted_routes(caplog):
    h = Harness()
    h.results["a"] = RuntimeError(SECRET)
    await h.cycle("a")
    assert SECRET not in caplog.text
    with pytest.raises(ValueError, match="duplicate"):
        await h.monitor.run_once(h.targets("a", "a"))
    await h.cycle()
    assert h.emitted[-1] == ("a", None)
    calls = []
    async def slow(_):
        await asyncio.sleep(10)
    async def direct():
        raise AssertionError("must not probe direct")
    async def apply(target, mode):
        calls.append((target.route_id, mode))
        return True
    monitor = HealthMonitor(slow, direct, apply, probe_timeout=0.01, failure_threshold=1)
    route = (await monitor.run_once([RouteTarget("x", SECRET, False, "proxy")]))["x"]
    assert route.mode == "off" and calls == [("x", "off")]
    assert SECRET not in repr(RouteTarget("x", SECRET, False, "proxy"))


@pytest.mark.asyncio
async def test_direct_observation_shared_and_expired_identity_not_renewed():
    h = Harness()
    h.modes["d"] = "direct"
    rows = await h.monitor.run_once([RouteTarget("c", active_mode="direct"), RouteTarget("d", active_mode="direct")])
    assert rows["c"].egress == rows["d"].egress == D and h.direct_calls == 1
    initial = (await h.cycle("a"))["a"]
    h.now = initial.valid_until + 1
    h.results["a"] = None
    route = (await h.cycle("a"))["a"]
    assert route.egress is None and route.status == "unknown"


@pytest.mark.parametrize("value", ["127.0.0.1", "0.0.0.0", "10.0.0.1", "192.168.10.1", "100.64.1.2", "198.51.100.1", "224.0.0.1", "240.0.0.1", "::1", "2001:4860:4860::8888", "8.8.8.8\n", 123])
def test_egress_rejects_nonpublic_ipv4(value):
    with pytest.raises(ValueError):
        public_ipv4(value)


@pytest.mark.parametrize("value,expected", [("de", "DE"), ("XK", None), ("ZZ", None), ("N1", None), (" US", None), ({}, None)])
def test_country_is_exact_iso_alpha2(value, expected):
    assert country_code(value) == expected


def test_runtime_route_configures_private_scoped_ipv4_fallback_and_off():
    state = XrayState()
    one = state.add(new_inbound("vless", 23001, "raw", "none"))
    two = state.add(new_inbound("vless", 23002, "raw", "none"))
    one.enable = two.enable = True
    one.socks5 = Socks5Config(True, "relay.example.test", 1080, "auth", SECRET, True, True, "direct")
    config = json.loads(inbound_daemon_config(one))
    assert SECRET not in json.dumps(config)
    assert any(item["tag"] == fallback_outbound_tag(one.id) and item["streamSettings"]["sockopt"]["domainStrategy"] == "ForceIPv4" for item in config["outbounds"])
    verdict, routes = classify_egress_config(config, single=True)
    assert verdict == "valid" and routes[0]["mode"] == "direct" and routes[0]["guarded"] is True
    parsed = parse_egress_route(routes[0])
    assert parsed == routes[0]
    evidence = {"daemons": {str(one.id): {"status": "active", "autostart": True, "config": "valid", "routes": routes}}}
    result, stops, legacy = network_reconcile.reconciliation([one, two], evidence)
    assert result == {one.id: "fallback"} and not stops and not legacy
    damaged = copy.deepcopy(config)
    damaged["routing"]["rules"] = [rule for rule in damaged["routing"]["rules"] if rule.get("ip") != ["::/0"]]
    assert classify_egress_config(damaged, single=True)[0] == "ambiguous"
    damaged = copy.deepcopy(evidence)
    damaged["daemons"][str(one.id)]["routes"][0].pop("guarded")
    assert network_reconcile.reconciliation([one], damaged)[1] == {one.id}
    one.socks5.fallback_enabled = False
    assert network_reconcile.reconciliation([one], evidence)[1] == {one.id}
    one.socks5.active_mode = "off"
    verdict, routes = classify_egress_config(json.loads(inbound_daemon_config(one)), single=True)
    assert verdict == "valid" and routes[0]["mode"] == "blocked"
    assert all(item.get("tag") != fallback_outbound_tag(one.id) for item in json.loads(inbound_daemon_config(one))["outbounds"])


@pytest.mark.asyncio
async def test_runtime_requires_current_revision_after_proxy_probe():
    state = XrayState()
    inbound = state.add(new_inbound("vless", 23001, "raw", "none"))
    inbound.enable = True
    inbound.socks5 = Socks5Config(True, "relay.example.test", 1080, "auth", SECRET, True, True)
    calls = []
    async def apply(_inbound, mode):
        calls.append(mode)
        return True
    panel = SimpleNamespace(state=state, socks5_pending=set(), network_route_status={inbound.id: "verified"}, apply_network_health_mode=apply)
    lock = asyncio.Lock()
    ft = SimpleNamespace(state=SimpleNamespace(installed=False, running=False))
    bot = SimpleNamespace(xray=panel, freeturn=ft, action_lock=lambda: lock)
    runtime = ProxyHealthRuntime(bot)
    target = runtime._snapshot()[0]
    inbound.socks5.password = SECRET + "-changed"
    assert not await runtime._apply(target, "direct")
    assert not calls
    inbound.socks5.fallback_enabled = False
    current = runtime._snapshot()[0]
    assert not await runtime._apply(current, "direct")
    assert not calls
    inbound.socks5.fallback_enabled = True
    current = runtime._snapshot()[0]
    assert await runtime._apply(current, "direct")
    assert calls == ["direct"]
