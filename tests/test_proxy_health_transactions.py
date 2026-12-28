from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from BOT.freeturn import FtConfig, FtState
from BOT.socks5 import Socks5Config
from BOT.store import StoreError
from BOT.xray import new_inbound, fallback_outbound_tag
from BOT.xrayrpc import XrayControl, CoreState
from BOT.proxy_health_runtime import ProxyHealthRuntime
from Storage.remote import freeturn_agent as remote
from tests.fakes import make_bot
from tests.test_freeturn_tproxy import load_agent, prepare_main


SECRET = "not-for-log-private-credential"
PEER = "A" * 43 + "="
WG_NET = "10.13.13.0/24"


def proxy(fallback=True, active_mode=""):
    return Socks5Config(True, "relay.example.test", 1080, "auth", SECRET, True, fallback, active_mode)


@pytest.mark.asyncio
async def test_xray_direct_fallback_scoped_and_off_without_probe(tmp_path):
    bot = make_bot(tmp_path)
    one = bot.state.xray.add(new_inbound("vless", 23001, "raw", "none"))
    two = bot.state.xray.add(new_inbound("vless", 23002, "raw", "none"))
    one.enable = two.enable = True
    one.socks5 = proxy()
    two.socks5 = proxy(fallback=False)
    bot.save()
    assert await bot.xray.apply_network_health_mode(one, "direct")
    assert one.socks5.effective_mode == "direct" and one.socks5.enabled and one.socks5.password == SECRET
    assert two.socks5.effective_mode == "proxy" and not two.socks5.fallback_enabled
    applies = [call for call in bot.xray.control.calls if call[0] == "inbound-apply"]
    assert len(applies) == 1 and applies[0][1] == str(one.id)
    assert any(item["tag"] == fallback_outbound_tag(one.id) for item in json.loads(applies[0][2])["outbounds"])
    persisted = bot.store.load().xray.inbound(one.id)
    assert persisted.socks5.active_mode == "direct" and persisted.socks5.fallback_enabled is True
    assert await bot.xray.set_network_fallback(one, False)
    assert one.socks5.effective_mode == "off" and not one.socks5.fallback_enabled and one.socks5.enabled
    assert bot.store.load().xray.inbound(one.id).socks5.effective_mode == "off"
    assert not await bot.xray.apply_network_health_mode(one, "direct")
    assert await bot.xray.apply_network_health_mode(one, "proxy")
    assert one.socks5.effective_mode == "proxy" and two.socks5.effective_mode == "proxy"
    assert all(call[1] == str(one.id) for call in bot.xray.control.calls if call[0] == "inbound-apply")


@pytest.mark.asyncio
async def test_xray_failed_save_never_applies_direct_and_failed_direct_rolls_back(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    inbound = bot.state.xray.add(new_inbound("vless", 23001, "raw", "none"))
    inbound.enable = True
    inbound.socks5 = proxy()
    bot.save()
    orig_save = bot.xray.save
    def fail_save():
        raise StoreError("fixture save failure")
    monkeypatch.setattr(bot.xray, "save", fail_save)
    assert not await bot.xray.apply_network_health_mode(inbound, "direct")
    assert inbound.socks5.effective_mode == "proxy"
    assert not [call for call in bot.xray.control.calls if call[0] == "inbound-apply"]
    monkeypatch.setattr(bot.xray, "save", orig_save)
    original = bot.xray.control.inbound_apply
    async def fail_direct(cfg, ident, text, **kw):
        if any(item.get("tag") == fallback_outbound_tag(inbound.id) for item in json.loads(text)["outbounds"]):
            raise RuntimeError(SECRET)
        return await original(cfg, ident, text, **kw)
    monkeypatch.setattr(bot.xray.control, "inbound_apply", fail_direct)
    assert not await bot.xray.apply_network_health_mode(inbound, "direct")
    assert inbound.socks5.effective_mode == "proxy" and bot.store.load().xray.inbound(inbound.id).socks5.effective_mode == "proxy"
    assert [call for call in bot.xray.control.calls if call[0] == "inbound-apply"]


class FtFake:
    def __init__(self):
        self.mode = "proxy"
        self.calls = []
        self.ipv4_only = True
        self.fail_mode = ""
        self.block_failures = 0
        self.running = True

    async def turn_listener_scope(self):
        return ("active", FtConfig().listen_port, "systemd", "new", "udp") if self.running else ("inactive",0,"","","")

    async def probe(self):
        remote_proxy = self.mode in {"proxy", "blocked"}
        config = FtConfig(egress="proxy" if remote_proxy else "direct", socks5=proxy() if remote_proxy else Socks5Config())
        status = {"mode": self.mode, "ready": self.mode != "blocked"}
        if remote_proxy:
            status.update(host=config.socks5.host, port=config.socks5.port, auth=True, udp_supported=True, endpoint_verified=True)
        elif self.ipv4_only:
            status["ipv4_only"] = True
        return FtState(installed=True, running=self.running, config=config, egress_status=status)

    async def set_egress(self, plan):
        mode = plan.effective_egress
        self.calls.append(mode)
        if mode == self.fail_mode:
            raise RuntimeError(SECRET)
        if mode == "direct" and plan.egress == "proxy" and not self.ipv4_only:
            raise RuntimeError("IPv4 proof failed")
        self.mode = "blocked" if mode == "off" else mode
        return (await self.probe()).egress_status

    async def block_egress(self):
        self.calls.append("block")
        if self.block_failures:
            self.block_failures -= 1
            raise RuntimeError(SECRET)
        self.mode = "blocked"


def ft_panel(tmp_path: Path):
    bot = make_bot(tmp_path)
    panel = bot.freeturn
    fake = FtFake()
    panel.control = fake
    plan = FtConfig(egress="proxy", socks5=proxy())
    panel.state = FtState(installed=True, running=True, config=plan, egress_status={"mode": "proxy", "ready": True, "host": plan.socks5.host, "port": plan.socks5.port, "auth": True, "udp_supported": True, "endpoint_verified": True})
    panel.draft = copy.deepcopy(plan)
    panel.bot.state.freeturn = panel.state
    panel.bot.save()
    return bot, panel, fake


@pytest.mark.asyncio
async def test_freeturn_fallback_keeps_desired_proxy_and_ipv4_only_proof(tmp_path):
    bot, panel, control = ft_panel(tmp_path)
    assert await panel.apply_network_health_mode("direct")
    assert control.calls == ["direct"] and panel.state.egress_status["ipv4_only"] is True
    assert panel.state.config.egress == "proxy" and panel.state.config.socks5.enabled
    assert panel.state.config.socks5.password == SECRET and panel.state.config.effective_egress == "direct"
    recovered = bot.store.load().freeturn.config
    assert recovered.egress == "proxy" and recovered.effective_egress == "direct" and recovered.socks5.fallback_enabled
    merged = panel.merge_remote_proxy(await control.probe(), recovered.socks5)
    assert merged.config.effective_egress == "direct" and merged.egress_status["ready"] is True
    assert await panel.set_network_fallback(False)
    assert panel.state.config.effective_egress == "off" and panel.state.egress_status["mode"] == "blocked"
    assert control.calls == ["direct", "block"]
    assert not await panel.apply_network_health_mode("direct")
    assert await panel.apply_network_health_mode("proxy")
    assert control.calls == ["direct", "block", "proxy"]


@pytest.mark.asyncio
async def test_freeturn_refuses_unproven_ipv4_and_blocks_drift(tmp_path):
    bot, panel, control = ft_panel(tmp_path)
    control.ipv4_only = False
    assert not await panel.apply_network_health_mode("direct")
    assert panel.state.config.effective_egress == "proxy"
    assert bot.store.load().freeturn.config.effective_egress == "proxy"
    panel.state.config.socks5.active_mode = "direct"
    panel.draft = copy.deepcopy(panel.state.config)
    control.mode = "direct"
    await panel.network_config()
    assert control.mode == "blocked" and panel.state.egress_status["mode"] == "blocked"


@pytest.mark.asyncio
async def test_freeturn_failed_off_apply_uses_emergency_block(tmp_path):
    bot, panel, control = ft_panel(tmp_path)
    assert await panel.apply_network_health_mode("direct")
    control.fail_mode = "off"
    control.block_failures = 1
    assert await panel.set_network_fallback(False)
    assert control.mode == "blocked" and control.calls[-2:] == ["off", "block"]
    persisted = bot.store.load().freeturn.config
    assert persisted.effective_egress == "off" and not persisted.socks5.fallback_enabled


def wg_fixture(monkeypatch, tmp_path, allowed):
    path = tmp_path / "ft-wg0.conf"
    path.write_text(f"[Interface]\nPrivateKey = {SECRET}\nAddress = 10.13.13.1/24\n[Peer]\nPublicKey = {PEER}\nAllowedIPs = {allowed}\n")
    path.chmod(0o600)
    monkeypatch.setattr(remote, "WG_CONF_PATH", str(path))
    monkeypatch.setattr(remote, "require_proxy_plan_network", lambda network: None)
    monkeypatch.setattr(remote, "reject_proxy_flowtables", lambda: None)
    return path


@pytest.mark.parametrize("persisted,live", [("10.13.13.2/32", "10.13.13.2/32"), ("10.13.13.2/32, 10.13.13.3/32", "10.13.13.2/32 10.13.13.3/32")])
def test_fallback_ipv4_only_wg_policy_verified(tmp_path, monkeypatch, persisted, live):
    wg_fixture(monkeypatch, tmp_path, persisted)
    monkeypatch.setattr(remote, "run_tool", lambda argv, timeout: (0, f"{PEER}\t{live}"))
    assert remote.require_ipv4_only_plan(WG_NET)


@pytest.mark.parametrize("persisted,live", [("::/0", "10.13.13.2/32"), ("10.13.13.2/32", "::/0"), ("10.13.13.2/32", "10.13.13.3/32"), ("0.0.0.0/0", "0.0.0.0/0"), ("10.13.13.2/32", "invalid"), ("10.13.13.2/32", "10.13.13.2/32, ::/0")])
def test_fallback_rejects_non_ipv4_or_drifted_wg_policy(tmp_path, monkeypatch, persisted, live):
    wg_fixture(monkeypatch, tmp_path, persisted)
    monkeypatch.setattr(remote, "run_tool", lambda argv, timeout: (0, f"{PEER}\t{live}"))
    with pytest.raises(remote.AgentError, match="conflict"):
        remote.require_ipv4_only_plan(WG_NET)


def test_fallback_remote_guard_request_is_explicit_bool_and_scoped():
    assert remote.validate_proxy_request({"mode": "direct"}, {}) == {"mode": "direct"}
    assert remote.validate_proxy_request({"mode": "direct", "ipv4_only": True}, {"backend": "new", "method": "systemd"}) == {"mode": "direct", "ipv4_only": True}
    for flag in ("true", 1, None):
        with pytest.raises(remote.AgentError):
            remote.validate_proxy_request({"mode": "direct", "ipv4_only": flag}, {})
    with pytest.raises(remote.AgentError):
        remote.validate_proxy_request({"mode": "direct", "ipv4_only": True}, {"backend": "external", "method": "systemd"})


@pytest.mark.asyncio
async def test_stopped_xray_runtime_never_restarts_automatically(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    panel = bot.xray
    inbound = bot.state.xray.add(new_inbound("vless", 23001, "raw", "none"))
    inbound.enable = True
    inbound.socks5 = proxy()
    panel.control = XrayControl()
    panel.network_route_status[inbound.id] = "verified"
    async def probe(_, expected=None):
        return CoreState.from_dict({"installed": True, "config_exists": True, "service": "inactive", "daemons": {str(inbound.id): "inactive"}})
    async def prohibited(*args, **kwargs):
        raise AssertionError("must not deploy stopped runtime")
    monkeypatch.setattr(panel.control, "probe", probe)
    monkeypatch.setattr(panel.control, "test_config", prohibited)
    monkeypatch.setattr(panel.control, "inbound_apply", prohibited)
    assert not await panel.apply_network_health_mode(inbound, "direct")
    assert not await panel.apply_network_health_mode(inbound, "proxy")
    runtime = ProxyHealthRuntime(bot)
    assert runtime._xray_mode(inbound) == "off"
    inbound.socks5.enabled = False
    assert runtime._xray_mode(inbound) == "off"
    assert inbound.enable and inbound.socks5.fallback_enabled


@pytest.mark.asyncio
async def test_stopped_freeturn_runtime_never_reconfigures_automatically(tmp_path):
    _, panel, control = ft_panel(tmp_path)
    control.running = False
    assert not await panel.apply_network_health_mode("direct")
    assert not control.calls and not panel.state.running


@pytest.mark.asyncio
async def test_xray_manual_disable_policy_is_durable_before_block(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    panel = bot.xray
    inbound = bot.state.xray.add(new_inbound("vless", 23001, "raw", "none"))
    inbound.enable = True
    inbound.socks5 = proxy(active_mode="direct")
    bot.save()
    actions = []
    async def fail_apply(cfg, ident, text, **kw):
        saved = bot.store.load().xray.inbound(inbound.id).socks5
        assert not saved.fallback_enabled and saved.effective_mode == "off"
        assert fallback_outbound_tag(inbound.id) not in text
        actions.append("apply-off")
        raise RuntimeError(SECRET)
    async def emergency(_):
        actions.append("quarantine")
        return True
    monkeypatch.setattr(panel.control, "inbound_apply", fail_apply)
    monkeypatch.setattr(panel, "_quarantine_one", emergency)
    assert await panel.set_network_fallback(inbound, False)
    assert actions == ["apply-off", "quarantine"]
    assert not bot.store.load().xray.inbound(inbound.id).socks5.fallback_enabled


@pytest.mark.asyncio
async def test_manual_policy_persistence_failure_still_quarantines_xray(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    panel = bot.xray
    inbound = bot.state.xray.add(new_inbound("vless", 23001, "raw", "none"))
    inbound.enable = True
    inbound.socks5 = proxy(active_mode="direct")
    bot.save()
    calls = []
    def fail_save():
        raise StoreError("fixture failure")
    async def emergency(_):
        calls.append("quarantine")
        return True
    monkeypatch.setattr(panel, "save", fail_save)
    monkeypatch.setattr(panel, "_quarantine_one", emergency)
    assert not await panel.set_network_fallback(inbound, False)
    assert calls == ["quarantine"]
    assert inbound.socks5.effective_mode == "off" and not inbound.socks5.fallback_enabled
    assert not await panel.apply_network_health_mode(inbound, "direct")


@pytest.mark.asyncio
async def test_freeturn_manual_disable_policy_is_durable_before_block(tmp_path, monkeypatch):
    bot, panel, control = ft_panel(tmp_path)
    assert await panel.apply_network_health_mode("direct")
    block = control.block_egress
    async def verify_block():
        saved = bot.store.load().freeturn.config
        assert saved.effective_egress == "off" and not saved.socks5.fallback_enabled
        await block()
    monkeypatch.setattr(control, "block_egress", verify_block)
    assert await panel.set_network_fallback(False)
    assert control.mode == "blocked"


@pytest.mark.asyncio
async def test_never_reopen_direct_after_uncertain_previous_fallback(tmp_path):
    bot, panel, control = ft_panel(tmp_path)
    panel.state.config.socks5.active_mode = "direct"
    control.mode = "blocked"
    assert not await panel.apply_network_health_mode("direct")
    assert not control.calls
    inbound = bot.state.xray.add(new_inbound("vless", 23001, "raw", "none"))
    inbound.enable = True
    inbound.socks5 = proxy(active_mode="direct")
    assert not await bot.xray.apply_network_health_mode(inbound, "direct")
    assert not [call for call in bot.xray.control.calls if call[0] == "inbound-apply"]


@pytest.mark.parametrize("proof_ok", [True, False])
def test_fallback_update_blocks_before_upstream_and_checks_ipv4_after(monkeypatch, proof_ok):
    agent = load_agent()
    events = prepare_main(monkeypatch, agent, {"mode": "direct", "ipv4_only": True})
    upstream = agent.run_script
    monkeypatch.setattr(agent, "proxy_resources_present", lambda: False)
    monkeypatch.setattr(agent, "block_proxy_egress", lambda: events.append(("durable-block",)))
    def run_script(*args):
        events.append(("upstream",))
        return upstream(*args)
    def require_proof(_):
        events.append(("proof",))
        if not proof_ok:
            raise agent.proxy_agent_error("policy_conflict")
    monkeypatch.setattr(agent, "run_script", run_script)
    monkeypatch.setattr(agent, "require_ipv4_only_plan", require_proof)
    monkeypatch.setattr(agent, "disable_proxy_egress", lambda: events.append(("direct",)))
    assert agent._main(["apply"]) == (0 if proof_ok else 1)
    names = [event[0] for event in events]
    assert names.index("durable-block") < names.index("guard") < names.index("upstream") < names.index("proof")
    if proof_ok:
        assert names.index("proof") < names.index("direct")
    else:
        assert "direct" not in names and names.count("durable-block") == 2


@pytest.mark.asyncio
async def test_manual_legacy_dirty_fallback_disable_attempts_quarantine_without_stopping_other(tmp_path, monkeypatch):
    bot = make_bot(tmp_path)
    panel = bot.xray
    one = bot.state.xray.add(new_inbound("vless", 23001, "raw", "none"))
    two = bot.state.xray.add(new_inbound("vless", 23002, "raw", "none"))
    one.enable = two.enable = True
    one.socks5 = proxy(active_mode="direct")
    two.dirty = True
    bot.save()
    monkeypatch.setattr(panel, "_uses_inbound_daemons", lambda: False)
    monkeypatch.setattr(panel, "_legacy_monolith", lambda: True)
    attempts = []
    real_quarantine = panel._quarantine_one
    async def quarantine(inbound):
        attempts.append(inbound.id)
        return await real_quarantine(inbound)
    monkeypatch.setattr(panel, "_quarantine_one", quarantine)
    assert not await panel.set_network_fallback(one, False)
    assert attempts == [one.id]
    assert not one.socks5.fallback_enabled
    assert bot.store.load().xray.inbound(one.id).socks5.effective_mode == "off"
    assert two.enable and two.dirty
    assert not [call for call in panel.control.calls if call[0] in {"stop", "apply", "inbound-apply", "inbound-stop"}]


@pytest.mark.asyncio
async def test_manual_disable_freeturn_reconciles_direct_drift_before_ack(tmp_path):
    bot, panel, control = ft_panel(tmp_path)
    assert panel.state.config.effective_egress == "proxy"
    control.mode = "direct"
    assert await panel.set_network_fallback(False)
    assert control.mode == "blocked"
    assert control.calls == ["block"]
    assert bot.store.load().freeturn.config.socks5.fallback_enabled is False
    assert panel.state.egress_status == {"mode": "blocked", "ready": False}


@pytest.mark.asyncio
async def test_manual_disable_freeturn_rejects_failed_guard_without_reenabling_policy(tmp_path):
    bot, panel, control = ft_panel(tmp_path)
    control.mode = "direct"
    control.block_failures = 1
    assert not await panel.set_network_fallback(False)
    assert control.mode == "direct"
    assert panel.state.egress_status == {"mode": "mismatch", "ready": False}
    assert bot.store.load().freeturn.config.socks5.fallback_enabled is False
    bot = make_bot(tmp_path)
    panel = bot.freeturn
    panel.control = control
    assert panel.state.config.socks5.fallback_enabled is False
    assert panel.state.installed
    assert await panel.set_network_fallback(False)
    assert control.mode == "blocked"
    assert control.calls == ["block", "block"]
