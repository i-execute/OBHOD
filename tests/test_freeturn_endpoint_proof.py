import json
from types import SimpleNamespace

import pytest

from BOT.freeturn import FtConfig, FtControl, FtError, FtState, endpoint_proof, safe_egress_status
from BOT.ftpanel import FtPanel
from BOT.socks5 import Socks5Config
from Storage.remote import freeturn_agent as remote


def config(user="fixture", password="private-fixture"):
    return Socks5Config(True, "relay.example.test", 1080, user, password, True)


def status(**kwargs):
    return {"mode": "proxy", "ready": True, "host": "relay.example.test", "port": 1080, "auth": True, "udp_supported": True, **kwargs}


@pytest.mark.parametrize("matching", [True, False])
@pytest.mark.parametrize("auth", [True, False])
def test_private_challenge_only_returns_boolean(monkeypatch, matching, auth):
    expected = config() if auth else config("", "")
    actual = expected.to_dict()
    if not matching:
        actual["password"] = "different-fixture"
    monkeypatch.setattr(remote, "read_proxy_status", lambda: {"schema": 2, "wg_net": "10.13.13.0/24"})
    monkeypatch.setattr(remote, "load_proxy_settings_for_plan", lambda net: actual)
    proof = endpoint_proof(expected)
    assert proof != endpoint_proof(expected)
    proof = json.loads(proof)
    data = {"egress_status": status(auth=auth)}
    remote.attach_endpoint_proof(data, proof=proof)
    assert data["egress_status"]["endpoint_verified"] is matching
    assert data["egress_status"]["ready"] is matching
    if expected.password:
        assert expected.password not in json.dumps(data)
    assert proof["digest"] not in json.dumps(data) and proof["nonce"] not in json.dumps(data)


@pytest.mark.parametrize("evidence", [{}, {"endpoint_verified": False}, {"endpoint_verified": True, "auth": None}, {"endpoint_verified": True, "port": 1081}])
def test_merge_rejects_missing_or_mismatched_proof(evidence):
    expected = config()
    state = FtState(installed=True, running=True, config=FtConfig(egress="proxy", socks5=config()), egress_status=status(**evidence))
    merged = FtPanel.merge_remote_proxy(None, state, expected)
    assert merged.egress_status == {"mode": "mismatch", "ready": False}


def test_proof_not_carried_across_persisted_state():
    state = FtState(installed=True, running=True, config=FtConfig(egress="proxy", socks5=config()), egress_status=status(endpoint_verified=True))
    merged = FtPanel.merge_remote_proxy(None, state, config())
    assert merged.egress_status["endpoint_verified"] is True
    assert merged.egress_status["ready"] is True
    reread = FtState.from_dict(merged.to_dict())
    assert reread.egress_status["ready"] is False and "endpoint_verified" not in reread.egress_status
    assert "auth" not in safe_egress_status(status(auth=None))
    assert safe_egress_status(status())["ready"] is False
    assert safe_egress_status(status(endpoint_verified=False))["ready"] is False
    assert safe_egress_status(status(endpoint_verified=True, auth=None))["ready"] is False


@pytest.mark.asyncio
async def test_apply_proxy_rejects_direct_or_unverified_ack(monkeypatch):
    control = FtControl()
    cfg = FtConfig(egress="proxy", socks5=config())
    for result in ({"mode": "direct", "ready": True}, status(), status(endpoint_verified=False)):
        async def call(*args, **kwargs):
            return SimpleNamespace(raise_for_status=lambda: None, data={"installed": True, "config": cfg.to_dict(), "egress_status": result})
        monkeypatch.setattr(control, "call", call)
        with pytest.raises(FtError, match="transparent proxy"):
            await control.apply(cfg)


@pytest.mark.asyncio
async def test_network_status_challenge_stdin_only_and_observation_proof(monkeypatch, capsys):
    from BOT.shell import ShellOutput

    expected = config()
    proof_sent = []
    class Shell:
        async def run_argv(self, argv, stdin=None, timeout=None):
            assert "egress-status" in argv and "--verify-endpoint" in argv
            assert expected.password not in " ".join(argv) and expected.password.encode() not in stdin
            proof = json.loads(stdin)
            assert proof["digest"] not in " ".join(argv) and proof["nonce"] not in " ".join(argv)
            proof_sent.append(proof)
            data = {"installed": True, "running": True, "config": {"egress": "proxy", "socks5": expected.to_dict()}, "egress_status": status()}
            monkeypatch.setattr(remote, "network_status_snapshot", lambda: data)
            monkeypatch.setattr(remote, "read_endpoint_proof", lambda: proof)
            monkeypatch.setattr(remote, "read_proxy_status", lambda: {"schema": 2, "wg_net": "10.13.13.0/24"})
            monkeypatch.setattr(remote, "load_proxy_settings_for_plan", lambda net: expected.to_dict())
            monkeypatch.setitem(data["config"], "socks5", {"enabled": True, "host": expected.host, "port": expected.port})
            assert remote._main(["egress-status", "--verify-endpoint"]) == 0
            text = capsys.readouterr().out
            assert all(value not in text for value in (expected.password, proof["nonce"], proof["digest"]))
            return ShellOutput(text)
    observed = await FtControl(shell=Shell()).network_probe(expected)
    assert proof_sent and observed.egress_status["endpoint_verified"] is True
    assert observed.egress_status["ready"] is True


@pytest.mark.parametrize("mode,ready,result", [("direct", True, "direct"), ("direct", False, None), ("proxy", True, None), ("blocked", False, "off"), ("mismatch", True, None)])
def test_direct_route_health_requires_observed_direct_status(mode, ready, result):
    from BOT.proxy_health_runtime import ProxyHealthRuntime
    panel = SimpleNamespace(state=FtState(config=FtConfig(), egress_status={"mode": mode, "ready": ready}))
    assert ProxyHealthRuntime._ft_mode(panel) == result


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["restart", "check"])
async def test_failed_observation_invalidates_and_quarantines_previous_proxy(tmp_path, monkeypatch, action):
    from tests.test_proxy_health_transactions import ft_panel
    bot, panel, control = ft_panel(tmp_path)
    panel.state.egress_status = status(endpoint_verified=True)
    async def restart():
        return None
    async def probe():
        raise FtError("fixture unavailable", "transport")
    monkeypatch.setattr(control, "restart", restart, raising=False)
    monkeypatch.setattr(control, "probe", probe)
    async def no_sync():
        return None
    monkeypatch.setattr(panel, "sync_ddos", no_sync)
    if action == "restart":
        await panel.simple(7, 0, "restart")
    else:
        await panel.check(7, 0)
    assert control.mode == "blocked" and control.calls == ["block"]
    assert panel.state.egress_status == {"mode": "blocked", "ready": False}
    assert not panel.state.listening
    assert bot.store.load().freeturn.egress_status == {"mode": "blocked", "ready": False, "udp_supported": None}
