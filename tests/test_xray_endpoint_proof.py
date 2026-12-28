import copy
import io
import json
from types import SimpleNamespace

import pytest

from BOT import network_reconcile
from BOT.models import SshSettings
from BOT.shell import ShellOutput
from BOT.socks5 import Socks5Config
from BOT.xray import inbound_daemon_config, new_inbound
from BOT.xrayrpc import CoreState, XrayControl, endpoint_proofs, strip_egress_proofs
from Storage.remote import xray_agent as remote


def expected(auth=True, udp=True):
    row = new_inbound("vless", 23001, "raw", "none")
    row.id, row.enable = 1, True
    row.socks5 = Socks5Config(True, "relay.example.test", 1080, "fixture-user" if auth else "", "private-fixture-password" if auth else "", udp)
    return row


def evidence(routes, status="active", config="valid"):
    absent = {"status": "absent", "config": "missing", "autostart": False, "quarantined": False, "routes": []}
    active = {"status": status, "config": config, "autostart": status == "active", "quarantined": False, "routes": routes}
    return {"legacy": absent, "daemons": {"1": active}}


@pytest.mark.parametrize("auth", [False, True])
@pytest.mark.parametrize("udp", [False, True])
def test_exact_endpoint_challenge_and_udp_binding(auth, udp):
    local = expected(auth, udp)
    blob, fields = endpoint_proofs([local])
    assert blob != endpoint_proofs([local])[0]
    proof = json.loads(blob)
    config = json.loads(inbound_daemon_config(local))
    verdict, routes = remote.classify_egress_config(config, single=True, proofs=proof)
    assert verdict == "valid" and routes[0]["endpoint_verified"] is True
    assert network_reconcile.reconciliation([local], evidence(routes), proof_fields=fields) == ({1: "verified"}, set(), False)
    result = json.dumps(routes)
    assert proof["1"]["nonce"] not in result and proof["1"]["digest"] not in result
    if auth:
        assert local.socks5.password not in result and local.socks5.username not in result
        changed = copy.deepcopy(local)
        changed.socks5.password = "different-fixture-password"
        _, altered = remote.classify_egress_config(json.loads(inbound_daemon_config(changed)), True, proof)
        assert altered[0]["endpoint_verified"] is False
        assert network_reconcile.reconciliation([local], evidence(altered), proof_fields=fields) == ({1: "mismatch"}, {1}, False)
    altered = copy.deepcopy(local)
    altered.socks5.udp_supported = not udp
    _, rows = remote.classify_egress_config(json.loads(inbound_daemon_config(altered)), True, proof)
    assert rows[0]["endpoint_verified"] is False


def test_missing_or_stale_local_binding_never_accepts_route():
    local = expected()
    proof, fields = endpoint_proofs([local])
    parsed = json.loads(inbound_daemon_config(local))
    _, routes = remote.classify_egress_config(parsed, True)
    assert network_reconcile.reconciliation([local], evidence(routes))[1] == {1}
    _, routes = remote.classify_egress_config(parsed, True, json.loads(proof))
    local.socks5.password = "new-local-password"
    assert network_reconcile.reconciliation([local], evidence(routes), proof_fields=fields)[1] == {1}
    assert "endpoint_verified" not in strip_egress_proofs({"egress": evidence(routes)})["egress"]["daemons"]["1"]["routes"][0]


@pytest.mark.parametrize("status,active_identity", [("inactive", False), ("active", False), ("active", True)])
def test_only_live_exact_config_reports_proof(monkeypatch, status, active_identity):
    local = expected()
    proof, _ = endpoint_proofs([local])
    config = json.loads(inbound_daemon_config(local))
    monkeypatch.setattr(remote, "probe_autostart", lambda *a: False)
    monkeypatch.setattr(remote, "strict_route_json", lambda path: ("valid", config, SimpleNamespace()))
    monkeypatch.setattr(remote, "active_config_matches_process", lambda *a: active_identity)
    report = remote.egress_service_evidence("config", "unit", "unitpath", "pid", lambda: status, single=True, proofs=json.loads(proof))
    assert (report["routes"][0].get("endpoint_verified") is True) is (status == "active" and active_identity)


@pytest.mark.asyncio
async def test_probe_challenge_stdin_and_scope_bound_to_exact_report(monkeypatch):
    local = expected()
    payload = json.loads(inbound_daemon_config(local))
    class Shell:
        async def run_argv(self, argv, stdin=None, timeout=None):
            assert "--egress-proof=-" in argv and local.socks5.password not in " ".join(argv) and local.socks5.password.encode() not in stdin
            challenge = json.loads(stdin)
            assert challenge["1"]["digest"] not in " ".join(argv)
            monkeypatch.setattr(remote.sys, "stdin", io.TextIOWrapper(io.BytesIO(stdin)))
            parsed = remote.read_endpoint_proofs()
            _, routes = remote.classify_egress_config(payload, True, parsed)
            result = json.dumps({"proto": 3, "result": "ok", "data": {"egress": evidence(routes)}})
            assert local.socks5.password not in result and challenge["1"]["digest"] not in result
            return ShellOutput(result)
    control = XrayControl(shell=Shell())
    result = await control.probe(SshSettings(), expected=[local])
    assert result.egress["daemons"]["1"]["routes"][0]["endpoint_verified"] is True
    assert control.proof_scope(dict(result.egress))[1][0] == local.id
    assert control.proof_scope(copy.deepcopy(result.egress)) == {}
    assert control.proof_scope(CoreState.from_dict({"egress": result.egress}).egress) == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("stale", ["expired", "changed"])
async def test_cached_verified_status_cannot_outlive_exact_proof(tmp_path, monkeypatch, stale):
    import time
    from BOT.proxy_health_runtime import ProxyHealthRuntime
    from tests.fakes import make_bot

    bot = make_bot(tmp_path)
    panel = bot.xray
    inbound = bot.state.xray.add(expected())
    inbound.socks5.fallback_enabled = True
    proof, fields = endpoint_proofs([inbound])
    _, routes = remote.classify_egress_config(json.loads(inbound_daemon_config(inbound)), True, json.loads(proof))
    report = evidence(routes)
    control = XrayControl()
    control.remember_proof_scope(report, fields)
    panel.control = control
    panel.core = {"service": "active", "daemons": {str(inbound.id): "active"}, "egress": report}
    panel.network_status_core = panel.core
    panel.network_route_status[inbound.id] = "verified"
    runtime = ProxyHealthRuntime(bot)
    assert runtime._xray_mode(inbound) == "proxy"
    if stale == "expired":
        control._proof_reports.clear()
        control._proof_reports.append((time.monotonic() - 181, report, fields))
    else:
        inbound.socks5.password = "changed-local-secret"
    assert runtime._xray_mode(inbound) is None
    panel.refresh_network_status_view()
    assert panel.network_route_status[inbound.id] == "unverified"
    target = next(item for item in runtime._snapshot() if item.route_id == f"xr:{inbound.id}")
    assert target.fallback_enabled and target.active_mode is None
    async def prohibited(*args, **kwargs):
        raise AssertionError("must not switch unknown route to direct")
    monkeypatch.setattr(panel, "apply_network_health_mode", prohibited)
    assert not await runtime._apply(target, "direct")
