from __future__ import annotations

import asyncio
import base64
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from BOT import xray
from BOT.panel import XrayPanel
from BOT.xrayrpc import SubState, TunnelState
from Storage.remote import xray_agent as agent
from tests.fakes import make_bot

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "Storage" / "remote" / "sub_server.py"
INSTALL = ROOT / "Storage" / "obhod_install.sh"
HOST = "node.tail1234.ts.net"
DOMAIN = HOST + ":10000"
PATH = "/" + "A" * 64 + "/" + "B" * 64
TITLE = "[PROXY ON] \U0001f1e9\U0001f1ea \u0422\u0435\u0441\u0442"
LINK = "vless://synthetic@192.0.2.1:443?security=reality"


def encode(value: bytes) -> str:
    return base64.b64encode(value).decode()


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def request(port: int, path: str, host: str = DOMAIN) -> tuple[int, dict[str, str], bytes]:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        client.request("GET", path, headers={"Host": host})
        response = client.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        client.close()


def registry(port: int, title: str = TITLE) -> dict:
    return {"port": port, "entries": {"A" * 64: {"key": "B" * 64, "links": [LINK], "title": title, "path": "/incorrect"}}}


def publish(port: int, body: dict) -> dict:
    return agent.cmd_sub_sync({"registry_b64": encode(json.dumps(body).encode()), "domain": DOMAIN, "port": str(port)}, [])[0]


@pytest.fixture
def local_agent(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", str(tmp_path))
    monkeypatch.setattr(agent, "UNIT_DIR", str(tmp_path / "units"))
    monkeypatch.setattr(agent, "STATE", str(tmp_path / "state"))
    monkeypatch.setattr(agent, "has_systemd", lambda: False)
    monkeypatch.setenv("OBHOD_SECLOG", "0")
    monkeypatch.setenv("OBHOD_SUB_BLOCK", "0")
    yield agent
    agent.stop_sub()


def install(port: int, source: bytes) -> dict:
    return agent.cmd_sub_install({"server_b64": encode(source), "domain": DOMAIN, "port": str(port)}, [])[0]


def test_real_local_subscription_service_updates_in_place_and_restarts_new_revision(local_agent):
    port = free_port()
    source = SCRIPT.read_bytes()
    install(port, source)
    first = publish(port, registry(port))
    assert first["listening"] and first["service"] == "active"
    pid_path = Path(agent.STATE) / "sub.pid"
    old_pid = pid_path.read_text()
    assert first["revision"] == hashlib.sha256(source).hexdigest()
    server_path, registry_path, unit = map(Path, agent.sub_paths())
    assert registry_path.stat().st_mode & 0o777 == 0o600
    stored = json.loads(registry_path.read_text())
    assert stored["public_base"] == "https://" + DOMAIN
    assert stored["entries"]["A" * 64]["path"] == PATH
    status, headers, body = request(port, PATH)
    assert status == 200 and base64.b64decode(body).decode() == LINK + "\n"
    assert headers["Profile-Web-Page-Url"] == "https://" + DOMAIN + PATH
    assert headers["Profile-Title"] == "base64:" + encode(TITLE.encode())
    assert request(port, PATH, "unrelated.invalid")[1]["Profile-Web-Page-Url"] == "https://" + DOMAIN + PATH
    assert request(port, "/health")[0] == 404
    assert request(port, "/health", "127.0.0.1:" + str(port))[0] == 200
    updated = publish(port, registry(port, "[OFF] \u0422\u0435\u0441\u0442"))
    assert updated["revision"] == first["revision"]
    assert pid_path.read_text() == old_pid
    assert request(port, PATH)[1]["Profile-Title"] == "base64:" + encode("[OFF] \u0422\u0435\u0441\u0442".encode())
    changed = source + b"\n"
    install(port, changed)
    restarted = publish(port, registry(port, "[PROXY OFF] \U0001f1f3\U0001f1f1 \u0422\u0435\u0441\u0442"))
    assert restarted["revision"] == hashlib.sha256(changed).hexdigest()
    assert restarted["listening"] and pid_path.read_text() != old_pid
    assert request(port, PATH)[0] == 200
    assert str(port) in unit.read_text()
    assert not Path(str(server_path) + ".bak").exists()


def test_invalid_registry_and_foreign_port_cannot_replace_live_subscription(local_agent):
    port = free_port()
    install(port, SCRIPT.read_bytes())
    publish(port, registry(port))
    _, registry_path, _ = map(Path, agent.sub_paths())
    original = registry_path.read_bytes()
    pid = (Path(agent.STATE) / "sub.pid").read_text()
    invalid = {"port": port, "entries": {"invalid": {"key": "secret", "links": [LINK]}}}
    with pytest.raises(agent.ScriptError, match="invalid keyed entry"):
        publish(port, invalid)
    assert registry_path.read_bytes() == original
    with socket.socket() as foreign:
        foreign.bind(("127.0.0.1", 0))
        foreign.listen()
        busy = int(foreign.getsockname()[1])
        with pytest.raises(agent.ScriptError):
            publish(busy, registry(busy))
    assert registry_path.read_bytes() == original
    assert (Path(agent.STATE) / "sub.pid").read_text() == pid
    assert request(port, PATH)[0] == 200


def test_new_source_failure_rolls_back_code_and_registry(local_agent):
    port = free_port()
    original = SCRIPT.read_bytes()
    install(port, original)
    publish(port, registry(port))
    _, registry_path, _ = map(Path, agent.sub_paths())
    previous = registry_path.read_bytes()
    install(port, b"raise RuntimeError('synthetic failure')\n")
    with pytest.raises(agent.ScriptError):
        publish(port, registry(port, "[OFF] changed"))
    assert Path(agent.sub_paths()[0]).read_bytes() == original
    assert registry_path.read_bytes() == previous
    assert request(port, PATH)[0] == 200


def mapping(port: int, external: int = 10000, public: bool = True, host: str = HOST) -> dict:
    label = host + ":" + str(external)
    return {
        "TCP": {str(external): {"HTTPS": True}},
        "Web": {label: {"Handlers": {"/": {"Proxy": "http://127.0.0.1:%d" % port}}}},
        "AllowFunnel": {label: public},
    }


def merge_mappings(*items: dict) -> dict:
    out = {"TCP": {}, "Web": {}, "AllowFunnel": {}}
    for item in items:
        for key in out:
            out[key].update(item[key])
    return out


@pytest.mark.parametrize("target", ("https://127.0.0.1:24567", "http://evil.example:24567", "http://24567", "http://127.0.0.1:24567/private", "http://127.0.0.1:24567?x=y", "http://127.0.0.1:24567@evil.invalid"))
def test_funnel_mapping_never_accepts_foreign_or_noncanonical_target(target):
    doc = mapping(24567)
    doc["Web"][DOMAIN]["Handlers"]["/"]["Proxy"] = target
    assert agent.managed_funnel_url(doc, 24567, 10000) == ""
    assert agent.occupied_funnel_ports(doc) == {10000}


def test_funnel_requires_actual_tls_allow_and_exclusive_mount():
    doc = mapping(24567)
    assert agent.managed_funnel_url(doc, 24567) == "https://" + DOMAIN
    doc["AllowFunnel"][DOMAIN] = False
    assert agent.managed_funnel_url(doc, 24567) == ""
    doc["AllowFunnel"][DOMAIN] = True
    doc["TCP"]["10000"]["HTTPS"] = False
    assert agent.managed_funnel_url(doc, 24567) == ""
    doc["TCP"]["10000"]["HTTPS"] = True
    doc["Web"][DOMAIN]["Handlers"]["/other"] = {"Proxy": "http://127.0.0.1:7777"}
    assert agent.managed_funnel_url(doc, 24567) == ""
    assert agent.occupied_funnel_ports(doc) == {10000}
    assert agent.managed_funnel_url(mapping(24567, 443), 24567) == "https://" + HOST


@pytest.fixture
def fake_funnel(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "STATE", str(tmp_path / "state"))
    monkeypatch.setattr(agent, "ROOT", str(tmp_path))
    monkeypatch.setattr(agent, "UNIT_DIR", str(tmp_path / "units"))
    monkeypatch.setattr(agent, "tunnel_binary", lambda: "/fake/tailscale")
    monkeypatch.setattr(agent, "port_open", lambda _port: False)
    monkeypatch.setattr(agent, "detect_netcheck_ip", lambda _found: "")
    monkeypatch.setattr(agent, "stop_funnel_autofinish", lambda: None)
    monkeypatch.setattr(agent.time, "sleep", lambda _seconds: None)
    data = {"config": None, "writes": [], "confirm": True}
    def fake_run(argv, timeout=0, **kwargs):
        if argv[1:4] == ["funnel", "status", "--json"]:
            return 0, json.dumps(data["config"])
        if argv[1:3] == ["status", "--json"]:
            return 0, json.dumps({"BackendState": "Running", "HaveNodeKey": True, "Self": {"DNSName": HOST + "."}})
        if argv[1] == "version":
            return 0, "test"
        if argv[1] in {"funnel", "serve"} and "off" in argv:
            data["writes"].append(argv)
            external = next(int(arg.split("=")[1]) for arg in argv if arg.startswith("--https="))
            config = data["config"] or {}
            config["TCP"].pop(str(external), None)
            label = HOST + ":" + str(external)
            config["Web"].pop(label, None)
            config["AllowFunnel"].pop(label, None)
        return 0, ""
    def fake_run_funnel(argv, timeout=0):
        data["writes"].append(argv)
        if data["confirm"]:
            external = next(int(arg.split("=")[1]) for arg in argv if arg.startswith("--https="))
            backend = int(argv[-1].rsplit(":", 1)[1])
            data["config"] = merge_mappings(data["config"] or mapping(9000, 443), mapping(backend, external))
        return 0, ""
    monkeypatch.setattr(agent, "run_host", fake_run)
    monkeypatch.setattr(agent, "run_funnel", fake_run_funnel)
    return data


def test_funnel_status_null_setup_restart_same_public_endpoint_and_scoped_disable(fake_funnel):
    state, _ = agent.cmd_tunnel_up({"key": "", "port": "24567", "https_port": "10000"}, [])
    assert state["url"] == "https://" + DOMAIN
    assert agent.saved_tunnel_marker() == {"port": 24567, "https_port": 10000}
    before = len(fake_funnel["writes"])
    state, _ = agent.cmd_tunnel_status({}, [])
    assert state["url"] == "https://" + DOMAIN
    state, _ = agent.cmd_tunnel_up({"key": "", "port": "24567", "https_port": "10000"}, [])
    assert state["url"] == "https://" + DOMAIN
    assert len(fake_funnel["writes"]) == before
    state, _ = agent.cmd_tunnel_down({}, [])
    assert not state["funnel"]
    assert agent.managed_funnel_url(fake_funnel["config"], 9000, 443) == "https://" + HOST
    assert not any("reset" in cmd for cmd in fake_funnel["writes"])


def test_funnel_rejects_foreign_mapping_without_mutating_it(fake_funnel):
    fake_funnel["config"] = mapping(24568)
    with pytest.raises(agent.ScriptError, match="another tunnel mapping"):
        agent.cmd_tunnel_up({"key": "", "port": "24567", "https_port": "10000"}, [])
    assert fake_funnel["writes"] == []


def test_funnel_command_success_without_exact_mapping_is_not_ready(fake_funnel):
    fake_funnel["confirm"] = False
    with pytest.raises(agent.ScriptError, match="not confirmed"):
        agent.cmd_tunnel_up({"key": "", "port": "24567", "https_port": "10000"}, [])
    assert agent.cmd_tunnel_status({}, [])[0]["url"] == ""


def test_partial_legacy_tokens_repaired_but_valid_pair_unchanged():
    st = xray.XrayState(sub_all_id="A" * 64, sub_all_key="B" * 64)
    assert st.ensure_sub_all() == ("A" * 64, "B" * 64)
    st.sub_all_id = "bad/path"
    left, right = st.ensure_sub_all()
    assert xray.is_sub_segment(left) and right == "B" * 64
    client = xray.XrayClient(email="fixture", sub_id="bad/path", sub_key="x" * 64)
    left, right = client.ensure_subscription()
    assert xray.is_sub_segment(left) and right == "x" * 64


def test_subscription_port_is_not_rewritten_by_core_port_reconciliation():
    state = xray.XrayState(sub_port=24444, tunnel_host=DOMAIN, tunnel_enabled=True, sub_enabled=True)
    state.resolve_ports([24444])
    assert state.sub_port == 24444
    assert xray.current_funnel_port(HOST) == 443


def test_panel_finalize_requires_confirmed_public_url_and_listener(tmp_path):
    bot = make_bot(tmp_path)
    panel = XrayPanel(bot, bot.control)
    bogus = TunnelState(installed=True, backend="Running", hostname=HOST, url="", funnel=False)
    assert asyncio.run(panel.finalize_tunnel_subs(bogus, 24567))[0] == ""
    assert not bot.state.xray.sub_enabled
    confirmed = TunnelState(installed=True, backend="Running", hostname=HOST, url="https://" + DOMAIN, funnel=True)
    async def broken(*args, **kwargs):
        return SubState(installed=True, listening=False, port=24567)
    panel.control.sub_sync = broken
    ok, err = asyncio.run(panel.finalize_tunnel_subs(confirmed, 24567))
    assert not ok and err
    assert not bot.state.xray.sub_enabled


def test_panel_autopilot_does_not_cancel_itself(tmp_path):
    panel = XrayPanel(make_bot(tmp_path), make_bot(tmp_path).control)
    async def run():
        panel.funnel_watch_task = asyncio.current_task()
        panel.stop_funnel_autopilot()
        await asyncio.sleep(0)
        return True
    assert asyncio.run(run())


def test_installer_preserves_state_port_and_initially_selects_random(tmp_path):
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"sub_port": 2096, "xray": {"sub_port": 37777, "tunnel_enabled": True, "sub_enabled": True}}))
    state.chmod(0o600)
    env = dict(os.environ, OBHOD_LIB="1")
    script = """
installer="$1"; state="$2"; py="$3"; set --; source "$installer"
STATE_DIR="$state"; PYTHON_BIN="$py"; OBHOD_SUB_PORT=2096
env_get() { printf ''; }
port_listening() { [ "$1" = 37777 ]; }
port_owned_by_us() { return 1; }
ok_line() { :; }; warn_line() { :; }
resolve_ports; printf '%s\\n' "$SUB_PORT"
unset OBHOD_SUB_PORT
rm "$STATE_DIR/state.json"
for n in 1 2 3 4 5 6 7 8 9 10 11 12; do
  resolve_ports
  printf '%s\\n' "$SUB_PORT"
done
"""
    result = subprocess.run(["bash", "-c", script, "fixture", str(INSTALL), str(tmp_path), sys.executable], env=env, text=True, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr
    ports = [int(line) for line in result.stdout.splitlines() if line.isdigit()]
    assert len(ports) == 13 and ports[0] == 37777
    assert all(20000 <= port <= 59999 and port != 37777 for port in ports[1:])
    assert len(set(ports[1:])) >= 10


def test_private_tunnel_marker_rejects_fifo_symlink_and_hardlink(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(agent, "STATE", str(state))
    marker = Path(agent.tunnel_marker_path())
    os.mkfifo(marker, 0o600)
    assert agent.saved_tunnel_marker() == {}
    marker.unlink()
    real = state / "target"
    real.write_text(json.dumps({"port": 24567, "https_port": 8443}))
    real.chmod(0o600)
    marker.symlink_to(real)
    assert agent.saved_tunnel_marker() == {}
    marker.unlink()
    os.link(real, marker)
    assert agent.saved_tunnel_marker() == {}
    marker.unlink()
    agent.remember_tunnel_mapping(24567, 8443)
    assert agent.saved_tunnel_marker() == {"port": 24567, "https_port": 8443}


def test_panel_rejects_verified_mapping_for_wrong_backend(tmp_path):
    bot = make_bot(tmp_path)
    panel = XrayPanel(bot, bot.control)
    payload = {"installed": True, "backend": "Running", "hostname": HOST, "url": "https://" + DOMAIN, "funnel": True, "backend_port": 34567, "https_port": 10000}
    status = TunnelState.from_dict(payload)
    ok, err = asyncio.run(panel.finalize_tunnel_subs(status, 24567))
    assert not ok and err
    assert not bot.state.xray.sub_enabled
    assert status.to_dict()["backend_port"] == 34567
    assert TunnelState.from_dict({"backend_port": True, "https_port": "8443"}).backend_port == 0
    assert TunnelState.from_dict({"backend_port": True, "https_port": "8443"}).https_port == 0


def test_legacy_unversioned_server_is_replaced_without_rotating_key_or_port(local_agent):
    port = free_port()
    source = SCRIPT.read_bytes()
    legacy = source.replace(b'[("X-OBHOD-Server-Revision", SERVER_REVISION)]', b'[]')
    assert legacy != source
    install(port, legacy)
    server_path, registry_path, _ = agent.sub_paths()
    agent.write_atomic(registry_path, json.dumps(registry(port)), 0o600)
    agent.write_sub_unit(server_path, registry_path, port)
    agent.start_sub(port, registry_path)
    assert agent.sub_listener_revision(port) == ""
    previous_pid = (Path(agent.STATE) / "sub.pid").read_text()
    assert request(port, PATH)[0] == 200
    install(port, source)
    current = publish(port, registry(port))
    assert current["listening"] and current["revision"] == hashlib.sha256(source).hexdigest()
    assert (Path(agent.STATE) / "sub.pid").read_text() != previous_pid
    assert request(port, PATH)[0] == 200


def test_tunnel_off_refuses_shared_mount_and_verifies_actual_removal(fake_funnel):
    agent.remember_tunnel_mapping(24567, 10000)
    fake_funnel["config"] = mapping(24567)
    fake_funnel["config"]["Web"][DOMAIN]["Handlers"]["/other"] = {"Proxy": "http://127.0.0.1:9090"}
    with pytest.raises(agent.ScriptError, match="shared"):
        agent.cmd_tunnel_down({}, [])
    assert fake_funnel["writes"] == []


def test_tunnel_off_refuses_false_success_for_remaining_mapping(fake_funnel, monkeypatch):
    agent.remember_tunnel_mapping(24567, 10000)
    fake_funnel["config"] = mapping(24567)
    original = agent.run_host
    def false_success(argv, **kwargs):
        if "off" in argv:
            return 0, ""
        return original(argv, **kwargs)
    monkeypatch.setattr(agent, "run_host", false_success)
    with pytest.raises(agent.ScriptError, match="still active"):
        agent.cmd_tunnel_down({}, [])


def test_failed_local_subscription_stop_preserves_listener_and_ownership(local_agent, monkeypatch):
    port = free_port()
    install(port, SCRIPT.read_bytes())
    publish(port, registry(port))
    _, registry_path, unit = map(Path, agent.sub_paths())
    pid_path = Path(agent.STATE) / "sub.pid"
    prior = {path: path.read_bytes() for path in (registry_path, unit, pid_path)}
    pid = int(prior[pid_path])
    actual = os.kill

    def fail(target, sig):
        if target == pid:
            raise PermissionError("synthetic stop failure")
        return actual(target, sig)

    with monkeypatch.context() as scoped:
        scoped.setattr(agent.os, "kill", fail)
        with pytest.raises(agent.ScriptError, match="could not be stopped"):
            agent.cmd_sub_stop({"port": str(port)}, [])
        assert request(port, PATH)[0] == 200
        assert all(path.read_bytes() == value for path, value in prior.items())
        install(port, SCRIPT.read_bytes() + b"\n")
        with pytest.raises(agent.ScriptError, match="could not be stopped"):
            publish(port, registry(port, "[OFF] candidate"))
        assert all(path.read_bytes() == value for path, value in prior.items())
        assert request(port, PATH)[1]["Profile-Title"] == "base64:" + encode(TITLE.encode())


@pytest.mark.parametrize("failure", ["stop", "active", "disable", "none"])
def test_systemd_unconfirmed_stop_preserves_unit_registry_pid(local_agent, monkeypatch, failure):
    port = free_port()
    install(port, SCRIPT.read_bytes())
    server, registry_path, unit = map(Path, agent.sub_paths())
    agent.write_atomic(str(registry_path), json.dumps(registry(port)), 0o600)
    agent.write_sub_unit(str(server), str(registry_path), port)
    pid_path = Path(agent.STATE) / "sub.pid"
    pid_path.write_text("1", encoding="utf-8")
    pid_path.chmod(0o600)
    previous = {path: path.read_bytes() for path in (registry_path, unit, pid_path)}
    calls = []
    instant = [0.0]

    def run(argv, timeout=0):
        action = argv[1]
        calls.append(action)
        if action == "stop":
            return (1, "failed") if failure == "stop" else (0, "")
        if action == "is-active":
            return (0, "active") if failure == "active" else (3, "inactive")
        if action == "disable":
            return (1, "failed") if failure == "disable" else (0, "")
        return 0, ""

    def clock():
        instant[0] += 1.0
        return instant[0]

    with monkeypatch.context() as scoped:
        scoped.setattr(agent, "has_systemd", lambda: True)
        scoped.setattr(agent, "run", run)
        scoped.setattr(agent.time, "monotonic", clock)
        scoped.setattr(agent.time, "sleep", lambda _: None)
        if failure == "none":
            result, _ = agent.cmd_sub_stop({"port": str(port)}, [])
            assert not result["listening"]
            assert not unit.exists() and not pid_path.exists()
            assert registry_path.read_bytes() == previous[registry_path]
            assert calls[:4] == ["stop", "is-active", "disable", "daemon-reload"]
        else:
            with pytest.raises(agent.ScriptError) as raised:
                agent.cmd_sub_stop({"port": str(port)}, [])
            assert raised.value.code == "stop_failed"
            assert all(path.read_bytes() == value for path, value in previous.items())
            assert "daemon-reload" not in calls
            if failure != "disable":
                assert "disable" not in calls


def test_subscription_stop_does_not_touch_foreign_unit(local_agent, monkeypatch):
    port = free_port()
    _, registry_path, unit = map(Path, agent.sub_paths())
    unit.parent.mkdir(parents=True, exist_ok=True)
    original = "[Service]\nEnvironment=OBHOD_SUB_PORT=%d\nEnvironment=OBHOD_SUB_REGISTRY=%s\nExecStart=/bin/true\n" % (port, registry_path)
    unit.write_text(original, encoding="utf-8")
    calls = []
    with monkeypatch.context() as scoped:
        scoped.setattr(agent, "has_systemd", lambda: True)
        scoped.setattr(agent, "run", lambda *args, **kwargs: calls.append(args))
        with pytest.raises(agent.ScriptError, match="not trusted"):
            agent.cmd_sub_stop({"port": str(port)}, [])
    assert unit.read_text(encoding="utf-8") == original
    assert not calls
    unit.unlink()


def test_missing_pid_and_rate_limited_health_cannot_confirm_stop(local_agent, monkeypatch):
    monkeypatch.setenv("OBHOD_SUB_RATE", "5")
    port = free_port()
    install(port, SCRIPT.read_bytes())
    publish(port, registry(port))
    _, registry_path, unit = map(Path, agent.sub_paths())
    pid_path = Path(agent.STATE) / "sub.pid"
    prior_pid = pid_path.read_bytes()
    prior_unit, prior_registry = unit.read_bytes(), registry_path.read_bytes()
    pid_path.unlink()
    try:
        status = [request(port, "/health", "127.0.0.1:%d" % port)[0] for _ in range(7)]
        assert 429 in status and agent.sub_listener_revision(port) is None
        assert agent.port_open(port)
        instant = [0.0]

        def clock():
            instant[0] += 1
            return instant[0]

        with monkeypatch.context() as scoped:
            scoped.setattr(agent.time, "monotonic", clock)
            scoped.setattr(agent.time, "sleep", lambda _: None)
            with pytest.raises(agent.ScriptError, match="could not be confirmed"):
                agent.cmd_sub_stop({"port": str(port)}, [])
        assert unit.read_bytes() == prior_unit and registry_path.read_bytes() == prior_registry
        assert not pid_path.exists()
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3, source_address=("127.0.0.2", 0))
        try:
            connection.request("GET", PATH, headers={"Host": DOMAIN})
            response = connection.getresponse()
            assert response.status == 200 and LINK.encode() in base64.b64decode(response.read())
        finally:
            connection.close()
    finally:
        pid_path.write_bytes(prior_pid)
        pid_path.chmod(0o600)


@pytest.mark.parametrize("metadata", [True, False])
def test_unidentified_occupied_stop_port_preserves_files_and_never_signals(local_agent, monkeypatch, metadata):
    _, registry_path, unit = map(Path, agent.sub_paths())
    with socket.socket() as foreign:
        foreign.bind(("127.0.0.1", 0))
        foreign.listen()
        port = foreign.getsockname()[1]
        if metadata:
            install(port, SCRIPT.read_bytes())
            agent.write_atomic(str(registry_path), json.dumps(registry(port)), 0o600)
            agent.write_sub_unit(agent.sub_paths()[0], str(registry_path), port)
            pid_path = Path(agent.STATE) / "sub.pid"
            pid_path.write_text(str(os.getpid()), encoding="utf-8")
            pid_path.chmod(0o600)
            previous = {path: path.read_bytes() for path in (registry_path, unit, pid_path)}
        signals = []
        instant = [0.0]

        def clock():
            instant[0] += 1
            return instant[0]

        with monkeypatch.context() as scoped:
            scoped.setattr(agent.time, "monotonic", clock)
            scoped.setattr(agent.time, "sleep", lambda _: None)
            scoped.setattr(agent.os, "kill", lambda *args: signals.append(args))
            with pytest.raises(agent.ScriptError, match="could not be confirmed"):
                agent.cmd_sub_stop({"port": str(port)}, [])
        assert not signals
        assert agent.port_open(port)
        if metadata:
            assert all(path.read_bytes() == value for path, value in previous.items())


def test_successful_local_stop_confirms_closed_backend_and_keeps_registry(local_agent):
    port = free_port()
    install(port, SCRIPT.read_bytes())
    publish(port, registry(port))
    _, registry_path, unit = map(Path, agent.sub_paths())
    prior = registry_path.read_bytes()
    pid_path = Path(agent.STATE) / "sub.pid"
    result, _ = agent.cmd_sub_stop({"port": str(port)}, [])
    assert result["service"] == "inactive" and not result["listening"]
    assert agent.subscription_port_closed(port)
    assert not unit.exists() and not pid_path.exists()
    assert registry_path.read_bytes() == prior


@pytest.mark.parametrize("error", ["EACCES", "ETIMEDOUT", "EHOSTUNREACH"])
def test_unknown_connection_errors_are_not_closed_port_proof(monkeypatch, error):
    import errno

    class MockSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_):
            pass

        def settimeout(self, _):
            pass

        def connect_ex(self, _):
            return getattr(errno, error)

    monkeypatch.setattr(agent.socket, "socket", lambda *_: MockSocket())
    assert not agent.subscription_port_closed(29387)
