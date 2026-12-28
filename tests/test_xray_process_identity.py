from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from BOT.socks5 import Socks5Config
from BOT.xray import inbound_daemon_config, new_inbound
from tests.test_xray_egress_runtime import free_port, wait_port
from tests.test_xray_inbound_and_subscription_lifecycle import load_agent_with_root


@pytest.mark.parametrize("extra_config", (False, True))
def test_actual_xray_config_identity_requires_exact_managed_argv(tmp_path, extra_config):
    raw = os.environ.get("OBHOD_REAL_XRAY")
    if not raw:
        pytest.skip("set OBHOD_REAL_XRAY to a verified local Xray executable")
    binary = Path(raw).resolve()
    remote = load_agent_with_root("xray_process_identity_%s" % extra_config, tmp_path / "agent")
    remote.CORE, remote.SHARE = str(binary), str(binary.parent)
    remote.has_systemd = lambda: False
    inbound = new_inbound("vless", free_port(), "raw", "none")
    inbound.id, inbound.listen, inbound.enable = 42, "127.0.0.1", True
    inbound.socks5 = Socks5Config(True, "127.0.0.1", free_port())
    config = json.loads(inbound_daemon_config(inbound, api_port=free_port(), log_dir=str(tmp_path), access_log=str(tmp_path / "access.log")))
    path = tmp_path / "expected.json"
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    override = tmp_path / "override.json"
    override.write_text(json.dumps({"outbounds": [{"tag": "obhod-socks5-42", "protocol": "blackhole", "settings": {}}]}))
    override.chmod(0o600)
    command = [str(binary), "run", "-c", str(path)]
    if extra_config:
        command += ["-c", str(override)]
    env = dict(os.environ, XRAY_LOCATION_ASSET=str(binary.parent))
    check = subprocess.run(command[:2] + ["-test"] + command[2:], env=env, capture_output=True, timeout=15)
    assert check.returncode == 0
    process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(inbound.port, process)
        pidfile = tmp_path / "xray.pid"
        pidfile.write_text(str(process.pid))
        assert remote.process_matches(process.pid, str(path))
        status, parsed, metadata = remote.strict_route_json(str(path))
        assert status == "valid"
        assert remote.classify_egress_config(parsed, single=True)[0] == "valid"
        assert remote.active_config_matches_process(str(path), "fixture", str(pidfile), metadata) is not extra_config
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_exact_argv_alone_does_not_identify_executable(tmp_path):
    import sys

    remote = load_agent_with_root("xray_process_identity_spoof", tmp_path / "agent")
    remote.CORE = str(tmp_path / "fixture-core")
    Path(remote.CORE).write_bytes(b"fixture")
    config = tmp_path / "config.json"
    config.write_text("{}")
    (tmp_path / "run").write_text("import time\ntime.sleep(30)\n")
    process = subprocess.Popen([remote.CORE, "run", "-c", str(config)], executable=sys.executable, cwd=tmp_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and process.poll() is None and not remote.process_matches(process.pid, str(config)):
            time.sleep(0.01)
        assert remote.process_matches(process.pid, str(config))
        assert remote.process_identity_for_config(process.pid, str(config)) is None
    finally:
        process.terminate()
        process.wait(timeout=5)


def test_process_identity_is_rechecked_after_config_stat(tmp_path, monkeypatch):
    remote = load_agent_with_root("xray_process_identity_race", tmp_path / "agent")
    remote.has_systemd = lambda: False
    config = tmp_path / "config.json"
    config.write_text("{}")
    metadata = config.stat()
    pidfile = tmp_path / "pid"
    pidfile.write_text("21")
    monkeypatch.setattr(remote, "process_identity_for_config", lambda *args: 10 ** 12)
    reads = iter((21, 22))
    monkeypatch.setattr(remote, "read_pid", lambda *args: next(reads))
    assert remote.active_config_matches_process(str(config), "fixture", str(pidfile), metadata) is False
