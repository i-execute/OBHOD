from __future__ import annotations

import base64
import http.client
import json
import os
import socket

import pytest

from BOT import xrayrpc
from BOT.models import SshSettings
from BOT.shell import LocalShell, ShellOutput
from BOT.xray import XrayState
from BOT.xrayrpc import XrayControl, XrayError
from tests.fakes import make_inbound

DOMAIN = "node.test-tail.ts.net:10000"
ADDRESS = "203.0.113.10"


def make_registry(size=0):
    state = XrayState(sub_port=29387, sub_address=ADDRESS)
    state.add(make_inbound(security="none", network="raw", port=443))
    first, second = state.ensure_sub_all()
    entry = state.sub_registry(ADDRESS, [], title="Fixture")
    entry["entries"][first]["fixture_padding"] = "p" * size
    return state, first, second, entry


def check_transport(argv, stdin, registry, first, second):
    assert "--registry-b64=-" in argv
    assert len([item for item in argv if item.startswith("--registry-b64=")]) == 1
    assert json.loads(base64.b64decode(stdin, validate=True)) == registry
    encoded = base64.b64encode(json.dumps(registry, ensure_ascii=False, sort_keys=True).encode()).decode()
    assert all(first not in item and second not in item and encoded not in item for item in argv)
    for link in registry["entries"][first]["links"]:
        assert all(link not in item for item in argv)


@pytest.mark.parametrize("size", [0, 75000])
async def test_registry_always_travels_through_stdin_without_secret_arguments(size):
    _, first, second, registry = make_registry(size)
    calls = []

    class CaptureShell:
        async def run_argv(self, argv, stdin=None, timeout=None):
            check_transport(argv, stdin, registry, first, second)
            calls.append(argv)
            return ShellOutput(text='{"proto":3,"result":"ok","data":{"installed":true,"listening":true,"entries":1,"port":29387}}')

    result = await XrayControl(shell=CaptureShell()).sub_sync(SshSettings(), registry, 29387, DOMAIN)
    assert result.installed and result.listening and result.entries == 1
    assert len(calls) == 1


@pytest.mark.parametrize("mode", ["raw", "malformed", "known", "unknown", "invalid-data"])
async def test_registry_publication_failures_never_echo_bearer_or_link(mode):
    _, first, second, registry = make_registry()
    secret = second + registry["entries"][first]["links"][0]

    class LeakingShell:
        async def run_argv(self, argv, stdin=None, timeout=None):
            check_transport(argv, stdin, registry, first, second)
            if mode == "raw":
                output = secret
            elif mode == "malformed":
                output = "{" + secret + "}"
            elif mode == "invalid-data":
                output = json.dumps({"proto": 3, "result": "ok", "data": {"port": secret}})
            else:
                output = json.dumps({"proto": 3, "result": "err", "code": "port_busy" if mode == "known" else secret,
                                     "msg": secret, "data": {"private": secret}, "logs": [secret]})
            return ShellOutput(text=output)

    with pytest.raises(XrayError) as raised:
        await XrayControl(shell=LeakingShell()).sub_sync(SshSettings(), registry, 29387, DOMAIN)
    assert second not in str(raised.value) and "vless://" not in str(raised.value)
    assert raised.value.data == {}
    assert raised.value.code == ("port_busy" if mode == "known" else "internal" if mode == "unknown" else "transport")


def available_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def local_request(port, path):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        connection.request("GET", path, headers={"Host": DOMAIN})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read()
    finally:
        connection.close()


async def test_actual_memfd_rpc_keeps_registry_private_during_upgrade_and_restart(tmp_path, monkeypatch):
    root = tmp_path / "isolated-root"
    root.mkdir()
    environment = {**os.environ, "XRAY_ROOT": str(root), "XRAY_NO_SYSTEMD": "1", "OBHOD_SECLOG": "0", "OBHOD_SUB_BLOCK": "0"}
    port = available_port()
    state, first, second, _ = make_registry()
    state.sub_port = port
    original_state = state.to_dict()
    path = "/" + first + "/" + second
    source = xrayrpc.sub_server_code()
    data_dir = root / "var/lib/xray-manager"
    registry_path = data_dir / "subscriptions.json"
    pid_path = data_dir / "sub.pid"
    calls = []

    class IsolatedShell(LocalShell):
        @property
        def escalated(self):
            return False

        async def run_argv(self, argv, stdin=None, timeout=None):
            assert argv[1] == "-c" and "memfd_create" in argv[2]
            if "sub-sync" in argv:
                decoded = json.loads(base64.b64decode(stdin, validate=True))
                check_transport(argv, stdin, decoded, first, second)
                calls.append(len(stdin))
            result = await super().run_argv(argv, stdin=stdin, timeout=timeout, environment=environment)
            assert first not in result.text and second not in result.text
            return result

    cfg = SshSettings()
    control = XrayControl(shell=IsolatedShell(command_timeout=60))
    try:
        await control.sub_install(cfg, port, DOMAIN)
        assert (await control.sub_sync(cfg, state.sub_registry(ADDRESS, [], title="First"), port, DOMAIN)).listening
        previous_pid = pid_path.read_text()
        status, headers, body = local_request(port, path)
        assert status == 200 and base64.b64decode(body).startswith(b"vless://")
        assert headers["Profile-Web-Page-Url"] == "https://" + DOMAIN + path
        assert registry_path.stat().st_mode & 0o777 == 0o600
        monkeypatch.setattr(xrayrpc, "sub_server_code", lambda: source + "\n")
        await control.sub_install(cfg, port, DOMAIN)
        large = state.sub_registry(ADDRESS, [], title="Upgrade")
        large["entries"][first]["fixture_padding"] = "p" * 75000
        assert (await control.sub_sync(cfg, large, port, DOMAIN)).listening
        assert pid_path.read_text() != previous_pid
        assert local_request(port, path)[0] == 200
        assert not (await control.sub_stop(cfg, port)).listening
        restored = XrayState.from_dict(original_state)
        assert restored.ensure_sub_all() == (first, second) and restored.sub_port == port
        restarted = XrayControl(shell=IsolatedShell(command_timeout=60))
        await restarted.sub_install(cfg, port, DOMAIN)
        assert (await restarted.sub_sync(cfg, restored.sub_registry(ADDRESS, [], title="Restart"), port, DOMAIN)).listening
        stored = json.loads(registry_path.read_text())
        assert stored["entries"][first]["key"] == second and stored["entries"][first]["path"] == path
        assert local_request(port, path)[0] == 200
        assert not (await restarted.sub_stop(cfg, port)).listening
        assert len(calls) == 3 and calls[0] < 65536 < calls[1] and calls[2] < 65536
        for log in root.rglob("*.log"):
            content = log.read_bytes()
            assert first.encode() not in content and second.encode() not in content
        with socket.socket() as probe:
            assert probe.connect_ex(("127.0.0.1", port)) != 0
    finally:
        await control.sub_stop(cfg, port)
