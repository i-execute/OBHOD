from __future__ import annotations

import base64
import json
import os
import subprocess
from pathlib import Path

import pytest

from BOT import freeturn, xrayrpc
from BOT.shell import MAX_AGENT_ARG, agent_argv
from BOT.socks5 import Socks5Config
from BOT.xray import inbound_daemon_config, new_inbound
from Storage.remote import freeturn_agent as remote
from tests.test_proxy_health_transactions import ft_panel


PRIVATE = "private-fixture-do-not-publish"


@pytest.mark.parametrize("running", [False, True])
def test_remote_route_status_reads_only_and_never_heals(tmp_path, monkeypatch, capsys, running):
    calls = []
    installed = {"INSTALL_METHOD": "systemd", "BACKEND": "new", "LISTEN_PORT": "56000", "WG_PORT": "51820",
                 "WG_NET": "10.13.13.0/24", "OBF_KEY": PRIVATE}
    monkeypatch.setattr(remote, "read_install_conf", lambda: installed)
    def run(argv, timeout):
        calls.append(argv)
        assert argv == ["systemctl", "is-active", "free-turn-proxy.service"] and timeout == 15
        return (0, "active") if running else (3, "inactive")
    monkeypatch.setattr(remote, "run_tool", run)
    monkeypatch.setattr(remote, "port_listening", lambda port, proto: True)
    def snapshot(data):
        data["config"]["egress"] = "proxy"
        data["config"]["socks5"] = {"enabled": True, "host": "relay.example.test", "port": 1080}
        data["egress_status"] = {"mode": "proxy", "ready": True}
    monkeypatch.setattr(remote, "proxy_egress_snapshot", snapshot)
    def prohibited(*args, **kwargs):
        raise AssertionError("route evidence must not invoke healing or installation")
    for name in ("script_source", "run_script", "heal_runtime", "ensure_runtime_network", "ensure_proxy_runtime", "begin_proxy_transition"):
        monkeypatch.setattr(remote, name, prohibited)
    assert remote._main(["egress-status"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["result"] == "ok" and payload["data"]["running"] is running
    assert payload["data"]["listening"] is running and PRIVATE not in json.dumps(payload)
    assert len(calls) == 1


async def test_protected_startup_and_health_use_readonly_control_without_restart(tmp_path, monkeypatch):
    bot, panel, fixture = ft_panel(tmp_path)
    panel.control = freeturn.FtControl()
    fixture.running = False
    fixture.mode = "direct"
    panel.state.config.socks5.fallback_enabled = False
    panel.state.config.socks5.active_mode = "off"
    panel.draft = freeturn.FtConfig.from_dict(panel.state.config.to_dict())
    bot.save()
    calls = []
    async def probe(expected=None):
        calls.append("observe")
        return await fixture.probe()
    async def block():
        calls.append("block")
        await fixture.block_egress()
    async def prohibited(*args, **kwargs):
        raise AssertionError("automatic route reconciliation must not run healing probe or restart")
    monkeypatch.setattr(panel.control, "network_probe", probe)
    monkeypatch.setattr(panel.control, "probe", prohibited)
    monkeypatch.setattr(panel.control, "restart", prohibited)
    monkeypatch.setattr(panel.control, "set_egress", prohibited)
    monkeypatch.setattr(panel, "_safe_list", prohibited)
    monkeypatch.setattr(panel.control, "block_egress", block)
    await bot.freeturn_warmup()
    assert calls == ["observe", "block"] and fixture.mode == "blocked"
    assert not panel.state.running and not bot.store.load().freeturn.running
    await panel.network_config()
    assert calls == ["observe", "block", "observe"]
    assert not panel.state.running


def test_native_freeturn_readonly_memfd_absent_install():
    if os.getuid() == 0 or Path(remote.INSTALL_ROOT, "install.conf").exists():
        pytest.skip("native no-install fixture requires unprivileged empty host")
    argv = agent_argv(["egress-status"], freeturn.agent_code())
    assert len(freeturn.agent_code().encode()) >= MAX_AGENT_ARG
    result = subprocess.run(argv, capture_output=True, check=True, timeout=15)
    payload = json.loads(result.stdout)
    assert payload["result"] == "ok" and payload["data"]["installed"] is False
    assert payload["data"]["running"] is False


def test_native_pinned_xray_memfd_test_config(tmp_path):
    raw = os.environ.get("OBHOD_REAL_XRAY")
    if not raw:
        pytest.skip("set OBHOD_REAL_XRAY to a verified local Xray executable")
    binary = Path(raw).resolve()
    core = tmp_path / "usr/local/bin/xray"
    core.parent.mkdir(parents=True)
    core.symlink_to(binary)
    inbound = new_inbound("vless", 23001, "raw", "none")
    inbound.id, inbound.listen, inbound.enable = 1, "127.0.0.1", True
    inbound.socks5 = Socks5Config(True, "127.0.0.1", 1080, "fixture", PRIVATE, True, True)
    for mode in ("proxy", "direct", "off"):
        inbound.socks5.active_mode = mode
        config = inbound_daemon_config(inbound).encode()
        argv = agent_argv(["test-config", "--config-b64=-"], xrayrpc.agent_code())
        result = subprocess.run(argv, input=base64.b64encode(config), capture_output=True, check=True, timeout=30,
                                env=dict(os.environ, XRAY_ROOT=str(tmp_path), XRAY_NO_SYSTEMD="1", XRAY_LOCATION_ASSET=str(binary.parent)))
        payload = json.loads(result.stdout)
        assert payload["result"] == "ok" and payload["data"]["valid"] is True
        assert PRIVATE not in result.stdout.decode() and PRIVATE not in " ".join(argv)
