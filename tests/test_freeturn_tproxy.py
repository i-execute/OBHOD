from __future__ import annotations

import importlib.util
import hashlib
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from BOT.freeturn import FALLBACK_VERSION, FtConfig, FtControl, FtError, FtState
from BOT.ftscreens import FtView, plan_screen
from BOT.shell import LocalShell, ShellOutput
from BOT.socks5 import Socks5Config

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "Storage" / "remote" / "freeturn_agent.py"


def load_agent() -> Any:
    spec = importlib.util.spec_from_file_location("freeturn_tproxy_agent_under_test", AGENT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def proxy_request(udp_supported: bool = False) -> dict[str, Any]:
    return {
        "mode": "proxy",
        "wg_net": "10.13.13.0/24",
        "socks5": {
            "host": "socks.example.net",
            "port": 1080,
            "username": "relay-user",
            "password": "relay-secret-never-log",
            "udp_supported": udp_supported,
        },
    }


def test_proxy_request_is_validated_without_returning_secret() -> None:
    agent = load_agent()
    result = agent.validate_proxy_request(proxy_request(), {"backend": "new", "method": "systemd"})
    assert result["mode"] == "proxy"
    assert result["host"] == "socks.example.net"
    assert result["udp_supported"] is False
    assert result["password"] == "relay-secret-never-log"
    assert agent.proxy_agent_error("socks5_invalid").message.find("relay-secret-never-log") == -1


@pytest.mark.parametrize(
    "runtime_request,flags",
    [
        (proxy_request(), {"backend": "external", "method": "systemd"}),
        (proxy_request(), {"backend": "new", "method": "docker"}),
        ({**proxy_request(), "wg_net": "10.13.13.1/24"}, {"backend": "new", "method": "systemd"}),
        ({**proxy_request(), "wg_net": "2001:db8::/64"}, {"backend": "new", "method": "systemd"}),
        ({**proxy_request(), "socks5": {**proxy_request()["socks5"], "port": True}}, {"backend": "new", "method": "systemd"}),
        ({**proxy_request(), "socks5": {**proxy_request()["socks5"], "udp_supported": "false"}}, {"backend": "new", "method": "systemd"}),
        ({**proxy_request(), "socks5": {**proxy_request()["socks5"], "username": ""}}, {"backend": "new", "method": "systemd"}),
    ],
)
def test_proxy_request_rejects_invalid_plan_and_credentials(runtime_request: dict[str, Any], flags: dict[str, str]) -> None:
    agent = load_agent()
    with pytest.raises(agent.AgentError) as error:
        agent.validate_proxy_request(runtime_request, flags)
    assert error.value.code == "socks5_invalid"


def test_proxy_config_routes_to_socks_with_auth_without_logging_it() -> None:
    agent = load_agent()
    settings = agent.validate_proxy_request(proxy_request(True), {"backend": "new", "method": "systemd"})
    config = agent.proxy_xray_config(settings)
    assert config["inbounds"][0]["protocol"] == "dokodemo-door"
    assert config["inbounds"][0]["settings"] == {"allowedNetwork": "tcp,udp", "followRedirect": True}
    assert config["inbounds"][0]["streamSettings"]["sockopt"]["tproxy"] == "tproxy"
    assert config["outbounds"][0]["protocol"] == "socks"
    assert config["outbounds"][0]["settings"] == {"address": "socks.example.net", "port": 1080, "user": "relay-user", "pass": "relay-secret-never-log"}
    assert config["routing"]["rules"][0]["inboundTag"] == ["obhod-freeturn-tproxy-in"]
    assert config["routing"]["rules"][0]["outboundTag"] == "obhod-freeturn-socks-out"
    assert "relay-secret-never-log" not in agent.proxy_agent_error("proxy_unavailable").message


def test_udp_failure_blocks_datagrams_instead_of_direct_fallback() -> None:
    agent = load_agent()
    settings = agent.validate_proxy_request(proxy_request(False), {"backend": "new", "method": "systemd"})
    nft = agent.proxy_nft_text(settings)
    assert 'ip saddr 10.13.13.0/24 meta l4proto tcp tproxy ip to 127.0.0.1:45321' in nft
    assert 'ip saddr 10.13.13.0/24 meta l4proto udp drop' in nft
    assert 'ip saddr 10.13.13.0/24 meta l4proto udp tproxy' not in nft
    assert 'iifname "ft-wg0" meta nfproto ipv6 drop' in nft
    assert 'iifname "ft-wg0" drop' in nft
    enabled = agent.proxy_nft_text(agent.validate_proxy_request(proxy_request(True), {"backend": "new", "method": "systemd"}))
    assert 'ip saddr 10.13.13.0/24 meta l4proto udp tproxy ip to 127.0.0.1:45321' in enabled
    assert 'ip saddr 10.13.13.0/24 meta l4proto udp drop' not in enabled


def test_failclosed_rules_cover_input_and_forward_hooks() -> None:
    agent = load_agent()
    nft = agent.failclosed_nft_text()
    assert "chain ft_lock_forward" in nft
    assert "chain ft_lock_input" in nft
    assert nft.count('iifname "ft-wg0" drop') == 2
    signature = ("chain ft_lock_forward", "chain ft_lock_input", 'iifname "ft-wg0" drop')
    assert agent.nft_signature_matches(nft, signature)
    assert not agent.nft_signature_matches(nft.replace('iifname "ft-wg0" drop', "", 1), signature)


def test_proxy_status_contains_no_socks_credentials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    monkeypatch.setattr(agent, "FT_PROXY_ROOT", str(tmp_path))
    monkeypatch.setattr(agent, "FT_PROXY_STATUS_PATH", str(tmp_path / "status.json"))
    settings = agent.validate_proxy_request(proxy_request(True), {"backend": "new", "method": "systemd"})
    agent.write_proxy_status(settings)
    raw = (tmp_path / "status.json").read_text(encoding="utf-8")
    assert "relay-secret-never-log" not in raw
    assert "relay-user" not in raw
    assert json.loads(raw)["auth"] is True


def test_proxy_snapshot_reports_orphaned_or_unhealthy_resources_as_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    settings = agent.validate_proxy_request(proxy_request(False), {"backend": "new", "method": "systemd"})
    monkeypatch.setattr(agent, "read_proxy_status", lambda: settings)
    monkeypatch.setattr(agent, "shutil", type("Shutil", (), {"which": staticmethod(lambda name: "/usr/sbin/" + name)})())
    monkeypatch.setattr(agent, "nft_table_exists", lambda table: table == agent.FT_PROXY_NFT_TABLE)
    monkeypatch.setattr(agent, "nft_table_text", lambda table: agent.failclosed_nft_text() if table == agent.FT_PROXY_LOCK_TABLE else agent.proxy_nft_text(settings))
    monkeypatch.setattr(agent, "inspect_proxy_policy", lambda: (True, True))
    monkeypatch.setattr(agent, "proxy_block_rule_present", lambda family: True)
    monkeypatch.setattr(agent, "validate_proxy_generation", lambda status: b"fixture")
    monkeypatch.setattr(agent, "require_proxy_plan_network", lambda network: None)
    monkeypatch.setattr(agent, "proxy_unit_owned", lambda: True)
    monkeypatch.setattr(agent, "proxy_service_active", lambda: True)
    monkeypatch.setattr(agent, "proxy_listener_owned", lambda proto: proto == "tcp")
    monkeypatch.setattr(agent.os.path, "lexists", lambda path: False)
    data: dict[str, Any] = {"config": {}}
    agent.proxy_egress_snapshot(data)
    assert data["egress_status"] == {"mode": "proxy", "ready": True, "udp_supported": False, "host": "socks.example.net", "port": 1080, "auth": True}
    assert "relay-secret-never-log" not in json.dumps(data)
    monkeypatch.setattr(agent, "nft_table_exists", lambda table: table == agent.FT_PROXY_LOCK_TABLE)
    blocked: dict[str, Any] = {"config": {}}
    agent.proxy_egress_snapshot(blocked)
    assert blocked["egress_status"]["mode"] == "blocked"
    assert blocked["egress_status"]["ready"] is False


def test_systemd_activation_files_are_failclosed_and_credential_free() -> None:
    agent = load_agent()
    activation = agent.proxy_activate_script_text()
    compile(activation, "activate.py", "exec")
    unit = agent.proxy_unit_text()
    assert "ExecStartPre=" in unit
    assert "ExecStartPost=" in unit
    assert "CAP_NET_RAW" in unit
    assert "relay-secret-never-log" not in activation + unit
    assert agent.proxy_dependency_text(agent.FT_PROXY_WG_DROPIN).splitlines() == ["[Unit]", "Requires=obhod-freeturn-socks-guard.service", "After=obhod-freeturn-socks-guard.service"]
    assert "Requires=wg-quick@ft-wg0.service obhod-freeturn-socks-guard.service" in agent.proxy_dependency_text(agent.FT_PROXY_FT_DROPIN)
    assert "Requires=obhod-freeturn-socks-guard.service" in unit
    assert "Before=wg-quick@ft-wg0.service free-turn-proxy.service obhod-freeturn-socks.service" in agent.proxy_guard_unit_text()
    assert "RemainAfterExit=true" in agent.proxy_guard_unit_text()


def test_activation_helper_adds_local_route_and_mark_rule_idempotently() -> None:
    agent = load_agent()
    namespace: dict[str, Any] = {}
    exec(compile(agent.proxy_activate_script_text(), "activate.py", "exec"), namespace)
    calls: list[list[str]] = []

    def fake_run(argv: list[str], check: bool = True) -> tuple[str, int]:
        calls.append(argv)
        if argv == ["ip", "-4", "rule", "show"]:
            return "", 0
        if argv == ["ip", "-4", "route", "show", "table", str(agent.FT_PROXY_ROUTE_TABLE)]:
            return "", 0
        return "", 0

    namespace["run"] = fake_run
    namespace["ensure_policy"]()
    assert ["ip", "-4", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", str(agent.FT_PROXY_ROUTE_TABLE)] in calls
    assert ["ip", "-4", "rule", "add", "priority", str(agent.FT_PROXY_RULE_PRIORITY), "fwmark", agent.FT_PROXY_MARK + "/" + agent.FT_PROXY_MARK_MASK, "iif", "ft-wg0", "lookup", str(agent.FT_PROXY_ROUTE_TABLE)] in calls


def test_activation_helper_refuses_conflicting_policy_rule() -> None:
    agent = load_agent()
    namespace: dict[str, Any] = {}
    exec(compile(agent.proxy_activate_script_text(), "activate.py", "exec"), namespace)

    def fake_run(argv: list[str], check: bool = True) -> tuple[str, int]:
        if argv == ["ip", "-4", "rule", "show"]:
            return "%d: from all lookup 100" % agent.FT_PROXY_RULE_PRIORITY, 0
        if argv == ["ip", "-4", "route", "show", "table", str(agent.FT_PROXY_ROUTE_TABLE)]:
            return "", 0
        return "", 0

    namespace["run"] = fake_run
    with pytest.raises(RuntimeError):
        namespace["ensure_policy"]()


def test_proxy_plan_requires_systemd_and_new_tunnel() -> None:
    socks = Socks5Config(host="socks.example.net", port=1080, username="relay-user", password="relay-secret-never-log")
    with pytest.raises(FtError) as docker_error:
        FtConfig(method="docker", egress="proxy", socks5=socks).check()
    assert docker_error.value.code == "socks5_invalid"
    with pytest.raises(FtError) as external_error:
        FtConfig(backend="external", egress="proxy", connect="vpn.example.net:443", socks5=socks).check()
    assert external_error.value.code == "socks5_invalid"
    assert "relay-secret-never-log" not in docker_error.value.message


def test_ft_state_egress_status_round_trips_without_exposing_password() -> None:
    config = FtConfig(
        egress="proxy",
        socks5=Socks5Config(host="socks.example.net", port=1080, username="relay-user", password="relay-secret-never-log", udp_supported=False),
    )
    state = FtState(config=config, egress_status={"mode": "blocked", "ready": False, "udp_supported": False})
    restored = FtState.from_dict(state.to_dict())
    assert restored.egress_status == {"mode": "blocked", "ready": False, "udp_supported": False}
    assert restored.config.socks5.password == "relay-secret-never-log"
    untrusted = FtState.from_dict({"egress_status": {"mode": "invalid", "ready": True, "password": "relay-secret-never-log"}})
    assert untrusted.egress_status == {}


def test_ft_apply_sends_socks_secret_only_over_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    from BOT import releases

    monkeypatch.setattr(releases, "latest_tag", lambda *args: pytest.fail("stdin serialization must not request release metadata"))
    class CaptureShell:
        def __init__(self) -> None:
            self.argv: list[str] = []
            self.stdin: bytes | None = None

        async def run_argv(self, argv: list[str], stdin: bytes | None = None, timeout: float | None = None) -> ShellOutput:
            self.argv = list(argv)
            self.stdin = stdin
            payload = json.dumps({"proto": 3, "result": "ok", "data": {"installed": True, "config": {}, "egress_status": {"mode": "proxy", "ready": True, "host": "socks.example.net", "port": 1080, "auth": True, "udp_supported": False, "endpoint_verified": True}}})
            return ShellOutput(text=payload, code=0)

    shell = CaptureShell()
    config = FtConfig(
        version=FALLBACK_VERSION,
        egress="proxy",
        socks5=Socks5Config(host="socks.example.net", port=1080, username="relay-user", password="relay-secret-never-log", udp_supported=False),
    )
    __import__("asyncio").run(FtControl(shell=shell, version=FALLBACK_VERSION).apply(config))
    assert shell.stdin is not None
    assert json.loads(shell.stdin)["socks5"]["password"] == "relay-secret-never-log"
    assert "relay-secret-never-log" not in " ".join(shell.argv)


def test_privileged_local_shell_forwards_apply_json_via_stdin(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    async def usable_sudo(self: LocalShell) -> bool:
        return True

    async def fake_spawn(
        self: LocalShell,
        argv: list[str],
        stdin: bytes | None,
        limit: float,
        cwd: str = "",
        stdin_file: str = "",
    ) -> ShellOutput:
        captured["argv"] = argv
        captured["stdin"] = stdin
        return ShellOutput(text="ok", code=0)

    monkeypatch.delenv("OBHOD_SUDO", raising=False)
    monkeypatch.setattr(LocalShell, "escalated", property(lambda self: True))
    monkeypatch.setattr(LocalShell, "require_root", lambda self: None)
    monkeypatch.setattr(LocalShell, "usable_sudo", usable_sudo)
    monkeypatch.setattr(LocalShell, "_spawn", fake_spawn)
    body = b'{"mode":"proxy","password":"relay-secret-never-log"}'
    result = __import__("asyncio").run(LocalShell().run_argv(["/usr/bin/python3", "-c", "pass"], stdin=body))
    assert result.code == 0
    assert captured["stdin"] == body
    assert "relay-secret-never-log" not in " ".join(captured["argv"])


def test_plan_screen_does_not_render_socks_credentials() -> None:
    config = FtConfig(
        egress="proxy",
        socks5=Socks5Config(host="socks.example.net", port=1080, username="relay-user", password="relay-secret-never-log", udp_supported=False),
    )
    rendered = str(plan_screen(FtView(draft=config, lang="en")))
    assert "relay-secret-never-log" not in rendered
    assert "relay-user" not in rendered
    assert "socks.example.net:1080" in rendered


def prepare_main(monkeypatch: pytest.MonkeyPatch, agent: Any, request: dict[str, Any]) -> list[tuple[Any, ...]]:
    events: list[tuple[Any, ...]] = []
    payload = json.dumps({"proto": agent.PROTO, "result": "ok", "data": {"installed": True, "running": True, "config": {}}, "logs": []})
    monkeypatch.setattr(agent, "read_proxy_request", lambda: request)
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent, "lifecycle_ownership_preflight", lambda: None)
    monkeypatch.setattr(agent, "proxy_resources_present", lambda: True)
    monkeypatch.setattr(agent, "ensure_failclosed_guard", lambda: events.append(("guard",)))
    monkeypatch.setattr(agent, "begin_proxy_transition", lambda kind="transition": events.append(("guard",)))
    monkeypatch.setattr(agent, "finish_proxy_transition", lambda: None)
    monkeypatch.setattr(agent, "has_owner_client", lambda root: True)
    monkeypatch.setattr(agent, "script_source", lambda flags: "script")
    monkeypatch.setattr(agent, "command_argv", lambda command, flags: [command])
    monkeypatch.setattr(agent, "run_script", lambda script, argv, timeout: (payload, 0))
    monkeypatch.setattr(agent, "heal_runtime", lambda script, command, flags, body: None)
    monkeypatch.setattr(agent, "listener_snapshot", lambda data, command, installed=None: None)
    monkeypatch.setattr(agent, "proxy_egress_snapshot", lambda data: None)
    monkeypatch.setattr(agent, "emit", lambda *args: events.append(("emit",) + args))
    monkeypatch.setattr(agent, "read_install_conf", lambda: {})
    return events


def test_main_apply_direct_cleans_existing_proxy_after_success(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    events = prepare_main(monkeypatch, agent, {"mode": "direct"})
    monkeypatch.setattr(agent, "disable_proxy_egress", lambda: events.append(("disable",)))
    assert agent.main(["apply"]) == 0
    names = [event[0] for event in events]
    assert "guard" in names
    assert "disable" in names
    assert names.index("guard") < names.index("disable")


def test_main_apply_proxy_keeps_failclosed_guard_when_runtime_setup_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    events = prepare_main(monkeypatch, agent, proxy_request(False))
    settings: list[dict[str, Any]] = []
    monkeypatch.setattr(agent, "preflight_proxy_request", lambda value: events.append(("preflight",)))

    def fail_apply(value: dict[str, Any], force_restart: bool = True) -> None:
        settings.append(value)
        raise agent.proxy_agent_error("proxy_unavailable")

    monkeypatch.setattr(agent, "apply_proxy_request", fail_apply)
    monkeypatch.setattr(agent, "remove_failclosed_guard", lambda: events.append(("unlock",)))
    assert agent.main(["apply"]) == 1
    assert settings and settings[0]["password"] == "relay-secret-never-log"
    names = [event[0] for event in events]
    assert names.index("preflight") < names.index("guard")
    assert "unlock" not in names
    assert "relay-secret-never-log" not in json.dumps(events)


def test_main_apply_reuse_restores_root_only_socks_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    events = prepare_main(monkeypatch, agent, {"mode": "reuse"})
    secret_settings = {"mode": "proxy", "wg_net": "10.13.13.0/24", "host": "socks.example.net", "port": 1080, "username": "relay-user", "password": "relay-secret-never-log", "udp_supported": False}
    monkeypatch.setattr(agent, "preflight_existing_proxy", lambda: secret_settings)
    monkeypatch.setattr(agent, "require_failclosed_for_transition", lambda: events.append(("guard",)))
    monkeypatch.setattr(agent, "load_proxy_settings_for_plan", lambda wg_net: secret_settings)
    monkeypatch.setattr(agent, "apply_proxy_request", lambda value, force_restart=True: events.append(("apply-proxy", value)))
    assert agent.main(["apply"]) == 0
    apply_event = next(event for event in events if event[0] == "apply-proxy")
    assert apply_event[1]["password"] == "relay-secret-never-log"
    assert "relay-secret-never-log" not in json.dumps([event for event in events if event[0] == "emit"])


def test_main_restart_restores_proxy_runtime_after_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    events = prepare_main(monkeypatch, agent, {"mode": "direct"})
    status = {"mode": "proxy", "udp_supported": False, "wg_net": "10.13.13.0/24", "host": "socks.example.net", "port": 1080, "auth": True}
    monkeypatch.setattr(agent, "read_proxy_status", lambda: status)
    monkeypatch.setattr(agent, "ensure_proxy_runtime", lambda force_restart=False, current_transition=False: events.append(("runtime", force_restart)))
    assert agent.main(["restart"]) == 0
    names = [event[0] for event in events]
    assert names.index("guard") < names.index("runtime")
    assert ("runtime", True) in events


def test_main_uninstall_cleans_proxy_only_after_success(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    events = prepare_main(monkeypatch, agent, {"mode": "direct"})
    monkeypatch.setattr(agent, "disable_proxy_egress", lambda: events.append(("disable",)))
    assert agent.main(["uninstall"]) == 0
    names = [event[0] for event in events]
    assert names.index("guard") < names.index("disable")


def test_disable_proxy_egress_removes_only_owned_runtime_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    root = tmp_path / "obhod" / "freeturn-socks"
    root.mkdir(parents=True)
    paths = {
        "FT_PROXY_ROOT": str(root),
        "FT_PROXY_CONFIG_PATH": str(root / "config.json"),
        "FT_PROXY_STATUS_PATH": str(root / "status.json"),
        "FT_PROXY_BLOCK_PATH": str(root / "blocked"),
        "FT_PROXY_TRANSITION_PATH": str(root / "transition"),
        "FT_PROXY_RULES_PATH": str(root / "rules.nft"),
        "FT_PROXY_GUARD_PATH": str(root / "guard.nft"),
        "FT_PROXY_ACTIVATE_PATH": str(root / "activate.py"),
        "FT_PROXY_UNIT_PATH": str(tmp_path / "systemd" / "obhod-freeturn-socks.service"),
        "FT_PROXY_GUARD_UNIT_PATH": str(tmp_path / "systemd" / "obhod-freeturn-socks-guard.service"),
        "FT_PROXY_WG_DROPIN": str(tmp_path / "systemd" / "wg-quick@ft-wg0.service.d" / "obhod-egress.conf"),
        "FT_PROXY_FT_DROPIN": str(tmp_path / "systemd" / "free-turn-proxy.service.d" / "obhod-egress.conf"),
    }
    for name, value in paths.items():
        monkeypatch.setattr(agent, name, value)
    for name in ("FT_PROXY_CONFIG_PATH", "FT_PROXY_STATUS_PATH", "FT_PROXY_BLOCK_PATH", "FT_PROXY_TRANSITION_PATH", "FT_PROXY_RULES_PATH", "FT_PROXY_GUARD_PATH", "FT_PROXY_ACTIVATE_PATH", "FT_PROXY_UNIT_PATH", "FT_PROXY_GUARD_UNIT_PATH", "FT_PROXY_WG_DROPIN", "FT_PROXY_FT_DROPIN"):
        path = Path(paths[name])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("owned", encoding="utf-8")
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(agent, "proxy_unit_owned", lambda: True)
    monkeypatch.setattr(agent, "proxy_guard_unit_owned", lambda: True)
    monkeypatch.setattr(agent, "cleanup_proxy_conntrack", lambda: calls.append(("conntrack",)))
    monkeypatch.setattr(agent, "proxy_dependency_owned", lambda path: True)
    monkeypatch.setattr(agent, "proxy_systemd_available", lambda: True)
    monkeypatch.setattr(agent, "shutil", type("Shutil", (), {"which": staticmethod(lambda name: "/sbin/" + name)})())
    monkeypatch.setattr(agent, "run_tool", lambda argv, timeout=30: (calls.append(tuple(argv)) or 0, ""))
    monkeypatch.setattr(agent, "delete_owned_nft_table", lambda *args: calls.append(("delete-table",) + tuple(str(item) for item in args[:2])))
    monkeypatch.setattr(agent, "remove_proxy_policy", lambda: calls.append(("remove-policy",)))
    monkeypatch.setattr(agent, "remove_proxy_block_rules", lambda: calls.append(("remove-block-policy",)))
    monkeypatch.setattr(agent, "remove_failclosed_guard", lambda: calls.append(("remove-guard",)))
    agent.disable_proxy_egress()
    assert calls[0] == ("conntrack",)
    assert calls[1] == ("systemctl", "daemon-reload")
    assert calls[2] == ("systemctl", "disable", "--now", agent.FT_PROXY_UNIT_NAME)
    assert calls.index(("systemctl", "stop", agent.FT_PROXY_GUARD_UNIT_NAME)) > calls.index(("remove-policy",))
    assert calls.index(("remove-block-policy",)) > calls.index(("systemctl", "stop", agent.FT_PROXY_GUARD_UNIT_NAME))
    assert ("remove-policy",) in calls
    assert ("remove-guard",) in calls
    assert all(not Path(value).exists() for value in paths.values())


def test_disable_proxy_egress_failure_keeps_failclosed_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    monkeypatch.setattr(agent, "proxy_unit_owned", lambda: True)
    monkeypatch.setattr(agent, "cleanup_proxy_conntrack", lambda: None)
    monkeypatch.setattr(agent, "proxy_systemd_available", lambda: True)
    monkeypatch.setattr(agent, "run_tool", lambda argv, timeout=30: (1, ""))
    unlocked: list[bool] = []
    monkeypatch.setattr(agent, "remove_failclosed_guard", lambda: unlocked.append(True))
    with pytest.raises(agent.AgentError):
        agent.disable_proxy_egress()
    assert unlocked == []


@pytest.mark.parametrize("value", [None, "", "typo", {}, True])
def test_explicit_invalid_egress_does_not_default_direct(value: Any) -> None:
    with pytest.raises(FtError):
        FtConfig.from_dict({"egress": value})
    assert FtConfig.from_dict({}).egress == "direct"


@pytest.mark.parametrize("host", ["127.1", "0x7f000001", "999.1.1.1", "[example.net]", "[127.0.0.1]", "fe80::1%eth0", "0.0.0.0", "224.0.0.1", True])
def test_agent_rejects_ambiguous_proxy_hosts(host: Any) -> None:
    agent = load_agent()
    with pytest.raises(agent.AgentError):
        agent.validate_proxy_host(host)


@pytest.mark.parametrize("port", [True, 1080.1, "\u0661\u0660\u0668\u0660", "+1080", "-1", 65536])
def test_agent_port_validation_is_not_lossy(port: Any) -> None:
    agent = load_agent()
    request = proxy_request()
    request["socks5"]["port"] = port
    with pytest.raises(agent.AgentError):
        agent.validate_proxy_request(request, {"backend": "new", "method": "systemd"})


def test_nft_signatures_verify_hooks_and_normalized_mark() -> None:
    agent = load_agent()
    settings = agent.validate_proxy_request(proxy_request(True), {})
    nft = agent.proxy_nft_text(settings)
    wanted = ("chain ft_forward", "chain ft_input", "meta mark set 0x4f4248")
    assert agent.nft_signature_matches(nft.replace("0x4f4248", "0x004f4248"), wanted)
    forged = nft.replace('chain ft_forward {\n  type filter hook forward priority filter; policy accept;\n  iifname "ft-wg0" drop', 'chain ft_forward {\n  type filter hook forward priority filter; policy accept;')
    assert not agent.nft_signature_matches(forged, wanted)
    guard = agent.failclosed_nft_text().replace('chain ft_lock_input {\n  type filter hook input priority -10; policy accept;', 'chain ft_lock_input {\n  type filter hook output priority -10; policy accept;')
    assert not agent.nft_signature_matches(guard, ("chain ft_lock_forward", "chain ft_lock_input"))


def test_preflight_actual_existing_owned_signature_does_not_crash(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    settings = agent.validate_proxy_request(proxy_request(), {})
    monkeypatch.setattr(agent, "require_proxy_dependencies", lambda: None)
    monkeypatch.setattr(agent, "validate_proxy_conntrack_scope", lambda network: network)
    monkeypatch.setattr(agent, "reject_proxy_flowtables", lambda: None)
    monkeypatch.setattr(agent, "proxy_unit_owned", lambda: True)
    monkeypatch.setattr(agent, "proxy_guard_unit_owned", lambda: True)
    monkeypatch.setattr(agent, "proxy_dependency_owned", lambda path: True)
    monkeypatch.setattr(agent, "inspect_proxy_policy", lambda: (True, True))
    monkeypatch.setattr(agent, "proxy_block_rule_present", lambda family: True)
    monkeypatch.setattr(agent, "proxy_resources_present", lambda: True)
    monkeypatch.setattr(agent, "nft_table_exists", lambda table: True)
    monkeypatch.setattr(agent, "nft_table_text", lambda table: agent.failclosed_nft_text() if table == agent.FT_PROXY_LOCK_TABLE else agent.proxy_nft_text(settings))
    monkeypatch.setattr(agent, "port_listening", lambda port, proto: False)
    monkeypatch.setattr(agent, "proxy_xray_test", lambda config: None)
    agent.preflight_proxy_request(settings)


def test_nft_replacement_is_single_transaction(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    settings = agent.validate_proxy_request(proxy_request(), {})
    rules = agent.proxy_nft_text(settings)
    monkeypatch.setattr(agent, "FT_PROXY_ROOT", str(tmp_path))
    monkeypatch.setattr(agent, "nft_table_exists", lambda table: True)
    monkeypatch.setattr(agent, "nft_table_text", lambda table: rules)
    seen = []
    def run(argv: list[str], timeout: int = 0) -> tuple[int, str]:
        assert argv[:2] == ["nft", "-f"]
        seen.append(Path(argv[2]).read_text())
        return 0, ""
    monkeypatch.setattr(agent, "run_tool", run)
    agent.replace_proxy_nft(settings)
    assert seen == [f"delete table inet {agent.FT_PROXY_NFT_TABLE}\n" + rules]


def test_absent_route_table_is_not_a_policy_error(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    monkeypatch.setattr(agent, "run_tool", lambda argv, timeout: (2, "Error: ipv4: FIB table does not exist.\nDump terminated"))
    assert agent.proxy_route_lines() == []
    monkeypatch.setattr(agent, "run_tool", lambda argv, timeout: (2, "Operation not permitted"))
    with pytest.raises(agent.AgentError):
        agent.proxy_route_lines()


@pytest.mark.parametrize("rule", ["10549: from all fwmark 0x4f4248/0xff lookup 55249", "10549: from all fwmark 0x4f42480 lookup 55249", "400: from all lookup 55249", "10549: from 10.1.1.1 fwmark 0x4f4248 lookup 55249"])
def test_reserved_route_or_mark_mismatch_is_conflict(monkeypatch: pytest.MonkeyPatch, rule: str) -> None:
    agent = load_agent()
    monkeypatch.setattr(agent, "ip_rule_lines", lambda: [rule])
    monkeypatch.setattr(agent, "proxy_route_lines", lambda: [])
    with pytest.raises(agent.AgentError) as error:
        agent.inspect_proxy_policy()
    assert error.value.code == "policy_conflict"


def test_proxy_listener_must_belong_to_xray_service(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    def run(argv: list[str], timeout: int = 0) -> tuple[int, str]:
        if argv[0] == "systemctl":
            return 0, "42"
        return 0, 'LISTEN 0 128 0.0.0.0:45321 0.0.0.0:* users:(("xray",pid=42,fd=5))'
    monkeypatch.setattr(agent, "run_tool", run)
    assert agent.proxy_listener_owned("tcp")
    monkeypatch.setattr(agent, "run_tool", lambda argv, timeout=0: (0, "42") if argv[0] == "systemctl" else (0, 'users:(("other",pid=420,fd=5))'))
    assert not agent.proxy_listener_owned("tcp")


def prepare_network_change(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, agent: Any, prior_proxy: bool) -> list[Any]:
    events: list[Any] = []
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent, "WG_IFACE_PATH", str(tmp_path))
    monkeypatch.setattr(agent, "require_proxy_plan_network", lambda network: None)
    monkeypatch.setattr(agent, "read_install_conf", lambda: {"BACKEND": "new", "INSTALL_METHOD": "systemd", "WG_NET": "10.13.13.0/24"})
    monkeypatch.setattr(agent, "preflight_proxy_request", lambda settings: events.append("preflight"))
    monkeypatch.setattr(agent, "proxy_resources_present", lambda: prior_proxy)
    prior = {"mode": "proxy", "host": "prior.example.net", "port": 1080, "udp_supported": True, "wg_net": "10.13.13.0/24", "username": "", "password": "", "schema": 2}
    active = dict(prior) if prior_proxy else {}
    monkeypatch.setattr(agent, "read_proxy_status", lambda: dict(active))
    monkeypatch.setattr(agent, "load_proxy_settings_for_plan", lambda wg_net: dict(active))
    monkeypatch.setattr(agent, "ensure_failclosed_guard", lambda: events.append("guard"))
    monkeypatch.setattr(agent, "begin_proxy_transition", lambda kind="transition": events.append("guard"))
    monkeypatch.setattr(agent, "finish_proxy_transition", lambda: None)
    def apply(settings):
        events.append(settings["host"])
        active.clear()
        active.update(settings, schema=2)
    monkeypatch.setattr(agent, "apply_proxy_request", apply)
    monkeypatch.setattr(agent, "disable_proxy_egress", lambda: events.append("disable"))
    monkeypatch.setattr(agent, "proxy_egress_snapshot", lambda data: data.update(egress_status={"mode": "proxy", "ready": True,"udp_supported": False}))
    monkeypatch.setattr(agent, "run_script", lambda *a: pytest.fail("egress must not run installer"))
    return events


def test_egress_updates_runtime_without_installer_and_checks_active_plan(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    agent = load_agent()
    events = prepare_network_change(monkeypatch, tmp_path, agent, False)
    result = agent.change_proxy_egress(proxy_request())
    assert result == {"egress_status": {"mode": "proxy", "ready": True, "udp_supported": False, "endpoint_verified": True}}
    assert events == ["preflight", "guard", "socks.example.net"]
    events.clear()
    request = proxy_request()
    request["wg_net"] = "10.14.13.0/24"
    with pytest.raises(agent.AgentError):
        agent.change_proxy_egress(request)
    assert events == []


@pytest.mark.parametrize("prior_proxy", [False, True])
def test_egress_failed_runtime_rolls_back_previous_mode(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, prior_proxy: bool) -> None:
    agent = load_agent()
    events = prepare_network_change(monkeypatch, tmp_path, agent, prior_proxy)
    def apply(settings: dict[str, Any]) -> None:
        events.append(settings["host"])
        if settings["host"] == "socks.example.net":
            raise agent.proxy_agent_error()
    monkeypatch.setattr(agent, "apply_proxy_request", apply)
    with pytest.raises(agent.AgentError):
        agent.change_proxy_egress(proxy_request())
    assert events == ["preflight", "guard", "socks.example.net", "guard", "prior.example.net" if prior_proxy else "disable"]


def test_egress_control_uses_isolated_remote_command() -> None:
    class CaptureShell:
        async def run_argv(self, argv: list[str], stdin: bytes | None = None, timeout: float | None = None) -> ShellOutput:
            assert "egress" in argv
            assert "apply" not in argv
            assert stdin is not None
            assert json.loads(stdin)["socks5"]["password"] == "relay-secret-never-log"
            assert "relay-secret-never-log" not in " ".join(argv)
            status = {"mode": "proxy", "ready": True, "udp_supported": False, "host": "socks.example.net", "port": 1080, "auth": True, "endpoint_verified": True, "password": "never-return"}
            return ShellOutput(text=json.dumps({"proto": 3, "result": "ok", "data": {"egress_status": status}}), code=0)
    config = FtConfig(egress="proxy", socks5=Socks5Config(host="socks.example.net", port=1080, username="relay-user", password="relay-secret-never-log", udp_supported=False))
    result = __import__("asyncio").run(FtControl(shell=CaptureShell()).set_egress(config))
    assert result == {"mode": "proxy", "ready": True, "udp_supported": False, "host": "socks.example.net", "port": 1080, "auth": True, "endpoint_verified": True}


@pytest.mark.parametrize("host", ["127.0.0.1", "2001:db8::1", "example.invalid"])
@pytest.mark.parametrize("auth", [False, True])
@pytest.mark.parametrize("udp", [False, True])
def test_real_xray_config_if_binary_available(tmp_path: Path, host: str, auth: bool, udp: bool) -> None:
    binary = os.environ.get("OBHOD_TEST_XRAY_BIN")
    if not binary:
        pytest.skip("set OBHOD_TEST_XRAY_BIN to the verified Xray binary")
    agent = load_agent()
    config = agent.proxy_config_bytes({"host": host, "port": 1080, "username": "test-user" if auth else "", "password": "test-pass" if auth else "", "udp_supported": udp})
    path = tmp_path / "config.json"
    path.write_bytes(config)
    result = subprocess.run([binary, "run", "-test", "-config", str(path)], capture_output=True, timeout=15, check=False)
    assert result.returncode == 0


def test_local_host_input_needs_transparent_socket_and_intercept_mark() -> None:
    agent = load_agent()
    rules = agent.proxy_nft_text(agent.validate_proxy_request(proxy_request(True), {}))
    assert agent.proxy_input_gate_matches(rules)
    assert agent.proxy_input_gate_matches(rules.replace("0x4f4248", "0x004f4248"))
    for corrupt in (rules.replace("socket transparent 1", ""), rules.replace('iifname "ft-wg0" meta mark 0x4f4248', 'iifname "ft-wg0" meta mark 0x1'), rules.replace('chain ft_input {\n  type filter hook input priority filter; policy accept;\n  iifname "ft-wg0" meta mark 0x4f4248 socket transparent 1 accept\n  iifname "ft-wg0" drop', 'chain ft_input {\n  type filter hook input priority filter; policy accept;\n  iifname "ft-wg0" meta mark 0x4f4248 socket transparent 1 accept')):
        assert not agent.proxy_input_gate_matches(corrupt)
    assert 'chain ft_forward {\n  type filter hook forward priority filter; policy accept;\n  iifname "ft-wg0" drop' in rules


def test_offload_flowtable_conflict_is_specific_to_wg_interface(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    flowtable = {"flowtable": {"dev": ["eth0", "other-wg"]}}
    monkeypatch.setattr(agent, "run_tool", lambda argv, timeout: (0, json.dumps({"nftables": [flowtable]})))
    agent.reject_proxy_flowtables()
    flowtable["flowtable"]["dev"].append("ft-wg0")
    with pytest.raises(agent.AgentError) as error:
        agent.reject_proxy_flowtables()
    assert error.value.code == "policy_conflict"


def test_explicit_block_remains_across_repair_and_status(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    agent = load_agent()
    marker = tmp_path / "blocked"
    marker.write_text("blocked\n")
    monkeypatch.setattr(agent, "FT_PROXY_BLOCK_PATH", str(marker))
    events: list[str] = []
    monkeypatch.setattr(agent, "ensure_failclosed_guard", lambda: events.append("guard"))
    monkeypatch.setattr(agent, "read_proxy_status", lambda: pytest.fail("blocked mode must not auto-restore proxy"))
    assert agent.ensure_proxy_runtime(force_restart=True) is False
    assert events == ["guard"]


def test_unowned_service_file_is_never_deleted(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    agent = load_agent()
    path = tmp_path / "foreign.service"
    path.write_text("unrelated service")
    monkeypatch.setattr(agent, "FT_PROXY_UNIT_PATH", str(path))
    monkeypatch.setattr(agent, "run_tool", lambda *a, **k: pytest.fail("must not touch service or firewall"))
    with pytest.raises(agent.AgentError) as error:
        agent.disable_proxy_egress()
    assert error.value.code == "policy_conflict"
    assert path.read_text() == "unrelated service"


def test_mismatch_status_persists_without_claiming_ready() -> None:
    state = FtState.from_dict({"egress_status": {"mode": "mismatch", "ready": "false", "password": "hidden"}})
    assert state.egress_status == {"mode": "mismatch", "ready": False, "udp_supported": None}


def test_actual_wireguard_network_must_match_installed_plan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    monkeypatch.setattr(agent, "WG_IFACE_PATH", str(tmp_path))
    monkeypatch.setattr(agent, "run_tool", lambda argv, timeout: (0, "9: ft-wg0 inet 10.13.13.1/24 scope global ft-wg0"))
    agent.require_proxy_plan_network("10.13.13.0/24")
    with pytest.raises(agent.AgentError):
        agent.require_proxy_plan_network("10.14.13.0/24")


def test_timed_out_transient_is_not_replayed_as_direct_command(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    calls: list[list[str]] = []
    monkeypatch.setattr(agent, "sandboxed_host", lambda: True)
    monkeypatch.setattr(agent.shutil, "which", lambda name: name)
    monkeypatch.setattr(agent, "ensure_sbin_path", lambda: None)
    def run(argv: list[str], **kwargs: Any) -> Any:
        calls.append(argv)
        if argv[0] == "systemd-run":
            raise subprocess.TimeoutExpired(argv, 1)
        assert argv[:2] == ["systemctl", "stop"]
        return subprocess.CompletedProcess(argv, 0)
    monkeypatch.setattr(agent.subprocess, "run", run)
    assert agent.run_tool(["nft", "-f", "/etc/obhod/freeturn-socks/rules.nft"], timeout=1) == (1, "")
    assert len(calls) == 2
    assert calls[1][2] in calls[0][calls[0].index("--collect") + 1]


def test_unverified_guard_is_mismatch_not_claimed_blocked(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    monkeypatch.setattr(agent, "read_proxy_status", lambda: {})
    monkeypatch.setattr(agent.os.path, "lexists", lambda path: path == agent.FT_PROXY_STATUS_PATH)
    monkeypatch.setattr(agent.shutil, "which", lambda name: name)
    monkeypatch.setattr(agent, "nft_table_exists", lambda table: table == agent.FT_PROXY_LOCK_TABLE)
    monkeypatch.setattr(agent, "nft_table_text", lambda table: "unrelated table")
    monkeypatch.setattr(agent, "inspect_proxy_policy", lambda: (False, False))
    data: dict[str, Any] = {}
    agent.proxy_egress_snapshot(data)
    assert data["egress_status"] == {"mode": "mismatch", "ready": False, "udp_supported": None}


def test_unrelated_reserved_policy_conflict_does_not_lock_direct_plan(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    monkeypatch.setattr(agent.os.path, "lexists", lambda path: False)
    monkeypatch.setattr(agent.shutil, "which", lambda name: name)
    monkeypatch.setattr(agent, "nft_table_exists", lambda table: False)
    monkeypatch.setattr(agent, "inspect_proxy_policy", lambda: (_ for _ in ()).throw(agent.proxy_agent_error("policy_conflict")))
    monkeypatch.setattr(agent, "proxy_block_rule_present", lambda family, priority=None: False)
    assert not agent.proxy_resources_present()


def test_prepare_installs_listener_protection_before_xray_binds(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    agent = load_agent()
    namespace: dict[str, Any] = {}
    exec(compile(agent.proxy_activate_script_text(), "activate.py", "exec"), namespace)
    status = tmp_path / "status.json"
    config = tmp_path / "config.json"
    rules = tmp_path / "rules.nft"
    config.write_bytes(b"fixture config")
    rules.write_bytes(b"fixture rules")
    status.write_text(json.dumps({"mode": "proxy", "schema": 2, "wg_net": "10.13.13.0/24", "udp_supported": True, "config_sha256": hashlib.sha256(config.read_bytes()).hexdigest(), "rules_sha256": hashlib.sha256(rules.read_bytes()).hexdigest()}))
    events: list[str] = []
    namespace.update(STATUS_PATH=str(status), CONFIG_PATH=str(config), RULES_PATH=str(rules), private_file=lambda path: True, ensure_guard=lambda: events.append("guard"), ensure_policy=lambda: events.append("policy"), ensure_proxy_rules=lambda: events.append("nft"), flush_conntrack=lambda net: events.append("conntrack"), wait_for_listeners=lambda udp: events.append("listener"), remove_guard=lambda: events.append("unlock"), run=lambda *a, **k: (json.dumps({"nftables": []}), 0))
    assert " prepare\n" in agent.proxy_unit_text()
    namespace["activate"]("prepare")
    assert events == ["guard", "policy", "nft", "conntrack"]


def test_egress_status_preserves_only_valid_committed_endpoint_metadata() -> None:
    raw = {"mode": "proxy", "ready": True, "udp_supported": True, "host": "SOCKS.Example.net", "port": 1080, "auth": True, "endpoint_verified": True, "username": "hidden-user", "password": "hidden-pass"}
    state = FtState.from_dict({"egress_status": raw})
    expected = {"mode": "proxy", "ready": True, "udp_supported": True, "host": "socks.example.net", "port": 1080, "auth": True, "endpoint_verified": True}
    assert state.egress_status == expected
    assert state.to_dict()["egress_status"] == {key: False if key == "ready" else value for key, value in expected.items() if key != "endpoint_verified"}
    raw["host"] = "host/path"
    assert "host" not in FtState.from_dict({"egress_status": raw}).egress_status


def test_drift_repair_restarts_only_transparent_xray_even_when_config_unchanged(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    settings = agent.validate_proxy_request(proxy_request(True), {})
    monkeypatch.setattr(agent.os.path, "lexists", lambda path: False)
    monkeypatch.setattr(agent, "read_proxy_status", lambda: {"wg_net": settings["wg_net"]})
    monkeypatch.setattr(agent, "proxy_egress_snapshot", lambda data: data.update(egress_status={"mode": "blocked", "ready": False}))
    calls: list[Any] = []
    for name in ("require_proxy_dependencies", "reject_proxy_flowtables", "ensure_proxy_policy"):
        monkeypatch.setattr(agent, name, lambda: None)
    monkeypatch.setattr(agent, "begin_proxy_transition", lambda kind: calls.append(("guard", kind)))
    monkeypatch.setattr(agent, "proxy_private_file", lambda path: True)
    monkeypatch.setattr(agent, "proxy_unit_owned", lambda: True)
    monkeypatch.setattr(agent, "require_proxy_plan_network", lambda net: None)
    monkeypatch.setattr(agent, "flush_proxy_conntrack", lambda net: calls.append(("conntrack", net)))
    monkeypatch.setattr(agent, "load_proxy_settings_for_plan", lambda net: settings)
    monkeypatch.setattr(agent, "proxy_xray_test", lambda data: None)
    monkeypatch.setattr(agent, "write_proxy_runtime_files", lambda settings, data: False)
    monkeypatch.setattr(agent, "write_proxy_status", lambda settings: None)
    monkeypatch.setattr(agent, "replace_proxy_nft", lambda settings: calls.append("nft"))
    monkeypatch.setattr(agent, "proxy_service_start", lambda force_restart=False: calls.append(("xray", force_restart)))
    monkeypatch.setattr(agent, "finish_proxy_transition", lambda: calls.append("unlock"))
    assert agent.ensure_proxy_runtime() is True
    assert calls == [("guard", "repair"), ("conntrack", "10.13.13.0/24"), "nft", ("xray", True), "unlock"]


def test_healthy_read_only_runtime_does_not_restart_or_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    monkeypatch.setattr(agent.os.path, "lexists", lambda path: False)
    monkeypatch.setattr(agent, "read_proxy_status", lambda: {"wg_net": "10.13.13.0/24"})
    monkeypatch.setattr(agent, "proxy_egress_snapshot", lambda data: data.update(egress_status={"mode": "proxy", "ready": True}))
    monkeypatch.setattr(agent, "begin_proxy_transition", lambda *a: pytest.fail("must not guard healthy traffic"))
    monkeypatch.setattr(agent, "proxy_service_start", lambda *a: pytest.fail("must not restart healthy service"))
    assert agent.ensure_proxy_runtime() is True


@pytest.mark.parametrize("rc,output", [(0,"conntrack v1.4.8 (conntrack-tools): 3 flow entries have been deleted."),(1,"conntrack v1.4.8 (conntrack-tools): 0 flow entries have been deleted.")])
def test_scoped_conntrack_cleanup_only_with_guard(monkeypatch: pytest.MonkeyPatch, rc: int, output: str) -> None:
    agent = load_agent()
    commands: list[list[str]] = []
    monkeypatch.setattr(agent.shutil,"which",lambda name: name)
    monkeypatch.setattr(agent,"nft_table_exists",lambda table: True)
    monkeypatch.setattr(agent,"nft_table_text",lambda table: agent.failclosed_nft_text())
    def run(argv: list[str], timeout: int = 0) -> tuple[int,str]:
        commands.append(argv)
        if argv == ["ip","-j","-4","address","show"]:
            return 0,json.dumps([{"ifname":"ft-wg0","addr_info":[{"family":"inet","local":"10.13.13.1","prefixlen":24}]},{"ifname":"other-wg","addr_info":[{"family":"inet","local":"10.14.14.1","prefixlen":24}]}])
        if argv == ["ip","-j","-4","route","show","table","all"]:
            return 0,json.dumps([{"dst":"10.13.13.0/24","dev":"ft-wg0"},{"dst":"10.14.14.0/24","dev":"other-wg"},{"dst":"default","dev":"eth0"}])
        assert argv == ["conntrack","-D","-f","ipv4","-s","10.13.13.0/24"]
        return rc,output
    monkeypatch.setattr(agent,"run_tool",run)
    agent.flush_proxy_conntrack("10.13.13.0/24")
    assert commands[-1] == ["conntrack","-D","-f","ipv4","-s","10.13.13.0/24"]


def test_conntrack_overlap_or_unverified_guard_never_deletes(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    monkeypatch.setattr(agent.shutil,"which",lambda name: name)
    monkeypatch.setattr(agent,"nft_table_exists",lambda table: False)
    monkeypatch.setattr(agent,"run_tool",lambda *args,**kwargs: pytest.fail("must not delete without proven guard"))
    with pytest.raises(agent.AgentError) as error:
        agent.flush_proxy_conntrack("10.13.13.0/24")
    assert error.value.code == "conntrack_unavailable"
    monkeypatch.setattr(agent,"nft_table_exists",lambda table: True)
    monkeypatch.setattr(agent,"nft_table_text",lambda table: agent.failclosed_nft_text())
    def run(argv: list[str], timeout: int = 0) -> tuple[int,str]:
        if argv[0] == "ip" and "address" in argv:
            return 0,json.dumps([{"ifname":"other-wg","addr_info":[{"family":"inet","local":"10.13.13.5","prefixlen":24}]}])
        if argv[0] == "ip":
            return 0,"[]"
        pytest.fail("overlapping interface must not be cleared")
    monkeypatch.setattr(agent,"run_tool",run)
    with pytest.raises(agent.AgentError) as error:
        agent.flush_proxy_conntrack("10.13.13.0/24")
    assert error.value.code == "policy_conflict"


def test_conntrack_failure_is_not_false_direct_success(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    monkeypatch.setattr(agent.shutil,"which",lambda name: name)
    monkeypatch.setattr(agent,"nft_table_exists",lambda table: True)
    monkeypatch.setattr(agent,"nft_table_text",lambda table: agent.failclosed_nft_text())
    monkeypatch.setattr(agent,"validate_proxy_conntrack_scope",lambda network, require_current=False: network)
    monkeypatch.setattr(agent,"run_tool",lambda argv,timeout: (1,"Operation failed: permission denied"))
    with pytest.raises(agent.AgentError) as error:
        agent.flush_proxy_conntrack("10.13.13.0/24")
    assert error.value.code == "conntrack_unavailable"


def test_scoped_cleanup_rejects_stale_active_wireguard_subnet(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    monkeypatch.setattr(agent.shutil,"which",lambda name: name)
    monkeypatch.setattr(agent,"nft_table_exists",lambda table: True)
    monkeypatch.setattr(agent,"nft_table_text",lambda table: agent.failclosed_nft_text())
    def run(argv: list[str], timeout: int = 0) -> tuple[int,str]:
        if argv[0] == "ip" and "address" in argv:
            return 0,json.dumps([{"ifname":"ft-wg0","addr_info":[{"family":"inet","local":"10.14.13.1","prefixlen":24}]}])
        if argv[0] == "ip":
            return 0,"[]"
        pytest.fail("must not clear stale subnet")
    monkeypatch.setattr(agent,"run_tool",run)
    with pytest.raises(agent.AgentError) as error:
        agent.flush_proxy_conntrack("10.13.13.0/24")
    assert error.value.code == "policy_conflict"


def test_owned_transparent_unit_rejects_modified_and_hardlinked_units(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    unit = tmp_path / "socks.service"
    monkeypatch.setattr(agent, "FT_PROXY_UNIT_PATH", str(unit))
    unit.write_text(agent.proxy_unit_text(), encoding="utf-8")
    assert agent.proxy_unit_owned()
    unit.write_text(agent.proxy_unit_text() + "ExecStop=/bin/false\n", encoding="utf-8")
    assert not agent.proxy_unit_owned()
    unit.write_text(agent.proxy_unit_text(), encoding="utf-8")
    alias = tmp_path / "alias"
    alias.hardlink_to(unit)
    with pytest.raises(agent.AgentError) as error:
        agent.proxy_unit_owned()
    assert error.value.code == "policy_conflict"
    alias.unlink()
    dropin = tmp_path / "socks.service.d"
    dropin.mkdir()
    (dropin / "foreign.conf").write_text("[Service]\nExecStop=/bin/false\n", encoding="utf-8")
    with pytest.raises(agent.AgentError) as error:
        agent.proxy_unit_owned()
    assert error.value.code == "policy_conflict"


def test_owned_transparent_unit_recognizes_exact_known_legacy_templates(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    unit = tmp_path / "socks.service"
    monkeypatch.setattr(agent, "FT_PROXY_UNIT_PATH", str(unit))
    current = agent.proxy_unit_text()
    old = current.replace(" prepare\n", " guard\n", 1)
    unit.write_text(old, encoding="utf-8")
    assert agent.proxy_unit_owned()
    old = old.replace(" %s\n" % agent.FT_PROXY_GUARD_UNIT_NAME, "\n", 1).replace("Requires=%s\n" % agent.FT_PROXY_GUARD_UNIT_NAME, "")
    unit.write_text(old, encoding="utf-8")
    assert agent.proxy_unit_owned()


@pytest.mark.parametrize("auth", [False, True])
@pytest.mark.parametrize("legacy", [False, True])
def test_private_endpoint_reader_migrates_exact_generation(monkeypatch, tmp_path, auth, legacy):
    agent = load_agent()
    request = proxy_request(True)
    if not auth:
        request["socks5"].update(username="", password="")
    settings = agent.validate_proxy_request(request, {"backend": "new", "method": "systemd"})
    config = agent.proxy_xray_config(settings)
    if legacy:
        old_server = dict(config["outbounds"][0]["settings"])
        if auth:
            old_server["users"] = [{"user": old_server.pop("user"), "pass": old_server.pop("pass")}]
        config["outbounds"][0]["settings"] = {"servers": [old_server]}
    generated = json.dumps(config).encode()
    rules = agent.proxy_nft_text(settings).encode()
    status = {"schema": 2, "mode": "proxy", "wg_net": settings["wg_net"], "host": settings["host"], "port": settings["port"], "auth": auth, "udp_supported": True, "config_sha256": hashlib.sha256(generated).hexdigest(), "rules_sha256": hashlib.sha256(rules).hexdigest()}
    monkeypatch.setattr(agent, "read_proxy_status", lambda: status)
    monkeypatch.setattr(agent, "read_private_proxy_bytes", lambda path: generated if path == agent.FT_PROXY_CONFIG_PATH else rules)
    assert agent.load_proxy_settings_for_plan(settings["wg_net"]) == settings
    assert "servers" not in json.loads(agent.proxy_config_bytes(settings))["outbounds"][0]["settings"]
    config["outbounds"][0]["settings"].update({"unexpected": "must reject"})
    generated = json.dumps(config).encode()
    status["config_sha256"] = hashlib.sha256(generated).hexdigest()
    with pytest.raises(agent.AgentError) as error:
        agent.load_proxy_settings_for_plan(settings["wg_net"])
    assert error.value.code == "proxy_unavailable"
