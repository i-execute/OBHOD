from __future__ import annotations

import base64
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from BOT import freeturn, release_versions
from BOT.freeturn import (
    FtClient,
    FtConfig,
    FtControl,
    FtError,
    FtShare,
    FtState,
    asset_of_arch,
    complete_link,
    core_url,
    decode_link,
    encode_link,
    normalize_conf,
    parse_response,
    script_digest,
    script_url,
    valid_cidr,
    valid_hex64,
    valid_host,
    valid_hostport,
    valid_name,
)
from BOT.shell import ShellOutput

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "Storage" / "remote" / "freeturn_agent.py"
FT_MIN_VERSION = release_versions.FREETURN_MIN_VERSION
FT_FALLBACK_VERSION = release_versions.FREETURN_FALLBACK_VERSION
FT_COMPATIBILITY_VERSIONS = release_versions.FREETURN_COMPATIBILITY_VERSIONS


def _version_before(tag: str) -> str:
    parts = [int(part) for part in tag.removeprefix("v").split(".")]
    parts[-1] -= 1
    return "v" + ".".join(str(part) for part in parts)


FT_BELOW_MIN_VERSION = _version_before(FT_MIN_VERSION)


def load_agent() -> Any:
    spec = importlib.util.spec_from_file_location("freeturn_agent_under_test", AGENT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class FakeShell:
    def __init__(self, text: str = "") -> None:
        self.text = text
        self.calls: list[tuple[list[str], float | None]] = []

    async def run_argv(self, argv: list[str], stdin: bytes | None = None, timeout: float | None = None) -> ShellOutput:
        self.calls.append((list(argv), timeout))
        return ShellOutput(text=self.text, code=0)


def ok_envelope(data: dict[str, Any], logs: list[str] | None = None) -> str:
    return json.dumps({"proto": 3, "result": "ok", "data": data, "logs": logs or []})


def err_envelope(code: str, msg: str, stage: str = "apply") -> str:
    return json.dumps({"proto": 3, "result": "err", "code": code, "msg": msg, "stage": stage, "logs": []})


def test_relay_peer_rpc_uses_embedded_agent_protocol() -> None:
    shell = FakeShell(ok_envelope({"addresses": ["8.8.8.8"], "hosts": ["relay.example.org"]}))
    control = FtControl(shell)
    addresses, hosts = __import__("asyncio").run(control.relay_peers())
    assert addresses == ["8.8.8.8"]
    assert hosts == ["relay.example.org"]
    assert "relay-peers" in shell.calls[0][0]


def test_relay_peer_parser_accepts_only_turn_log_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    monkeypatch.setattr(
        agent,
        "relay_log_text",
        lambda tail: "client 198.51.100.1 connected\nclient relay: 9.9.9.9\nrelay peer 8.8.8.8:3478\nTURN endpoint [2001:4860:4860::8888]:3478\nrelay server relay.example.org:3478\n",
    )
    monkeypatch.setattr(agent, "verified_relay_sockets", lambda: {("8.8.8.8", 3478), ("2001:4860:4860::8888", 3478)})
    assert agent.relay_peers({"tail": "512"}) == {
        "addresses": ["8.8.8.8", "2001:4860:4860::8888"],
        "hosts": [],
    }


def test_live_listener_state_requires_a_reported_udp_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    data: dict[str, Any] = {"installed": True, "running": True, "config": {"listen_port": 56123, "mode": "udp"}}
    monkeypatch.setattr(agent, "port_listening", lambda port, proto="udp": port == 56123 and proto == "udp")
    agent.listener_snapshot(data, "probe", {"LISTEN_PORT": "56123", "PROXY_MODE": "udp"})
    assert data["listening"] is True
    assert data["listen_ports"] == [56123]
    stale = FtState.from_dict({"installed": True, "running": True, "listening": True, "config": {"listen_port": 56123, "mode": "udp"}})
    assert stale.active_listen_ports() == []
    factual = FtState.from_dict({"installed": True, "running": True, "listening": True, "listen_ports": [56123], "config": {"listen_port": 56123, "mode": "tcp"}})
    assert factual.active_listen_ports() == [56123]


def test_config_defaults_pass_validation() -> None:
    config = FtConfig().check()
    assert config.method == "systemd"
    assert config.listen_port == freeturn.DEFAULT_LISTEN_PORT


@pytest.mark.parametrize(
    "field,value",
    [
        ("method", "snap"),
        ("backend", "own"),
        ("mode", "icmp"),
        ("obf_profile", "xor"),
        ("listen_port", 0),
        ("listen_port", 70000),
        ("wg_net", "10.13.13.5/24"),
        ("wg_net", "10.0.0.0/8"),
        ("host", "-bad host"),
        ("connect", "1.2.3.4"),
        ("version", "nightly"),
    ],
)
def test_config_rejects_bad_values(field: str, value: Any) -> None:
    config = FtConfig()
    setattr(config, field, value)
    with pytest.raises(FtError):
        config.check()


def test_tcp_needs_an_external_backend() -> None:
    with pytest.raises(FtError):
        FtConfig(mode="tcp").check()
    config = FtConfig(mode="tcp", backend="external", connect="198.51.100.9:443")
    assert config.check().mode == "tcp"


def test_server_argv_shape() -> None:
    config = FtConfig(listen_port=56123, host="203.0.113.10").check()
    argv = config.server_argv()
    assert "--method=systemd" in argv
    assert "--wg-port=51820" in argv
    assert "--wg-net=10.13.13.0/24" in argv
    assert "--host=203.0.113.10" in argv
    external = FtConfig(backend="external", mode="tcp", connect="198.51.100.9:443").check()
    out = external.server_argv()
    assert not any(item.startswith("--wg-") for item in out)
    assert "--mode=tcp" in out
    assert "--connect=198.51.100.9:443" in out


def test_validators() -> None:
    assert valid_cidr("10.13.13.0/24")
    assert valid_cidr("10.13.0.0/16")
    assert valid_cidr("10.13.13.0/29")
    assert not valid_cidr("10.13.13.0/30")
    assert not valid_cidr("10.13.13.7/24")
    assert not valid_cidr("example/24")
    assert valid_name("phone-1")
    assert not valid_name("-phone")
    assert not valid_name("\u0442\u0435\u043b\u0435\u0444\u043e\u043d")
    assert not valid_name("a" * 40)
    assert valid_hex64("a" * 64)
    assert not valid_hex64("a" * 63)
    assert not valid_hex64("z" * 64)
    assert valid_host("203.0.113.10")
    assert valid_host("node.example.com")
    assert not valid_host("bad host")
    assert valid_hostport("203.0.113.10:56000")
    assert valid_hostport("[2001:db8::1]:56000")
    assert not valid_hostport("203.0.113.10")
    assert not valid_hostport("203.0.113.10:99999")


def test_release_urls() -> None:
    assert script_url(FT_MIN_VERSION).endswith(f"/{FT_MIN_VERSION}/install.sh")
    unprefixed_minimum = FT_MIN_VERSION.removeprefix("v")
    assert script_url(unprefixed_minimum).endswith(f"/{FT_MIN_VERSION}/install.sh")
    assert len(script_digest(FT_MIN_VERSION)) == 64
    assert script_digest("v0.0.1", digest_lookup=lambda tag: "") == ""
    assert script_digest(FT_BELOW_MIN_VERSION, digest_lookup=lambda tag: "") == ""
    assert script_digest("v4.2.0", digest_lookup=lambda tag: "c" * 64) == "c" * 64
    assert asset_of_arch("x86_64") == "server-linux-amd64"
    assert asset_of_arch("aarch64") == "server-linux-arm64"
    assert asset_of_arch("mips") == ""
    assert core_url(FT_MIN_VERSION, "aarch64").endswith(f"/{FT_MIN_VERSION}/server-linux-arm64")
    assert core_url(FT_MIN_VERSION, "mips") == ""


def test_parse_response_reads_the_last_json_line() -> None:
    text = "\n".join(["welcome to the server", "last login", ok_envelope({"installed": True}, ["done"])])
    response = parse_response(text)
    assert response.ok
    assert response.data["installed"] is True
    assert response.logs == ["done"]


def test_parse_response_error_carries_the_code() -> None:
    response = parse_response(err_envelope("port_busy", "the port is busy"))
    assert not response.ok
    with pytest.raises(FtError) as info:
        response.raise_for_status()
    assert info.value.code == "port_busy"
    assert "busy" in info.value.message


def test_parse_response_failure_modes() -> None:
    with pytest.raises(FtError) as info:
        parse_response("")
    assert info.value.code == "transport"
    with pytest.raises(FtError) as info:
        parse_response("{not json}")
    assert info.value.code == "transport"
    payload = json.dumps({"proto": 9, "result": "ok", "data": {}})
    with pytest.raises(FtError) as info:
        parse_response(payload)
    assert info.value.code == "proto_mismatch"


def test_unknown_error_code_still_reads() -> None:
    response = parse_response(err_envelope("weird_code", "", "init"))
    with pytest.raises(FtError) as info:
        response.raise_for_status()
    assert info.value.code == "weird_code"


def test_state_never_keeps_the_obfuscation_key() -> None:
    key = "d" * 64
    probe = {
        "installed": True,
        "running": True,
        "euid": 0,
        "arch": "x86_64",
        "method": "systemd",
        "version": FT_MIN_VERSION,
        "config": {"method": "systemd", "listen_port": 56123, "obf_key": key, "version": "latest"},
    }
    state = FtState.from_dict(probe)
    assert state.key_present
    stored = json.dumps(state.to_dict())
    assert key not in stored
    assert "obf_key" not in stored
    restored = FtState.from_dict(state.to_dict())
    assert restored.key_present
    assert restored.config.listen_port == 56123


def test_client_and_share_models_sanitize_values() -> None:
    client = FtClient.from_dict({"name": "phone" * 20, "client_id": "XYZ", "self": True, "ip": "10.13.13.2", "hs": "17"})
    assert len(client.name) <= 32
    assert client.client_id == ""
    assert client.owner is True
    assert client.handshake == 17
    share = FtShare.from_dict({"backend": "new", "host": "203.0.113.10", "port": 56123, "mode": "udp", "obf_profile": "rtpopus3", "obf_key": "e" * 64})
    assert share.peer() == "203.0.113.10:56123"
    assert share.key_present
    assert FtShare.from_dict({}).peer() == ""


def test_link_roundtrip() -> None:
    payload = {
        "v": 1,
        "provider": "vk",
        "peer": "203.0.113.10:56123",
        "obf": "rtpopus3",
        "key": "f" * 64,
        "cid": "0123456789abcdef0123456789abcdef",
        "name": "owner",
    }
    link = encode_link(payload)
    assert link.startswith("freeturn://")
    assert decode_link(link)["peer"] == "203.0.113.10:56123"
    assert "=" not in link


@pytest.mark.parametrize(
    "body",
    [
        {"v": 2, "provider": "vk", "peer": "1.2.3.4:1"},
        {"v": 1, "peer": "1.2.3.4:1"},
        {"v": 1, "provider": "vk", "peer": "1.2.3.4"},
        {"v": 1, "provider": "vk", "peer": "1.2.3.4:1", "key": "zz"},
        {"v": 1, "provider": "vk", "peer": "1.2.3.4:1", "cid": "nope"},
    ],
)
def test_decode_link_rejects_bad_payloads(body: dict[str, Any]) -> None:
    link = "freeturn://" + base64.urlsafe_b64encode(json.dumps(body).encode("utf-8")).decode("ascii").rstrip("=")
    with pytest.raises(FtError):
        decode_link(link)


def test_decode_link_rejects_bad_prefix_and_payload() -> None:
    with pytest.raises(FtError):
        decode_link("https://example.com")
    with pytest.raises(FtError):
        decode_link("freeturn://not-base64!!")


def test_complete_link_adds_transport_and_arq_profile() -> None:
    base = encode_link({"v": 1, "provider": "vk", "peer": "203.0.113.10:56123", "cid": "0123456789abcdef0123456789abcdef"})
    filled = decode_link(complete_link(base, FtConfig(backend="external", mode="tcp")))
    assert "transport" not in filled
    assert filled["mode"] == "tcp"
    assert filled["kcp"]["mtu"] == 1200
    assert filled["n"] == 12
    assert filled["spc"] == 12
    tcp_filled = decode_link(complete_link(base, FtConfig(backend="external", mode="tcp", transport="tcp")))
    assert tcp_filled["transport"] == "tcp"
    udp_filled = decode_link(complete_link(base, FtConfig(transport="udp")))
    assert udp_filled["transport"] == "udp"
    assert udp_filled["n"] == 12
    assert udp_filled["spc"] == 12
    assert "obf" not in udp_filled
    keyed = encode_link(
        {
            "v": 1,
            "provider": "vk",
            "peer": "203.0.113.10:56123",
            "key": "a" * 64,
            "cid": "0123456789abcdef0123456789abcdef",
            "wg": "# note\n[Interface]\nMTU = 1280\nPrivateKey = abc\n",
        }
    )
    keyed_filled = decode_link(complete_link(keyed, FtConfig(obf_profile="rtpopus3")))
    assert keyed_filled["obf"] == "rtpopus3"
    assert "MTU" not in keyed_filled["wg"]
    assert keyed_filled["wg"] == "[Interface]\nPrivateKey = abc"


@pytest.mark.asyncio
async def test_control_apply_raw_response_probes_and_keeps_fresh_owner_link(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(freeturn.releases, "latest_tag", lambda *args: pytest.fail("a pinned mock apply must not request release metadata"))
    fresh_key = "b" * 64
    owner_uri = encode_link(
        {
            "v": 1,
            "provider": "vk",
            "peer": "89.125.48.221:56696",
            "obf": "rtpopus3",
            "key": fresh_key,
            "cid": "02597c3861867329181e3f01898c44eb",
            "name": "owner",
        }
    )

    class SequenceShell:
        def __init__(self) -> None:
            self.calls: list[list[str]] = []
            self.replies = [
                ok_envelope({"owner": {"client_id": "02597c3861867329181e3f01898c44eb", "link": owner_uri}, "obf_key": fresh_key, "needs_restart": True}),
                ok_envelope(
                    {
                        "installed": True,
                        "running": True,
                        "euid": 0,
                        "arch": "x86_64",
                        "method": "docker",
                        "version": FT_MIN_VERSION,
                        "config": {"method": "docker", "backend": "new", "listen_port": 56696, "mode": "udp", "obf_profile": "rtpopus3", "obf_key": fresh_key},
                    }
                ),
            ]

        async def run_argv(self, argv: list[str], stdin: bytes | None = None, timeout: float | None = None) -> ShellOutput:
            self.calls.append(list(argv))
            return ShellOutput(text=self.replies.pop(0), code=0)

    shell = SequenceShell()
    control = FtControl(shell=shell, version=freeturn.FALLBACK_VERSION)
    state = await control.apply(FtConfig(method="docker", backend="new", listen_port=56696, version=FT_FALLBACK_VERSION))
    assert state.installed is True
    assert state.running is True
    assert state.key_present is True
    assert len(shell.calls) == 2
    decoded = decode_link(state.links["owner"])
    assert decoded["key"] == fresh_key
    assert decoded["n"] == 12
    assert decoded["spc"] == 12


def test_agent_does_not_create_a_global_freeturn_input_accept_rule() -> None:
    body = AGENT.read_text(encoding="utf-8")
    assert "def nft_open_port" not in body
    assert "def ensure_apply_port_open" not in body
    assert "ensure_runtime_network" in body


def test_healer_does_not_automatically_add_a_freeturn_input_accept_rule() -> None:
    body = (ROOT / "Storage" / "obhod_install.sh").read_text(encoding="utf-8")
    start = body.index("heal_system() {")
    end = body.index("\nunit_runtime() {", start)
    healer = body[start:end]
    assert any(note in healer for note in ("FreeTurn trusted-peer firewall remains authoritative", "existing routing runtimes and firewall are preserved"))
    for marker in ("ufw allow", "firewall-cmd --add-port", "iptables -I INPUT", "nft insert rule"):
        assert marker not in healer


def test_agent_keeps_the_trusted_peer_firewall_authoritative(monkeypatch: pytest.MonkeyPatch) -> None:
    agent = load_agent()
    calls: list[list[str]] = []
    monkeypatch.setattr(agent, "run_tool", lambda argv, timeout=30: (calls.append(list(argv)) or (0, "")))
    agent.ensure_runtime_network({"BACKEND": "external"})
    assert calls == []


def test_ft_state_migrates_legacy_udp_links_to_tcp() -> None:
    from BOT.freeturn import FtState

    legacy_uri = encode_link({"v": 1, "provider": "vk", "peer": "89.125.48.221:56000", "transport": "tcp", "obf": "rtpopus3"})
    migrated = FtState.from_dict({"installed": True, "transport_schema": 2, "config": {"transport": "tcp"}, "links": {"owner": legacy_uri}})
    assert migrated.config.transport == "auto"
    assert "transport" not in decode_link(migrated.links["owner"])
    saved = migrated.to_dict()
    assert saved["transport_schema"] == 3
    explicit_udp = encode_link({"v": 1, "provider": "vk", "peer": "89.125.48.221:56000", "transport": "udp"})
    kept = FtState.from_dict({"installed": True, "transport_schema": 3, "config": {"transport": "udp"}, "links": {"owner": explicit_udp}})
    assert kept.config.transport == "udp"
    assert decode_link(kept.links["owner"])["transport"] == "udp"


def test_normalize_conf_drops_comments_and_mtu() -> None:
    body = "# note\n[Interface]\nMTU = 1420\nPrivateKey = abc\n\n; other\n[Peer]\nPublicKey = def\n"
    assert normalize_conf(body) == "[Interface]\nPrivateKey = abc\n[Peer]\nPublicKey = def"


@pytest.mark.asyncio
async def test_control_sends_the_pinned_script_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(freeturn.releases, "latest_tag", lambda repo: ("", "rate_limited"))
    shell = FakeShell(ok_envelope({"installed": False, "euid": 0, "arch": "x86_64"}))
    control = FtControl(shell=shell, version=freeturn.FALLBACK_VERSION)
    state = await control.probe()
    assert state.installed is False
    argv, timeout = shell.calls[0]
    assert argv[0].endswith("python3") or "python" in argv[0]
    joined = " ".join(argv)
    assert "--script-url=" + freeturn.script_url(freeturn.FALLBACK_VERSION) in joined
    assert "--script-sha256=" + freeturn.PINNED_SCRIPT_SHA256[freeturn.FALLBACK_VERSION] in joined
    assert timeout == 120


@pytest.mark.asyncio
async def test_control_apply_passes_the_key_only_when_given(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(freeturn.releases, "latest_tag", lambda *args: pytest.fail("a pinned mock apply must not request release metadata"))
    shell = FakeShell(ok_envelope({"installed": True}))
    control = FtControl(shell=shell, version=freeturn.FALLBACK_VERSION)
    await control.apply(FtConfig(listen_port=56123, version=FT_FALLBACK_VERSION))
    assert not any("--obf-key" in item for item in shell.calls[-1][0])
    await control.apply(FtConfig(listen_port=56123, version=FT_FALLBACK_VERSION), obf_key="a" * 64)
    assert any("--obf-key=" + "a" * 64 in item for item in shell.calls[-1][0])
    with pytest.raises(FtError):
        await control.apply(FtConfig(listen_port=56123, version=FT_FALLBACK_VERSION), obf_key="short")


@pytest.mark.asyncio
async def test_control_allows_the_owner_revocation_call() -> None:
    shell = FakeShell(ok_envelope({"removed": True, "name": "owner"}))
    control = FtControl(shell=shell, version=freeturn.FALLBACK_VERSION)
    res = await control.client_remove("owner")
    assert res.result == "ok"
    assert any("--name=owner" in item for item in shell.calls[-1][0])


@pytest.mark.asyncio
async def test_control_validates_names_before_touching_the_server() -> None:
    shell = FakeShell(ok_envelope({"client": {}}))
    control = FtControl(shell=shell, version=freeturn.FALLBACK_VERSION)
    with pytest.raises(FtError):
        await control.client_add("bad name")
    assert shell.calls == []
    await control.client_add("phone")
    assert any("--name=phone" in item for item in shell.calls[-1][0])


@pytest.mark.asyncio
async def test_control_logs_and_clients_parse() -> None:
    payload = ok_envelope(
        {
            "lines": ["a", "b"],
            "clients": [{"name": "owner", "client_id": "0123456789abcdef0123456789abcdef", "self": True}],
            "share": {"backend": "new", "host": "203.0.113.10", "port": 56123, "mode": "udp", "obf_profile": "rtpopus3", "obf_key": "a" * 64},
        }
    )
    shell = FakeShell(payload)
    control = FtControl(shell=shell, version=freeturn.FALLBACK_VERSION)
    assert await control.logs(50) == ["a", "b"]
    clients, share = await control.client_list()
    assert clients[0].owner
    assert share.peer() == "203.0.113.10:56123"


@pytest.mark.asyncio
async def test_control_uninstall_target_is_checked() -> None:
    shell = FakeShell(ok_envelope({}))
    control = FtControl(shell=shell, version=freeturn.FALLBACK_VERSION)
    with pytest.raises(FtError):
        await control.uninstall("everything")
    await control.uninstall("all", True)
    argv = shell.calls[-1][0]
    assert "--target=all" in argv
    assert "--purge" in argv


def test_agent_parses_arguments() -> None:
    module = load_agent()
    command, flags = module.parse_argv(["client-add", "--name=phone", "--purge"])
    assert command == "client-add"
    assert flags["name"] == "phone"
    assert flags["purge"] == "1"
    with pytest.raises(module.AgentError):
        module.parse_argv([])
    with pytest.raises(module.AgentError):
        module.parse_argv(["rm-rf"])
    with pytest.raises(module.AgentError):
        module.parse_argv(["probe", "name=phone"])


def test_agent_builds_the_script_command_line(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()
    monkeypatch.setattr(module, "api_tag", lambda *args: pytest.fail("argument building without a version must not request release metadata"))
    argv = module.command_argv("apply", {"method": "systemd", "listen_port": "56123", "obf_profile": "rtpopus3", "wg_net": "10.13.13.0/24"})
    assert argv == ["apply", "--method=systemd", "--listen_port=56123".replace("_", "-"), "--wg-net=10.13.13.0/24", "--obf-profile=rtpopus3"]
    with pytest.raises(module.AgentError):
        module.command_argv("apply", {"unknown": "1"})
    with pytest.raises(module.AgentError):
        module.command_argv("apply", {"host": "1.2.3.4\nrm -rf /"})
    logs = module.command_argv("logs", {"tail": "50"})
    assert logs == ["logs", "--tail=50"]
    with pytest.raises(module.AgentError):
        module.command_argv("logs", {"tail": "abc"})
    assert module.command_argv("uninstall", {"target": "all", "purge": "1"}) == ["uninstall", "--target=all", "--purge"]


def test_agent_refuses_a_non_github_address() -> None:
    module = load_agent()
    assert module.allowed_url("https://github.com/x/y/install.sh")
    assert not module.allowed_url("http://github.com/x/y/install.sh")
    assert not module.allowed_url("https://evil.example/install.sh")
    assert not module.allowed_url("file:///etc/passwd")
    with pytest.raises(module.AgentError) as info:
        module.download("http://github.com/x/y/install.sh", "")
    assert info.value.code == "bad_arg"


def test_agent_rejects_untrusted_redirects_before_following_them() -> None:
    module = load_agent()
    handler = module.GuardedRedirect()
    metadata_request = module.urllib.request.Request(module.API_URL % module.SCRIPT_REPO)
    asset_request = module.urllib.request.Request(module.DEFAULT_URL)

    with pytest.raises(ValueError, match="metadata redirect"):
        handler.redirect_request(metadata_request, None, 302, "Found", {}, "https://evil.example/release")
    with pytest.raises(ValueError, match="asset redirect"):
        handler.redirect_request(asset_request, None, 302, "Found", {}, "https://evil.example/install.sh")
    assert not module.allowed_api_url("https://api.github.com:444/repos/example/repo/releases/latest")
    assert not module.allowed_url("https://github.com:444/example/install.sh")


def test_agent_rejects_a_wrong_digest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()
    body = b"#!/bin/bash\nRPC_COMMANDS=probe\n"

    class FakeResponse:
        def __init__(self, payload: bytes) -> None:
            self.payload = payload

        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def read(self, size: int) -> bytes:
            return self.payload[:size]

        def geturl(self) -> str:
            return freeturn.script_url(FT_MIN_VERSION)

    monkeypatch.setattr(module, "CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(module, "open_url", lambda request, timeout=0: FakeResponse(body))
    with pytest.raises(module.AgentError) as info:
        module.download(module.DEFAULT_URL, "0" * 64)
    assert info.value.code == "digest_mismatch"
    good = module.sha256_of(body)
    path = module.download(module.DEFAULT_URL, good)
    assert Path(path).read_text(encoding="utf-8").startswith("#!/bin/bash")
    assert oct(Path(path).stat().st_mode)[-3:] == "600"
    assert module.script_source({"script_sha256": good}) == path


def test_agent_rejects_a_file_that_is_not_the_script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()

    class FakeResponse:
        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def read(self, size: int) -> bytes:
            return b"<html>nope</html>"

        def geturl(self) -> str:
            return module.DEFAULT_URL

    monkeypatch.setattr(module, "CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(module, "open_url", lambda request, timeout=0: FakeResponse())
    with pytest.raises(module.AgentError) as info:
        module.download(module.DEFAULT_URL, "")
    assert info.value.code == "download_failed"


def test_agent_runs_a_script_and_passes_the_envelope(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    module = load_agent()
    script = tmp_path / "install.sh"
    script.write_text(
        "#!/usr/bin/env bash\n"
        "echo 'motd noise'\n"
        "printf '{\"proto\":3,\"result\":\"ok\",\"data\":{\"echo\":\"%s\"},\"logs\":[]}\\n' \"$1\"\n",
        encoding="utf-8",
    )
    module.script_source = lambda flags: str(script)
    code = module.main(["probe"])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 0
    assert out["result"] == "ok"
    assert out["data"]["echo"] == "probe"


def test_agent_reports_a_missing_answer(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    module = load_agent()
    script = tmp_path / "install.sh"
    script.write_text("#!/usr/bin/env bash\necho only noise\n", encoding="utf-8")
    module.script_source = lambda flags: str(script)
    code = module.main(["probe"])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 1
    assert out["result"] == "err"
    assert out["code"] == "internal"


def test_agent_reports_a_protocol_mismatch(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    module = load_agent()
    script = tmp_path / "install.sh"
    script.write_text("#!/usr/bin/env bash\necho '{\"proto\":1,\"result\":\"ok\",\"data\":{},\"logs\":[]}'\n", encoding="utf-8")
    module.script_source = lambda flags: str(script)
    code = module.main(["probe"])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 1
    assert out["code"] == "proto_mismatch"


def test_agent_reports_the_script_error_code(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    module = load_agent()
    script = tmp_path / "install.sh"
    script.write_text(
        "#!/usr/bin/env bash\necho '{\"proto\":3,\"result\":\"err\",\"code\":\"port_busy\",\"msg\":\"busy\",\"stage\":\"apply\",\"logs\":[]}'\n",
        encoding="utf-8",
    )
    module.script_source = lambda flags: str(script)
    code = module.main(["apply", "--listen_port=56123"])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 1
    assert out["code"] == "port_busy"
    assert out["stage"] == "apply"


def test_agent_timeout_is_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    module = load_agent()
    script = tmp_path / "install.sh"
    script.write_text("#!/usr/bin/env bash\nsleep 5\n", encoding="utf-8")
    module.script_source = lambda flags: str(script)
    module.TIMEOUTS = dict(module.TIMEOUTS)
    module.TIMEOUTS["probe"] = 1
    code = module.main(["probe"])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert code == 1
    assert out["code"] == "start_failed"


def test_agent_refuses_an_oversized_script(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()

    class FakeResponse:
        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def read(self, size: int) -> bytes:
            return b"RPC_COMMANDS" + b"x" * (module.MAX_SCRIPT_BYTES + 10)

        def geturl(self) -> str:
            return module.DEFAULT_URL

    monkeypatch.setattr(module, "CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(module, "open_url", lambda request, timeout=0: FakeResponse())
    with pytest.raises(module.AgentError) as info:
        module.download(module.DEFAULT_URL, "")
    assert info.value.code == "download_failed"


def test_agent_refuses_a_redirect_outside_github(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()

    class FakeResponse:
        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *args: Any) -> None:
            return None

        def read(self, size: int) -> bytes:
            return b"RPC_COMMANDS=probe\n"

        def geturl(self) -> str:
            return "https://evil.example/install.sh"

    monkeypatch.setattr(module, "CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setattr(module, "open_url", lambda request, timeout=0: FakeResponse())
    with pytest.raises(module.AgentError) as info:
        module.download(module.DEFAULT_URL, "")
    assert info.value.code == "bad_arg"


def test_agent_cache_is_reused_and_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()
    body = b"#!/usr/bin/env bash\nRPC_COMMANDS=probe\n"
    digest = module.sha256_of(body)
    monkeypatch.setattr(module, "CACHE_DIR", str(tmp_path / "cache"))
    path = module.write_cache(digest, body)
    assert module.read_cache(digest) == path
    Path(path).write_text("tampered", encoding="utf-8")
    assert module.read_cache(digest) == ""
    assert not Path(path).exists()


def test_agent_never_shells_out_for_flags(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    module = load_agent()
    script = tmp_path / "install.sh"
    script.write_text("#!/usr/bin/env bash\nprintf '{\"proto\":3,\"result\":\"ok\",\"data\":{\"argc\":%d},\"logs\":[]}\\n' $#\n", encoding="utf-8")
    module.script_source = lambda flags: str(script)
    module.main(["probe", "--host=1.2.3.4;touch /tmp/pwned", "--script-sha256=" + "a" * 64])
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["result"] == "ok"
    assert out["data"]["argc"] == 2
    assert not Path("/tmp/pwned").exists()


def test_bot_resolves_latest_and_uses_the_central_fallback_on_api_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(freeturn.releases, "latest_tag", lambda repo: (FT_MIN_VERSION, ""))
    assert freeturn.resolve_version("latest") == (FT_MIN_VERSION, "api")
    monkeypatch.setattr(freeturn.releases, "latest_tag", lambda repo: ("v4.2.0", ""))
    monkeypatch.setattr(freeturn, "release_digest", lambda tag: "")
    with pytest.raises(FtError, match="no published"):
        freeturn.resolve_version("latest")
    monkeypatch.setattr(freeturn.releases, "latest_tag", lambda repo: ("", "rate_limited"))
    assert freeturn.resolve_version("latest") == (FT_FALLBACK_VERSION, "fallback")


def test_bot_accepts_the_central_minimum_without_api_and_rejects_lower_tags(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(repo: str) -> tuple[str, str]:
        raise AssertionError("the api must not be called for a pinned version")

    monkeypatch.setattr(freeturn.releases, "latest_tag", explode)
    assert freeturn.resolve_version(FT_MIN_VERSION.removeprefix("v")) == (FT_MIN_VERSION, "pinned")
    assert freeturn.resolve_version("local") == (FT_FALLBACK_VERSION, "local")
    for gone in (FT_BELOW_MIN_VERSION, "v4.2.0"):
        with pytest.raises(FtError) as caught:
            freeturn.resolve_version(gone)
        assert caught.value.code == ("bad_arg" if gone == FT_BELOW_MIN_VERSION else "not_pinned"), gone


def test_a_plan_version_must_be_pinned() -> None:
    FtConfig(version="latest").check()
    FtConfig(version="local").check()
    FtConfig(version=FT_MIN_VERSION.removeprefix("v")).check()
    FtConfig(version=FT_MIN_VERSION).check()
    for gone in (FT_BELOW_MIN_VERSION, "v4.2.0"):
        with pytest.raises(FtError) as caught:
            FtConfig(version=gone).check()
        assert caught.value.code == ("bad_arg" if gone == FT_BELOW_MIN_VERSION else "not_pinned"), gone
    with pytest.raises(FtError) as wrong:
        FtConfig(version="banana").check()
    assert wrong.value.code == "bad_arg"


def test_plan_rewrites_latest_to_the_central_fallback_on_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    control = FtControl(shell=FakeShell())
    monkeypatch.setattr(freeturn.releases, "latest_tag", lambda repo: ("", "rate_limited"))
    items = control.plan_argv(["apply", "--version=latest"])
    joined = " ".join(items)
    assert "--version=latest" not in items
    assert "--version=" + FT_FALLBACK_VERSION in items
    assert "releases/download/%s/install.sh" % FT_FALLBACK_VERSION in joined
    assert "--script-sha256=" + freeturn.PINNED_SCRIPT_SHA256[FT_FALLBACK_VERSION] in joined


def test_plan_uses_the_pinned_fallback_digest_when_the_api_reports_it(monkeypatch: pytest.MonkeyPatch) -> None:
    control = FtControl(shell=FakeShell())
    monkeypatch.setattr(freeturn.releases, "latest_tag", lambda repo: (FT_FALLBACK_VERSION, ""))
    monkeypatch.setattr(
        freeturn,
        "release_digest",
        lambda tag: pytest.fail("the configured fallback digest must not require a live checksum lookup"),
    )
    items = control.plan_argv(["apply", "--version=latest"])
    assert "--version=" + FT_FALLBACK_VERSION in items
    assert "releases/download/%s/install.sh" % FT_FALLBACK_VERSION in " ".join(items)
    assert "--script-sha256=" + freeturn.PINNED_SCRIPT_SHA256[FT_FALLBACK_VERSION] in items


def test_local_version_keeps_its_flag_and_uses_a_pinned_script(monkeypatch: pytest.MonkeyPatch) -> None:
    control = FtControl(shell=FakeShell())
    monkeypatch.setattr(freeturn.releases, "latest_tag", lambda repo: (FT_MIN_VERSION, ""))
    items = control.plan_argv(["apply", "--version=local"])
    assert "--version=local" in items
    assert "releases/download/%s/install.sh" % FT_FALLBACK_VERSION in " ".join(items)


def test_version_choices_and_pins_come_from_the_central_registry() -> None:
    expected_pins = release_versions.FREETURN_PINNED_SCRIPT_SHA256
    assert freeturn.VERSION_CHOICES == ("latest", FT_MIN_VERSION)
    assert freeturn.MIN_VERSION == FT_MIN_VERSION
    assert freeturn.FALLBACK_VERSION == freeturn.DEFAULT_VERSION == FT_FALLBACK_VERSION
    assert freeturn.PINNED_SCRIPT_SHA256 == expected_pins
    assert set(expected_pins) == release_versions.FREETURN_APPROVED_VERSIONS
    assert set(FT_COMPATIBILITY_VERSIONS) <= set(expected_pins)
    for item in freeturn.VERSION_CHOICES:
        if item != "latest":
            assert item in expected_pins


def test_remote_agent_uses_the_same_central_free_turn_versions_and_pins() -> None:
    module = load_agent()
    assert module.MIN_VERSION == FT_MIN_VERSION
    assert module.FALLBACK_VERSION == FT_FALLBACK_VERSION
    assert module.RECOMMENDED_VERSION == FT_FALLBACK_VERSION
    assert module.SCRIPT_SHA256 == release_versions.FREETURN_PINNED_SCRIPT_SHA256
    assert module.DEFAULT_URL.endswith("/%s/install.sh" % FT_FALLBACK_VERSION)
    assert module.DEFAULT_SHA256 == module.SCRIPT_SHA256[FT_FALLBACK_VERSION]
    assert module.resolve_version("", lookup=lambda repo: ("", "rate_limited"))[0] == FT_FALLBACK_VERSION
    for version in release_versions.FREETURN_APPROVED_VERSIONS:
        assert module.resolve_version(version) == (version, "pinned")
        assert module.resolve_version("latest", lookup=lambda repo, tag=version: (tag, "")) == (version, "api")
    module.release_digest = lambda tag: ""
    with pytest.raises(module.AgentError, match="no published"):
        module.resolve_version("latest", lookup=lambda repo: ("v4.2.0", ""))
    assert module.resolve_version("latest", lookup=lambda repo: ("", "rate_limited"))[0] == FT_FALLBACK_VERSION
    for gone in (FT_BELOW_MIN_VERSION, "v4.2.0"):
        with pytest.raises(module.AgentError) as caught:
            module.resolve_version(gone)
        assert caught.value.code == ("bad_arg" if gone == FT_BELOW_MIN_VERSION else "not_pinned"), gone


def test_remote_agent_passes_the_central_fallback_tag_to_the_installer() -> None:
    module = load_agent()
    plan = module.command_argv("apply", {"version": "latest"}, lookup=lambda repo: (FT_FALLBACK_VERSION, ""))
    assert "--version=" + FT_FALLBACK_VERSION in plan
    assert "--version=latest" not in plan
    assert "--version=local" in module.command_argv("apply", {"version": "local"})
    fallback_plan = module.command_argv("apply", {"version": "latest"}, lookup=lambda repo: ("", "rate_limited"))
    assert "--version=" + FT_FALLBACK_VERSION in fallback_plan


def test_remote_agent_downloads_the_digest_for_each_configured_version(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()
    seen: dict[str, str] = {}

    def fake_download(url: str, expected: str) -> str:
        seen["url"] = url
        seen["digest"] = expected
        return "/tmp/not-a-script"

    monkeypatch.setattr(module, "read_cache", lambda digest: "")
    monkeypatch.setattr(module, "download", fake_download)
    for version in release_versions.FREETURN_APPROVED_VERSIONS:
        module.script_source({"version": version})
        assert seen["url"].endswith("/%s/install.sh" % version)
        assert seen["digest"] == module.SCRIPT_SHA256[version]


def test_the_agent_recognises_a_rate_limited_api() -> None:
    module = load_agent()
    import io
    import urllib.error
    from email.message import Message

    message = Message()
    message["X-RateLimit-Remaining"] = "0"
    limited = urllib.error.HTTPError("https://api.github.com/x", 403, "forbidden", message, io.BytesIO(b""))
    assert module.rate_limited(limited) is True
    busy = urllib.error.HTTPError("https://api.github.com/x", 429, "slow down", Message(), io.BytesIO(b""))
    assert module.rate_limited(busy) is True
    plain = urllib.error.HTTPError("https://api.github.com/x", 500, "boom", Message(), io.BytesIO(b""))
    assert module.rate_limited(plain) is False


def test_remote_agent_api_lookup_is_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()
    calls: list[int] = []

    class Answer:
        def __enter__(self) -> "Answer":
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def read(self, _limit: int = 0) -> bytes:
            return json.dumps({"tag_name": FT_MIN_VERSION}).encode("utf-8")

    def answer(request: object, timeout: float = 0) -> Answer:
        calls.append(1)
        return Answer()

    module.API_CACHE.clear()
    monkeypatch.setattr(module, "open_url", answer)
    assert module.api_tag() == (FT_MIN_VERSION, "")
    assert module.api_tag() == (FT_MIN_VERSION, "")
    assert len(calls) == 1


def test_remote_agent_api_lookup_handles_non_object_json(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()

    class Answer:
        def __enter__(self) -> "Answer":
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def read(self, _limit: int = 0) -> bytes:
            return b"[]"

    module.API_CACHE.clear()
    monkeypatch.setattr(module, "open_url", lambda request, timeout=0: Answer())
    assert module.api_tag() == ("", "no_tag")
    assert module.resolve_version("latest")[0] == FT_FALLBACK_VERSION


def test_remote_agent_api_lookup_rejects_untrusted_redirects_and_repo_names(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()
    calls: list[int] = []

    class RedirectedAnswer:
        def __enter__(self) -> "RedirectedAnswer":
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def read(self, _limit: int = 0) -> bytes:
            return json.dumps({"tag_name": FT_MIN_VERSION}).encode("utf-8")

        def geturl(self) -> str:
            return "https://evil.example/releases/latest"

    def answer(request: object, timeout: float = 0) -> RedirectedAnswer:
        calls.append(1)
        return RedirectedAnswer()

    module.API_CACHE.clear()
    monkeypatch.setattr(module, "open_url", answer)
    assert module.api_tag() == ("", "unreachable")
    assert module.api_tag("https://evil.example/repo") == ("", "unreachable")
    assert len(calls) == 1


def test_remote_agent_api_lookup_gets_a_real_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()
    module.API_CACHE.clear()
    seen: dict[str, object] = {}

    class Answer:
        def __enter__(self) -> "Answer":
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def read(self, _limit: int = 0) -> bytes:
            return json.dumps({"tag_name": FT_MIN_VERSION}).encode("utf-8")

    def answer(request: object, timeout: object = 0) -> Answer:
        seen["timeout"] = timeout
        seen["url"] = getattr(request, "full_url", "")
        return Answer()

    monkeypatch.setattr(module, "open_url", answer)
    assert module.api_tag(module.SCRIPT_REPO) == (FT_MIN_VERSION, "")
    assert isinstance(seen["timeout"], (int, float))
    assert seen["url"].endswith("/repos/%s/releases/latest" % module.SCRIPT_REPO)
    assert module.resolve_version("latest") == (FT_MIN_VERSION, "api")


def test_bot_and_agent_share_the_central_free_turn_release_registry() -> None:
    expected = release_versions.FREETURN_PINNED_SCRIPT_SHA256
    assert freeturn.PINNED_SCRIPT_SHA256 == expected
    assert freeturn.MIN_VERSION == FT_MIN_VERSION
    assert freeturn.FALLBACK_VERSION == freeturn.DEFAULT_VERSION == FT_FALLBACK_VERSION
    assert freeturn.VERSION_CHOICES == ("latest", FT_MIN_VERSION)
    module = load_agent()
    assert module.SCRIPT_SHA256 == expected
    assert module.MIN_VERSION == freeturn.MIN_VERSION
    assert module.FALLBACK_VERSION == freeturn.FALLBACK_VERSION


def test_the_version_below_the_central_minimum_is_refused_everywhere() -> None:
    with pytest.raises(FtError) as caught:
        freeturn.resolve_version(FT_BELOW_MIN_VERSION)
    assert caught.value.code == "bad_arg"
    module = load_agent()
    with pytest.raises(module.AgentError) as caught:
        module.resolve_version(FT_BELOW_MIN_VERSION)
    assert caught.value.code == "bad_arg"


def test_the_plan_passes_the_published_digest_of_a_newer_release(monkeypatch: pytest.MonkeyPatch) -> None:
    control = FtControl(shell=FakeShell())
    monkeypatch.setattr(freeturn.releases, "latest_tag", lambda repo: ("v4.2.0", ""))
    monkeypatch.setattr(freeturn, "release_digest", lambda tag: "d" * 64)
    items = control.plan_argv(["apply", "--version=latest"])
    assert "--version=v4.2.0" in items
    assert "--script-sha256=" + "d" * 64 in items
    assert "releases/download/v4.2.0/install.sh" in " ".join(items)


def test_the_plan_falls_back_when_the_newer_release_publishes_no_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    control = FtControl(shell=FakeShell())
    monkeypatch.setattr(freeturn.releases, "latest_tag", lambda repo: ("v4.2.0", ""))
    monkeypatch.setattr(freeturn, "release_digest", lambda tag: "")
    with pytest.raises(FtError) as caught:
        control.plan_argv(["apply", "--version=latest"])
    assert caught.value.code == "not_pinned"


def test_the_agent_installs_the_newest_release_with_its_published_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()
    seen: dict[str, str] = {}

    def fake_download(url: str, expected: str) -> str:
        seen["url"] = url
        seen["digest"] = expected
        return "/tmp/not-a-script"

    monkeypatch.setattr(module, "read_cache", lambda digest: "")
    monkeypatch.setattr(module, "download", fake_download)
    monkeypatch.setattr(module, "release_digest", lambda tag: "d" * 64)
    module.script_source({"version": "latest"}, lookup=lambda repo: ("v4.2.0", ""))
    assert seen["url"].endswith("/v4.2.0/install.sh")
    assert seen["digest"] == "d" * 64


def test_the_agent_refuses_a_script_without_a_published_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()
    monkeypatch.setattr(module, "read_cache", lambda digest: "")
    monkeypatch.setattr(module, "release_digest", lambda tag: "")
    monkeypatch.setattr(module, "download", lambda url, expected: pytest.fail("the download must not start"))
    with pytest.raises(module.AgentError) as caught:
        module.script_source({"version": "latest"}, lookup=lambda repo: ("v4.2.0", ""))
    assert caught.value.code == "not_pinned"


def test_more_than_five_hundred_links_survive() -> None:
    from BOT.freeturn import LINKS_MAX

    state = FtState.from_dict({"installed": True, "running": True})
    for index in range(2040):
        state.remember("peer%04d" % index, "freeturn://%040d" % index)
    assert len(state.links) == 2040
    assert len(state.link_values()) == 2040
    assert LINKS_MAX >= 2040
    back = FtState.from_dict(state.to_dict())
    assert len(back.links) == 2040
    assert back.links["peer2039"] == state.links["peer2039"]


def test_a_long_name_is_refused_instead_of_being_cut() -> None:
    state = FtState.from_dict({"installed": True, "running": True})
    first = "a" * 40 + "-one"
    second = "a" * 40 + "-two"
    state.remember(first, "freeturn://" + "1" * 40)
    state.remember(second, "freeturn://" + "2" * 40)
    assert state.links == {}
    state.remember("ok-name", "freeturn://" + "3" * 40)
    assert list(state.links) == ["ok-name"]


def test_a_bytes_answer_is_parsed_too() -> None:
    answer = freeturn.parse_response(b'{"proto": 3, "result": "ok", "data": {"running": true}}')
    assert answer.result == "ok"
    assert answer.data["running"] is True
    with pytest.raises(FtError):
        freeturn.parse_response(None)


def test_agent_accepts_verified_new_release_tag_with_sha256_and_escapes_sandbox(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    module = load_agent()
    digest = "a" * 64
    flags = {"version": "v4.9.0", "script_sha256": digest, "script_url": "https://github.com/hackdiaz-dev/free-turn-proxy/releases/download/v4.9.0/install.sh"}
    monkeypatch.setattr(module, "download", lambda url, expected: (url, expected))
    url, expected = module.script_source(flags)
    assert expected == digest
    assert "v4.9.0/install.sh" in url
    argv = module.command_argv("apply", flags)
    assert "--version=v4.9.0" in argv

    calls: list[list[str]] = []

    class _Done:
        returncode = 0
        stdout = b'{"proto": 3, "result": "ok", "data": {"running": true}}\n'

    def fake_run(cmd: list[str], **kwargs: Any) -> Any:
        calls.append(list(cmd))
        return _Done()

    monkeypatch.setattr(module, "sandboxed_host", lambda: True)
    monkeypatch.setattr(module.subprocess, "run", fake_run)
    out, code = module.run_script(str(tmp_path / "install.sh"), ["apply", "--json"], 30)
    assert code == 0
    assert '"running": true' in out
    assert calls and calls[0][0] == "systemd-run"


def test_streamed_agent_hardens_automatic_installer_firewall_opening(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_agent()
    installer = tmp_path / "install.sh"
    installer.write_text(
        "firewall_open_port() {\n"
        "  ufw " + "allow ${LISTEN_PORT}/udp\n"
        "  firewall-cmd --permanent --add" + "-port=${LISTEN_PORT}/udp\n"
        "  iptables -I" + " INPUT -p udp --dport ${LISTEN_PORT} -j ACCEPT\n"
        "}\n\n"
        "firewall_close_port() {\n  :\n}\n"
        "firewall_open_port\n",
        encoding="utf-8",
    )
    calls: list[list[str]] = []

    class _Done:
        returncode = 0
        stdout = b'{"proto": 3, "result": "ok", "data": {}}\n'

    def fake_run(argv: list[str], **_kwargs: Any) -> Any:
        calls.append(list(argv))
        source = Path(argv[1]).read_text(encoding="utf-8")
        assert "ufw allow" + " " not in source
        assert "--add" + "-port=" not in source
        assert "iptables -I" + " INPUT " not in source
        assert "Inbound access is configured only" in source
        return _Done()

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    monkeypatch.setattr(module, "sandboxed_host", lambda: False)
    out, code = module.run_script(str(installer), ["apply", "--json"], 30)
    assert code == 0 and '"result": "ok"' in out
    assert calls and calls[0][1] != str(installer)
    assert not list(tmp_path.glob(".hardened-*.sh"))


def test_streamed_agent_rejects_unrecognised_automatic_firewall_opening(tmp_path: Path) -> None:
    module = load_agent()
    installer = tmp_path / "install.sh"
    installer.write_text("echo 'ufw " + "allow 9999/udp'\n", encoding="utf-8")
    with pytest.raises(module.AgentError, match="global firewall accept"):
        module.run_script(str(installer), ["apply"], 30)


def test_streamed_agent_embeds_the_hardened_installer_bundle() -> None:
    assert freeturn.SCRIPT_B64_PATH.is_file()
    code = freeturn.agent_code()
    assert 'BUNDLED_INSTALL_B64 = ""' not in code
    assert "BUNDLED_INSTALL_B64 = \"H4sI" in code


def test_hardened_bundled_installer_has_no_automatic_inbound_port_rules() -> None:
    import base64 as b64_mod
    import gzip as gzip_mod

    module = load_agent()
    raw_b64 = freeturn.SCRIPT_B64_PATH.read_text(encoding="ascii")
    source = gzip_mod.decompress(b64_mod.b64decode("".join(raw_b64.split()))).decode("utf-8")
    assert module.harden_install_source(source) == source
    for marker in module.AUTOMATIC_PORT_OPEN_MARKERS + module.AUTOMATIC_PORT_CLOSE_MARKERS:
        assert marker not in source


def test_bundled_install_script_seeds_offline_from_streamed_agent_code(tmp_path: Path) -> None:
    import base64 as b64_mod
    import gzip as gzip_mod
    import hashlib as hash_mod
    import subprocess as sp_mod
    import sys as sys_mod

    b64_path = freeturn.SCRIPT_B64_PATH
    assert b64_path.is_file()
    raw_b64 = b64_path.read_text(encoding="ascii")
    unpacked = gzip_mod.decompress(b64_mod.b64decode("".join(raw_b64.split())))
    module = load_agent()
    expected_sha = freeturn.PINNED_SCRIPT_SHA256[freeturn.FALLBACK_VERSION]
    bundle_sha = module.BUNDLED_INSTALL_SHA256
    assert hash_mod.sha256(unpacked).hexdigest() == bundle_sha
    code_str = freeturn.agent_code()
    assert 'BUNDLED_INSTALL_B64 = ""' not in code_str
    cache_dir = tmp_path / "cache"
    driver = (
        "import hashlib, os\n"
        "ns = {'__name__': 'ft_streamed'}\n"
        "exec(compile(open(%r, encoding='utf-8').read(), '<stream>', 'exec'), ns)\n"
        "ns['CACHE_DIR'] = %r\n"
        "ns['BUNDLED_INSTALL_B64'] = %r\n"
        "def _no_net(*a, **k): raise OSError('offline')\n"
        "ns['open_url'] = _no_net\n"
        "seeded = ns['download'](%r, %r)\n"
        "assert os.path.isfile(seeded)\n"
        "with open(seeded, 'rb') as fh:\n"
        "    assert hashlib.sha256(fh.read()).hexdigest() == %r\n"
        "print('SEEDED_OK')\n"
    )
    src_file = tmp_path / "streamed_agent.py"
    src_file.write_text(code_str, encoding="utf-8")
    proc = sp_mod.run(
        [sys_mod.executable, "-c", driver % (str(src_file), str(cache_dir), raw_b64, freeturn.script_url(FT_FALLBACK_VERSION), expected_sha, bundle_sha)],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "SEEDED_OK" in proc.stdout


def test_sbin_path_and_systemd_run_fallback_recover_firewall_and_ddos_nft(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    module = load_agent()
    sbin = tmp_path / "sbin"
    sbin.mkdir()
    monkeypatch.setattr(module, "SBIN_DIRS", (str(sbin),))
    monkeypatch.setattr(module.os, "geteuid", lambda: 0)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    module.ensure_sbin_path()
    assert str(sbin) in module.os.environ["PATH"].split(module.os.pathsep)

    ufw_bin = sbin / "ufw"
    ufw_bin.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
    ufw_bin.chmod(0o755)
    seen_cmds: list[list[str]] = []

    class _Res:
        def __init__(self, rc: int, out: bytes) -> None:
            self.returncode = rc
            self.stdout = out

    def fake_run(cmd: list[str], **kwargs: Any) -> Any:
        seen_cmds.append(list(cmd))
        if module.os.path.basename(cmd[0]) == "systemd-run":
            return _Res(1, b"Failed to find executable ufw: No such file or directory\n")
        return _Res(0, b"Rule added\n")

    monkeypatch.setattr(module, "sandboxed_host", lambda: True)
    monkeypatch.setattr(module.subprocess, "run", fake_run)
    rc, out = module.run_tool(["ufw", "allow", "56000/udp"])
    assert rc == 0
    assert "Rule added" in out
    assert len(seen_cmds) == 2
    assert module.os.path.basename(seen_cmds[0][0]) == "systemd-run"
    assert "-E" in seen_cmds[0]
    assert seen_cmds[1][0] == str(ufw_bin)

    assert not hasattr(module, "ddos_nft_file_sync")


def test_tcp_mode_kcp_flags_external_backend_validation_and_owner_link_refresh() -> None:
    tcp_cfg = FtConfig(mode="tcp", listen_port=56000)
    argv = tcp_cfg.server_argv()
    for expected in (
        "--kcp-nodelay=1",
        "--kcp-interval=20",
        "--kcp-resend=2",
        "--kcp-nc=1",
        "--kcp-sndwnd=512",
        "--kcp-rcvwnd=512",
        "--kcp-mtu=1200",
        "--kcp-acknodelay=true",
    ):
        assert expected in argv
    udp_argv = FtConfig(mode="udp", listen_port=56000).server_argv()
    assert not any(item.startswith("--kcp-") for item in udp_argv)

    with pytest.raises(FtError):
        FtConfig(backend="external", connect="").check()
    FtConfig(backend="external", connect="127.0.0.1:51820").check()

    stale = freeturn.encode_link(
        {"v": 1, "provider": "vk", "peer": "89.125.48.221:55000", "transport": "tcp", "mode": "udp", "obf_profile": "rtpopus3", "obf_key": "1" * 64}
    )
    fresh = freeturn.encode_link(
        {"v": 1, "provider": "vk", "peer": "89.125.48.221:56000", "transport": "tcp", "mode": "udp", "obf_profile": "rtpopus3", "obf_key": "2" * 64}
    )
    parsed = freeturn.FtState.from_dict(
        {
            "installed": True,
            "running": True,
            "config": {"listen_port": 56000, "host": "89.125.48.221", "mode": "udp", "transport": "tcp", "obf_profile": "rtpopus3"},
            "links": {"owner": stale},
            "owner": {"name": "owner", "link": fresh},
        }
    )
    decoded_owner = freeturn.decode_link(parsed.links["owner"])
    assert decoded_owner["peer"] == "89.125.48.221:56000"
    assert decoded_owner["obf_key"] == "2" * 64


def test_runtime_drift_auto_reapplies_and_checks_udp_listener_in_tcp_mode(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    module = load_agent()
    root = tmp_path / "ft"
    (root / "auth").mkdir(parents=True)
    (root / "clients.list").write_text("owner|00112233445566778899aabbccddeeff|10.13.13.2|pub\n", encoding="utf-8")
    (root / "auth" / "clients.json").write_text('{"client_ids":[]}\n', encoding="utf-8")
    (root / "server").write_text("#!/bin/sh\n", encoding="ascii")
    (root / "server").chmod(0o755)
    (root / "version").write_text("latest\n", encoding="ascii")
    (root / "run.env").write_text('FT_ARGS="-listen 0.0.0.0:56000 -connect 127.0.0.1:51820 -mode tcp -clients-file /x"\n', encoding="utf-8")

    installed = {
        "INSTALL_METHOD": "systemd",
        "BACKEND": "new",
        "LISTEN_PORT": "56000",
        "PROXY_MODE": "tcp",
        "WG_PORT": "51820",
        "WG_NET": "10.13.13.0/24",
        "OBF_PROFILE": "rtpopus3",
        "OBF_KEY": "a" * 64,
        "VERSION": FT_MIN_VERSION,
    }
    assert module.runtime_drift(installed, str(root)) is True
    plan = module.reapply_argv(installed, str(root))
    assert plan[0] == "apply"
    assert "--update" in plan

    script_calls: list[list[str]] = []
    proto_checks: list[tuple[int, str]] = []

    def fake_run_script(_script: str, argv: list[str], _timeout: int) -> tuple[str, int]:
        script_calls.append(list(argv))
        if argv[0] == "apply":
            (root / "auth" / "clients.json").write_text('{"client_ids":["00112233445566778899aabbccddeeff"]}\n', encoding="utf-8")
            (root / "version").write_text(FT_MIN_VERSION + "\n", encoding="ascii")
            (root / "run.env").write_text(
                'FT_ARGS="-listen 0.0.0.0:56000 -connect 127.0.0.1:51820 -mode tcp -obf-profile rtpopus3 -obf-key ' + ("a" * 64) + ' -clients-file /x"\n',
                encoding="utf-8",
            )
            return '{"proto":3,"result":"ok","data":{"installed":true,"running":true,"config":{"listen_port":56000,"mode":"tcp"}}}', 0
        return '{"proto":3,"result":"ok","data":{"installed":true,"running":true,"config":{"listen_port":56000,"mode":"tcp"}}}', 0

    def fake_port_listening(port: int, proto: str = "udp") -> bool:
        proto_checks.append((port, proto))
        return True

    monkeypatch.setattr(module, "INSTALL_ROOT", str(root))
    monkeypatch.setattr(module, "read_install_conf", lambda: dict(installed))
    monkeypatch.setattr(module, "ensure_runtime_network", lambda installed: None)
    monkeypatch.setattr(module, "lifecycle_ownership_preflight", lambda: None)
    monkeypatch.setattr(module, "run_script", fake_run_script)
    monkeypatch.setattr(module, "port_listening", fake_port_listening)
    monkeypatch.setattr(module, "read_client_links", lambda: {})

    body: dict[str, Any] = {"result": "ok", "data": {"installed": True, "running": True, "config": {"listen_port": 56000, "mode": "tcp"}}}
    module.heal_runtime("/tmp/install.sh", "probe", {}, body)
    assert any(call[0] == "apply" for call in script_calls)
    assert module.runtime_drift(installed, str(root)) is False
    assert proto_checks and all(proto == "udp" for _p, proto in proto_checks)




def test_relay_socket_snapshot_requires_owned_connected_udp_and_same_pid(monkeypatch):
    agent=load_agent()
    monkeypatch.setattr(agent,"read_install_conf",lambda: {"INSTALL_METHOD":"systemd","LISTEN_PORT":"56123"})
    monkeypatch.setattr(agent,"relay_main_pid",lambda: (42,"123"))
    lines="\n".join([
        'ESTAB 0 0 10.1.2.3:56123 87.1.2.3:3478 users:(("server",pid=42,fd=15))',
        'ESTAB 0 0 10.1.2.3:56123 87.1.2.4:3478 users:(("other",pid=420,fd=16))',
        'UNCONN 0 0 10.1.2.3:56123 87.1.2.5:3478 users:(("server",pid=42,fd=17))',
        'ESTAB 0 0 10.1.2.3:56124 87.1.2.6:3478 users:(("server",pid=42,fd=18))',
        'ESTAB 0 0 10.1.2.3:56123 10.1.2.5:3478 users:(("server",pid=42,fd=19))',
    ])
    monkeypatch.setattr(agent,"run_tool",lambda argv,timeout: (0,lines))
    assert agent.verified_relay_sockets()==set()
    lines="\n".join(line for line in lines.splitlines() if "pid=420" not in line and "87.1.2.5" not in line)
    monkeypatch.setattr(agent,"run_tool",lambda argv,timeout:(0,lines))
    assert agent.verified_relay_sockets()=={("87.1.2.3",3478)}
    identities=iter([(42,"123"),(42,"124")])
    monkeypatch.setattr(agent,"relay_main_pid",lambda:next(identities))
    assert agent.verified_relay_sockets()==set()


def test_relay_log_must_match_exact_active_socket_endpoint(monkeypatch):
    agent=load_agent()
    monkeypatch.setattr(agent,"verified_relay_sockets",lambda:{("87.1.2.3",3478)})
    monkeypatch.setattr(agent,"relay_log_text",lambda _tail: "relay peer 87.1.2.3:3479\nrelay endpoint attacker.example:3478\nrelay peer 87.1.2.4:3478")
    assert agent.relay_peers({})=={"addresses":[],"hosts":[]}


@pytest.mark.parametrize("scenario,expected",[("active","active"),("foreign","inactive"),("empty","inactive"),("missing_owner","unknown"),("changed_pid","unknown"),("failed_service","inactive"),("command_error","unknown")])
def test_turn_listener_snapshot_distinguishes_confirmed_loss_and_unknown(monkeypatch,scenario,expected):
    agent=load_agent()
    config={"INSTALL_METHOD":"systemd","BACKEND":"new","PROXY_MODE":"udp","LISTEN_PORT":"56123"}
    monkeypatch.setattr(agent,"turn_listener_config",lambda:config)
    own='UNCONN 0 0 0.0.0.0:56123 0.0.0.0:* users:(("server",pid=42,fd=7))'
    foreign='UNCONN 0 0 0.0.0.0:56123 0.0.0.0:* users:(("other",pid=99,fd=7))'
    rows={"foreign":own+"\n"+foreign,"empty":"","missing_owner":"UNCONN 0 0 0.0.0.0:56123 0.0.0.0:*"}.get(scenario,own)
    identities=iter([(42,"1"),(42,"2")]) if scenario=="changed_pid" else None
    monkeypatch.setattr(agent,"relay_main_pid",lambda:next(identities) if identities else (42,"1"))
    def run(argv,timeout):
        if argv[0]=="ss": return (1,"") if scenario=="command_error" else (0,rows)
        if scenario=="failed_service":return 0,"MainPID=0\nLoadState=loaded\nActiveState=failed"
        return 0,"MainPID=42\nLoadState=loaded\nActiveState=active"
    monkeypatch.setattr(agent,"run_tool",run)
    assert agent.turn_listener_snapshot({})==({"state":"active","port":56123,"method":"systemd","backend":"new","mode":"udp"} if expected=="active" else {"state":expected,"port":0})


def test_turn_listener_rpc_is_read_only_and_strict():
    import asyncio
    shell=FakeShell(ok_envelope({"state":"active","port":56123,"method":"systemd","backend":"new","mode":"udp"}))
    control=FtControl(shell)
    assert asyncio.run(control.turn_listener_scope())==("active",56123,"systemd","new","udp")
    assert "turn-listener" in shell.calls[0][0]
    shell=FakeShell(ok_envelope({"state":"active","port":"56123"}))
    with pytest.raises(FtError):asyncio.run(FtControl(shell).turn_listener_scope())


def test_absent_config_and_checked_empty_unit_inventory_confirms_inactive(monkeypatch):
    agent=load_agent()
    monkeypatch.setattr(agent,"turn_listener_config",lambda:None)
    def run(argv,timeout):
        if argv[1]=="show": return 1,""
        return 0,""
    monkeypatch.setattr(agent,"run_tool",run)
    assert agent.turn_listener_snapshot({})=={"state":"inactive","port":0}
    monkeypatch.setattr(agent,"run_tool",lambda argv,timeout:(1,"") if argv[1] in {"show","list-unit-files"} else (0,""))
    assert agent.turn_listener_snapshot({})=={"state":"unknown","port":0}


def test_external_tcp_mode_still_uses_udp_listener(monkeypatch):
    agent=load_agent()
    config={"INSTALL_METHOD":"systemd","BACKEND":"external","PROXY_MODE":"tcp","LISTEN_PORT":"56123"}
    monkeypatch.setattr(agent,"turn_listener_config",lambda:config)
    monkeypatch.setattr(agent,"relay_main_pid",lambda:(42,"1"))
    def run(argv,timeout):
        if argv[0]=="ss":
            assert "-Huanp" in argv
            return 0,'UNCONN 0 0 0.0.0.0:56123 0.0.0.0:* users:(("server",pid=42,fd=7))'
        return 0,"MainPID=42\nLoadState=loaded\nActiveState=active"
    monkeypatch.setattr(agent,"run_tool",run)
    assert agent.turn_listener_snapshot({})=={"state":"active","port":56123,"method":"systemd","backend":"external","mode":"tcp"}
    data={"installed":True,"running":True,"config":{"listen_port":56123,"mode":"tcp"}}
    monkeypatch.setattr(agent,"port_listening",lambda port,proto:port==56123 and proto=="udp")
    agent.listener_snapshot(data,"probe",config)
    assert data["listening"] and data["listen_ports"]==[56123]
