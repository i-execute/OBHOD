from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
XRAY_AGENT = ROOT / "Storage" / "remote" / "xray_agent.py"
FAIL2BAN_AGENT = ROOT / "Storage" / "remote" / "fail2ban_agent.py"


def load_agent(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_xray_agent(root: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("XRAY_ROOT", str(root))
    return load_agent(XRAY_AGENT, "xray_agent_logs_" + str(id(root)))


def test_inbound_log_defaults_create_private_isolated_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_xray_agent(tmp_path, monkeypatch)
    config = {"log": {"access": module.DEFAULT_ACCESS_LOG, "error": module.DEFAULT_ERROR_LOG}}

    module.inbound_log_paths(config, 27)
    access = tmp_path / "var" / "log" / "obhod" / "xray" / "inbound-27" / "access.log"
    error = tmp_path / "var" / "log" / "obhod" / "xray" / "inbound-27" / "error.log"
    assert config["log"]["access"] == str(access)
    assert config["log"]["error"] == str(error)

    module.prepare_log_files(config)

    assert access.is_file()
    assert error.is_file()
    assert access.stat().st_mode & 0o777 == 0o600
    assert error.stat().st_mode & 0o777 == 0o600


def test_inbound_log_existing_files_are_restricted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_xray_agent(tmp_path, monkeypatch)
    config = {"log": {"access": module.DEFAULT_ACCESS_LOG, "error": "none"}}
    module.inbound_log_paths(config, 19)
    access = Path(config["log"]["access"])
    access.parent.mkdir(parents=True)
    access.write_text("existing", encoding="utf-8")
    access.chmod(0o666)

    module.prepare_log_files(config)

    assert access.stat().st_mode & 0o777 == 0o600


def test_inbound_log_custom_paths_and_none_are_preserved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module = load_xray_agent(tmp_path, monkeypatch)
    custom = tmp_path / "custom" / "xray-access.log"
    config = {"log": {"access": str(custom), "error": "none"}}

    module.inbound_log_paths(config, 8)
    module.prepare_log_files(config)

    assert config["log"] == {"access": str(custom), "error": "none"}
    assert custom.is_file()
    assert not (tmp_path / "var" / "log" / "obhod" / "xray" / "inbound-8").exists()


def test_inbound_log_paths_reject_traversal_and_symlink_targets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "root"
    module = load_xray_agent(root, monkeypatch)
    with pytest.raises(module.ScriptError):
        module.prepare_log_files({"log": {"access": str(tmp_path / "logs" / ".." / "outside.log"), "error": "none"}})

    outside = tmp_path / "outside.log"
    outside.write_text("keep", encoding="utf-8")
    target = root / "var" / "log" / "obhod" / "xray" / "inbound-9" / "access.log"
    target.parent.mkdir(parents=True)
    target.symlink_to(outside)
    with pytest.raises(module.ScriptError):
        module.prepare_log_files({"log": {"access": str(target), "error": "none"}})
    assert outside.read_text(encoding="utf-8") == "keep"


def test_fail2ban_requires_existing_per_inbound_access_logs_and_never_creates_a_glob(tmp_path: Path) -> None:
    module = load_agent(FAIL2BAN_AGENT, "fail2ban_agent_logs_" + str(id(tmp_path)))
    pattern = str(tmp_path / "xray" / "inbound-*" / "access.log")
    module.INBOUND_ACCESS_LOG_GLOB = pattern
    access = tmp_path / "xray" / "inbound-27" / "access.log"
    access.parent.mkdir(parents=True)
    access.write_text("", encoding="utf-8")

    assert module.validate_xray_logpath(pattern) == pattern
    module.prepare_log_targets((pattern,))
    assert access.is_file()
    assert not (tmp_path / "xray" / "inbound-*").exists()

    missing = str(tmp_path / "missing" / "inbound-*" / "access.log")
    module.INBOUND_ACCESS_LOG_GLOB = missing
    with pytest.raises(module.ScriptError):
        module.validate_xray_logpath(missing)

    outside = tmp_path / "outside.log"
    outside.write_text("", encoding="utf-8")
    linked = tmp_path / "only-links" / "inbound-30" / "access.log"
    linked.parent.mkdir(parents=True)
    linked.symlink_to(outside)
    link_pattern = str(tmp_path / "only-links" / "inbound-*" / "access.log")
    module.INBOUND_ACCESS_LOG_GLOB = link_pattern
    with pytest.raises(module.ScriptError):
        module.validate_xray_logpath(link_pattern)
    with pytest.raises(module.ScriptError):
        module.safe_path(pattern)


def test_fail2ban_creates_regular_log_targets(tmp_path: Path) -> None:
    module = load_agent(FAIL2BAN_AGENT, "fail2ban_agent_paths_" + str(id(tmp_path)))
    target = tmp_path / "logs" / "access.log"
    module.prepare_log_targets((str(target),))
    assert target.is_file()


def test_fail2ban_rejects_blocked_networks_in_ignore_list(tmp_path: Path) -> None:
    module = load_agent(FAIL2BAN_AGENT, "fail2ban_agent_ignore_" + str(id(tmp_path)))
    assert module.safe_ignore("127.0.0.1/8 ::1") == "127.0.0.1/8 ::1"
    for blocked in ("85.217.140.2", "85.217.149.0/23"):
        with pytest.raises(module.ScriptError) as error:
            module.safe_ignore(blocked)
        assert error.value.code == "blocked_exemption"


def test_socks_dry_run_uses_private_temporary_logs_and_does_not_echo_password(tmp_path, monkeypatch):
    import base64
    import json

    module = load_xray_agent(tmp_path, monkeypatch)
    core = Path(module.CORE)
    core.parent.mkdir(parents=True)
    core.touch()
    secret = 'fixture-"password"'
    config = {"inbounds": [{"port": 4455}], "log": {"access": "/var/log/xray/not-created/access.log", "error": "none"}, "outbounds": [{"protocol": "socks", "settings": {"address": "127.0.0.1", "port": 1080, "user": "fixture", "pass": secret}}]}
    payload = json.dumps(config).encode()
    result = []

    def run(argv, timeout):
        target = Path(argv[-1])
        assert target.stat().st_mode & 0o777 == 0o600
        test = json.loads(target.read_bytes())
        assert test["log"]["error"] == "none"
        assert Path(test["log"]["access"]).parent == target.parent
        assert test["outbounds"][0]["settings"]["pass"] == secret
        result.append(True)
        return 0, "Configuration OK: " + secret

    monkeypatch.setattr(module, "run", run)
    flags = {"config_b64": base64.b64encode(payload).decode()}
    data, _ = module.cmd_test(flags, [])
    assert result and data == {"valid": True, "output": "Configuration OK."}
    assert not (tmp_path / "var/log/xray/not-created").exists()

    def timed_out(argv, timeout):
        raise module.ScriptError("timeout", "test timed out: " + secret)

    monkeypatch.setattr(module, "run", timed_out)
    with pytest.raises(module.ScriptError) as error:
        module.cmd_test(flags, [])
    assert secret not in str(error.value)
    assert error.value.code == "timeout"


def test_xray_log_callback_redacts_current_and_backup_socks_passwords(tmp_path, monkeypatch):
    import json

    module = load_xray_agent(tmp_path, monkeypatch)
    monkeypatch.setattr(module, "has_systemd", lambda: False)
    conf = Path(module.CONF)
    conf.parent.mkdir(parents=True)
    current, old = 'current-"fixture"', 'old-"fixture"'
    for path, value in ((conf, current), (Path(str(conf) + ".bak"), old)):
        path.write_text(json.dumps({"outbounds": [{"protocol": "socks", "settings": {"pass": value}}]}))
    logfile = Path(module.STATE) / "xray.log"
    logfile.parent.mkdir(parents=True)
    logfile.write_text("current=" + current + "\nold=" + json.dumps(old) + "\nplain\n")
    result, _ = module.cmd_logs({"tail": "10"}, [])
    assert result["lines"] == ["current=[redacted]", 'old="[redacted]"', "plain"]
