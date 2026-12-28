from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path

import pytest

from BOT.update_supervisor import RecoveryError, Supervisor, private_json_write
from tests.test_update_transaction import project, git


class FakeService:
    def __init__(self, updater, failure=""):
        self.updater = updater
        self.failure = failure
        self.now = 0.0
        self.state = "active"
        self.pid = "123"
        self.calls = []

    def sleep(self, seconds):
        self.now += seconds

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        assert "BOT_TOKEN" not in kwargs["env"]
        assert "PIP_INDEX_URL" not in kwargs["env"]
        if argv[0] == "git":
            assert "fetch" not in argv
            return subprocess.run(argv, **kwargs)
        assert argv[0] == "systemctl"
        operation = argv[1]
        code, stdout = 0, ""
        if operation == "restart":
            if self.failure == "timeout":
                raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
            if self.failure in {"restart", "stop", "old-service"}:
                self.state = "failed" if self.failure != "stop" else "active"
                code = 1
            elif self.failure != "no-handshake":
                marker = self.updater.marker()
                marker.update({"application_ready": True, "application_pid": 999 if self.failure == "stale-pid" else 123})
                private_json_write(self.updater.marker_path, marker)
        elif operation == "stop":
            if self.failure != "stop":
                self.state = "inactive"
        elif operation == "start":
            if self.failure == "old-service":
                code = 1
                self.state = "failed"
            else:
                self.state, self.pid = "active", "456"
        elif operation == "show":
            stdout = self.state if "--property=ActiveState" in argv else self.pid
        return subprocess.CompletedProcess(argv, code, stdout, "")


def stage(tmp_path, monkeypatch, *, symlink=False, failure=""):
    monkeypatch.setenv("BOT_TOKEN", "synthetic-bot-token")
    monkeypatch.setenv("PIP_INDEX_URL", "https://fixture:synthetic-pip-password@example.invalid/simple")
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch, symlink=symlink)
    result = asyncio.run(updater.apply("commit"))
    assert result.ok and shell.restart_attempted
    marker = updater.marker()
    token = marker["supervisor_transaction"]
    units = tmp_path / "units"
    units.mkdir()
    service = FakeService(updater, failure)
    supervisor = Supervisor(root, updater.marker_path.parent, token, run=service, sleep=service.sleep, clock=lambda: service.now, unit_dir=units)
    return root, updater, old, target, runtime, service, supervisor


@pytest.mark.parametrize("symlink", [False, True])
def test_supervisor_confirms_stable_matching_application(tmp_path, monkeypatch, symlink):
    root, updater, old, target, runtime, service, supervisor = stage(tmp_path, monkeypatch, symlink=symlink)
    assert supervisor.execute() == 0
    marker = updater.marker()
    assert marker["supervisor_confirmed"] is True and marker["pending"]
    assert Path(marker["dependency_backup"]).exists()
    assert not supervisor.plan_path.exists()
    assert git(root, "rev-parse", "HEAD") == target
    assert (root / "venv" / "installed").read_text() == "new"
    verified = asyncio.run(updater.verify())
    assert verified["healthy"] and not verified["pending"]
    assert not Path(marker["dependency_backup"]).exists()


@pytest.mark.parametrize("symlink", [False, True])
@pytest.mark.parametrize("failure", ["restart", "timeout", "no-handshake", "stale-pid"])
def test_supervisor_rolls_back_unready_service(tmp_path, monkeypatch, symlink, failure):
    root, updater, old, target, runtime, service, supervisor = stage(tmp_path, monkeypatch, symlink=symlink, failure=failure)
    assert supervisor.execute() == 1
    marker = updater.marker()
    assert marker["to"] == old and marker["rollback"] and not marker["healthy"]
    assert marker["supervisor_state"] == "rolled_back"
    assert git(root, "rev-parse", "HEAD") == old
    assert (root / "venv").resolve() == runtime.resolve()
    assert (root / "venv" / "installed").read_text() == "old"
    assert sum(argv[:2] == ["systemctl", "start"] for argv in service.calls) == 1
    assert not supervisor.plan_path.exists()
    verified = asyncio.run(updater.verify())
    assert verified["rollback"] and not verified["healthy"]


def test_supervisor_does_not_replace_running_service_if_stop_fails(tmp_path, monkeypatch):
    root, updater, old, target, runtime, service, supervisor = stage(tmp_path, monkeypatch, failure="stop")
    assert supervisor.execute() == 1
    assert updater.marker()["supervisor_state"] == "rollback_blocked"
    assert git(root, "rev-parse", "HEAD") == target
    assert (root / "venv" / "installed").read_text() == "new"
    assert supervisor.plan_path.exists()
    assert not any(argv[:2] == ["systemctl", "start"] for argv in service.calls)


def test_supervisor_does_not_retry_failed_previous_service(tmp_path, monkeypatch):
    root, updater, old, target, runtime, service, supervisor = stage(tmp_path, monkeypatch, failure="old-service")
    assert supervisor.execute() == 1
    assert updater.marker()["supervisor_state"] == "rollback_service_failed"
    assert git(root, "rev-parse", "HEAD") == old
    assert service.state in {"inactive", "failed"}
    assert supervisor.plan_path.exists()
    assert sum(argv[:2] == ["systemctl", "start"] for argv in service.calls) == 1


def test_supervisor_rejects_stale_transaction_before_systemctl(tmp_path, monkeypatch):
    root, updater, old, target, runtime, service, supervisor = stage(tmp_path, monkeypatch)
    marker = updater.marker()
    marker["supervisor_transaction"] = "0" * 24
    private_json_write(updater.marker_path, marker)
    with pytest.raises(RecoveryError):
        supervisor.execute()
    assert not any(argv[0] == "systemctl" for argv in service.calls)


def test_startup_budgets_cover_pre_auth_and_supervised_recovery():
    from configparser import ConfigParser
    from BOT import update_supervisor
    root = Path(__file__).resolve().parents[1]
    unit = ConfigParser(interpolation=None, strict=False)
    unit.read(root / "Storage" / "obhod.service")
    service = unit["Service"]
    start, stop = service.getint("TimeoutStartSec"), service.getint("TimeoutStopSec")
    assert service["Type"] == "notify"
    assert start >= 100 + 450 + 170
    assert update_supervisor.RESTART_TIMEOUT >= start + stop + 30
    assert update_supervisor.STOP_TIMEOUT >= stop + 30
    assert update_supervisor.QUERY_TIMEOUT < update_supervisor.STOP_TIMEOUT
    assert update_supervisor.SUPERVISOR_TIMEOUT >= (
        2 * update_supervisor.RESTART_TIMEOUT + 2 * update_supervisor.STOP_TIMEOUT + update_supervisor.APP_TIMEOUT
    )


def test_rollback_uses_bounded_restart_stop_and_status_budgets(tmp_path, monkeypatch):
    from BOT import update_supervisor
    _, updater, _, _, _, service, supervisor = stage(tmp_path, monkeypatch, failure="no-handshake")
    queued = [argv for argv in updater.shell.calls if argv and argv[0] == "systemd-run"]
    assert any("--property=TimeoutStartSec=%d" % update_supervisor.SUPERVISOR_TIMEOUT in argv for argv in queued)
    seen = []
    def record(argv, **kwargs):
        seen.append((argv, kwargs["timeout"]))
        return service(argv, **kwargs)
    supervisor._run = record
    assert supervisor.execute() == 1
    assert any(argv[:2] == ["systemctl", "restart"] and timeout == update_supervisor.RESTART_TIMEOUT for argv, timeout in seen)
    assert any(argv[:2] == ["systemctl", "stop"] and timeout == update_supervisor.STOP_TIMEOUT for argv, timeout in seen)
    assert any(argv[:2] == ["systemctl", "start"] and timeout == update_supervisor.RESTART_TIMEOUT for argv, timeout in seen)
    assert all(timeout == update_supervisor.QUERY_TIMEOUT for argv, timeout in seen if argv[:2] == ["systemctl", "show"])
    assert updater.marker()["supervisor_state"] == "rolled_back"
