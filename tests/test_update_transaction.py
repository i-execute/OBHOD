from __future__ import annotations

import asyncio
import fcntl
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from BOT import releases
from BOT.shell import ShellOutput
from BOT.update import UpdateError, Updater


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", str(root), *args], text=True, stderr=subprocess.PIPE).strip()


def commit(root: Path, text: str, *, deps: str) -> str:
    (root / "BOT" / "main.py").write_text(text)
    (root / "requirements.txt").write_text(deps)
    git(root, "add", "BOT", "requirements.txt")
    git(root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
    return git(root, "rev-parse", "HEAD")


def fake_python(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("fixture-python")
    path.chmod(0o700)


class TransactionShell:
    def __init__(self, root: Path, failure: str = "") -> None:
        self.root = root
        self.failure = failure
        self.calls = []
        self.install_reached = asyncio.Event()
        self.import_roots = []
        self.restart_attempted = False
        self.old = ""

    async def run_argv(self, argv, stdin=None, timeout=None):
        self.calls.append(list(argv))
        if argv[0] == "git":
            if "fetch" in argv:
                return ShellOutput(text="", code=0)
            result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
            return ShellOutput(text=result.stdout or result.stderr, code=result.returncode)
        if "compileall" in argv:
            if any(".obhod-stage-" in part for part in argv):
                assert git(self.root, "rev-parse", "HEAD") == self.old
            result = subprocess.run([sys.executable, *argv[1:]], capture_output=True, text=True, timeout=30)
            return ShellOutput(text=result.stdout or result.stderr, code=result.returncode)
        if "-m" in argv and "venv" in argv:
            generation = Path(argv[-1])
            fake_python(generation / "bin" / "python")
            return ShellOutput(text="", code=0)
        if "pip" in argv:
            generation = Path(argv[0]).parent.parent
            assert generation.resolve() != (self.root / "venv").resolve()
            assert (self.root / "venv" / "installed").read_text() == "old"
            assert git(self.root, "rev-parse", "HEAD") == self.old
            (generation / "installed").write_text("new")
            self.install_reached.set()
            if self.failure == "cancel-deps":
                await asyncio.Future()
            return ShellOutput(text="fixture dependency failure" if self.failure == "deps" else "", code=int(self.failure == "deps"))
        if "-c" in argv and any("import BOT.main" in part for part in argv):
            source = Path(argv[-1])
            self.import_roots.append(source)
            if source != self.root:
                assert (self.root / "venv" / "installed").read_text() == "old"
                assert git(self.root, "rev-parse", "HEAD") == self.old
            return ShellOutput(text="", code=int(self.failure == "import"))
        if argv[0] == "systemctl" and "is-active" in argv:
            return ShellOutput(text="active", code=0)
        if "restart" in argv or (argv[0] == "systemd-run" and any("update-supervisor-" in part for part in argv)):
            self.restart_attempted = True
            return ShellOutput(text="", code=int(self.failure == "restart"))
        return ShellOutput(text="", code=0)


def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, symlink: bool = False, failure: str = "", syntax_error: bool = False):
    root = tmp_path / "root"
    root.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
    (root / "BOT").mkdir()
    (root / "BOT" / "__init__.py").touch()
    (root / ".gitignore").write_text("__pycache__/\n")
    git(root, "add", ".gitignore")
    old = commit(root, "OLD = True\n", deps="old-fixture\n")
    target = commit(root, "def broken(\n" if syntax_error else "NEW = True\n", deps="new-fixture\n")
    git(root, "update-ref", "refs/remotes/origin/main", target)
    git(root, "reset", "--hard", old)
    runtime = root / ".obhod-runtime-fixture" if symlink else root / "venv"
    fake_python(runtime / "bin" / "python")
    (runtime / "installed").write_text("old")
    if symlink:
        runtime.chmod(0o700)
        (runtime / ".obhod-runtime").write_text("owned")
        (root / "venv").symlink_to(runtime.name, target_is_directory=True)
    shell = TransactionShell(root, failure)
    shell.old = old
    updater = Updater(shell=shell, root=root, state_dir=root / "state")
    monkeypatch.setattr(releases, "latest_tag_any", lambda repo: ("v1.1.0", ""))
    monkeypatch.setattr("BOT.update.shutil.which", lambda binary: f"/usr/bin/{binary}")

    async def sync():
        return True

    monkeypatch.setattr(updater, "_sync_unit", sync)
    return root, updater, shell, old, target, runtime


def unchanged(root: Path, old: str, runtime: Path, symlink: bool) -> None:
    assert git(root, "rev-parse", "HEAD") == old
    assert (root / "venv" / "installed").read_text() == "old"
    assert (root / "venv").is_symlink() is symlink
    assert (root / "venv").resolve() == runtime.resolve()
    assert not (root / "state" / "update.json").exists()
    assert not list(root.glob(".obhod-stage-*"))
    assert not list(root.glob(".obhod-deps-backup-*"))
    assert list(root.glob(".obhod-runtime-*")) == ([runtime] if symlink else [])


@pytest.mark.parametrize("symlink", [False, True])
def test_update_validates_candidate_before_promoting_runtime_and_cleans_only_after_verify(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, symlink: bool) -> None:
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch, symlink=symlink)
    result = asyncio.run(updater.apply("commit"))
    assert result.ok and result.restarted and not result.rollback
    assert git(root, "rev-parse", "HEAD") == target
    assert shell.import_roots and shell.import_roots[0] != root
    assert (root / "venv").is_symlink()
    assert (root / "venv" / "installed").read_text() == "new"
    marker = json.loads(updater.marker_path.read_text())
    backup = Path(marker["dependency_backup"])
    assert marker["pending"] and backup.is_dir()
    assert not list(root.glob(".obhod-stage-*"))
    marker.update({"supervisor_pending": False, "supervisor_confirmed": True, "supervisor_state": "confirmed"})
    updater.write_marker(marker, required=True)
    verified = asyncio.run(updater.verify())
    assert verified["healthy"] and not verified["pending"]
    assert not backup.exists()
    assert (root / "venv" / "installed").read_text() == "new"


@pytest.mark.parametrize("failure", ["deps", "import", "syntax", "restart"])
@pytest.mark.parametrize("symlink", [False, True])
def test_update_failure_preserves_previous_checkout_and_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str, symlink: bool) -> None:
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch, failure=failure, symlink=symlink, syntax_error=failure == "syntax")
    result = asyncio.run(updater.apply("commit"))
    assert not result.ok and result.rollback
    unchanged(root, old, runtime, symlink)
    if failure != "restart":
        assert not shell.restart_attempted


@pytest.mark.parametrize("stage", ["deps", "restarting"])
def test_cancelled_update_completes_recovery_before_return(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stage: str) -> None:
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch, symlink=True, failure="cancel-deps" if stage == "deps" else "")

    async def run() -> None:
        reached = asyncio.Event()

        async def on_step(name, _):
            if name == "restarting" and stage == "restarting":
                reached.set()
                await asyncio.Future()

        task = asyncio.create_task(updater.apply("commit", on_step=on_step))
        await asyncio.wait_for((shell.install_reached if stage == "deps" else reached).wait(), 10)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    unchanged(root, old, runtime, True)
    assert not shell.restart_attempted


def test_other_installer_lock_refuses_update_without_running_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch)
    handle = os.open(root / ".obhod-install.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(UpdateError, match="installer or update"):
            asyncio.run(updater.apply("commit"))
    finally:
        os.close(handle)
    assert not shell.calls
    unchanged(root, old, runtime, False)


def test_restart_request_failure_restores_exact_previous_unit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch, symlink=True)
    unit = tmp_path / "fixture.service"
    previous = b"[Service]\nEnvironmentFile=/fixture/etc/owner.env\nExecStart=/fixture/original\n"
    unit.write_bytes(previous)
    unit.chmod(0o640)
    monkeypatch.setattr(updater, "_service_snapshot", lambda: (unit, previous, 0o640))

    async def restart(files):
        unit.write_text("[Service]\nExecStart=/fixture/new\n")
        unit.chmod(0o644)
        return False

    monkeypatch.setattr(updater, "_queue_supervision", restart)
    result = asyncio.run(updater.apply("commit"))
    assert not result.ok and result.rollback
    assert unit.read_bytes() == previous
    assert unit.stat().st_mode & 0o777 == 0o640
    assert any("daemon-reload" in call for call in shell.calls)
    unchanged(root, old, runtime, True)


def test_marker_write_failure_after_replace_rolls_back_runtime_and_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch, symlink=True)
    write = updater.write_marker

    def fail_after_write(payload, required=False):
        write(payload, required=required)
        raise UpdateError("fixture fsync failure")

    monkeypatch.setattr(updater, "write_marker", fail_after_write)
    result = asyncio.run(updater.apply("commit"))
    assert not result.ok and result.rollback
    assert not shell.restart_attempted
    unchanged(root, old, runtime, True)


def test_unowned_runtime_symlink_is_not_followed_during_update(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch)
    outside = tmp_path / "outside-runtime"
    runtime.rename(outside)
    runtime.symlink_to(outside, target_is_directory=True)
    result = asyncio.run(updater.apply("commit"))
    assert not result.ok and result.rollback
    assert git(root, "rev-parse", "HEAD") == old
    assert runtime.is_symlink() and runtime.resolve() == outside.resolve()
    assert (outside / "installed").read_text() == "old"
    assert not list(root.glob(".obhod-runtime-*"))
    assert not shell.restart_attempted


@pytest.mark.parametrize("protected", [
    ".env", "obhod.env", "venv/bin/python", ".obhod-install.lock",
    ".obhod-runtime-pretend/marker", ".obhod-stage-pretend/file",
    ".obhod-deps-backup-pretend/runtime/bin/python", ".obhod-src", "fixture.session", "nested/fixture.session", "state/update.json",
    "local-config/credentials.env", "links/escape", "local-config",
])
def test_candidate_tree_cannot_overwrite_runtime_state_or_credentials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, protected: str) -> None:
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch)
    monkeypatch.setenv("OBHOD_ENV", str(root / "local-config" / "credentials.env"))
    git(root, "reset", "--hard", target)
    path = root / protected
    if protected == "venv/bin/python":
        assert path.is_file()
    elif protected == "links/escape":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.symlink_to(tmp_path / "outside")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture candidate file")
    git(root, "add", "-f", protected)
    git(root, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "protected candidate")
    malicious = git(root, "rev-parse", "HEAD")
    git(root, "update-ref", "refs/remotes/origin/main", malicious)
    git(root, "reset", "--hard", old)
    if protected == "venv/bin/python":
        fake_python(path)
    config = root / "local-config" / "credentials.env"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text("fixture credential")
    state = root / "state" / "state.json"
    state.parent.mkdir(mode=0o700, exist_ok=True)
    state.write_text("fixture state")
    result = asyncio.run(updater.apply("commit"))
    assert not result.ok and result.rollback
    assert git(root, "rev-parse", "HEAD") == old
    assert config.read_text() == "fixture credential"
    assert state.read_text() == "fixture state"
    assert not shell.import_roots and not shell.restart_attempted
    assert (root / "venv" / "installed").read_text() == "old"


def test_nested_state_and_explicit_credentials_survive_git_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch)
    state_dir = root / "local" / "state"
    state_dir.mkdir(mode=0o700, parents=True)
    updater._state_dir = state_dir
    state = state_dir / "state.json"
    state.write_text("fixture persistent state")
    credentials = root / "cfg" / "private.env"
    credentials.parent.mkdir()
    credentials.write_text("fixture persistent credential")
    (credentials.parent / "other.env").write_text("fixture other credential")
    (root / ".obhod-src").touch()
    (root / "fixture.session").write_text("fixture session")
    monkeypatch.setenv("OBHOD_ENV", str(credentials))
    (root / "unused.txt").write_text("remove me")
    result = asyncio.run(updater.apply("commit"))
    assert result.ok
    assert state.read_text() == "fixture persistent state"
    assert credentials.read_text() == "fixture persistent credential"
    assert (credentials.parent / "other.env").read_text() == "fixture other credential"
    assert (root / ".obhod-src").is_file()
    assert (root / "fixture.session").read_text() == "fixture session"
    assert not (root / "unused.txt").exists()
