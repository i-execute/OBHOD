from __future__ import annotations

import base64
from contextlib import contextmanager
import fcntl
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable


TOKEN = re.compile(r"[0-9a-f]{24}\Z")
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")
UNIT = "obhod.service"
UNIT_DIR = Path("/etc/systemd/system")
PLAN_LIMIT = 256 * 1024
MARKER_LIMIT = 1024 * 1024
RESTART_TIMEOUT = 840
STOP_TIMEOUT = 120
QUERY_TIMEOUT = 30
LOCK_TIMEOUT = 15
APP_TIMEOUT = 120
SUPERVISOR_TIMEOUT = 2400


class RecoveryError(Exception):
    pass


def canonical_dir(path: Path) -> Path:
    if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir() or path.is_symlink():
        raise RecoveryError("invalid recovery directory")
    return path


def private_bytes(path: Path, limit: int) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > limit:
            raise RecoveryError("invalid private recovery file")
        body = file.read(limit + 1)
    if len(body) > limit:
        raise RecoveryError("invalid private recovery file")
    return body


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RecoveryError("duplicate recovery key")
        result[key] = value
    return result


def reject_constant(value: str) -> Any:
    raise RecoveryError("non-finite recovery value")


def validate_depth(body: bytes) -> None:
    depth, quoted, escaped = 0, False, False
    for char in body:
        if quoted:
            if escaped:
                escaped = False
            elif char == 92:
                escaped = True
            elif char == 34:
                quoted = False
        elif char == 34:
            quoted = True
        elif char in (91, 123):
            depth += 1
            if depth > 64:
                raise RecoveryError("recovery data is too deeply nested")
        elif char in (93, 125):
            depth -= 1
            if depth < 0:
                raise RecoveryError("invalid recovery data")
    if depth or quoted:
        raise RecoveryError("invalid recovery data")


def private_json(path: Path, limit: int) -> dict[str, Any]:
    body = private_bytes(path, limit)
    validate_depth(body)
    raw = json.loads(body, object_pairs_hook=unique, parse_constant=reject_constant)
    if not isinstance(raw, dict):
        raise RecoveryError("invalid recovery data")
    return raw


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_file(path: Path, body: bytes, mode: int = 0o600) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".obhod-recovery-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            os.fchmod(file.fileno(), mode)
            file.write(body)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
        temporary = ""
        fsync_dir(path.parent)
    finally:
        if temporary:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def private_json_write(path: Path, value: dict[str, Any]) -> None:
    atomic_file(path, json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8"))


@contextmanager
def marker_lock(state: Path):
    fd = os.open(state / ".obhod-update-marker.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
            raise RecoveryError("invalid update marker lock")
        os.fchmod(fd, 0o600)
        deadline = time.monotonic() + 5.0
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RecoveryError("the update marker is busy") from None
                time.sleep(0.02)
        yield
    finally:
        os.close(fd)


def owned_directory(root: Path, name: Any, prefix: str, marker: str) -> Path:
    if not isinstance(name, str) or re.fullmatch(re.escape(prefix) + r"[A-Za-z0-9_-]{1,64}", name) is None:
        raise RecoveryError("invalid runtime generation")
    path = root / name
    canonical_dir(path)
    info = path.stat()
    tag = path / marker
    if info.st_uid != os.getuid() or info.st_mode & 0o077 or tag.is_symlink() or not tag.is_file():
        raise RecoveryError("unowned runtime generation")
    return path


class Supervisor:
    def __init__(self, root: Path, state: Path, token: str, *, run: Callable[..., Any] = subprocess.run,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                 unit_dir: Path = UNIT_DIR) -> None:
        self.root = canonical_dir(root)
        self.state = canonical_dir(state)
        info = state.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o077 or not TOKEN.fullmatch(token):
            raise RecoveryError("invalid recovery identity")
        self.token = token
        self.plan_path = self.state / ("update-recovery-%s.json" % token)
        self.script_path = self.state / ("update-supervisor-%s.py" % token)
        self.marker_path = self.state / "update.json"
        self.unit_dir = canonical_dir(unit_dir)
        self._run = run
        self.sleep = sleep
        self.clock = clock
        self.plan: dict[str, Any] = {}
        self.source = ""
        self.target = ""
        self.link: Path | None = None
        self.generation: Path | None = None
        self.previous: Path | None = None
        self.backup: Path | None = None
        self.unit_body: bytes | None = None
        self.unit_mode = 0o644

    def command(self, argv: list[str], timeout: float) -> tuple[bool, str]:
        allowed = {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "TMP", "TEMP"}
        environment = {key: value for key, value in os.environ.items() if key in allowed}
        environment.setdefault("PATH", os.defpath)
        if argv[0] == "git":
            environment.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0"})
        try:
            result = self._run(argv, capture_output=True, text=True, timeout=timeout, check=False, env=environment)
        except (OSError, subprocess.SubprocessError):
            return False, ""
        return result.returncode == 0, str(result.stdout or "").strip()

    def git(self, *args: str) -> tuple[bool, str]:
        return self.command(["git", "-C", str(self.root), "-c", "core.hooksPath=/dev/null",
                             "-c", "core.fsmonitor=false", "-c", "submodule.recurse=false",
                             "-c", "safe.directory=" + str(self.root), *args], 45)

    def systemctl(self, *args: str, timeout: float = QUERY_TIMEOUT) -> tuple[bool, str]:
        return self.command(["systemctl", *args, UNIT], timeout)

    def lock(self) -> int:
        fd = os.open(self.root / ".obhod-install.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
                raise RecoveryError("invalid install lock")
            os.fchmod(fd, 0o600)
            deadline = self.clock() + LOCK_TIMEOUT
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return fd
                except BlockingIOError:
                    if self.clock() >= deadline:
                        raise RecoveryError("the installer lock could not be acquired") from None
                    self.sleep(0.1)
        except BaseException:
            os.close(fd)
            raise

    def marker(self) -> dict[str, Any]:
        marker = private_json(self.marker_path, MARKER_LIMIT)
        if (marker.get("supervisor_transaction") != self.token or marker.get("root") != str(self.root)
                or marker.get("from") != self.source or marker.get("to") != self.target
                or marker.get("pending") is not True or marker.get("supervisor_pending") is not True):
            raise RecoveryError("the restart transaction is no longer current")
        return marker

    def validate(self) -> None:
        plan = private_json(self.plan_path, PLAN_LIMIT)
        expected = {"version", "token", "root", "state", "source", "target", "runtime", "unit"}
        if set(plan) != expected or plan.get("version") != 1 or plan.get("token") != self.token or plan.get("root") != str(self.root) or plan.get("state") != str(self.state):
            raise RecoveryError("invalid restart plan")
        source, target = plan["source"], plan["target"]
        if not isinstance(source, str) or not COMMIT.fullmatch(source) or not isinstance(target, str) or not COMMIT.fullmatch(target) or source == target:
            raise RecoveryError("invalid restart commit")
        self.source, self.target = source, target
        self.marker()
        ok, head = self.git("rev-parse", "HEAD")
        if not ok or head != target or not self.git("cat-file", "-e", source + "^{commit}")[0]:
            raise RecoveryError("the checkout no longer matches restart plan")
        runtime = plan["runtime"]
        if runtime is not None:
            if not isinstance(runtime, dict) or set(runtime) != {"link", "generation", "previous", "backup"} or runtime["link"] not in ("venv", ".venv"):
                raise RecoveryError("invalid runtime transition")
            self.link = self.root / runtime["link"]
            self.generation = owned_directory(self.root, runtime["generation"], ".obhod-runtime-", ".obhod-runtime")
            if not self.link.is_symlink() or self.link.resolve(strict=True) != self.generation:
                raise RecoveryError("the active runtime no longer matches restart plan")
            if bool(runtime["previous"]) == bool(runtime["backup"]):
                raise RecoveryError("invalid runtime rollback path")
            if runtime["previous"]:
                self.previous = owned_directory(self.root, runtime["previous"], ".obhod-runtime-", ".obhod-runtime")
                if self.previous == self.generation:
                    raise RecoveryError("invalid previous runtime")
            else:
                self.backup = owned_directory(self.root, runtime["backup"], ".obhod-deps-backup-", ".obhod-deps-backup")
                canonical_dir(self.backup / "runtime")
        unit = plan["unit"]
        if unit is not None:
            if not isinstance(unit, dict) or set(unit) != {"body", "mode"} or type(unit["mode"]) is not int or not 0 <= unit["mode"] <= 0o777 or not isinstance(unit["body"], str):
                raise RecoveryError("invalid service backup")
            self.unit_body = base64.b64decode(unit["body"], validate=True)
            if not self.unit_body or len(self.unit_body) > 65536:
                raise RecoveryError("invalid service backup")
            self.unit_mode = unit["mode"]
        self.plan = plan

    def active_pid(self) -> str:
        ok, state = self.systemctl("show", "--property=ActiveState", "--value")
        if not ok or state != "active":
            return ""
        ok, pid = self.systemctl("show", "--property=MainPID", "--value")
        return pid if ok and pid.isascii() and pid.isdecimal() and int(pid) > 0 else ""

    def stable_service(self) -> bool:
        expected = self.active_pid()
        if not expected:
            return False
        for _ in range(2):
            self.sleep(1)
            if self.active_pid() != expected:
                return False
        return True

    def await_application(self) -> bool:
        deadline = self.clock() + APP_TIMEOUT
        while self.clock() < deadline:
            marker = self.marker()
            status = marker.get("application_ready")
            current_pid = self.active_pid()
            if not current_pid:
                return False
            if status is not None and str(marker.get("application_pid", "")) == current_pid:
                return status is True
            self.sleep(0.25)
        return False

    def confirm(self) -> None:
        pid = self.active_pid()
        with marker_lock(self.state):
            marker = self.marker()
            if not pid or marker.get("application_ready") is not True or str(marker.get("application_pid", "")) != pid:
                raise RecoveryError("application readiness could not be verified")
            marker.update({"supervisor_pending": False, "supervisor_confirmed": True, "supervisor_state": "confirmed"})
            private_json_write(self.marker_path, marker)

    def stopped(self) -> bool:
        self.systemctl("stop", timeout=STOP_TIMEOUT)
        ok, state = self.systemctl("show", "--property=ActiveState", "--value")
        return ok and state in {"inactive", "failed"}

    def replace_link(self, destination: Path, generation: Path) -> None:
        stage = Path(tempfile.mkdtemp(prefix=".obhod-stage-", dir=self.root))
        try:
            temporary = stage / "venv"
            temporary.symlink_to(generation.name, target_is_directory=True)
            os.replace(temporary, destination)
            fsync_dir(self.root)
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    def restore_runtime(self) -> None:
        if self.link is None:
            return
        if self.generation is None or not self.link.is_symlink() or self.link.resolve(strict=True) != self.generation:
            raise RecoveryError("the active runtime changed during rollback")
        if self.previous is not None:
            self.replace_link(self.link, self.previous)
        elif self.backup is not None:
            self.link.unlink()
            try:
                os.replace(self.backup / "runtime", self.link)
            except OSError:
                self.replace_link(self.link, self.generation)
                raise
            fsync_dir(self.root)
        else:
            raise RecoveryError("the previous runtime is unavailable")

    def restore_source(self) -> None:
        ok, head = self.git("rev-parse", "HEAD")
        if not ok or head != self.target:
            raise RecoveryError("the source changed during rollback")
        if not self.git("reset", "--hard", self.source)[0]:
            raise RecoveryError("source rollback failed")
        ok, head = self.git("rev-parse", "HEAD")
        if not ok or head != self.source:
            raise RecoveryError("source rollback could not be verified")

    def restore_unit(self) -> None:
        if self.unit_body is not None:
            path = self.unit_dir / UNIT
            if path.is_symlink() or not path.is_file():
                raise RecoveryError("the service unit changed during rollback")
            atomic_file(path, self.unit_body, self.unit_mode)
        if not self.command(["systemctl", "daemon-reload"], QUERY_TIMEOUT)[0]:
            raise RecoveryError("the previous service unit could not be reloaded")

    def rollback(self, reason: str) -> bool:
        self.marker()
        if not self.stopped():
            with marker_lock(self.state):
                marker = self.marker()
                marker.update({"supervisor_pending": False, "supervisor_confirmed": False, "supervisor_state": "rollback_blocked", "pending": False,
                               "healthy": False, "rollback": False, "output": "the new service could not be stopped safely"})
                private_json_write(self.marker_path, marker)
            return False
        try:
            self.restore_runtime()
            self.restore_source()
            self.restore_unit()
        except (OSError, RecoveryError):
            with marker_lock(self.state):
                marker = self.marker()
                marker.update({"supervisor_pending": False, "supervisor_confirmed": False, "supervisor_state": "rollback_incomplete", "pending": False,
                               "healthy": False, "rollback": False, "output": "the previous runtime could not be completely restored"})
                private_json_write(self.marker_path, marker)
            return False
        marker_saved = True
        try:
            with marker_lock(self.state):
                marker = self.marker()
                marker.update({"from": self.target, "to": self.source, "supervisor_pending": False, "supervisor_confirmed": False,
                               "supervisor_state": "rolled_back", "pending": True, "healthy": False, "rollback": True, "output": reason})
                marker.pop("dependency_backup", None)
                marker.pop("application_ready", None)
                marker.pop("application_pid", None)
                private_json_write(self.marker_path, marker)
        except (OSError, RecoveryError):
            marker_saved = False
        self.systemctl("reset-failed")
        started, _ = self.systemctl("start", timeout=RESTART_TIMEOUT)
        if not started or not self.stable_service():
            self.stopped()
            with marker_lock(self.state):
                marker = private_json(self.marker_path, MARKER_LIMIT)
                if marker.get("supervisor_transaction") == self.token:
                    marker.update({"pending": False, "healthy": False, "supervisor_state": "rollback_service_failed", "output": "the previous version was restored but its service did not become ready"})
                    private_json_write(self.marker_path, marker)
            return False
        if self.generation is not None and self.link is not None and self.link.resolve(strict=True) != self.generation:
            shutil.rmtree(self.generation)
        if self.backup is not None and self.backup.is_dir() and not (self.backup / "runtime").exists():
            shutil.rmtree(self.backup)
        return marker_saved

    def cleanup(self) -> None:
        for path in (self.plan_path, self.script_path):
            if path.parent == self.state and not path.is_symlink() and path.is_file():
                path.unlink()
        fsync_dir(self.state)

    def execute(self) -> int:
        fd = self.lock()
        try:
            self.validate()
            restarted, _ = self.systemctl("restart", timeout=RESTART_TIMEOUT)
            if restarted and self.stable_service() and self.await_application():
                try:
                    self.confirm()
                except RecoveryError:
                    pass
                else:
                    self.cleanup()
                    return 0
            restored = self.rollback("the new service failed to become ready; the previous version was restored")
            if restored:
                self.cleanup()
            return 1
        finally:
            os.close(fd)


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        return 2
    try:
        result = Supervisor(Path(argv[0]), Path(argv[1]), argv[2]).execute()
    except (OSError, ValueError, TypeError, RecoveryError):
        print("OBHOD restart supervision stopped safely; inspect the local update state", file=sys.stderr)
        return 2
    if result:
        print("OBHOD restart did not complete successfully; inspect the local update state", file=sys.stderr)
    return result


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
