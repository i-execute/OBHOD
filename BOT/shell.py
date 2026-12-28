from __future__ import annotations

import asyncio
import base64
import json
import os
import shutil
import signal
import sys
import tempfile
import zlib
from dataclasses import dataclass
from typing import Any

STAGE_MARKER = "OBHOD_STAGE="
MANIFEST_ENV = "OBHOD_SUDO"
STAGE_ENV = "OBHOD_STAGE_DIR"
STAGE_DIR = "/var/tmp/obhod-stage"
MAX_STAGE = 64 * 1024 * 1024
MAX_AGENT_ARG = 96 * 1024
SYSTEMCTL_VERBS = (
    "restart",
    "start",
    "stop",
    "reload",
    "reload-or-restart",
    "reset-failed",
    "daemon-reload",
    "enable",
    "disable",
    "kill",
    "try-restart",
)
READ_VERBS = ("cat", "head", "tail", "grep", "ls", "stat", "wc", "readlink", "md5sum", "sha256sum", "diff", "cmp")
WRITE_VERBS = ("cp", "mv", "install", "mkdir", "chmod", "chown", "rm", "tee", "tar", "touch", "ln", "sed", "truncate", "dd", "patch", "unzip", "gunzip", "gzip")
HELPER = (
    "import sys\n"
    "sys.path.insert(0, sys.argv[1])\n"
    "import BOT.shell as staging\n"
    "raise SystemExit(staging.run_helper(sys.argv[2], sys.argv[3:]))\n"
)


class ShellError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


@dataclass
class ShellOutput:
    text: str
    code: int = 0


def agent_argv(argv: list[str], source: str) -> list[str]:
    executable = sys.executable or "python3"
    arguments = [str(item) for item in argv]
    raw = source.encode("utf-8")
    if len(raw) < MAX_AGENT_ARG:
        return [executable, "-c", source, *arguments]
    encoded = base64.b64encode(zlib.compress(raw, 9)).decode("ascii")
    prefix = "import base64,zlib,os,sys,fcntl,errno\n"
    launch = (
        "flags=os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING\n"
        "try:\n"
        "    fd=os.memfd_create('obhod-agent',flags|getattr(os,'MFD_NOEXEC_SEAL',0x0008))\n"
        "except OSError as error:\n"
        "    if error.errno!=errno.EINVAL:raise\n"
        "    fd=os.memfd_create('obhod-agent',flags)\n"
        "os.fchmod(fd,0o600)\n"
        "stream=os.fdopen(fd,'wb',closefd=False);stream.write(zlib.decompress(base64.b64decode(payload)));stream.close()\n"
        "fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)\n"
        "os.lseek(fd,0,os.SEEK_SET);os.set_inheritable(fd,True)\n"
        "os.execv(sys.executable,[sys.executable,'/proc/self/fd/%d'%fd,*sys.argv[1:]])"
    )
    bootstrap = prefix + "payload=%r\n" % encoded + launch
    if len(bootstrap) < MAX_AGENT_ARG:
        return [executable, "-c", bootstrap, *arguments]
    chunks = [encoded[i:i + MAX_AGENT_ARG - 1] for i in range(0, len(encoded), MAX_AGENT_ARG - 1)]
    bootstrap = prefix + "payload=''.join(sys.argv[1:%d]);del sys.argv[1:%d]\n" % (len(chunks) + 1, len(chunks) + 1) + launch
    return [executable, "-c", bootstrap, *chunks, *arguments]


def verb_of(argv: list[str]) -> str:
    items = [str(item) for item in argv]
    index = 0
    while index < len(items) and items[index] in {"sudo", "env", "nohup", "timeout"}:
        index += 1
        if items[index - 1] == "env":
            while index < len(items) and "=" in items[index] and not items[index].startswith("/"):
                index += 1
        if items[index - 1] == "timeout":
            index += 1
    return os.path.basename(items[index]) if index < len(items) else ""


def read_target(argv: list[str]) -> str:
    items = [str(item) for item in argv]
    verb = verb_of(items)
    if verb not in READ_VERBS:
        return ""
    found = ""
    for item in items[1:]:
        if item.startswith("-"):
            continue
        if os.path.isabs(item):
            found = item
    return found


def write_target(argv: list[str]) -> str:
    items = [str(item) for item in argv]
    verb = verb_of(items)
    if verb not in WRITE_VERBS and verb != "systemctl":
        return ""
    if verb == "systemctl":
        return "/etc/systemd/system" if any(item in SYSTEMCTL_VERBS for item in items) else ""
    found = ""
    for item in items[1:]:
        if item.startswith("-"):
            continue
        if os.path.isabs(item):
            found = item
    return found


def sudo_prefix() -> list[str]:
    return ["sudo", "-n", "--"]


def stage_dir() -> str:
    return os.environ.get(STAGE_ENV, "") or STAGE_DIR


def stage_file(body: bytes) -> str:
    folder = stage_dir()
    os.makedirs(folder, mode=0o700, exist_ok=True)
    try:
        os.chmod(folder, 0o700)
    except OSError:
        pass
    uid = int(os.environ.get("SUDO_UID", "0") or 0)
    gid = int(os.environ.get("SUDO_GID", "0") or 0)
    handle, path = tempfile.mkstemp(dir=folder, prefix="payload-", suffix=".bin")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(body or b"")
            stream.flush()
            os.fsync(stream.fileno())
        if uid > 0:
            os.chown(path, uid, gid)
        os.chmod(path, 0o600)
    except OSError as exc:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise ShellError("the payload could not be staged: %s" % exc) from None
    return path


def read_body(path: str) -> bytes:
    with open(path, "rb") as stream:
        return stream.read(MAX_STAGE)


def emit_stage(path: str, mode: str = "write") -> None:
    line = STAGE_MARKER + json.dumps({"path": path, "mode": mode}, sort_keys=True)
    stdout_write(line + "\n")


def run_helper(mode: str, args: list[str]) -> int:
    wanted: Any = None
    if mode == "read" and args:
        wanted = args[0]
    if mode == "write" and args:
        wanted = args[0]
    if mode == "stat" and args:
        try:
            info = os.stat(args[0])
        except OSError:
            emit_stage("", "missing")
            return 0
        emit_stage("%d %d" % (int(info.st_uid), int(info.st_mode & 0o777)), "stat")
        return 0
    if not wanted:
        emit_stage("", "missing")
        return 0
    if mode == "read":
        try:
            body = read_body(str(wanted))
        except OSError as exc:
            stdout_write("the file could not be read: %s" % exc)
            return 1
        stream = getattr(sys.stdout, "buffer", None)
        if stream is None:
            stdout_write(body.decode("utf-8", "replace"))
        else:
            stream.write(body)
            stream.flush()
        return 0
    body = sys.stdin.buffer.read(MAX_STAGE) if getattr(sys.stdin, "buffer", None) is not None else b""
    try:
        path = stage_file(body)
    except ShellError as exc:
        stdout_write(exc.message)
        return 1
    emit_stage(path, "write")
    return 0


def stdout_write(text: str) -> None:
    stream = getattr(sys.stdout, "buffer", None)
    if stream is None:
        sys.stdout.write(str(text or ""))
        sys.stdout.flush()
        return
    stream.write(str(text or "").encode("utf-8", "surrogateescape"))
    stream.flush()


def staged_path(text: str) -> tuple[str, str]:
    for line in reversed(str(text or "").splitlines()):
        token = line.strip()
        if not token.startswith(STAGE_MARKER):
            continue
        try:
            body = json.loads(token[len(STAGE_MARKER) :])
        except ValueError:
            return "", ""
        if not isinstance(body, dict):
            return "", ""
        return str(body.get("path", "") or ""), str(body.get("mode", "") or "")
    return "", ""


class LocalShell:
    def __init__(self, command_timeout: float = 300.0, root: str | os.PathLike[str] | None = None) -> None:
        self.command_timeout = float(command_timeout)
        self.root = str(root or os.environ.get("OBHOD_DIR") or os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        self._sudo: bool | None = None

    @property
    def escalated(self) -> bool:
        return os.geteuid() != 0

    def python(self) -> str:
        return sys.executable or "python3"

    def require_root(self) -> None:
        if not self.escalated:
            return
        if MANIFEST_ENV in os.environ and shutil.which("sudo"):
            return
        if not shutil.which("sudo"):
            raise ShellError(
                "the bot must run as root on its own machine, start it as root or from systemd; "
                "a non root start needs sudo (apt install sudo) and the unit needs the sudo group"
            )

    async def usable_sudo(self) -> bool:
        if not self.escalated:
            return True
        if self._sudo is not None:
            return self._sudo
        out = await self._spawn(["sudo", "-n", "true"], None, 20.0)
        self._sudo = int(out.code or 0) == 0
        if not self._sudo:
            raise ShellError(
                "the bot is not root and sudo is not passwordless for this user; "
                "run it from systemd (see the unit) or add the sudoers line from the installer"
            )
        return True

    @staticmethod
    def _signal_child(child: asyncio.subprocess.Process, sig: int) -> None:
        try:
            os.killpg(child.pid, sig)
        except (ProcessLookupError, PermissionError):
            try:
                if child.returncode is None:
                    child.send_signal(sig)
            except (ProcessLookupError, PermissionError):
                pass

    @classmethod
    async def _stop_child(cls, child: asyncio.subprocess.Process, communication: asyncio.Task[Any]) -> None:
        cls._signal_child(child, signal.SIGTERM)
        try:
            await asyncio.wait_for(asyncio.shield(communication), timeout=30.0)
        except (asyncio.TimeoutError, OSError):
            cls._signal_child(child, signal.SIGKILL)
            try:
                await communication
            except OSError:
                pass
        finally:
            await child.wait()

    @staticmethod
    async def _finish_cancelled(task: asyncio.Task[Any]) -> None:
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                continue
        try:
            task.result()
        except OSError:
            pass

    async def _spawn(
        self,
        argv: list[str],
        stdin: bytes | None,
        limit: float,
        cwd: str = "",
        stdin_file: str = "",
        environment: dict[str, str] | None = None,
    ) -> ShellOutput:
        handle = None
        source: Any = asyncio.subprocess.PIPE
        if stdin_file:
            try:
                handle = open(stdin_file, "rb")
            except OSError:
                raise ShellError("the staged payload is unavailable") from None
            source = handle
        try:
            launch = asyncio.create_task(asyncio.create_subprocess_exec(
                *argv,
                stdin=source,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                env=dict(os.environ) if environment is None else dict(environment),
                cwd=cwd or None,
                start_new_session=True,
            ))
            try:
                child = await asyncio.shield(launch)
            except asyncio.CancelledError:
                await self._finish_cancelled(launch)
                if not launch.cancelled() and launch.exception() is None:
                    child = launch.result()
                    communication = asyncio.create_task(child.communicate(None if stdin_file else b""))
                    cleanup = asyncio.create_task(self._stop_child(child, communication))
                    await self._finish_cancelled(cleanup)
                raise
            except OSError as exc:
                if stdin is not None or stdin_file:
                    raise ShellError("the command could not start") from None
                raise ShellError(f"the command could not start: {exc}") from None
            communication = asyncio.create_task(child.communicate(None if stdin_file else (stdin if stdin is not None else b"")))
            try:
                out, _ = await asyncio.wait_for(asyncio.shield(communication), limit)
            except asyncio.TimeoutError:
                cleanup = asyncio.create_task(self._stop_child(child, communication))
                try:
                    await asyncio.shield(cleanup)
                except asyncio.CancelledError:
                    await self._finish_cancelled(cleanup)
                    raise
                raise ShellError(f"the command did not finish within {int(limit)} seconds") from None
            except asyncio.CancelledError:
                cleanup = asyncio.create_task(self._stop_child(child, communication))
                await self._finish_cancelled(cleanup)
                raise
        finally:
            if handle is not None:
                handle.close()
        text = (out or b"").decode("utf-8", "replace")
        return ShellOutput(text=text.strip(), code=int(child.returncode or 0))

    async def _helper(self, mode: str, args: list[str], limit: float) -> ShellOutput:
        return await self._spawn(
            sudo_prefix() + [self.python(), "-c", HELPER, self.root, mode, *args],
            None,
            limit,
        )

    async def _staged(self, argv: list[str], stdin: bytes | None, limit: float) -> ShellOutput:
        target = read_target(argv)
        mode = "read" if target else "write"
        wanted = target or write_target(argv)
        if not wanted:
            return await self._spawn(sudo_prefix() + argv, stdin, limit)
        probe = await self._helper(mode, [wanted], min(limit, 30.0))
        path, kind = staged_path(probe.text)
        if mode == "read" and path:
            try:
                body = read_body(path)
            finally:
                self._drop(path)
            if int(probe.code or 0) != 0:
                return ShellOutput(text=body.decode("utf-8", "replace").strip(), code=int(probe.code or 1))
            final = await self._spawn(sudo_prefix() + argv, body, limit)
            return final
        if mode == "read":
            return await self._spawn(sudo_prefix() + argv, stdin, limit)
        if not path:
            return await self._spawn(sudo_prefix() + argv, stdin, limit)
        try:
            try:
                with open(path, "wb") as stream:
                    stream.write(stdin if stdin is not None else b"")
            except OSError:
                return ShellOutput(text="the payload could not be written", code=1)
            return await self._spawn(sudo_prefix() + argv, None, limit, stdin_file=path)
        finally:
            self._drop(path)

    def _drop(self, path: str) -> None:
        try:
            os.unlink(path)
        except OSError:
            return

    async def run_argv(self, argv: list[str], stdin: bytes | None = None, timeout: float | None = None, *,
                       environment: dict[str, str] | None = None, cwd: str = "") -> ShellOutput:
        self.require_root()
        limit = float(timeout or self.command_timeout)
        items = [str(item) for item in argv]
        if environment is not None or cwd:
            if self.escalated:
                await self.usable_sudo()
                items = sudo_prefix() + items
            return await self._spawn(items, stdin, limit, cwd=cwd, environment=environment)
        if not self.escalated:
            return await self._spawn(items, stdin, limit)
        await self.usable_sudo()
        if MANIFEST_ENV in os.environ:
            return await self._spawn(sudo_prefix() + items, stdin, limit)
        return await self._staged(items, stdin, limit)

    async def run(self, command: str, stdin: bytes | None = None, timeout: float | None = None, cfg: object = None) -> ShellOutput:
        return await self.run_argv(["/bin/sh", "-c", command], stdin=stdin, timeout=timeout)
