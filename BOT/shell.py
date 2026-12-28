from __future__ import annotations

import asyncio
import base64
import os
import shutil
import signal
import sys
import zlib
from dataclasses import dataclass
from typing import Any

MAX_AGENT_ARG = 96 * 1024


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


def sudo_prefix() -> list[str]:
    return ["sudo", "-n", "--"]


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
        environment: dict[str, str] | None = None,
    ) -> ShellOutput:
        launch = asyncio.create_task(asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE,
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
                communication = asyncio.create_task(child.communicate(b""))
                cleanup = asyncio.create_task(self._stop_child(child, communication))
                await self._finish_cancelled(cleanup)
            raise
        except OSError as exc:
            if stdin is not None:
                raise ShellError("the command could not start") from None
            raise ShellError(f"the command could not start: {exc}") from None
        communication = asyncio.create_task(child.communicate((stdin if stdin is not None else b"")))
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
        text = (out or b"").decode("utf-8", "replace")
        return ShellOutput(text=text.strip(), code=int(child.returncode or 0))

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
        if self.escalated:
            await self.usable_sudo()
            items = sudo_prefix() + items
        return await self._spawn(items, stdin, limit)

    async def run(self, command: str, stdin: bytes | None = None, timeout: float | None = None, cfg: object = None) -> ShellOutput:
        return await self.run_argv(["/bin/sh", "-c", command], stdin=stdin, timeout=timeout)
