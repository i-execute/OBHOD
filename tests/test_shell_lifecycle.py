from __future__ import annotations

import asyncio
import fcntl
import json
import os
import random
import subprocess
import sys
from pathlib import Path

import pytest

from BOT.shell import LocalShell, MAX_AGENT_ARG, ShellError, ShellOutput, STAGE_MARKER, agent_argv


async def await_path(path: Path) -> None:
    for _ in range(100):
        if path.exists():
            return
        await asyncio.sleep(.02)
    raise AssertionError("subprocess did not become ready")


def test_cancelled_subprocess_and_descendant_cannot_mutate_later(tmp_path: Path) -> None:
    ready = tmp_path / "ready"
    late = tmp_path / "late"
    nested = "import sys,time,pathlib; time.sleep(.8); pathlib.Path(sys.argv[1]).write_text('late')"
    main = "import pathlib,subprocess,sys,time; subprocess.Popen([sys.executable,'-c',sys.argv[3],sys.argv[2]]); pathlib.Path(sys.argv[1]).write_text('ready'); time.sleep(20)"

    async def run() -> None:
        shell = LocalShell()
        task = asyncio.create_task(shell._spawn([sys.executable, "-c", main, str(ready), str(late), nested], None, 25))
        await await_path(ready)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(1)
        assert not late.exists()

    asyncio.run(run())


def test_cancelled_subprocess_finishes_term_cleanup_before_return(tmp_path: Path) -> None:
    ready = tmp_path / "ready"
    cleaned = tmp_path / "cleaned"
    code = "import pathlib,signal,sys,time;\ndef term(*args):\n time.sleep(.1)\n pathlib.Path(sys.argv[2]).write_text('cleaned')\n sys.exit(0)\nsignal.signal(signal.SIGTERM, term)\npathlib.Path(sys.argv[1]).write_text('ready')\ntime.sleep(20)"

    async def run() -> None:
        task = asyncio.create_task(LocalShell()._spawn([sys.executable, "-c", code, str(ready), str(cleaned)], None, 25))
        await await_path(ready)
        task.cancel()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert cleaned.read_text() == "cleaned"

    asyncio.run(run())


def test_timeout_prevents_late_child_effect(tmp_path: Path) -> None:
    late = tmp_path / "late"
    code = "import pathlib,sys,time; time.sleep(.8); pathlib.Path(sys.argv[1]).write_text('late')"

    async def run() -> None:
        with pytest.raises(ShellError, match="did not finish"):
            await LocalShell()._spawn([sys.executable, "-c", code, str(late)], None, .15)
        await asyncio.sleep(.9)
        assert not late.exists()

    asyncio.run(run())


@pytest.mark.parametrize("failure", ["cancel", "error"])
def test_staged_private_payload_removed_on_failed_spawn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str) -> None:
    stage = tmp_path / "private-stage"
    stage.touch(mode=0o600)
    body = b"synthetic-private-fixture"
    shell = LocalShell()

    async def helper(mode, args, limit):
        return ShellOutput(text=STAGE_MARKER + json.dumps({"path": str(stage), "mode": "write"}))

    async def spawn(argv, stdin, limit, cwd="", stdin_file=""):
        assert stage.read_bytes() == body
        assert stage.stat().st_mode & 0o777 == 0o600
        if failure == "cancel":
            raise asyncio.CancelledError
        raise ShellError("fixture failure")

    monkeypatch.setattr(shell, "_helper", helper)
    monkeypatch.setattr(shell, "_spawn", spawn)
    with pytest.raises(asyncio.CancelledError if failure == "cancel" else ShellError):
        asyncio.run(shell._staged(["tee", str(tmp_path / "destination")], body, 10))
    assert not stage.exists()


@pytest.mark.parametrize("chunked", [False, True])
def test_large_agent_source_preserves_argv_and_stdin(chunked: bool) -> None:
    padding = random.Random(12).randbytes(180000).hex() if chunked else "x" * (MAX_AGENT_ARG + 1024)
    source = ("from __future__ import annotations\nimport json,sys\n"
              f"padding = {padding!r}\n"
              "print(json.dumps([sys.argv[1:], sys.stdin.buffer.read().hex(), len(padding)]))\n")
    args = ["probe", "$(not-a-command)", "\u4e2d\u6587"]
    private = b"synthetic-private-fixture\x00\xff"
    argv = agent_argv(args, source)
    assert all(len(item.encode("utf-8")) < MAX_AGENT_ARG for item in argv)
    assert (len(argv) > len(args) + 3) is chunked
    assert private.hex() not in " ".join(argv) and argv[-len(args):] == args
    result = subprocess.run(argv, input=private, capture_output=True, check=True, timeout=10)
    assert json.loads(result.stdout) == [args, private.hex(), len(padding)]


def test_bundled_agent_commands_fit_linux_argument_limit() -> None:
    from BOT.freeturn import agent_code as ft_code
    from BOT.xrayrpc import agent_code as xr_code

    for source in (ft_code(), xr_code()):
        argv = agent_argv(["probe"], source)
        assert all(len(item.encode("utf-8")) < MAX_AGENT_ARG for item in argv)
        assert argv[1] == "-c" and argv[-1] == "probe"
        compile(argv[2], "<string>", "exec")


def test_large_agent_source_is_private_non_executable_and_sealed() -> None:
    source = (
        "import fcntl,json,os,stat,sys\n"
        f"padding={'x' * (MAX_AGENT_ARG + 1024)!r}\n"
        "descriptor=int(os.path.basename(__file__))\n"
        "print(json.dumps([stat.S_IMODE(os.fstat(descriptor).st_mode),"
        "fcntl.fcntl(descriptor,fcntl.F_GET_SEALS),sys.argv[1:],sys.stdin.read()]))\n"
    )
    result = subprocess.run(agent_argv(["probe"], source), input="fixture", capture_output=True, text=True, timeout=10, check=True)
    mode, seals, args, data = json.loads(result.stdout)
    assert mode == 0o600
    required = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    assert seals & required == required
    assert args == ["probe"] and data == "fixture"


@pytest.mark.parametrize(("policy", "success", "flag_sequence"), [
    ("strict", True, [True]),
    ("old", True, [True, False]),
    ("eperm", False, [True]),
    ("enosys", False, [True]),
])
def test_large_agent_memfd_retry_only_for_old_kernel_einval(tmp_path, policy, success, flag_sequence) -> None:
    trace = tmp_path / "flags"
    (tmp_path / "sitecustomize.py").write_text(
        "import errno,os\n"
        "real_create=os.memfd_create\n"
        "noexec=getattr(os,'MFD_NOEXEC_SEAL',8)\n"
        "def simulated(name,flags=0):\n"
        "    has_noexec=bool(flags & noexec)\n"
        "    with open(os.environ['OBHOD_FIXTURE_TRACE'],'a',encoding='ascii') as handle:\n"
        "        handle.write(str(int(has_noexec))+'\\n')\n"
        "    policy=os.environ['OBHOD_FIXTURE_MEMFD']\n"
        "    if policy=='strict' and not has_noexec: raise OSError(errno.EPERM,'fixture noexec enforced')\n"
        "    if policy=='old' and has_noexec: raise OSError(errno.EINVAL,'fixture legacy kernel')\n"
        "    if policy=='eperm': raise OSError(errno.EPERM,'fixture blocked syscall')\n"
        "    if policy=='enosys': raise OSError(errno.ENOSYS,'fixture unavailable syscall')\n"
        "    try: return real_create(name,flags|noexec)\n"
        "    except OSError as error:\n"
        "        if error.errno!=errno.EINVAL: raise\n"
        "        return real_create(name,flags&~noexec)\n"
        "os.memfd_create=simulated\n",
        encoding="utf-8",
    )
    source = (
        "import json,sys\n"
        f"padding={'x' * (MAX_AGENT_ARG + 1024)!r}\n"
        "print(json.dumps([sys.argv[1:],sys.stdin.read()]))\n"
    )
    result = subprocess.run(
        agent_argv(["probe", "$(fixture)"], source),
        input="private fixture", capture_output=True, text=True, timeout=10,
        env={**os.environ, "PYTHONPATH": str(tmp_path), "OBHOD_FIXTURE_TRACE": str(trace), "OBHOD_FIXTURE_MEMFD": policy},
    )
    assert [line == "1" for line in trace.read_text().splitlines()] == flag_sequence
    assert (result.returncode == 0) is success
    if success:
        assert json.loads(result.stdout) == [["probe", "$(fixture)"], "private fixture"]
    else:
        assert not result.stdout
        assert "fixture" in result.stderr
