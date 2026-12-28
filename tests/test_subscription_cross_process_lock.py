from __future__ import annotations

import base64
import contextlib
import fcntl
import io
import json
import multiprocessing
import os
from pathlib import Path

import pytest

from Storage.remote import xray_agent as agent
from tests.test_secure_subscription_lifecycle import DOMAIN, PATH, SCRIPT, free_port, registry, request


def cli(name, port, title="", source=None):
    flags = [name, "--port=%d" % port, "--domain=" + DOMAIN]
    if source is not None:
        flags.append("--server-b64=" + base64.b64encode(source).decode())
    elif name == "sub-sync":
        flags.append("--registry-b64=" + base64.b64encode(json.dumps(registry(port, title)).encode()).decode())
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = agent.main(flags)
    return rc, json.loads(out.getvalue().splitlines()[-1])


def title(port):
    status, headers, _ = request(port, PATH)
    return status, base64.b64decode(headers["Profile-Title"].removeprefix("base64:")).decode()


def pause_first_sync(port, ready, proceed, results):
    actual = agent.start_sub
    first = True

    def start(p, reg):
        nonlocal first
        if first:
            first = False
            ready.set()
            if not proceed.wait(20):
                raise RuntimeError("fixture barrier timed out")
        return actual(p, reg)

    agent.start_sub = start
    results.put(cli("sub-sync", port, "[PROXY OFF] first"))


def second_sync(port, ready, entered, results):
    original = agent.COMMANDS["sub-sync"]

    def sync(flags, rest):
        entered.set()
        return original(flags, rest)

    agent.COMMANDS["sub-sync"] = sync
    ready.set()
    results.put(cli("sub-sync", port, "[OFF] second"))


def fixture_processes(server):
    for path in Path("/proc").iterdir():
        if not path.name.isdigit():
            continue
        try:
            argv = (path / "cmdline").read_bytes().split(b"\0")
            if len(argv) > 1 and argv[1] == os.fsencode(server):
                os.kill(int(path.name), 15)
        except OSError:
            pass


@pytest.fixture
def isolated_agent(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", str(tmp_path))
    monkeypatch.setattr(agent, "STATE", str(tmp_path / "state"))
    monkeypatch.setattr(agent, "UNIT_DIR", str(tmp_path / "units"))
    monkeypatch.setattr(agent, "INB_STATE_ROOT", str(tmp_path / "inbounds" / "state"))
    monkeypatch.setattr(agent, "has_systemd", lambda: False)
    monkeypatch.setenv("OBHOD_SECLOG", "0")
    monkeypatch.setenv("OBHOD_SUB_BLOCK", "0")
    yield agent
    try:
        agent.stop_sub()
    finally:
        fixture_processes(agent.sub_paths()[0])


def test_concurrent_upgrade_sync_cannot_rollback_newer_successful_registry(isolated_agent):
    port = free_port()
    source = SCRIPT.read_bytes()
    assert cli("sub-install", port, source=source)[0] == 0
    assert cli("sub-sync", port, "[PROXY ON] previous")[0] == 0
    assert title(port) == (200, "[PROXY ON] previous")
    assert cli("sub-install", port, source=source + b"\n")[0] == 0
    context = multiprocessing.get_context("fork")
    first_ready, proceed, second_ready, entered = (context.Event() for _ in range(4))
    first_result, second_result = context.Queue(), context.Queue()
    first = context.Process(target=pause_first_sync, args=(port, first_ready, proceed, first_result))
    second = context.Process(target=second_sync, args=(port, second_ready, entered, second_result))
    first.start()
    try:
        assert first_ready.wait(15)
        second.start()
        assert second_ready.wait(10)
        entered_before_release = entered.wait(.5)
        proceed.set()
        first.join(35)
        second.join(35)
        assert not first.is_alive() and not second.is_alive()
        first_rc, _ = first_result.get(timeout=5)
        second_rc, _ = second_result.get(timeout=5)
        assert not entered_before_release
        assert first_rc == second_rc == 0
        assert title(port) == (200, "[OFF] second")
        state = agent.sub_state(port)
        assert state["service"] == "active" and state["listening"]
        assert (Path(agent.STATE) / "sub.pid").is_file()
        assert not Path(agent.sub_paths()[0] + ".bak").exists()
    finally:
        proceed.set()
        for process in (first, second):
            if process.pid is not None and process.is_alive():
                process.terminate()
                process.join(5)


def lock_command(name, ready, entered, results):
    def run(_flags, _rest):
        entered.set()
        return {}, None

    agent.COMMANDS[name] = run
    ready.set()
    results.put(cli(name, 29387)[0])


@pytest.mark.parametrize("name", ["sub-install", "sub-sync", "sub-stop", "sub-status", "tunnel-install", "tunnel-up", "tunnel-down", "tunnel-status"])
def test_subscription_and_tunnel_entrypoints_wait_for_existing_writer(isolated_agent, name):
    lock_path = Path(agent.INB_STATE_ROOT).parent / ".transaction.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    context = multiprocessing.get_context("fork")
    ready, entered = context.Event(), context.Event()
    results = context.Queue()
    process = context.Process(target=lock_command, args=(name, ready, entered, results))
    with lock_path.open("wb") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        process.start()
        try:
            assert ready.wait(10)
            assert not entered.wait(.15)
        finally:
            fcntl.flock(held, fcntl.LOCK_UN)
    process.join(10)
    try:
        assert not process.is_alive()
        assert entered.is_set() and results.get(timeout=3) == 0
    finally:
        if process.is_alive():
            process.terminate()
            process.join(5)
