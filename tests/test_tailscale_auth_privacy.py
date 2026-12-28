from __future__ import annotations

import io
import json
import os
from pathlib import Path

import pytest
from telethon.tl import types

from BOT import inline
from BOT.shell import ShellOutput
from BOT.xrayrpc import XrayControl, XrayError
from Storage.remote import xray_agent
from tests.fakes import FakeEvent, make_bot

KEY = "ts" + "key-auth-test" + "0" * 28 + "unique"


@pytest.mark.asyncio
async def test_auth_rpc_uses_stdin_only_and_masks_transport_output():
    seen = []
    class Shell:
        async def run_argv(self, argv, stdin=None, timeout=None):
            seen.append((argv, stdin))
            return ShellOutput(json.dumps({"proto": 3, "result": "err", "code": "timeout", "msg": KEY, "stage": "tunnel"}))
    ctl = XrayControl(shell=Shell())
    with pytest.raises(XrayError) as error:
        await ctl.tunnel_up(None, KEY, "test-host", 24567, 8443)
    assert error.value.code == "timeout" and KEY not in str(error.value)
    argv, stdin = seen[0]
    assert stdin == KEY.encode()
    assert "--key-stdin=1" in argv and all(KEY not in item for item in argv)


@pytest.mark.parametrize("fails", (False, True))
def test_agent_authorization_file_is_private_and_removed(tmp_path, monkeypatch, fails):
    monkeypatch.setattr(xray_agent, "INB_STATE_ROOT", str(tmp_path / "state" / "inbounds"))
    seen = []
    def run(argv, timeout):
        path = Path(next(item.split("file:", 1)[1] for item in argv if item.startswith("--auth-key=file:")))
        seen.append(path)
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.stat().st_uid == os.geteuid()
        assert path.read_text() == KEY
        assert all(KEY not in item for item in argv)
        assert "--force-reauth" in argv
        if fails:
            raise xray_agent.ScriptError("timeout", KEY)
        return 0, ""
    monkeypatch.setattr(xray_agent, "run_host", run)
    if fails:
        with pytest.raises(xray_agent.ScriptError) as error:
            xray_agent.run_tunnel_authorization("/usr/bin/tailscale", KEY, [], True)
        assert error.value.code == "timeout" and KEY not in str(error.value)
    else:
        assert xray_agent.run_tunnel_authorization("/usr/bin/tailscale", KEY, [], True) == (0, "")
    assert seen and not seen[0].exists()


@pytest.mark.parametrize("raw", (b"", b"x" * 513, b"\xff"))
def test_agent_rejects_bad_stdin_credential_before_commands(monkeypatch, raw):
    monkeypatch.setattr(xray_agent.sys, "stdin", io.TextIOWrapper(io.BytesIO(raw)))
    with pytest.raises(xray_agent.ScriptError) as error:
        xray_agent.cmd_tunnel_up({"key_stdin": "1"}, [])
    assert error.value.code == "bad_arg"


@pytest.mark.asyncio
@pytest.mark.parametrize("language", ("en", "ru", "zh"))
async def test_private_opaque_auth_error_does_not_echo_key(tmp_path, caplog, language):
    bot = make_bot(tmp_path)
    bot.state.language = language
    inline.configure("ca" * 32)
    async def failed(*args, **kwargs):
        raise XrayError("command timed out after 180s: --authkey=" + KEY, "timeout")
    bot.control.tunnel_up = failed
    event = FakeEvent(query=inline.prefill("xr_tunnel_key", "-") + KEY, from_id=7, chat_id=7)
    event.peer_type = types.InlineQueryPeerTypeSameBotPM()
    await bot.handle_inline(event)
    assert KEY not in str(event.results)
    rid = event.results[0]["id"]
    await bot.on_chosen(FakeEvent(update_type="chosen_inline_result", from_id=7, raw={"chosen_inline_result": {"result_id": rid, "from": {"id": 7}, "query": event.query}}))
    assert bot.tr()("DOM_OPERATION_TIMEOUT") in " ".join(card.to_html() for card in bot.sent)
    assert KEY not in " ".join(card.to_html() for card in bot.sent + bot.rendered)
    assert KEY not in caplog.text


@pytest.mark.asyncio
async def test_unexpected_tunnel_callback_exception_is_not_logged_or_rendered(tmp_path, caplog):
    bot = make_bot(tmp_path)
    bot.xray.tunnel_key = KEY
    async def failed(*args, **kwargs):
        raise RuntimeError("transport diagnostic " + KEY)
    bot.control.tunnel_up = failed
    await bot.on_callback(FakeEvent(data="xr:dom:up", msg_id=17, chat_id=7, from_id=7))
    await bot.idle()
    assert bot.tr()("DOM_OPERATION_FAILED") in " ".join(card.to_html() for card in bot.rendered)
    assert KEY not in " ".join(card.to_html() for card in bot.sent + bot.rendered)
    assert KEY not in caplog.text


def test_malformed_funnel_metadata_cannot_store_or_render_a_credential(tmp_path):
    bot = make_bot(tmp_path)
    error = XrayError(KEY, "funnel_disabled", {
        "key_expiry": KEY, "approval_url": "https://login.tailscale.com/f/funnel?secret=" + KEY,
        "https_port": KEY, "public_ip": KEY, "expired": KEY, "step": KEY,
    })
    message = bot.xray.handle_tunnel_error(error)
    assert KEY not in message and KEY not in json.dumps(bot.state.xray.to_dict())
    assert bot.state.xray.tunnel_approval_url == ""


@pytest.mark.asyncio
async def test_auth_rpc_rejects_key_copied_into_hostname_or_tags():
    class Shell:
        async def run_argv(self, *args, **kwargs):
            raise AssertionError("a credential reached process launch")
    ctl = XrayControl(shell=Shell())
    for kwargs in ({"hostname": KEY}, {"tags": "tag:" + KEY}):
        with pytest.raises(XrayError) as error:
            await ctl.tunnel_up(None, KEY, **kwargs)
        assert error.value.code == "bad_arg" and KEY not in str(error.value)


def test_agent_reads_valid_auth_key_from_stdin_and_never_echoes_failure(monkeypatch):
    monkeypatch.setattr(xray_agent.sys, "stdin", io.TextIOWrapper(io.BytesIO(KEY.encode())))
    monkeypatch.setattr(xray_agent, "tunnel_binary", lambda: "/usr/bin/tailscale")
    monkeypatch.setattr(xray_agent, "port_open", lambda _port: False)
    monkeypatch.setattr(xray_agent, "stop_funnel_autofinish", lambda: None)
    monkeypatch.setattr(xray_agent, "tunnel_state", lambda _port: {"backend": "NeedsLogin"})
    received = []
    def fail(_found, key, _flags, _force):
        received.append(key)
        return 1, KEY
    monkeypatch.setattr(xray_agent, "run_tunnel_authorization", fail)
    with pytest.raises(xray_agent.ScriptError) as error:
        xray_agent.cmd_tunnel_up({"key_stdin": "1", "port": "24567", "https_port": "8443"}, [])
    assert received == [KEY]
    assert KEY not in str(error.value)


@pytest.mark.asyncio
async def test_opaque_auth_rejects_wrong_query_and_actual_expiry(tmp_path, monkeypatch):
    import asyncio

    bot = make_bot(tmp_path)
    inline.configure("ca" * 32)
    monkeypatch.setattr(inline, "PROXY_INPUT_TTL", .04)
    query = inline.prefill("xr_tunnel_key", "-") + KEY
    event = FakeEvent(query=query, from_id=7, chat_id=7)
    event.peer_type = types.InlineQueryPeerTypeSameBotPM()
    await bot.handle_inline(event)
    rid = event.results[0]["id"]
    marker = event.results[0]["send_message"]["message"]
    assert inline.consume_proxy_result(rid, query + "x") is None
    await asyncio.sleep(.08)
    assert inline.consume_proxy_result(rid, query) is None
    await bot.handle_message(FakeEvent(text=marker, msg_id=17, chat_id=7, from_id=7))
    assert bot.xray.tunnel_key == ""
    assert rid not in inline._PROXY_PENDING


@pytest.mark.asyncio
async def test_opaque_auth_query_without_private_peer_never_issues_valid_result(tmp_path):
    bot = make_bot(tmp_path)
    inline.configure("ca" * 32)
    for peer in (None, types.InlineQueryPeerTypeChat(), types.InlineQueryPeerTypePM()):
        event = FakeEvent(query=inline.prefill("xr_tunnel_key", "-") + KEY, from_id=7, chat_id=7)
        event.peer_type = peer
        await bot.handle_inline(event)
        assert bot.tr()("XR_SUBS_PRIVATE") in str(event.results)
        assert KEY not in str(event.results)
        assert inline.consume_proxy_result(event.results[0]["id"]) is None


def test_stale_auth_cleanup_removes_only_owned_old_regular_files(tmp_path, monkeypatch):
    import time
    from types import SimpleNamespace

    monkeypatch.setattr(xray_agent, "INB_STATE_ROOT", str(tmp_path / "state" / "inbounds"))
    folder, directory = xray_agent.tunnel_auth_directory()
    root = Path(folder)
    now = time.time() + 1800
    old = root / ".tailscale-auth-aaaaaaaa"
    young = root / ".tailscale-auth-bbbbbbbb"
    symlink = root / ".tailscale-auth-cccccccc"
    hardlink = root / ".tailscale-auth-dddddddd"
    bad_mode = root / ".tailscale-auth-eeeeeeee"
    foreign_owner = root / ".tailscale-auth-ffffffff"
    oversize = root / ".tailscale-auth-gggggggg"
    unrelated = root / "foreign-aaaaaaaa"
    near_match = root / ".tailscale-auth-invalid-length"
    for path in (old, young, bad_mode, foreign_owner, unrelated, near_match, oversize):
        path.write_text(KEY if path != oversize else "x" * 513)
        path.chmod(0o600)
    os.utime(young, (now, now))
    bad_mode.chmod(0o644)
    symlink.symlink_to(unrelated)
    os.link(unrelated, hardlink)
    actual_stat = os.stat
    def foreign_stat(path, *args, **kwargs):
        result = actual_stat(path, *args, **kwargs)
        if path == foreign_owner.name and kwargs.get("dir_fd") == directory:
            fields = {name: getattr(result, name) for name in ("st_mode", "st_nlink", "st_size", "st_mtime", "st_ctime")}
            return SimpleNamespace(st_uid=os.geteuid() + 1, **fields)
        return result
    monkeypatch.setattr(xray_agent.os, "stat", foreign_stat)
    try:
        assert xray_agent.cleanup_stale_tunnel_authorizations(directory, now=now) == 1
        assert not old.exists()
        assert all(path.exists() for path in (young, symlink, hardlink, bad_mode, foreign_owner, unrelated, near_match, oversize))
        assert symlink.is_symlink() and unrelated.read_text() == KEY
    finally:
        os.close(directory)


def test_stale_cleanup_removal_and_scan_are_bounded(tmp_path, monkeypatch):
    import time

    monkeypatch.setattr(xray_agent, "INB_STATE_ROOT", str(tmp_path / "state" / "inbounds"))
    folder, directory = xray_agent.tunnel_auth_directory()
    root = Path(folder)
    for index in range(10):
        path = root / (".tailscale-auth-%08d" % index)
        path.write_text(KEY)
        path.chmod(0o600)
    monkeypatch.setattr(xray_agent, "TUNNEL_AUTH_TEMP_SCAN", 4)
    monkeypatch.setattr(xray_agent, "TUNNEL_AUTH_TEMP_REMOVE", 2)
    try:
        assert xray_agent.cleanup_stale_tunnel_authorizations(directory, now=time.time() + 1800) == 2
        assert len(list(root.iterdir())) == 8
    finally:
        os.close(directory)


def test_hard_killed_auth_leaves_private_file_for_aged_cleanup(tmp_path, monkeypatch):
    import subprocess
    import sys
    import time

    marker = tmp_path / "file-path"
    state_path = tmp_path / "state" / "inbounds"
    program = """
import sys,time
from pathlib import Path
from Storage.remote import xray_agent
xray_agent.INB_STATE_ROOT=sys.argv[1]
def pause(argv,timeout):
    path=next(item.split('file:',1)[1] for item in argv if item.startswith('--auth-key=file:'))
    Path(sys.argv[2]).write_text(path)
    time.sleep(60)
xray_agent.run_host=pause
xray_agent.run_tunnel_authorization('/usr/bin/tailscale',sys.stdin.read(),[],False)
"""
    proc = subprocess.Popen([sys.executable, "-c", program, str(state_path), str(marker)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        proc.stdin.write(KEY.encode())
        proc.stdin.close()
        deadline = time.monotonic() + 5
        while not marker.exists() and time.monotonic() < deadline:
            time.sleep(.02)
        assert marker.exists()
        credential = Path(marker.read_text())
        assert credential.stat().st_mode & 0o777 == 0o600
        assert credential.read_text() == KEY
        proc.kill()
        proc.wait(timeout=5)
        assert credential.exists()
        assert KEY.encode() not in proc.stdout.read() + proc.stderr.read()
        monkeypatch.setattr(xray_agent, "INB_STATE_ROOT", str(state_path))
        _, directory = xray_agent.tunnel_auth_directory()
        try:
            assert xray_agent.cleanup_stale_tunnel_authorizations(directory) == 0
            assert credential.exists()
        finally:
            os.close(directory)
        future = time.time() + 1800
        monkeypatch.setattr(xray_agent.time, "time", lambda: future)
        def next_authorization(argv, timeout):
            assert not credential.exists()
            replacement = Path(next(item.split("file:", 1)[1] for item in argv if item.startswith("--auth-key=file:")))
            assert replacement.read_text() == KEY
            return 0, ""
        monkeypatch.setattr(xray_agent, "run_host", next_authorization)
        assert xray_agent.run_tunnel_authorization("/usr/bin/tailscale", KEY, [], False) == (0, "")
        assert not credential.exists()
        assert not list(state_path.parent.glob(".tailscale-auth-*"))
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_auth_cleanup_rejects_symlinked_directory_before_touching_contents(tmp_path, monkeypatch):
    foreign = tmp_path / "foreign"
    foreign.mkdir(mode=0o700)
    credential = foreign / ".tailscale-auth-aaaaaaaa"
    credential.write_text(KEY)
    credential.chmod(0o600)
    state = tmp_path / "state"
    state.symlink_to(foreign, target_is_directory=True)
    monkeypatch.setattr(xray_agent, "INB_STATE_ROOT", str(state / "inbounds"))
    with pytest.raises(xray_agent.ScriptError):
        xray_agent.tunnel_auth_directory()
    assert credential.read_text() == KEY
