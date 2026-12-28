from __future__ import annotations

import asyncio
import base64
import os
import socket
import struct
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from telethon import errors, events
from telethon.tl import functions, types

from BOT import telegram as tg, telegram_payloads as payloads
from BOT.ui import screen, row, button, copy_button, inline_button, table, details


class WireClient:
    def __init__(self, session, api_id, api_hash, **kwargs):
        self.session = session
        self.kwargs = kwargs
        self.requests = []
        self.handlers = []
        self.alive = False
        self.me = None
        self.login = AsyncMock(side_effect=self._login)
        self.failure = None
        self.returned = []
        self.borrowed = []
        self.sent_photos = []
        self.deleted = []

    async def connect(self):
        self.alive = True

    def is_connected(self):
        return self.alive

    async def disconnect(self):
        self.alive = False
        self.session.close()

    async def run_until_disconnected(self):
        return None

    async def _login(self, *, bot_token):
        self.me = types.User(id=int(bot_token.split(":")[0]), bot=True, username="mock_obhod_bot", bot_inline_placeholder="Query")
        return self.me

    async def sign_in(self, *, bot_token):
        return await self.login(bot_token=bot_token)

    async def get_me(self):
        return self.me

    def add_event_handler(self, handler, builder):
        self.handlers.append((handler, builder))

    async def get_input_entity(self, peer):
        return types.InputPeerUser(user_id=peer, access_hash=333)

    async def _borrow_exported_sender(self, dc_id):
        self.borrowed.append(dc_id)
        return "sender"

    async def _return_exported_sender(self, sender):
        self.returned.append(sender)

    async def _call(self, sender, request):
        assert sender == "sender"
        return await self(request)

    async def __call__(self, request):
        bytes(request)
        self.requests.append(request)
        if self.failure is not None:
            exc, self.failure = self.failure, None
            raise exc
        if isinstance(request, functions.messages.SendMessageRequest):
            return types.UpdateShortSentMessage(id=29, pts=1, pts_count=1, date=datetime.now(timezone.utc), out=True)
        return True

    async def send_file(self, chat_id, photo, **kwargs):
        self.sent_photos.append((chat_id, photo, kwargs))
        return True

    async def delete_messages(self, chat_id, msg_ids, **kwargs):
        self.deleted.append((chat_id, msg_ids, kwargs))
        return True


def make_transport(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **kwargs):
    monkeypatch.setattr(tg, "TelegramClient", WireClient)
    state = tmp_path / "state"
    return tg.TelethonTransport(bot_token="42:fake-only", api_id=1234, api_hash="fake-only", session_name="obhod", state_dir=state, **kwargs)


def card():
    return screen("\u7f51\u7edc\U0001f98a", "test", [details("Details", table([("One", "Two")]))], [row(button("Back", "nav:home", "danger"), copy_button("Copy", "abc")), row(inline_button("Input", "k1 "))])


def test_native_rich_send_edit_and_cross_dc_inline(tmp_path, monkeypatch):
    async def exercise():
        transport = make_transport(tmp_path, monkeypatch)
        try:
            await transport.connect()
            assert transport.connected
            assert (await transport.get_me())["supports_inline_queries"]
            assert await transport.send_rich(17, card()) == {"id": 29}
            assert await transport.edit_rich(17, 29, card()) is True
            ident = types.InputBotInlineMessageID64(dc_id=5, owner_id=17, id=29, access_hash=339)
            assert await transport.edit_inline_rich(ident, card(), reply_markup=[[{"text": "Back", "callback_data": "nav:home"}]])
            first, second, third = transport.client.requests
            assert isinstance(first, functions.messages.SendMessageRequest)
            assert isinstance(second, functions.messages.EditMessageRequest)
            assert isinstance(third, functions.messages.EditInlineBotMessageRequest)
            for req in (first, second, third):
                assert isinstance(req.rich_message, types.InputRichMessageHTML)
                assert "<table" in req.rich_message.html and "<details" in req.rich_message.html and "<tg-button" in req.rich_message.html
                assert req.no_webpage is True
            assert third.id == ident and third.reply_markup.rows[0].buttons[0].type.data == b"nav:home"
            assert transport.client.borrowed == [5] and transport.client.returned == ["sender"]
        finally:
            await transport.close()
        assert not transport.connected
    asyncio.run(exercise())


def test_fallback_only_for_deterministic_rich_rejection(tmp_path, monkeypatch, caplog):
    async def exercise():
        transport = make_transport(tmp_path, monkeypatch)
        try:
            await transport.connect()
            transport.client.failure = errors.InputConstructorInvalidError(request=None)
            assert await transport.send_rich(17, card()) == {"id": 29}
            first, fallback = transport.client.requests
            assert first.random_id == fallback.random_id
            assert fallback.rich_message is None
            assert "\u7f51\u7edc\U0001f98a" in fallback.message and "One · Two" in fallback.message
            assert "<tg-button" not in fallback.message
            assert any(item.length == 4 for item in fallback.entities if isinstance(item, types.MessageEntityBold))
            types_seen = [type(b.type) for r in fallback.reply_markup.rows for b in r.buttons]
            assert types.InlineButtonTypeCallback in types_seen and types.InlineButtonTypeCopy in types_seen and types.InlineButtonTypeSwitchInline in types_seen
            transport.client.failure = OSError("private-test-error-detail")
            with pytest.raises(tg.TelegramError, match="OSError") as exc:
                await transport.send_rich(17, card())
            assert "private-test-error-detail" not in str(exc.value)
            assert len(transport.client.requests) == 3
            transport.client.failure = errors.MessageNotModifiedError(request=None)
            assert await transport.edit_rich(17, 29, card()) is True
        finally:
            await transport.close()
    asyncio.run(exercise())
    assert "private-test-error-detail" not in caplog.text


def test_native_inline_answer_and_chosen_updates(tmp_path, monkeypatch):
    async def exercise():
        transport = make_transport(tmp_path, monkeypatch)
        captured = {}
        async def message(e): captured["message"] = e
        async def callback(e): captured["callback"] = e
        async def inline(e):
            captured["inline"] = e
            result = {"_": "inputBotInlineResult", "id": "fixture", "type": "article", "title": "Fixture", "send_message": {"_": "inputBotInlineMessageRichMessage", "rich_message": card().to_tl()}}
            await e.answer(results=[result], cache_time=999, is_personal=False)
        async def chosen(e): captured["chosen"] = e
        transport.on_msg(fn=message); transport.on_cb(fn=callback); transport.on_inline(fn=inline); transport.on_update(fn=chosen)
        entries = transport.client.handlers
        assert [type(b) for _, b in entries] == [events.NewMessage, events.CallbackQuery, events.InlineQuery, events.Raw]
        message_event = SimpleNamespace(chat_id=17, sender_id=17, id=29, raw_text="/start@mock", sender=SimpleNamespace(lang_code="ru"), out=False)
        await entries[0][0](message_event)
        assert not captured
        try:
            await transport.connect()
            await entries[0][0](message_event)
            assert captured["message"].cmd == "start" and captured["message"].lang_code == "ru"
            inline_query = types.UpdateBotInlineQuery(query_id=123, user_id=17, query="token value", offset="")
            await entries[2][0](SimpleNamespace(query=inline_query, sender=SimpleNamespace(lang_code="en")))
            request = transport.client.requests[-1]
            assert isinstance(request, functions.messages.SetInlineBotResultsRequest) and request.private and request.cache_time == 0
            assert isinstance(request.results[0].send_message.rich_message, types.InputRichMessageHTML)
            chosen_query = types.UpdateBotInlineSend(user_id=17, query="token value", id="fixture")
            await entries[3][0](chosen_query)
            assert captured["chosen"].raw["raw_update"] == {"user_id": 17, "query": "token value", "id": "fixture"}
            cb = types.UpdateBotCallbackQuery(user_id=17, query_id=3, peer=types.PeerUser(17), msg_id=29, chat_instance=1, data=b"nav:home")
            cb_event = SimpleNamespace(query=cb, chat_id=17, sender=SimpleNamespace(lang_code="en"), answer=AsyncMock())
            await entries[1][0](cb_event)
            assert captured["callback"].data == "nav:home" and captured["callback"].chat_id == 17
            await captured["callback"].answer("Done")
            cb_event.answer.assert_awaited_once_with(message="Done", cache_time=0, alert=False)
            cb_inline = types.UpdateInlineBotCallbackQuery(query_id=4, user_id=17, msg_id=types.InputBotInlineMessageID(2, 29, 33), chat_instance=1, data=b"nav:home")
            await entries[1][0](SimpleNamespace(query=cb_inline, chat_id=99, sender=None))
            assert captured["callback"].inline_message_id == cb_inline.msg_id and captured["callback"].chat_id == 0
        finally:
            await transport.close()
    asyncio.run(exercise())


def test_native_command_menu_and_private_session(tmp_path, monkeypatch):
    async def exercise():
        transport = make_transport(tmp_path, monkeypatch, mt_host="192.0.2.10", mt_port=80)
        expected = tmp_path / "state" / "telegram-sessions" / tg.session_filename("obhod", "42:fake-only")
        assert expected.is_file() and expected.stat().st_mode & 0o777 == 0o600
        assert transport.client.session.server_address == "192.0.2.10" and transport.client.session.port == 80
        legacy = expected.parent.parent / "obhod.session"
        legacy.write_text("old data")
        try:
            await transport.connect()
            await transport.set_my_commands(commands=[{"command": "start", "description": "Start"}])
            request = transport.client.requests[-1]
            assert isinstance(request, functions.bots.SetBotCommandsRequest)
            assert request.commands[0].command == "start"
            await transport.send_photo(17, b"png", caption="Test", reply_to=29)
            await transport.delete_msg(17, 29)
            assert transport.client.sent_photos[-1][2]["reply_to"] == 29
            assert transport.client.deleted[-1] == (17, 29, {"revoke": True})
        finally:
            await transport.close()
        assert legacy.read_text() == "old data"
    asyncio.run(exercise())


def test_wrong_session_user_rejected_without_login(tmp_path, monkeypatch):
    async def exercise():
        transport = make_transport(tmp_path, monkeypatch)
        transport.client.me = types.User(123, bot=True)
        with pytest.raises(tg.TelegramError, match="does not match"):
            await transport.connect()
        transport.client.login.assert_not_awaited()
        assert not transport.connected
    asyncio.run(exercise())


@pytest.mark.parametrize("suffix", ["", "-journal", "-wal", "-shm"])
def test_session_symlink_and_hardlink_rejected(tmp_path, suffix):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    source = tmp_path / "source"
    source.write_text("unchanged")
    directory = state / "telegram-sessions"
    directory.mkdir(mode=0o700)
    target = directory / (tg.session_filename("obhod", "42:fake-only") + suffix)
    target.symlink_to(source)
    with pytest.raises(tg.TelegramError):
        tg.session_path(state, "obhod", "42:fake-only")
    target.unlink()
    os.link(source, target)
    with pytest.raises(tg.TelegramError):
        tg.session_path(state, "obhod", "42:fake-only")
    assert source.read_text() == "unchanged"


def test_session_paths_are_private(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    with pytest.raises(tg.TelegramError):
        tg.session_path(state, str(tmp_path / "outside"), "42:fake-only")
    with pytest.raises(tg.TelegramError):
        tg.session_path(state, "../outside", "42:fake-only")
    state.chmod(0o775)
    with pytest.raises(tg.TelegramError):
        tg.session_path(state, "ok", "42:fake-only")
    state.chmod(0o750)
    directory = state / "telegram-sessions"
    directory.mkdir(mode=0o700)
    side = directory / (tg.session_filename("ok", "42:fake-only") + "-journal")
    side.write_text("fixture")
    side.chmod(0o644)
    path = tg.session_path(state, "ok", "42:fake-only")
    assert side.stat().st_mode & 0o777 == 0o600 and path.stat().st_mode & 0o777 == 0o600
    assert state.stat().st_mode & 0o777 == 0o750 and path.parent.stat().st_mode & 0o777 == 0o700


def test_inline_id_roundtrip_and_utf16_limit():
    raw = struct.pack("<iqiq", 2, 14, 29, 27)
    packed = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    assert tg.inline_id(packed) == types.InputBotInlineMessageID64(2, 14, 29, 27)
    text, entities, _ = payloads.styled_html("<h1>" + "\U0001f98a" * 2200 + "</h1>")
    assert len(text.encode("utf-16-le")) <= 8192 and text.endswith("\u2026")
    assert all(e.offset + e.length <= payloads.utf16_len(text) for e in entities)


def test_token_change_does_not_reuse_authenticated_session(tmp_path):
    first = tg.session_path(tmp_path / "state", "obhod", "42:first-test-token")
    second = tg.session_path(tmp_path / "state", "obhod", "42:second-test-token")
    assert first != second
    assert first.is_file() and second.is_file()
    assert "first-test-token" not in first.name and "second-test-token" not in second.name


@pytest.mark.parametrize("data", [b"", b"x" * 65])
def test_legacy_and_native_callback_payload_limits(data):
    markup = types.ReplyInlineMarkup([types.KeyboardInlineButtonRow([types.KeyboardInlineButton("Btn", types.InlineButtonTypeCallback(data))])])
    for representation in (markup, markup.to_dict()):
        with pytest.raises(ValueError, match="1-64 bytes"):
            payloads.native_markup(representation)


def test_systemd_readiness_is_sent_only_after_authenticated_bot(tmp_path, monkeypatch):
    async def exercise():
        address = str(tmp_path / "ready.sock")
        monkeypatch.setenv("NOTIFY_SOCKET", address)
        try:
            receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        except PermissionError:
            pytest.skip("Unix datagram sockets are unavailable in this sandbox")
        with receiver:
            receiver.bind(address)
            receiver.settimeout(0.1)
            transport = make_transport(tmp_path, monkeypatch)
            with pytest.raises(TimeoutError):
                receiver.recv(512)
            await transport.connect()
            notice = receiver.recv(512)
            assert notice == b"READY=1\nSTATUS=Telegram bot authenticated"
            assert b"fake-only" not in notice
            await transport.close()
    asyncio.run(exercise())


def test_systemd_readiness_payload_with_mock_socket(tmp_path, monkeypatch):
    messages = []

    class Sender:
        def __enter__(self): return self
        def __exit__(self, *_): return None
        def settimeout(self, value): assert value == 1.0
        def sendto(self, data, address): messages.append((data, address))

    async def exercise():
        transport = make_transport(tmp_path, monkeypatch)
        monkeypatch.setenv("NOTIFY_SOCKET", "@obhod-fixture")
        monkeypatch.setattr(tg.socket, "socket", lambda *args: Sender())
        assert not messages
        await transport.connect()
        assert messages == [(b"READY=1\nSTATUS=Telegram bot authenticated", "\0obhod-fixture")]
        await transport.close()
    asyncio.run(exercise())


def test_refreshed_identity_mismatch_invalidates_wire_access(tmp_path, monkeypatch):
    async def exercise():
        transport = make_transport(tmp_path, monkeypatch)
        await transport.connect()
        assert transport.connected
        transport.client.me = types.User(id=43, bot=True, username="different")
        with pytest.raises(tg.TelegramError, match="does not match"):
            await transport.get_me(refresh=True)
        assert not transport.connected and transport._me is None
        before = len(transport.client.requests)
        with pytest.raises(tg.TelegramError, match="not authenticated"):
            await transport.send_rich(17, screen("Test"))
        assert len(transport.client.requests) == before
    asyncio.run(exercise())


def test_refresh_network_error_does_not_invalidate_authenticated_session(tmp_path, monkeypatch):
    async def exercise():
        transport = make_transport(tmp_path, monkeypatch)
        await transport.connect()
        transport.client.get_me = AsyncMock(side_effect=TimeoutError())
        try:
            with pytest.raises(TimeoutError):
                await transport.get_me(refresh=True)
            assert transport.connected and transport._me.id == 42
        finally:
            await transport.close()
    asyncio.run(exercise())


def test_rejected_symbolic_state_parent_creates_no_outside_directory(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    redirect = tmp_path / "redirect"
    redirect.symlink_to(outside, target_is_directory=True)
    with pytest.raises(tg.TelegramError, match="symbolic links"):
        tg.session_path(redirect / "new-state", "obhod", "42:fixture")
    assert not (outside / "new-state").exists()
