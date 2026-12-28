from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import socket
import stat
from pathlib import Path
from typing import Any, Awaitable, Callable

from telethon import TelegramClient, errors, events, utils
from telethon.sessions import SQLiteSession
from telethon.tl import functions, types

from . import telegram_payloads as payloads


html_to_entities = payloads.html_to_entities
kbd_to_tl = payloads.kbd_to_tl
inline_result = payloads.inline_result
inline_id = payloads.inline_id

log = logging.getLogger("obhod.telegram")
wire_log = logging.getLogger("obhod.telegram-wire")
wire_log.setLevel(logging.CRITICAL + 1)
SESSION_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
RICH_REJECTIONS = frozenset(("RICH_MESSAGE_INVALID", "RICH_MESSAGE_EMPTY", "RICH_MESSAGE_NOT_SUPPORTED", "INPUT_CONSTRUCTOR_INVALID", "TYPE_CONSTRUCTOR_INVALID", "INPUT_LAYER_INVALID", "MESSAGE_EMPTY", "MESSAGE_TOO_LONG"))


class TelegramError(Exception):
    pass


def _bot_id(token: str) -> int:
    head, sep, tail = token.partition(":")
    if not sep or not re.fullmatch(r"[0-9]{1,20}", head) or not re.fullmatch(r"[A-Za-z0-9_-]+", tail) or not 1 <= int(head) <= 4503599627370495:
        raise TelegramError("the bot token is invalid")
    return int(head)


def _protect_file(path: Path, create: bool) -> None:
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if create:
        flags |= os.O_CREAT
    try:
        fd = os.open(path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
                raise TelegramError("the Telegram session storage is unsafe")
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    except FileNotFoundError:
        if create:
            raise TelegramError("the Telegram session storage could not be created") from None
    except OSError:
        raise TelegramError("the Telegram session storage is unsafe or unavailable") from None


def _protect_sidecars(path: Path) -> None:
    for suffix in ("-journal", "-wal", "-shm"):
        _protect_file(Path(str(path) + suffix), False)


def session_filename(name: str, token: str) -> str:
    return f"{name}.telethon-{_bot_id(token)}-{hashlib.sha256(token.encode('utf-8')).hexdigest()[:20]}.session"


def session_path(state_dir: str | os.PathLike[str], name: str, token: str) -> Path:
    state = Path(state_dir)
    source = Path(name)
    if not state.is_absolute() or ".." in state.parts or (source.is_absolute() and source.parent != state) or (not source.is_absolute() and len(source.parts) != 1) or not SESSION_NAME.fullmatch(source.name):
        raise TelegramError("the Telegram session must stay inside the private state directory")
    try:
        if state.resolve(strict=False) != state:
            raise TelegramError("the Telegram state directory must not contain symbolic links")
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in state.parts[1:]:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
                ancestor = os.fstat(fd)
                if ancestor.st_uid not in (0, os.getuid()) or (ancestor.st_mode & 0o022 and not ancestor.st_mode & stat.S_ISVTX):
                    raise TelegramError("the Telegram state directory must stay under trusted directories")
            info = os.fstat(fd)
            if info.st_uid != os.getuid() or not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
                raise TelegramError("the Telegram state directory must not be writable by other users")
            try:
                os.mkdir("telegram-sessions", mode=0o700, dir_fd=fd)
            except FileExistsError:
                pass
            private_fd = os.open("telegram-sessions", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            try:
                private = os.fstat(private_fd)
                if private.st_uid != os.getuid() or not stat.S_ISDIR(private.st_mode) or private.st_mode & 0o077:
                    raise TelegramError("the Telegram session directory must be private")
            finally:
                os.close(private_fd)
        finally:
            os.close(fd)
        if state.resolve(strict=True) != state:
            raise TelegramError("the Telegram state directory must not contain symbolic links")
        directory = state / "telegram-sessions"
    except OSError:
        raise TelegramError("the Telegram state directory is unavailable") from None
    result = directory / session_filename(source.name, token)
    _protect_sidecars(result)
    _protect_file(result, True)
    return result


def notify_systemd_ready() -> None:
    address = os.environ.get("NOTIFY_SOCKET", "")
    if not address:
        return
    if address.startswith("@"):
        address = "\0" + address[1:]
    elif not address.startswith("/"):
        raise TelegramError("the systemd notification socket is invalid")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
            sender.settimeout(1.0)
            sender.sendto(b"READY=1\nSTATUS=Telegram bot authenticated", address)
    except OSError:
        raise TelegramError("the systemd readiness notification failed") from None


def _rich_rejected(exc: BaseException) -> bool:
    return isinstance(exc, (errors.InputConstructorInvalidError, errors.TypeConstructorInvalidError, errors.InputLayerInvalidError, errors.MessageEmptyError, errors.MessageTooLongError)) or (isinstance(exc, errors.RPCError) and getattr(exc, "code", 0) == 400 and str(getattr(exc, "message", "")) in RICH_REJECTIONS)


def _safe_error(exc: BaseException) -> TelegramError:
    return TelegramError("Telegram request failed (%s)" % type(exc).__name__)


def _message_id(request: Any, reply: Any, peer: Any) -> Any:
    if isinstance(reply, types.UpdateShortSentMessage):
        return {"id": reply.id}
    updates = getattr(reply, "updates", ()) or ()
    for update in updates:
        if isinstance(update, types.UpdateMessageID) and update.random_id == request.random_id:
            return {"id": update.id}
    if isinstance(reply, types.UpdateShort):
        updates = [reply.update]
    candidates = [u.message for u in updates if isinstance(u, (types.UpdateNewMessage, types.UpdateNewChannelMessage)) and getattr(u.message, "out", False) and utils.get_peer_id(u.message.peer_id) == utils.get_peer_id(peer)]
    return candidates[0] if len(candidates) == 1 else {"id": 0}


class MessageEvent:
    def __init__(self, event: Any) -> None:
        self._event = event
        self.chat_id = event.chat_id or 0
        self.from_id = event.sender_id or 0
        self.msg_id = int(event.id or 0)
        self.id = self.msg_id
        self.text = str(event.raw_text or "")
        self.cmd = self.text.split()[0][1:].split("@")[0] if self.text.startswith("/") and self.text.split() else ""
        self.lang_code = str(getattr(event.sender, "lang_code", "") or "")
        self.outgoing = bool(event.out)
        self.src = "mt"
        self.raw = {"out": self.outgoing}

    async def answer(self, text: str = "", alert: bool = False, **_: Any) -> Any:
        if not text:
            return None
        try:
            return await self._event.respond(text, parse_mode=None, link_preview=False)
        except Exception as exc:
            raise _safe_error(exc) from None


class CallbackEvent:
    def __init__(self, event: Any) -> None:
        self._event = event
        query = event.query
        inline = isinstance(query, types.UpdateInlineBotCallbackQuery)
        self.chat_id = 0 if inline else (event.chat_id or 0)
        self.from_id = query.user_id
        self.msg_id = 0 if inline else int(query.msg_id)
        self.inline_message_id = query.msg_id if inline else None
        try:
            self.data = (query.data or b"").decode("utf-8")
        except UnicodeDecodeError:
            self.data = ""
        self.lang_code = str(getattr(event.sender, "lang_code", "") or "")
        self.src = "mt"
        self.raw = {}

    async def answer(self, text: str = "", alert: bool = False, **_: Any) -> Any:
        try:
            return await self._event.answer(message=text or None, cache_time=0, alert=alert)
        except Exception as exc:
            raise _safe_error(exc) from None


class InlineEvent:
    def __init__(self, client: Any, event: Any) -> None:
        self._client = client
        self._id = event.query.query_id
        self.from_id = event.query.user_id
        self.query = event.query.query
        self.peer_type = event.query.peer_type
        self.lang_code = str(getattr(event.sender, "lang_code", "") or "")
        self.src = "mt"
        self.chat_id = 0
        self.msg_id = 0
        self.raw = {}

    async def answer(self, text: str = "", alert: bool = False, *, results: list[Any] | None = None, cache_time: int = 0, is_personal: bool = True, **_: Any) -> Any:
        if results is None:
            results = []
        native = [payloads.inline_result(result) for result in results]
        request = functions.messages.SetInlineBotResultsRequest(query_id=self._id, results=native, cache_time=0, private=True)
        try:
            return await self._client(request)
        except Exception as exc:
            if not _rich_rejected(exc) or not any(isinstance(item.send_message, types.InputBotInlineMessageRichMessage) for item in native):
                raise _safe_error(exc) from None
        log.warning("Telegram rejected rich inline results; using ordinary text and native buttons")
        request.results = [payloads.inline_result(result, plain_rich=True) for result in native]
        try:
            return await self._client(request)
        except Exception as exc:
            raise _safe_error(exc) from None


class ChosenEvent:
    def __init__(self, update: types.UpdateBotInlineSend) -> None:
        self.src = "mt"
        self.update_type = "updateBotInlineSend"
        self.from_id = update.user_id
        self.query = update.query
        self.inline_message_id = update.msg_id
        self.raw = {"raw_update": {"user_id": update.user_id, "query": update.query, "id": update.id}}


class TelethonTransport:
    def __init__(
        self,
        *,
        bot_token: str,
        api_id: int,
        api_hash: str,
        session_name: str,
        state_dir: str | os.PathLike[str],
        app_name: str = "OBHOD",
        app_version: str = "",
        device_model: str = "desktop",
        system_version: str = "linux",
        mt_host: str | None = None,
        mt_port: int | None = None,
        timeout: float = 12.0,
        default_transport: str = "mtproto",
        intake: str = "mtproto",
    ) -> None:
        if default_transport != "mtproto" or intake != "mtproto":
            raise TelegramError("only Telethon MTProto is supported")
        self._bot_token = bot_token
        self._bot_id = _bot_id(bot_token)
        self._path = session_path(state_dir, session_name, bot_token)
        self._auth = False
        self._connect_lock = asyncio.Lock()
        self._me: Any = None
        try:
            session = SQLiteSession(str(self._path))
            if mt_host and mt_port and not session.auth_key:
                session.set_dc(session.dc_id or 2, mt_host, int(mt_port))
                session.save()
            self.client = TelegramClient(session, api_id, api_hash, device_model=device_model, system_version=system_version, app_version=f"{app_name} {app_version}".strip(), timeout=max(1, int(timeout)), flood_sleep_threshold=0, base_logger=wire_log, receive_updates=True, catch_up=False)
        except Exception as exc:
            raise _safe_error(exc) from None

    @property
    def connected(self) -> bool:
        return self._auth and self.client.is_connected()

    async def connect(self) -> None:
        async with self._connect_lock:
            if self.connected:
                return
            self._auth = False
            self._me = None
            try:
                await self.client.connect()
                me = await self.client.get_me()
                if me is None:
                    me = await self.client.sign_in(bot_token=self._bot_token)
                if not me or not getattr(me, "bot", False) or getattr(me, "id", None) != self._bot_id:
                    raise TelegramError("the Telegram session does not match the configured bot")
                self._me = me
                _protect_file(self._path, False)
                _protect_sidecars(self._path)
                self._auth = True
                notify_systemd_ready()
            except BaseException as exc:
                self._auth = False
                self._me = None
                try:
                    await self.client.disconnect()
                except Exception:
                    pass
                if isinstance(exc, (TelegramError, asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                    raise
                raise _safe_error(exc) from None

    async def run(self) -> None:
        await self.connect()
        await self.client.run_until_disconnected()

    async def close(self) -> None:
        self._auth = False
        try:
            await self.client.disconnect()
        finally:
            _protect_file(self._path, False)
            _protect_sidecars(self._path)

    async def _dispatch(self, fn: Callable[[Any], Awaitable[Any]], event: Any) -> None:
        try:
            await fn(event)
        except Exception as exc:
            log.error("Telegram event handler failed (%s)", type(exc).__name__)

    def on_msg(self, *, fn: Callable[[MessageEvent], Awaitable[Any]]) -> None:
        async def handler(event: Any) -> None:
            if self.connected:
                await self._dispatch(fn, MessageEvent(event))
        self.client.add_event_handler(handler, events.NewMessage(incoming=True))

    def on_cb(self, *, fn: Callable[[CallbackEvent], Awaitable[Any]]) -> None:
        async def handler(event: Any) -> None:
            if self.connected:
                await self._dispatch(fn, CallbackEvent(event))
        self.client.add_event_handler(handler, events.CallbackQuery())

    def on_inline(self, *, fn: Callable[[InlineEvent], Awaitable[Any]]) -> None:
        async def handler(event: Any) -> None:
            if self.connected:
                await self._dispatch(fn, InlineEvent(self.client, event))
        self.client.add_event_handler(handler, events.InlineQuery())

    def on_update(self, *, fn: Callable[[ChosenEvent], Awaitable[Any]]) -> None:
        async def handler(update: Any) -> None:
            if self.connected and isinstance(update, types.UpdateBotInlineSend):
                await self._dispatch(fn, ChosenEvent(update))
        self.client.add_event_handler(handler, events.Raw(types=types.UpdateBotInlineSend))

    async def get_me(self, *, refresh: bool = False) -> dict[str, Any]:
        if not self.connected:
            await self.connect()
        async with self._connect_lock:
            self._require_ready()
            me = await self.client.get_me() if refresh else self._me
            if me is None or not getattr(me, "bot", False) or getattr(me, "id", None) != self._bot_id:
                self._auth = False
                self._me = None
                try:
                    await self.client.disconnect()
                except Exception:
                    pass
                raise TelegramError("the Telegram session does not match the configured bot")
            self._me = me
            return {"id": me.id, "username": me.username, "bot_inline_placeholder": me.bot_inline_placeholder, "supports_inline_queries": me.bot_inline_placeholder is not None}

    def _require_ready(self) -> None:
        if not self.connected:
            raise TelegramError("the Telegram bot is not authenticated")

    async def send_rich(self, chat_id: int, rich: object, *, via: str = "mt") -> Any:
        self._require_ready()
        try:
            peer = await self.client.get_input_entity(chat_id)
            request = functions.messages.SendMessageRequest(peer=peer, message="", no_webpage=True, rich_message=types.InputRichMessageHTML(html=payloads.rich_html(rich)))
            try:
                result = await self.client(request)
            except Exception as exc:
                if not _rich_rejected(exc):
                    raise
                log.warning("Telegram rejected a rich message; using ordinary text and native buttons")
                text, entities, markup = payloads.fallback_payload(rich)
                request = functions.messages.SendMessageRequest(peer=peer, message=text, no_webpage=True, entities=entities, reply_markup=markup, random_id=request.random_id)
                result = await self.client(request)
            return _message_id(request, result, peer)
        except Exception as exc:
            raise _safe_error(exc) from None

    async def edit_rich(self, chat_id: int, msg_id: int, rich: object, *, via: str = "mt") -> Any:
        self._require_ready()
        try:
            peer = await self.client.get_input_entity(chat_id)
            request = functions.messages.EditMessageRequest(peer=peer, id=msg_id, message="", no_webpage=True, rich_message=types.InputRichMessageHTML(html=payloads.rich_html(rich)), reply_markup=types.ReplyInlineMarkup(rows=[]))
            try:
                return await self.client(request)
            except Exception as exc:
                if not _rich_rejected(exc):
                    raise
                log.warning("Telegram rejected a rich edit; using ordinary text and native buttons")
                text, entities, markup = payloads.fallback_payload(rich)
                request = functions.messages.EditMessageRequest(peer=peer, id=msg_id, message=text, no_webpage=True, entities=entities, reply_markup=markup or types.ReplyInlineMarkup(rows=[]))
                return await self.client(request)
        except errors.MessageNotModifiedError:
            return True
        except Exception as exc:
            raise _safe_error(exc) from None

    async def _inline_request(self, request: Any) -> Any:
        dc_id = request.id.dc_id
        if self.client.session.dc_id == dc_id:
            return await self.client(request)
        sender = await self.client._borrow_exported_sender(dc_id)
        try:
            return await self.client._call(sender, request)
        finally:
            await self.client._return_exported_sender(sender)

    async def edit_inline_rich(self, value: Any, rich: object, *, reply_markup: object = None) -> bool:
        self._require_ready()
        try:
            ident = payloads.inline_id(value)
            markup = payloads.native_markup(reply_markup)
            request = functions.messages.EditInlineBotMessageRequest(id=ident, message="", no_webpage=True, rich_message=types.InputRichMessageHTML(html=payloads.rich_html(rich)), reply_markup=markup or types.ReplyInlineMarkup(rows=[]))
            try:
                result = await self._inline_request(request)
            except Exception as exc:
                if not _rich_rejected(exc):
                    raise
                log.warning("Telegram rejected a rich inline edit; using ordinary text and native buttons")
                text, entities, fallback = payloads.fallback_payload(rich, markup)
                request = functions.messages.EditInlineBotMessageRequest(id=ident, message=text, no_webpage=True, entities=entities, reply_markup=fallback or types.ReplyInlineMarkup(rows=[]))
                result = await self._inline_request(request)
            return bool(result)
        except errors.MessageNotModifiedError:
            return True
        except Exception as exc:
            raise _safe_error(exc) from None

    async def send_msg(self, chat_id: int, text: str, *, via: str = "mt", **kwargs: Any) -> Any:
        self._require_ready()
        try:
            return await self.client.send_message(chat_id, text, parse_mode=None, link_preview=False, **kwargs)
        except Exception as exc:
            raise _safe_error(exc) from None

    async def send_photo(self, chat_id: int, photo: Any, caption: str = "", *, via: str = "mt", file_name: str = "image.png", reply_to: int | None = None) -> Any:
        self._require_ready()
        try:
            if hasattr(photo, "name"):
                photo.name = file_name
            return await self.client.send_file(chat_id, photo, caption=caption, parse_mode=None, force_document=False, reply_to=reply_to)
        except Exception as exc:
            raise _safe_error(exc) from None

    async def delete_msg(self, chat_id: int, msg_ids: int | list[int], **_: Any) -> Any:
        self._require_ready()
        try:
            return await self.client.delete_messages(chat_id, msg_ids, revoke=True)
        except Exception as exc:
            raise _safe_error(exc) from None

    async def set_my_commands(self, *, commands: list[dict[str, Any]]) -> Any:
        self._require_ready()
        try:
            items = [types.BotCommand(command=cmd["command"], description=cmd["description"]) for cmd in commands]
            return await self.client(functions.bots.SetBotCommandsRequest(scope=types.BotCommandScopeDefault(), lang_code="", commands=items))
        except Exception as exc:
            raise _safe_error(exc) from None
