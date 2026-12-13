from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

from BOT.app import Bot
from BOT import i18n
from tests.fakes import FakeApp, FakeControl, FakeEvent, FakeFtControl, FakeGuard, make_config


def callback_bot(tmp_path: Path) -> tuple[Bot, FakeApp, FakeFtControl]:
    bot = Bot(make_config(tmp_path), control=FakeControl(), guard=FakeGuard())
    app = FakeApp()
    control = FakeFtControl()
    bot.app = app
    bot.freeturn.control = control
    return bot, app, control


def bot_api_raw(chat_id: int, msg_id: int) -> dict[str, Any]:
    return {
        "update_id": 100,
        "callback_query": {
            "id": "bot-callback",
            "from": {"id": 7},
            "message": {"message_id": msg_id, "chat": {"id": chat_id}},
            "data": "ft:cl:owner",
        },
    }


def mt_raw(channel_id: int, msg_id: int) -> dict[str, Any]:
    return {
        "kind": "cb",
        "src": "mt",
        "update_type": "updateBotCallbackQuery",
        "raw_update": {
            "_": "updateBotCallbackQuery",
            "query_id": 101,
            "user_id": 7,
            "peer": {"_": "peerChannel", "channel_id": channel_id},
            "msg_id": msg_id,
            "data": b"ft:cl:owner",
        },
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("src", "chat_id", "msg_id", "raw"),
    [
        ("bot", -10012345, 81, bot_api_raw(-10012345, 81)),
        ("mt", -1000000000123, 82, mt_raw(123, 82)),
    ],
)
async def test_normal_freeturn_callback_edits_its_source_message(
    tmp_path: Path, src: str, chat_id: int, msg_id: int, raw: dict[str, Any]
) -> None:
    bot, app, _control = callback_bot(tmp_path)
    event = FakeEvent(src=src, chat_id=chat_id, msg_id=msg_id, from_id=7, data="ft:cl:owner", raw=raw)

    await bot.on_callback(event)
    await bot.idle()

    assert app.sent_rich == []
    assert app.edited_rich
    assert {(item["chat_id"], item["msg_id"]) for item in app.edited_rich} == {(chat_id, msg_id)}
    assert i18n.t("FT_BUSY_ACTION", "en") not in app.edited_rich[-1]["rich"].to_html()
    assert event.answers


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("src", "chat_id", "msg_id", "raw"),
    [
        ("bot", -10012345, 91, bot_api_raw(-10012345, 91)),
        ("mt", -1000000000123, 92, mt_raw(123, 92)),
    ],
)
async def test_freeturn_callback_recovers_a_normal_target_from_transport_raw_data(
    tmp_path: Path, src: str, chat_id: int, msg_id: int, raw: dict[str, Any]
) -> None:
    bot, app, _control = callback_bot(tmp_path)
    event = FakeEvent(src=src, chat_id=0, msg_id=0, from_id=7, data="ft:cl:owner", raw=raw)

    await bot.on_callback(event)
    await bot.idle()

    assert app.sent_rich == []
    assert app.edited_rich
    assert {(item["chat_id"], item["msg_id"]) for item in app.edited_rich} == {(chat_id, msg_id)}


@pytest.mark.asyncio
async def test_slow_freeturn_callback_keeps_one_edit_lifecycle_and_replaces_busy_card(tmp_path: Path) -> None:
    bot, app, control = callback_bot(tmp_path)
    started = asyncio.Event()
    release = asyncio.Event()
    original = control.client_conf

    async def delayed_client_conf(name: str) -> Any:
        started.set()
        await release.wait()
        return await original(name)

    control.client_conf = delayed_client_conf
    event = FakeEvent(chat_id=7, msg_id=93, from_id=7, data="ft:cl:owner", raw=mt_raw(0, 93))

    await bot.on_callback(event)
    await asyncio.wait_for(started.wait(), timeout=1)
    try:
        assert app.sent_rich == []
        assert app.edited_rich
        assert {(item["chat_id"], item["msg_id"]) for item in app.edited_rich} == {(7, 93)}
        assert i18n.t("FT_BUSY_ACTION", "en") in app.edited_rich[-1]["rich"].to_html()
    finally:
        release.set()
    await bot.idle()

    assert app.sent_rich == []
    assert i18n.t("FT_BUSY_ACTION", "en") not in app.edited_rich[-1]["rich"].to_html()


@pytest.mark.asyncio
async def test_freeturn_payload_page_callback_edits_the_same_source_message(tmp_path: Path) -> None:
    import base64

    bot, app, control = callback_bot(tmp_path)
    control._conf = lambda: base64.b64encode(("[Interface]\\n" + "x" * 5000).encode("utf-8")).decode("ascii")
    event = FakeEvent(chat_id=7, msg_id=94, from_id=7, data="ft:cl:owner:conf:2", raw=bot_api_raw(7, 94))

    await bot.on_callback(event)
    await bot.idle()

    assert app.sent_rich == []
    assert app.edited_rich
    assert {(item["chat_id"], item["msg_id"]) for item in app.edited_rich} == {(7, 94)}
    assert i18n.t("FT_PAGE_OF", "en", page=2, pages=3) in app.edited_rich[-1]["rich"].to_html()


@pytest.mark.asyncio
async def test_freeturn_callback_without_an_editable_message_never_sends_a_fallback_card(tmp_path: Path) -> None:
    bot, app, _control = callback_bot(tmp_path)
    event = FakeEvent(
        chat_id=0,
        msg_id=0,
        from_id=7,
        data="ft:cl:owner",
        raw={
            "callback_query": {
                "id": "inline-callback",
                "from": {"id": 7},
                "inline_message_id": "inline-target-without-chat-message",
                "data": "ft:cl:owner",
            }
        },
    )

    await bot.on_callback(event)
    await bot.idle()

    assert app.edited_rich == []
    assert app.sent_rich == []
    assert event.answers and event.answers[-1]["alert"] is True
    assert event.answers[-1]["text"] == i18n.t("UI_ACTION_FAILED", "en")
