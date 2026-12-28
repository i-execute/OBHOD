from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from telethon.tl import functions, types
from BOT.telegram import TelethonTransport

from BOT import i18n, ipscan
from BOT.app import Bot
from tests.fakes import FakeApp, FakeControl, FakeEvent, FakeGuard, make_config
from tests.test_html import Checker


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_cymru_lookup_parses_the_same_asn_data_as_the_manual_command(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[bytes] = []

    class Connection:
        def __init__(self) -> None:
            self.chunks = [
                b"AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name\n",
                b"47890 | 2.57.122.234 | 2.57.122.0/24 | RO | ripencc | 2019-03-19 | UNMANAGED-DEDICATED-SERVERS\n",
                b"",
            ]

        def __enter__(self) -> "Connection":
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def settimeout(self, _value: float) -> None:
            return None

        def sendall(self, value: bytes) -> None:
            sent.append(value)

        def recv(self, _size: int) -> bytes:
            return self.chunks.pop(0)

    monkeypatch.setattr(ipscan.socket, "create_connection", lambda *_args, **_kwargs: Connection())
    data = ipscan.fetch_cymru("2.57.122.234")
    assert sent == [b"-v 2.57.122.234\n"]
    assert data == {
        "asn": "47890",
        "ip": "2.57.122.234",
        "prefix": "2.57.122.0/24",
        "country": "RO",
        "registry": "ripencc",
        "allocated": "2019-03-19",
        "name": "UNMANAGED-DEDICATED-SERVERS",
    }


def test_native_telethon_inline_report_uses_serializable_requests(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bot = Bot(make_config(tmp_path), control=FakeControl(), guard=FakeGuard())
    real_app = TelethonTransport(
        bot_token="123456:" + "A" * 20,
        api_id=12345,
        api_hash="0" * 32,
        state_dir=tmp_path,
        session_name="test",
    )
    real_app._auth = True
    monkeypatch.setattr(real_app.client, "is_connected", lambda: True)
    mt_captured: list[functions.messages.EditInlineBotMessageRequest] = []

    async def fake_request(req: Any) -> bool:
        assert isinstance(req, functions.messages.EditInlineBotMessageRequest)
        assert len(bytes(req)) > 80
        mt_captured.append(req)
        return True

    monkeypatch.setattr(real_app, "_inline_request", fake_request)
    bot.app = real_app
    bot.state.language = "ru"

    monkeypatch.setattr(
        ipscan,
        "fetch_ip_api",
        lambda q: {
            "status": "success",
            "query": "203.0.113.55",
            "country": "Germany",
            "countryCode": "DE",
            "city": "Falkenstein",
            "isp": "Hetzner Online GmbH",
            "as": "AS24940 Hetzner Online GmbH",
            "hosting": True,
            "proxy": False,
            "mobile": False,
        },
    )
    monkeypatch.setattr(ipscan, "probe_ports", lambda ip_addr: {"open": [(443, "TLS", 14)], "best_ms": 14})

    mt_msg_id = {"_": "inputBotInlineMessageID64", "dc_id": 2, "owner_id": 7, "id": 1001, "access_hash": 555666777}
    chosen_evt = FakeEvent(
        src="mt",
        update_type="updateBotInlineSend",
        from_id=7,
        msg_id=mt_msg_id,
        raw={"raw_update": {"_": "updateBotInlineSend", "user_id": 7, "id": "ipscan:aa11bb22:203.0.113.55", "query": "203.0.113.55", "msg_id": mt_msg_id}},
    )
    run(bot.on_chosen(chosen_evt))
    assert mt_captured == []

    cb_evt = FakeEvent(
        src="mt",
        update_type="updateInlineBotCallbackQuery",
        chat_id=None,
        msg_id=mt_msg_id,
        from_id=7,
        data="ipscan:run:203.0.113.55",
        raw={"raw_update": {"_": "updateInlineBotCallbackQuery", "user_id": 7, "msg_id": mt_msg_id, "data": b"ipscan:run:203.0.113.55"}},
    )
    async def dispatch() -> None:
        await bot.on_callback(cb_evt)
        await bot.idle()

    try:
        run(dispatch())
    finally:
        real_app._auth = False
        real_app.client.session.close()
    assert len(mt_captured) == 2

    req1, req2 = mt_captured
    assert req1.id.id == 1001 and req1.id.owner_id == 7
    assert isinstance(req1.rich_message, types.InputRichMessageHTML)
    assert i18n.t("IPSCAN_SCANNING_TITLE", "ru") in req1.rich_message.html
    assert not req1.reply_markup.rows
    rep_html = req2.rich_message.html
    checker = Checker()
    checker.feed(rep_html)
    checker.close()
    assert checker.errors == []
    assert checker.stack == []
    assert "443/TLS" in rep_html
    assert "verdict" not in rep_html.lower()
    rows = req2.reply_markup.rows
    assert len(rows) == 1 and len(rows[0].buttons) == 1
    only_btn = rows[0].buttons[0]
    assert only_btn.text == i18n.t("IPSCAN_BTN_OTHER", "ru")
    assert isinstance(only_btn.type, types.InlineButtonTypeSwitchInline)
    assert only_btn.type.query == "" and only_btn.type.same_peer is True


def test_inline_card_is_rich_with_zero_hosting_info_and_single_start_button(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    net_calls: list[str] = []
    monkeypatch.setattr(ipscan, "fetch_ip_api", lambda *a, **kw: net_calls.append("ipapi") or {})
    monkeypatch.setattr(ipscan, "probe_ports", lambda *a, **kw: net_calls.append("ports") or {})

    bot = Bot(make_config(tmp_path), control=FakeControl(), guard=FakeGuard())
    bot.app = FakeApp()
    bot.state.language = "ru"
    bot.state.xray.sub_address = "192.0.2.111"

    for src in ("mt", "bot"):
        for query in ("", "8.8.8.8", "ya.ru"):
            evt = FakeEvent(query=query, src=src, from_id=7)
            run(bot.handle_inline(evt))
            assert net_calls == []
            assert len(evt.results) == 1
            res = evt.results[0]
            assert res["id"].startswith("ipscan:")
            assert "192.0.2.111" not in res["title"]
            assert "192.0.2.111" not in res["description"]
            assert "Hetzner" not in res["description"]
            assert "AS" not in res["description"]
            if src == "mt":
                sm = res["send_message"]
                assert sm["_"] == "inputBotInlineMessageRichMessage"
                html = sm["rich_message"]["html"]
                assert "192.0.2.111" not in html
                assert "<tg-button" not in html
                rows = sm["reply_markup"]["rows"]
                assert len(rows) == 1 and len(rows[0]["buttons"]) == 1
                btn = rows[0]["buttons"][0]
                assert btn["text"] == i18n.t("IPSCAN_BTN_START", "ru")
                assert btn["type"]["_"] == "inlineButtonTypeCallback"
            else:
                imc = res["input_message_content"]
                assert "rich_message" in imc and "message_text" not in imc
                html = imc["rich_message"]["html"]
                assert "192.0.2.111" not in html
                assert "<tg-button" not in html
                ik = res["reply_markup"]["inline_keyboard"]
                assert len(ik) == 1 and len(ik[0]) == 1
                assert ik[0][0]["text"] == i18n.t("IPSCAN_BTN_START", "ru")
                assert ik[0][0]["callback_data"].startswith("ipscan:run:")


def test_no_ip_caching_across_inline_queries_or_changing_server_ip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bot = Bot(make_config(tmp_path), control=FakeControl(), guard=FakeGuard())
    bot.app = FakeApp()
    bot.state.language = "ru"
    bot.state.xray.sub_address = "192.0.2.250"

    evt1 = FakeEvent(query="1.1.1.1", src="mt", from_id=7)
    evt2 = FakeEvent(query="1.1.1.1", src="mt", from_id=7)
    evt3 = FakeEvent(query="9.9.9.9", src="mt", from_id=7)
    run(bot.handle_inline(evt1))
    run(bot.handle_inline(evt2))
    run(bot.handle_inline(evt3))
    assert evt1.results[0]["id"] != evt2.results[0]["id"]
    assert evt3.results[0]["id"].endswith(":9.9.9.9")
    assert "1.1.1.1" not in evt3.results[0]["send_message"]["rich_message"]["html"]
    assert "9.9.9.9" in evt3.results[0]["send_message"]["rich_message"]["html"]

    current_ip = {"val": "198.51.100.10"}
    monkeypatch.setattr(
        ipscan,
        "fetch_ip_api",
        lambda q: {"status": "success", "query": q or current_ip["val"], "country": "NL", "countryCode": "NL", "isp": "ISP-" + (q or current_ip["val"])},
    )
    monkeypatch.setattr(ipscan, "probe_ports", lambda ip_addr: {"open": [], "best_ms": 0})

    rep1 = ipscan.full_scan_sync("self", default_target=bot.default_scan_target())
    assert rep1["target"] == "198.51.100.10"
    assert rep1["ip"] == "198.51.100.10"

    current_ip["val"] = "203.0.113.77"
    rep2 = ipscan.full_scan_sync("self", default_target=bot.default_scan_target())
    assert rep2["target"] == "203.0.113.77"
    assert rep2["ip"] == "203.0.113.77"


def test_native_inline_edit_accepts_old_inline_id_and_reports_failure(tmp_path: Path) -> None:
    bot = Bot(make_config(tmp_path), control=FakeControl(), guard=FakeGuard())
    app = FakeApp()
    bot.app = app
    mt_id = {"_": "inputBotInlineMessageID64", "dc_id": 2, "owner_id": 7, "id": 88, "access_hash": 1234567890123}
    packed = bot.pack_inline_id(mt_id)
    assert bot.unpack_inline_id(packed) == mt_id
    assert run(bot.edit_inline_rich(packed, ipscan.scanning_screen("8.8.8.8", "ru"))) is True
    assert len(app.inline_edits) == 1
    saved = app.inline_edits[0]
    assert saved["id"].owner_id == 7 and saved["id"].id == 88
    assert i18n.t("IPSCAN_SCANNING_TITLE", "ru") in saved["rich"].to_html()

    async def failing_edit(*args: Any, **kwargs: Any) -> bool:
        raise RuntimeError("DC_MIGRATE_ERROR")

    app.edit_inline_rich = failing_edit
    assert run(bot.edit_inline_rich(mt_id, ipscan.scanning_screen("8.8.8.8", "ru"))) is False
    assert len(app.inline_edits) == 1
