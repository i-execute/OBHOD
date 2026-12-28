from __future__ import annotations

import pytest
from telethon.tl import types

from BOT import inline
from tests.fakes import FakeEvent, make_bot, make_inbound


@pytest.mark.asyncio
@pytest.mark.parametrize("language", ("en", "ru", "zh"))
async def test_keyed_subscription_routes_only_in_owner_private_chat(tmp_path, language):
    bot = make_bot(tmp_path)
    bot.state.language = language
    state = bot.state.xray
    state.sub_enabled = state.tunnel_enabled = True
    state.tunnel_host = "sub-qa.test-tail.ts.net:10000"
    state.sub_address = "203.0.113.10"
    state.add(make_inbound(security="none", network="raw", port=23001))
    bot.xray.set_subscription_tag("Manual")
    path = bot.xray.sub_bundle().path()
    async def sync(*args, **kwargs):
        return True
    bot.subs_sync = sync
    received = []
    async def render(chat_id, msg_id, rich):
        received.append((chat_id, rich.to_html()))
    bot.render = render
    for data in ("xr:subs", "xr:subs:skip_tag", "xr:subs:status", "xr:dom:up", "xr:dom:off", "nav:subs", "xr:edit:-:xr_sub_tag"):
        event = FakeEvent(data=data, msg_id=17, chat_id=-100, from_id=7)
        await bot.on_callback(event)
        await bot.idle()
        assert event.answers and event.answers[-1]["alert"] is True
        assert bot.tr()("XR_SUBS_PRIVATE") in event.answers[-1]["text"]
    assert bot.xray.subscription_tag == "Manual"
    assert not received
    await bot.on_callback(FakeEvent(data="nav:home", msg_id=18, chat_id=-100, from_id=7))
    await bot.idle()
    assert received and received[-1][0] == -100 and path not in received[-1][1]
    await bot.on_callback(FakeEvent(data="xr:subs:skip_tag", msg_id=19, chat_id=7, from_id=7))
    await bot.idle()
    assert received[-1][0] == 7 and path in received[-1][1]
    assert bot.xray.subscription_tag_auto is True


@pytest.mark.asyncio
async def test_subscription_inline_private_scope_and_one_use_result(tmp_path):
    bot = make_bot(tmp_path)
    inline.configure("ca" * 32)
    bot.xray.set_subscription_tag("Manual")
    query = inline.prefill("xr_sub_tag", "-") + "New Alias"
    token, _ = inline.parse_query(query)
    group = FakeEvent(query=query, from_id=7, chat_id=-100)
    group.peer_type = types.InlineQueryPeerTypeChat()
    await bot.handle_inline(group)
    assert bot.tr()("XR_SUBS_PRIVATE") in str(group.results)
    assert "Manual" not in str(group.results) and "New Alias" not in str(group.results)
    async def choose(rid, text=query):
        await bot.on_chosen(FakeEvent(update_type="chosen_inline_result", from_id=7, raw={"chosen_inline_result": {"result_id": rid, "from": {"id": 7}, "query": text}}))
    await choose(group.results[0]["id"])
    await choose(f"i:{token}")
    assert bot.xray.subscription_tag == "Manual"
    legacy = inline.payload_text(token, "i", -1, "Forged")
    await bot.handle_message(FakeEvent(text=legacy, msg_id=20, chat_id=-100, from_id=7))
    assert bot.xray.subscription_tag == "Manual"
    private = FakeEvent(query=query, from_id=7, chat_id=7)
    private.peer_type = types.InlineQueryPeerTypeSameBotPM()
    await bot.handle_inline(private)
    rid = private.results[0]["id"]
    marker = private.results[0]["send_message"]["message"]
    assert inline.proxy_marker_id(marker) == rid
    await bot.handle_message(FakeEvent(text=marker, msg_id=21, chat_id=-100, from_id=7))
    assert bot.xray.subscription_tag == "Manual"
    await choose(rid)
    assert bot.xray.subscription_tag == "New Alias"
    bot.xray.set_subscription_tag("Latest")
    await choose(rid)
    assert bot.xray.subscription_tag == "Latest"


@pytest.mark.asyncio
async def test_raw_tailscale_input_in_group_is_not_dispatched(tmp_path):
    bot = make_bot(tmp_path)
    applied = []
    async def fake_apply(chat_id, ident, ctx, value):
        applied.append((chat_id, ident))
    bot.xray.apply_input = fake_apply
    key = "ts" + "key-auth-k7" + "0" * 28 + "4567"
    await bot.handle_message(FakeEvent(text=key, msg_id=21, chat_id=-100, from_id=7))
    assert not applied
    await bot.handle_message(FakeEvent(text=key, msg_id=22, chat_id=7, from_id=7))
    assert applied == [(7, "xr_tunnel_key")]


@pytest.mark.asyncio
async def test_private_subscription_option_list_is_opaque_and_selection_revokes_siblings(tmp_path):
    bot = make_bot(tmp_path)
    inline.configure("ca" * 32)
    query = inline.list_query("xr_sub_port")
    private = FakeEvent(query=query, from_id=7, chat_id=7)
    private.peer_type = types.InlineQueryPeerTypeSameBotPM()
    await bot.handle_inline(private)
    assert len(private.results) == 5
    first, second = private.results[1:3]
    assert inline.PROXY_RESULT_RE.fullmatch(first["id"])
    assert inline.PROXY_RESULT_RE.fullmatch(second["id"])
    async def choose(result):
        await bot.on_chosen(FakeEvent(update_type="chosen_inline_result", from_id=7, raw={"chosen_inline_result": {"result_id": result["id"], "from": {"id": 7}, "query": query}}))
    await choose(second)
    assert bot.state.xray.sub_port == 8080
    await choose(first)
    assert bot.state.xray.sub_port == 8080
