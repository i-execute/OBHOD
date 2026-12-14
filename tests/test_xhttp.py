from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

from BOT import i18n, inline, xscreens
from BOT.panel import PanelError, XrayPanel
from BOT.ui import MAX_BUTTONS, count_buttons
from BOT.xray import (
    XHTTP_MODES,
    XHTTP_INPUT_FIELDS,
    XrayError,
    XrayInbound,
    XrayState,
    client_config,
    client_stream,
    config_json,
    inbound_daemon_config,
    inbound_link,
    new_inbound,
    parse_link,
    validate_xhttp_options,
    xhttp_extra_settings,
    xhttp_input_context,
    xhttp_input_from_context,
)
from tests.fakes import make_bot


def make_xhttp_inbound(port: int = 443) -> XrayInbound:
    inbound = new_inbound("vless", port, "xhttp", "reality")
    inbound.dest = "www.example.com:443"
    inbound.sni = "www.example.com"
    inbound.enable = True
    inbound.make_client("owner")
    return inbound


def run(coro: object) -> None:
    asyncio.run(coro)


def test_xhttp_input_context_maps_back_to_the_shared_field_map() -> None:
    inline.configure("ab" * 32)
    inbound_id = 27
    for field_name, (wire_key, _kind, _section, label_key) in XHTTP_INPUT_FIELDS.items():
        ctx = xhttp_input_context(inbound_id, field_name)
        assert xhttp_input_from_context(ctx) == (inbound_id, field_name)
        query = inline.prefill("xr_path", ctx)
        token, _ = inline.parse_query(query)
        assert inline.resolve(token) == ("xr_path", ctx, inline.MODE_INPUT)
        assert wire_key
        assert i18n.t(label_key, "en")


def test_xhttp_screens_render_each_section_in_all_catalog_languages() -> None:
    for lang in ("en", "ru", "zh"):
        state = XrayState()
        inbound = state.add(make_xhttp_inbound())
        view = xscreens.XrayView(state=state, lang=lang, address="203.0.113.10")
        overview = xscreens.inbound_screen(view, inbound).to_html()
        assert f"xr:xh:{inbound.id}:open:home" in overview
        assert count_buttons(overview) <= MAX_BUTTONS
        for section in xscreens.XHTTP_SECTIONS:
            html = xscreens.xhttp_settings_screen(view, inbound, section).to_html()
            assert count_buttons(html) <= MAX_BUTTONS
            assert f"xr:xh:{inbound.id}" in html
            assert "XR_XHTTP_" not in html
        home = xscreens.xhttp_settings_screen(view, inbound, "home").to_html()
        assert f"xr:xh:{inbound.id}:set:mode:packet-up:home" in home


def test_xhttp_screens_show_only_field_inputs_in_their_own_section() -> None:
    state = XrayState()
    inbound = state.add(make_xhttp_inbound())
    view = xscreens.XrayView(state=state)
    for section in xscreens.XHTTP_SECTIONS[1:]:
        html = xscreens.xhttp_settings_screen(view, inbound, section).to_html()
        for field_name, (_wire, _kind, field_section, _label) in XHTTP_INPUT_FIELDS.items():
            if field_section == section:
                assert xhttp_input_context(inbound.id, field_name) in inline_input_contexts(html)


def inline_input_contexts(html: str) -> set[str]:
    contexts: set[str] = set()
    for match in re.finditer(r'query="([^"]+)"', html):
        token, _value = inline.parse_query(match.group(1))
        ident, ctx, kind = inline.resolve(token)
        if ident == "xr_path" and kind == inline.MODE_INPUT:
            contexts.add(ctx)
    return contexts


def test_xhttp_mode_and_transport_constraints_are_validated() -> None:
    assert tuple(XHTTP_MODES) == ("auto", "packet-up", "stream-up", "stream-one")
    assert validate_xhttp_options({"uplinkHTTPMethod": "get"}, "packet-up")["uplinkHTTPMethod"] == "GET"
    for options, mode, expected in (
        ({"uplinkHTTPMethod": "GET"}, "stream-up", "packet-up"),
        ({"uplinkDataPlacement": "header"}, "auto", "packet-up"),
        ({"downloadSettings": {"address": "download.example.com", "port": 443, "method": "xhttp", "xhttpSettings": {}}}, "stream-one", "stream-one"),
        ({"sessionIDTable": "number", "sessionIDLength": "1"}, "auto", "session ID"),
        ({"xmux": {"maxConnections": "3", "maxConcurrency": "8"}}, "auto", "maxConnections"),
        ({"headers": {"Host": "other.example.com"}}, "auto", "Host"),
    ):
        with pytest.raises(XrayError, match=expected):
            validate_xhttp_options(options, mode)


def test_xhttp_empty_extras_omit_xray_defaults() -> None:
    inbound = make_xhttp_inbound()
    assert xhttp_extra_settings(inbound) == {}
    assert xhttp_extra_settings(inbound, client=True) == {}
    assert "extra" not in inbound.to_json()["streamSettings"]["xhttpSettings"]
    assert "extra" not in client_stream(inbound)["xhttpSettings"]


def test_xhttp_server_json_client_json_and_link_round_trip() -> None:
    inbound = make_xhttp_inbound()
    inbound.path = "/api/v2/stream"
    inbound.host_header = "cdn.example.com"
    inbound.xhttp_mode = "packet-up"
    options = {
        "xPaddingBytes": "100-1000",
        "xPaddingObfsMode": True,
        "xPaddingPlacement": "header",
        "xPaddingMethod": "tokenish",
        "xPaddingKey": "x_padding",
        "xPaddingHeader": "X-Padding",
        "sessionIDPlacement": "cookie",
        "sessionIDKey": "x_session",
        "sessionIDTable": "Base62",
        "sessionIDLength": "22-26",
        "seqPlacement": "header",
        "seqKey": "X-Seq",
        "uplinkHTTPMethod": "GET",
        "uplinkDataPlacement": "cookie",
        "uplinkDataKey": "x_data",
        "uplinkChunkSize": "3000-4000",
        "scMaxEachPostBytes": "1000000",
        "scMinPostsIntervalMs": 0,
        "scMaxBufferedPosts": 30,
        "scStreamUpServerSecs": "20-80",
        "serverMaxHeaderBytes": 8192,
        "noGRPCHeader": True,
        "noSSEHeader": True,
        "headers": {"Accept-Language": "en-US,en;q=0.9"},
        "downloadSettings": {
            "address": "direct.example.com",
            "port": 443,
            "method": "xhttp",
            "xhttpSettings": {"host": "direct.example.com", "path": "/download"},
            "security": "tls",
            "tlsSettings": {"serverName": "direct.example.com", "fingerprint": "chrome"},
        },
        "h2Params": {"maxFrameSize": 65536},
        "xmux": {"maxConcurrency": "8", "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000"},
    }
    inbound.xhttp_options = validate_xhttp_options(options, inbound.xhttp_mode)

    server_xhttp = inbound.to_json()["streamSettings"]["xhttpSettings"]
    server_extra = server_xhttp["extra"]
    client_xhttp = client_stream(inbound)["xhttpSettings"]
    client_extra = client_xhttp["extra"]

    assert server_xhttp["path"] == "/api/v2/stream"
    assert server_xhttp["host"] == "cdn.example.com"
    assert server_xhttp["mode"] == "packet-up"
    assert server_extra["xPaddingBytes"] == "100-1000"
    assert server_extra["sessionIDPlacement"] == "cookie"
    assert server_extra["uplinkHTTPMethod"] == "GET"
    assert server_extra["noSSEHeader"] is True
    assert server_extra["h2Params"] == {"maxFrameSize": 65536}
    assert "sessionIDTable" not in server_extra
    assert "headers" not in server_extra
    assert "downloadSettings" not in server_extra
    assert "xmux" not in server_extra
    assert client_extra["sessionIDTable"] == "Base62"
    assert client_extra["sessionIDLength"] == "22-26"
    assert client_extra["uplinkChunkSize"] == "3000-4000"
    assert client_extra["noGRPCHeader"] is True
    assert client_extra["headers"] == options["headers"]
    assert client_extra["downloadSettings"]["method"] == "xhttp"
    assert client_extra["xmux"]["maxConcurrency"] == 8
    assert "maxConnections" not in client_extra["xmux"]
    assert client_extra["xmux"]["hMaxRequestTimes"] == "600-900"

    link = inbound_link(inbound, "203.0.113.10")
    parsed = parse_link(link)
    query = parse_qs(urlparse(link).query)
    link_extra = json.loads(parsed["params"]["extra"])
    assert parsed["host"] == "203.0.113.10"
    assert query["type"] == ["xhttp"]
    assert query["mode"] == ["packet-up"]
    assert query["path"] == ["/api/v2/stream"]
    assert query["host"] == ["cdn.example.com"]
    assert link_extra == client_extra

    restored = XrayInbound.from_dict(inbound.to_dict())
    assert restored.xhttp_options == inbound.xhttp_options
    assert restored.xhttp_mode == inbound.xhttp_mode
    client_json = client_config(inbound, inbound.clients[0], "203.0.113.10")
    assert client_json["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"] == client_extra

    daemon = json.loads(inbound_daemon_config(inbound))
    daemon_inbound = next(item for item in daemon["inbounds"] if item.get("tag") == inbound.tag)
    assert daemon_inbound["streamSettings"]["xhttpSettings"]["extra"] == server_extra
    full_config = config_json([inbound], api_enabled=False)
    assert full_config["inbounds"][0]["streamSettings"]["xhttpSettings"]["extra"] == server_extra


def test_xhttp_input_reaches_the_existing_panel_field_handler(tmp_path: Path) -> None:
    bot = make_bot(tmp_path)
    panel = XrayPanel(bot, bot.control)
    inbound = bot.state.xray.add(make_xhttp_inbound())
    padding_ctx = xhttp_input_context(inbound.id, "padding_bytes")
    panel.set_field("xr_path", padding_ctx, "128-512")
    assert inbound.xhttp_options["xPaddingBytes"] == "128-512"
    with pytest.raises(PanelError):
        panel.set_field("xr_path", padding_ctx, "0")

    session_ctx = xhttp_input_context(inbound.id, "session_table")
    panel.set_field("xr_path", session_ctx, "Base62")
    assert inbound.xhttp_options["sessionIDTable"] == "Base62"
    assert inbound.xhttp_options["sessionIDLength"] == "22-26"
    panel.set_field("xr_path", session_ctx, "")
    assert "sessionIDTable" not in inbound.xhttp_options
    assert "sessionIDLength" not in inbound.xhttp_options

    json_ctx = xhttp_input_context(inbound.id, "headers")
    with pytest.raises(PanelError, match="JSON"):
        panel.set_field("xr_path", json_ctx, "[]")


def test_xhttp_callback_routing_updates_the_mode_and_options(tmp_path: Path) -> None:
    bot = make_bot(tmp_path)
    panel = XrayPanel(bot, bot.control)
    inbound = bot.state.xray.add(make_xhttp_inbound())

    async def no_subscription_check() -> str:
        return ""

    setattr(panel, "verify_subscriptions_after_inbound_change", no_subscription_check)
    run(panel.route(1, 0, f"xr:xh:{inbound.id}:open:session"))
    assert "Session IDs" in bot.rendered[-1].to_html()

    run(panel.route(1, 0, f"xr:xh:{inbound.id}:set:mode:packet-up:home"))
    assert inbound.xhttp_mode == "packet-up"
    assert inbound.dirty is True

    run(panel.route(1, 0, f"xr:xh:{inbound.id}:toggle:noGRPCHeader::uplink"))
    assert inbound.xhttp_options["noGRPCHeader"] is True
    assert "saved" in bot.rendered[-1].to_html().lower()


def test_xhttp_catalog_audit_is_clean() -> None:
    assert i18n.check_catalogs() == []
