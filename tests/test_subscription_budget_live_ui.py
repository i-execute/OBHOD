from __future__ import annotations

import base64
import html
import json
from urllib.parse import unquote, urlsplit

import pytest

from BOT import sub_names, subs, xscreens
from BOT.socks5 import Socks5Config
from BOT.xray import link_for, new_inbound
from tests.fakes import make_bot
from tests.test_subscription_http_route_lifecycle import route, subscription_http as http_fixture

subscription_http = http_fixture


MANUAL = "\u65e5" * 20 + "\u042f" * 20
ALIAS_1 = "\u65e5" * 40
ALIAS_2 = "\u042f" * 40
HOST = "203.0.113.10"
DOMAIN = "sub-qa.test-tail.ts.net:10000"


def make_budget_inbound(state, name, port, user):
    inbound = new_inbound("vless", port, "xhttp", "none")
    inbound.enable = True
    inbound.remark = name
    inbound.make_client(user)
    inbound.socks5 = Socks5Config(True, "198.51.100.40", 1080)
    state.add(inbound)
    for count in range(1, 33):
        inbound.xhttp_options = {"headers": {f"Header-{index}": "a" * 256 for index in range(count)}}
        full = link_for(inbound, inbound.clients[0], HOST, port)
        if len(full) > subs.MAX_LINK:
            for size in range(256):
                inbound.xhttp_options["headers"][f"Header-{count - 1}"] = "a" * size
                candidate = link_for(inbound, inbound.clients[0], HOST, port)
                if subs.MAX_LINK - 4 <= len(candidate) <= subs.MAX_LINK:
                    return inbound, candidate
            break
    raise AssertionError("could not find valid link near the URI budget")


def test_two_extreme_xhttp_routes_and_localized_subscription_ui(subscription_http, tmp_path):
    h = subscription_http
    bot = make_bot(tmp_path / "bot")
    bot.cfg.env_path.write_text("BOT_TOKEN=1:ABC\nAPI_ID=5\nAPI_HASH=" + "a" * 32 + "\nADMIN_ID=7\nUNRELATED=keep\n", encoding="utf-8")
    state = bot.state.xray
    state.sub_enabled = True
    state.sub_address = HOST
    state.sub_port = bot.state.sub_port = h.port
    state.tunnel_enabled = True
    state.tunnel_host = DOMAIN
    bot.xray.set_subscription_tag(MANUAL)
    one, raw_one = make_budget_inbound(state, ALIAS_1, 443, "owner-one")
    two, raw_two = make_budget_inbound(state, ALIAS_2, 8443, "owner-two")
    originals = [raw_one, raw_two]
    path = None
    combinations = (
        (route("proxy", country="DE"), route("proxy", country="DE"), "[PROXY ON] \U0001f1e9\U0001f1ea", ("[PROXY ON]", "[PROXY ON]")),
        (route("direct", status="down", country="NL", fallback=True), route("off", status="down"), "[MIXED]", ("[PROXY OFF]", "[OFF]")),
        (route("off", status="down"), route("off", status="down"), "[OFF]", ("[OFF]", "[OFF]")),
        (route("proxy", country="DE"), route("proxy", country="NL"), "[PROXY ON]", ("[PROXY ON]", "[PROXY ON]")),
    )
    for r1, r2, title_prefix, prefixes in combinations:
        state.update_subscription_route(one.id, r1)
        state.update_subscription_route(two.id, r2)
        registry = state.sub_registry(HOST, title=bot.xray.subscription_title())
        registry["public_base"] = "https://" + DOMAIN
        entry = next(iter(registry["entries"].values()))
        if path is None:
            path = entry["path"]
        assert entry["path"] == path
        assert entry["title"] == title_prefix + " OBHOD " + MANUAL
        assert len(entry["title"]) <= sub_names.MAX_TITLE
        assert len(entry["links"]) == len(entry["configs"]) == 2
        for link, config, raw, prefix in zip(entry["links"], entry["configs"], originals, prefixes):
            assert len(link) <= subs.MAX_LINK
            assert link.split("#")[0] == raw.split("#")[0]
            name = unquote(urlsplit(link).fragment, errors="strict")
            assert name == config["remarks"] and name.startswith(prefix)
        temp = h.path.with_suffix(".budget")
        temp.write_text(json.dumps(registry, ensure_ascii=False), encoding="utf-8")
        temp.chmod(0o600)
        temp.replace(h.path)
        for suffix in ("", "/json", "/info"):
            status, headers, raw = h.fetch(path, suffix)
            assert status == 200
            assert base64.b64decode(headers["Profile-Title"].split(":", 1)[1]).decode() == entry["title"]
            if not suffix:
                assert base64.b64decode(raw).decode().splitlines() == entry["links"]
            elif suffix == "/json":
                assert [item["remarks"] for item in json.loads(raw)] == [item["remarks"] for item in entry["configs"]]
            else:
                assert json.loads(raw)["subTitle"] == entry["title"]
                assert json.loads(raw)["links"] == 2
        for language in ("en", "ru", "zh"):
            bot.state.language = language
            rendered = html.unescape(str(xscreens.subs_screen(bot.xray.view(), bot.xray.sub_rows())))
            assert entry["title"] in rendered
            assert "https://" + DOMAIN + path in rendered
    assert one.remark == ALIAS_1 and two.remark == ALIAS_2
    assert bot.xray.subscription_tag == MANUAL
    assert link_for(one, one.clients[0], HOST, 443) == raw_one
    assert link_for(two, two.clients[0], HOST, 8443) == raw_two
    assert "OBHOD_TAG=" + MANUAL + "\n" in bot.cfg.env_path.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_local_public_verification_refuses_stale_title_and_body(subscription_http, tmp_path, monkeypatch):
    h = subscription_http
    bot = make_bot(tmp_path / "bot")
    state = bot.state.xray
    state.sub_enabled = state.tunnel_enabled = True
    state.sub_address = HOST
    state.tunnel_host = DOMAIN
    state.sub_port = bot.state.sub_port = h.port
    inbound = new_inbound("vless", 23001, "raw", "none")
    inbound.enable = True
    inbound.make_client("owner")
    inbound.socks5 = Socks5Config(True, "198.51.100.40", 1080)
    state.add(inbound)
    state.update_subscription_route(inbound.id, route("proxy", country="DE"))

    def publish(registry=None):
        if registry is None:
            registry = state.sub_registry(HOST, title=bot.xray.subscription_title())
        registry["public_base"] = "https://" + DOMAIN
        temp = h.path.with_suffix(".verify")
        temp.write_text(json.dumps(registry), encoding="utf-8")
        temp.chmod(0o600)
        temp.replace(h.path)
        return next(iter(registry["entries"].values()))

    first = publish()
    expected_url = "https://" + DOMAIN + first["path"]
    original_validate = subs.validate_public_subscription
    observed = []

    def validate(url, links, title):
        assert url == expected_url
        observed.append((links, title))
        return original_validate(f"http://127.0.0.1:{h.port}" + first["path"], links, title=title)

    monkeypatch.setattr(subs, "validate_public_subscription", validate)
    assert await bot.xray.check_public_subscriptions() == (["Tailscale"], [])
    state.update_subscription_route(inbound.id, route("off", status="down"))
    for language in ("en", "ru", "zh"):
        bot.state.language = language
        assert await bot.xray.check_public_subscriptions() == ([], [bot.xray.tr()("SUBS_CHECK_HTTP", label="Tailscale", status=200)])
    current = publish()
    assert await bot.xray.check_public_subscriptions() == (["Tailscale"], [])
    assert current["title"].startswith("[OFF]") and current["path"] == first["path"]
    bad = state.sub_registry(HOST, title=bot.xray.subscription_title())
    next(iter(bad["entries"].values()))["title"] = first["title"]
    publish(bad)
    assert await bot.xray.check_public_subscriptions() == ([], [bot.xray.tr()("SUBS_CHECK_HTTP", label="Tailscale", status=200)])
    assert len(observed) == 6


def test_long_fragment_can_be_trimmed_when_transport_head_fits():
    head = "vless://synthetic@host.invalid:443?" + "a" * 4030
    original = head + "#" + "%E6%97%A5" * 40
    assert len(original) > subs.MAX_LINK and len(head) < subs.MAX_LINK
    result = sub_names.decorated_link(original, sub_names.RouteLabel("[PROXY ON]", "DE"), max_length=subs.MAX_LINK)
    assert len(result) <= subs.MAX_LINK
    assert result.split("#")[0] == head
    assert unquote(urlsplit(result).fragment, errors="strict").startswith("[PROXY ON]")


def test_json_only_profiles_keep_honest_group_and_keyed_endpoints(subscription_http):
    h = subscription_http
    state = h.state
    item = new_inbound("vless", 443, "xhttp", "none")
    item.enable = True
    item.remark = "large-config"
    item.make_client("large-owner")
    item.socks5 = Socks5Config(True, "198.51.100.40", 1080)
    item.xhttp_options = {"headers": {f"Header-{index}": "a" * 256 for index in range(32)}}
    state.add(item)
    assert len(link_for(item, item.clients[0], HOST, 443).partition("#")[0]) > subs.MAX_LINK
    state.update_subscription_route(item.id, route("proxy", country="DE"))
    normal = new_inbound("vless", 8443, "raw", "none")
    normal.enable = True
    normal.make_client("normal-owner")
    state.add(normal)
    state.update_subscription_route(normal.id, route("direct", country="NL"))
    entry = h.publish()
    assert entry["title"].startswith("[MIXED]")
    assert len(entry["links"]) == 1 and len(entry["configs"]) == 2
    status, _, raw = h.fetch(entry["path"], "/info")
    assert status == 200 and json.loads(raw)["textCount"] == 1 and json.loads(raw)["configCount"] == 2
    normal.enable = False
    entry = h.publish()
    assert entry["title"].startswith("[PROXY ON]")
    assert len(entry["links"]) == 0 and len(entry["configs"]) == 1
    status, headers, raw = h.fetch(entry["path"])
    assert status == 406 and headers["Cache-Control"] == "no-store"
    assert raw == b"use the JSON subscription format\n"
    assert h.fetch(entry["path"], method="HEAD")[0::2] == (406, b"")
    assert h.fetch(entry["path"][:-64] + "z" * 64)[0] == 404
    status, _, raw = h.fetch(entry["path"], "/json")
    assert status == 200 and json.loads(raw) == entry["configs"]
    status, _, raw = h.fetch(entry["path"], "/info")
    assert status == 200 and json.loads(raw)["textCount"] == 0 and json.loads(raw)["configCount"] == 1
    assert h.fetch(entry["path"][:-64] + "z" * 64, "/json")[0] == 404
    item.enable = False
    entry = h.publish()
    assert h.fetch(entry["path"], "/json")[0] == 404


def test_subscription_screen_only_offers_json_when_no_text_profiles(tmp_path):
    bot = make_bot(tmp_path / "bot")
    state = bot.state.xray
    state.sub_enabled = state.tunnel_enabled = True
    state.sub_address = HOST
    state.tunnel_host = DOMAIN
    one = new_inbound("vless", 443, "xhttp", "none")
    one.enable = True
    one.make_client("large-owner")
    one.xhttp_options = {"headers": {f"Header-{index}": "a" * 256 for index in range(32)}}
    state.add(one)
    normal = new_inbound("vless", 8443, "raw", "none")
    normal.enable = True
    normal.make_client("normal-owner")
    state.add(normal)
    path = bot.xray.sub_bundle(HOST).path()
    url = "https://" + DOMAIN + path
    for language in ("en", "ru", "zh"):
        bot.state.language = language
        t = bot.xray.tr()
        normal.enable = True
        screen = html.unescape(xscreens.subs_screen(bot.xray.view(), bot.xray.sub_rows()).to_html())
        assert t("XR_SUBS_JSON_ONLY_NOTE", text=1, configs=2) in screen
        assert ">" + t("SUB_COPY") + "<" in screen and t("XR_SUBS_JSON_COPY") in screen
        assert url + "/json" in screen
        normal.enable = False
        screen = html.unescape(xscreens.subs_screen(bot.xray.view(), bot.xray.sub_rows()).to_html())
        assert t("XR_SUBS_JSON_ONLY_NOTE", text=0, configs=1) in screen
        assert ">" + t("SUB_COPY") + "<" not in screen and t("XR_SUBS_JSON_COPY") in screen
        assert url + "/json" in screen
        one.enable = False
        normal.enable = True
        screen = html.unescape(xscreens.subs_screen(bot.xray.view(), bot.xray.sub_rows()).to_html())
        assert t("XR_SUBS_JSON_COPY") not in screen
        assert t("SUB_COPY") in screen
        one.enable = True
