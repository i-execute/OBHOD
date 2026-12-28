from __future__ import annotations

import base64
import hashlib
import json
from types import SimpleNamespace
from urllib.parse import unquote, urlsplit

import pytest

from BOT import sub_names, subs
from BOT.socks5 import Socks5Config
from BOT.xray import XrayState, link_for, new_inbound


ADDRESS = "203.0.113.10"
MANUAL = "OBHOD My-Subscription"


def route(mode, status="up", country="NL", ip="8.8.8.8", fallback=False, revision=""):
    return SimpleNamespace(
        mode=mode,
        status=status,
        egress=SimpleNamespace(ip=ip, country=country) if ip else None,
        fallback_enabled=fallback,
        revision=revision,
    )


def added(state, port=443, proxy=False, name="Manual-Inbound"):
    inbound = new_inbound("vless", port, "raw", "none")
    inbound.enable = True
    inbound.remark = name
    inbound.make_client("owner")
    if proxy:
        inbound.socks5 = Socks5Config(enabled=True, host="198.51.100.40", port=1080)
    return state.add(inbound)


def entry(state):
    return next(iter(state.sub_registry(ADDRESS, [], title=MANUAL)["entries"].values()))


@pytest.mark.parametrize(
    ("snapshot", "configured", "expected"),
    [
        (None, False, "[PROXY OFF]"),
        (None, True, "[OFF]"),
        (route("proxy", country="DE"), True, "[PROXY ON] \U0001f1e9\U0001f1ea"),
        (route("proxy", country="DE", status="unknown"), True, "[OFF]"),
        (route("proxy", country="DE", status="down"), True, "[OFF]"),
        (route("off"), True, "[OFF]"),
        (route("direct", country="NL"), False, "[PROXY OFF] \U0001f1f3\U0001f1f1"),
        (route("direct", country="NL", fallback=True, status="down"), True, "[PROXY OFF] \U0001f1f3\U0001f1f1"),
        (route("direct", country="NL", fallback=False, status="down"), True, "[OFF]"),
        (route("proxy", country="DE", ip=""), True, "[PROXY ON]"),
        (route("direct", country="NL", ip="127.0.0.1"), False, "[PROXY OFF]"),
        (route("proxy", country="XX"), True, "[PROXY ON]"),
        (route("proxy", country="\u00df"), True, "[PROXY ON]"),
        (route("direct", country="N\u212a"), False, "[PROXY OFF]"),
        (route("direct", country="US", ip="224.0.0.1"), False, "[PROXY OFF]"),
        (route("direct", country="US", ip="2001:4860:4860::8888"), False, "[PROXY OFF]"),
        (route("proxy", country="DE"), False, "[OFF]"),
        (route("nonsense"), True, "[OFF]"),
    ],
)
def test_route_label(snapshot, configured, expected):
    label = sub_names.route_label(snapshot, proxy_configured=configured)
    assert label.prefix == expected


def test_transitions_update_only_presentation_and_preserve_path():
    state = XrayState()
    inbound = added(state, proxy=True)
    raw_link = link_for(inbound, inbound.clients[0], ADDRESS, inbound.port)
    first = entry(state)
    assert first["title"] == "[OFF] " + MANUAL
    revision = state.subscription_route_revision(inbound)
    matrix = [
        (route("proxy", country="DE", revision=revision), "[PROXY ON] \U0001f1e9\U0001f1ea"),
        (route("off", country="DE", revision=revision), "[OFF]"),
        (route("direct", status="down", country="NL", fallback=True, revision=revision), "[PROXY OFF] \U0001f1f3\U0001f1f1"),
        (route("proxy", country="US", revision=revision), "[PROXY ON] \U0001f1fa\U0001f1f8"),
    ]
    snapshots = []
    for snapshot, prefix in matrix:
        assert state.update_subscription_route(inbound.id, snapshot)
        assert not state.update_subscription_route(inbound.id, snapshot)
        current = entry(state)
        snapshots.append(current)
        assert current["title"] == prefix + " " + MANUAL
        assert current["path"] == first["path"]
        assert current["key"] == first["key"]
        assert current["links"][0].split("#")[0] == raw_link.split("#")[0]
        remark = unquote(urlsplit(current["links"][0]).fragment)
        assert remark.startswith(prefix + " Manual-Inbound")
        assert current["configs"][0]["remarks"] == remark
        assert current["configs"][0]["outbounds"] == first["configs"][0]["outbounds"]
        assert subs.decode(subs.payload_of(current["links"])) == current["links"]
    digests = {hashlib.sha256(json.dumps(item, sort_keys=True).encode()).hexdigest() for item in snapshots}
    assert len(digests) == len(matrix)
    assert inbound.remark == "Manual-Inbound"
    assert link_for(inbound, inbound.clients[0], ADDRESS, inbound.port) == raw_link
    assert "subscription_routes" not in state.to_dict()
    restarted = XrayState.from_dict(state.to_dict())
    assert entry(restarted)["title"] == "[OFF] " + MANUAL


def test_mixed_aggregate_does_not_invent_country_or_route():
    state = XrayState()
    one = added(state, proxy=True, name="Proxy")
    two = added(state, port=8443, name="Direct")
    state.update_subscription_route(one.id, route("proxy", country="DE"))
    state.update_subscription_route(two.id, route("direct", country="NL"))
    mixed = entry(state)
    assert mixed["title"] == "[MIXED] " + MANUAL
    fragments = [unquote(urlsplit(link).fragment) for link in mixed["links"]]
    assert fragments[0].startswith("[PROXY ON] \U0001f1e9\U0001f1ea Proxy")
    assert fragments[1].startswith("[PROXY OFF] \U0001f1f3\U0001f1f1 Direct")
    state.update_subscription_route(one.id, route("direct", country="NL", fallback=True))
    assert entry(state)["title"] == "[PROXY OFF] \U0001f1f3\U0001f1f1 " + MANUAL
    state.update_subscription_route(one.id, route("direct", country="DE", fallback=True))
    assert entry(state)["title"] == "[PROXY OFF] " + MANUAL
    two.enable = False
    assert entry(state)["title"] == "[PROXY OFF] \U0001f1e9\U0001f1ea " + MANUAL


def test_stale_route_snapshot_is_ignored_when_settings_change_or_id_reused():
    state = XrayState()
    old = added(state, proxy=True)
    revision = state.subscription_route_revision(old)
    snap = route("proxy", country="DE", revision=revision)
    assert state.update_subscription_route(old.id, snap)
    old.socks5.host = "198.51.100.99"
    assert entry(state)["title"] == "[OFF] " + MANUAL
    assert not state.update_subscription_route(old.id, snap)
    old.socks5.host = "198.51.100.40"
    assert state.invalidate_subscription_route(old.id)
    assert not state.invalidate_subscription_route(old.id)
    assert entry(state)["title"] == "[OFF] " + MANUAL
    ident = old.id
    assert state.remove(ident)
    fresh = added(state, proxy=True)
    assert fresh.id == ident
    assert not state.update_subscription_route(ident, snap)
    assert entry(state)["title"] == "[OFF] " + MANUAL


def test_names_remain_bounded_and_url_remarks_are_quoted_once():
    label = sub_names.RouteLabel(sub_names.PROXY_ON, "FR")
    name = "Manual 100%: \u0424\u0440\u0430\u043d\u0446\u0438\u044f"
    result = sub_names.decorated_link("vless://name@host:443?a=1#" + "%4d" + "anual%20100%25", label)
    assert unquote(urlsplit(result).fragment) == "[PROXY ON] \U0001f1eb\U0001f1f7 Manual 100%"
    assert len(sub_names.display_name("a" * 1000, label)) == sub_names.MAX_TITLE
    title = sub_names.display_name(name, label)
    assert title.endswith(name)
    assert base64.b64decode(base64.b64encode(title.encode("utf-8"))).decode("utf-8") == title
    assert sub_names.clean_text("a\r\n\x00\u202eb") == "ab"


@pytest.mark.parametrize("deadline", [0.0, float("nan"), float("inf"), True, "1000", 10 ** 400])
def test_bad_or_expired_health_deadline_cannot_publish_country(deadline, monkeypatch):
    monkeypatch.setattr("BOT.xray.monotonic", lambda: 10.0)
    state = XrayState()
    inbound = added(state, proxy=True)
    snapshot = route("proxy", country="NL")
    snapshot.valid_until = deadline
    assert not state.update_subscription_route(inbound.id, snapshot)
    assert entry(state)["title"] == "[OFF] " + MANUAL


def test_expired_health_snapshot_removes_flag_and_still_notifies_publication(monkeypatch):
    moment = [10.0]
    monkeypatch.setattr("BOT.xray.monotonic", lambda: moment[0])
    state = XrayState()
    inbound = added(state, proxy=True)
    snapshot = route("proxy", country="DE")
    snapshot.valid_until = 20.0
    assert state.update_subscription_route(inbound.id, snapshot)
    assert entry(state)["title"] == "[PROXY ON] \U0001f1e9\U0001f1ea " + MANUAL
    moment[0] = 20.0
    assert entry(state)["title"] == "[OFF] " + MANUAL
    unavailable = route("off")
    unavailable.valid_until = 40.0
    assert state.update_subscription_route(inbound.id, unavailable)
    assert not state.update_subscription_route(inbound.id, unavailable)


def test_refresh_of_same_route_extends_validity_without_republishing(monkeypatch):
    moment = [10.0]
    monkeypatch.setattr("BOT.xray.monotonic", lambda: moment[0])
    state = XrayState()
    inbound = added(state)
    initial = route("direct", country="NL")
    initial.valid_until = 20.0
    assert state.update_subscription_route(inbound.id, initial)
    moment[0] = 18.0
    refreshed = route("direct", country="NL")
    refreshed.valid_until = 30.0
    assert not state.update_subscription_route(inbound.id, refreshed)
    moment[0] = 25.0
    assert entry(state)["title"] == "[PROXY OFF] \U0001f1f3\U0001f1f1 " + MANUAL
    moment[0] = 31.0
    assert entry(state)["title"] == "[PROXY OFF] " + MANUAL


def test_one_consistent_route_timestamp_for_title_uri_and_json(monkeypatch):
    state = XrayState()
    inbound = added(state, proxy=True)
    snapshot = route("proxy", country="DE")
    snapshot.valid_until = 15.0
    monkeypatch.setattr("BOT.xray.monotonic", lambda: 10.0)
    state.update_subscription_route(inbound.id, snapshot)
    moments = iter([10.0, 20.0])
    monkeypatch.setattr("BOT.xray.monotonic", lambda: next(moments))
    current = entry(state)
    assert current["title"] == "[PROXY ON] \U0001f1e9\U0001f1ea " + MANUAL
    assert unquote(urlsplit(current["links"][0]).fragment) == current["configs"][0]["remarks"]
    assert entry(state)["title"] == "[OFF] " + MANUAL


def test_lazy_credential_creation_precedes_snapshot_fingerprint_check():
    state = XrayState()
    inbound = added(state, proxy=True)
    inbound.clients.clear()
    snap = route("proxy", country="DE")
    assert state.update_subscription_route(inbound.id, snap)
    assert state.subscription_route_label(inbound).status == sub_names.PROXY_ON
    current = entry(state)
    assert current["title"] == "[OFF] " + MANUAL
    assert inbound.clients
    assert unquote(urlsplit(current["links"][0]).fragment) == current["configs"][0]["remarks"]


def test_route_name_does_not_drop_a_valid_xhttp_subscription_at_link_size_boundary():
    state = XrayState()
    inbound = new_inbound("vless", 443, "xhttp", "none")
    inbound.enable = True
    inbound.make_client("owner")
    state.add(inbound)
    raw = ""
    for count in range(1, 33):
        inbound.xhttp_options = {"headers": {f"Header-{index}": "a" * 256 for index in range(count)}}
        full = link_for(inbound, inbound.clients[0], ADDRESS, inbound.port)
        if len(full) > subs.MAX_LINK:
            for size in range(256):
                inbound.xhttp_options["headers"][f"Header-{count - 1}"] = "a" * size
                candidate = link_for(inbound, inbound.clients[0], ADDRESS, inbound.port)
                if subs.MAX_LINK - 16 <= len(candidate) <= subs.MAX_LINK:
                    raw = candidate
                    break
            break
    assert raw and len(raw) <= subs.MAX_LINK
    state.update_subscription_route(inbound.id, route("direct", country="NL"))
    current = entry(state)
    assert current["title"] == "[PROXY OFF] \U0001f1f3\U0001f1f1 " + MANUAL
    assert len(current["links"]) == len(current["configs"]) == 1
    link = current["links"][0]
    assert len(link) <= subs.MAX_LINK
    assert link.split("#")[0] == raw.split("#")[0]
    assert unquote(urlsplit(link).fragment, errors="strict") == current["configs"][0]["remarks"]
    assert current["configs"][0]["remarks"].startswith("[PROXY OFF]")
    assert link_for(inbound, inbound.clients[0], ADDRESS, inbound.port) == raw


def test_impossibly_small_fragment_keeps_usable_original_link():
    head = "vless://" + "a" * (subs.MAX_LINK - len("vless://") - 2)
    raw = head + "#x"
    assert len(raw) == subs.MAX_LINK
    label = sub_names.RouteLabel(sub_names.PROXY_ON, "DE")
    assert sub_names.decorated_link(raw, label, max_length=subs.MAX_LINK) == raw


def test_unicode_fragment_budget_does_not_cut_a_percent_escape():
    head = "vless://qa@host:443?security=none"
    label = sub_names.RouteLabel(sub_names.PROXY_OFF, "NL")
    raw = head + "#" + "%E6%97%A5" * 8
    for limit in range(len(raw), len(raw) + 60):
        link = sub_names.decorated_link(raw, label, max_length=limit)
        assert len(link) <= limit
        assert link.split("#")[0] == head
        name = unquote(urlsplit(link).fragment, errors="strict")
        assert name.startswith("[PROXY OFF]")
        assert "\ufffd" not in name
