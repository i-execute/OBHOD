from __future__ import annotations

import pytest

from BOT.xrayrpc import CoreState, EGRESS_REPORT_LIMIT, parse_egress_report


def fixture_route(**kwargs):
    return {"tag": "in-1", "port": 443, "mode": "proxy", "outbound_id": 1, "endpoint_fingerprint": "a" * 64, **kwargs}


def fixture_runtime(routes=None, **kwargs):
    return {"status": "active", "autostart": True, "quarantined": False, "config": "valid",
            "routes": [fixture_route()] if routes is None else routes, **kwargs}


def test_egress_report_whitelists_exact_fields_and_keeps_fingerprint():
    raw = {"legacy": fixture_runtime([], password="fixture-secret"), "daemons": {
        "1": fixture_runtime([fixture_route(username="fixture-user", password="fixture-secret")], debug="fixture-secret")},
        "password": "fixture-secret"}
    state = CoreState.from_dict({"egress": raw})
    assert state.egress == {"legacy": fixture_runtime([]), "daemons": {"1": fixture_runtime()}}
    assert "fixture-secret" not in repr(state)
    assert "fixture-user" not in repr(state)


@pytest.mark.parametrize("route", [
    fixture_route(port=True), fixture_route(port=0), fixture_route(port=65536), fixture_route(tag="bad\ntag"),
    fixture_route(tag="x" * 129), fixture_route(outbound_id=True), fixture_route(outbound_id=None),
    fixture_route(mode="unknown"), fixture_route(endpoint_fingerprint="fixture-secret"),
    fixture_route(endpoint_fingerprint=""), fixture_route(mode="direct", endpoint_fingerprint="a" * 64),
])
def test_malformed_route_becomes_ambiguous_never_direct(route):
    parsed = parse_egress_report({"legacy": fixture_runtime([route]), "daemons": {}})
    assert parsed["legacy"]["config"] == "ambiguous"
    assert parsed["legacy"]["routes"] == []


@pytest.mark.parametrize("routes", [
    [fixture_route(), fixture_route(port=444)],
    [fixture_route(), fixture_route(tag="in-2", outbound_id=2)],
])
def test_duplicate_egress_identity_becomes_ambiguous(routes):
    parsed = parse_egress_report({"legacy": fixture_runtime(routes), "daemons": {}})
    assert parsed["legacy"]["config"] == "ambiguous"
    assert parsed["legacy"]["routes"] == []


@pytest.mark.parametrize("raw", [
    None, [], {}, {"legacy": fixture_runtime(status="unexpected"), "daemons": {}},
    {"legacy": fixture_runtime(autostart="false"), "daemons": {}},
    {"legacy": fixture_runtime(quarantined=1), "daemons": {}},
    {"legacy": fixture_runtime(config="unexpected"), "daemons": {}},
    {"legacy": fixture_runtime(), "daemons": {"01": fixture_runtime()}},
    {"legacy": fixture_runtime(), "daemons": {"2147483648": fixture_runtime()}},
    {"legacy": fixture_runtime([fixture_route()] * (EGRESS_REPORT_LIMIT + 1)), "daemons": {}},
])
def test_invalid_or_unbounded_report_is_not_authoritative(raw):
    assert parse_egress_report(raw) == {}


def test_legacy_missing_report_does_not_invent_direct_route():
    assert CoreState.from_dict({}).egress == {}
