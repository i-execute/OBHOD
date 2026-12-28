from __future__ import annotations

import asyncio
import gzip
import ipaddress
import json
import time
from pathlib import Path

import pytest

from BOT import fwguard, i18n
from tests.fakes import FakeFtControl, make_bot


@pytest.fixture(autouse=True)
def reset_cache():
    fwguard.clear()
    yield
    fwguard.clear()


def test_partial_asn_failure_never_publishes_or_reuses_old_success(monkeypatch):
    monkeypatch.setattr(fwguard, "fetch_asn", lambda *_args: (["87.240.128.0/18"], ""))
    assert fwguard.vk_cidrs()[0]
    monkeypatch.setattr(fwguard, "fetch_asn", lambda asn, *_args: ([], "unreachable") if asn == fwguard.ASNS[-1][0] else (["87.240.128.0/18"], ""))
    assert fwguard.vk_cidrs(use_cache=False) == ([], "unreachable")
    assert fwguard.vk_cidrs() == ([], "unreachable")


def test_cache_lists_not_mutable(monkeypatch):
    monkeypatch.setattr(fwguard, "fetch_asn", lambda *_args: (["87.240.128.0/18"], ""))
    returned, _ = fwguard.vk_cidrs()
    returned.clear()
    assert fwguard.vk_cidrs() == (["87.240.128.0/18"], "")


@pytest.mark.parametrize("bad", ["10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "192.0.2.0/24", "224.0.0.0/4", "240.0.0.0/4", "8.0.0.0/7", "87.240.128.9/18", "85.217.149.0/24"])
def test_unsafe_prefix_is_rejected_before_application(bad):
    assert fwguard.collapse([bad]) == []
    with pytest.raises(fwguard.GuardError):
        fwguard.join_cidrs(["87.240.128.0/18", bad])


def test_no_silent_truncation_or_overbroad_collapse():
    ips = [str(ipaddress.IPv4Network((int(ipaddress.IPv4Address("87.0.0.0")) + 2 * n, 32))) for n in range(513)]
    with pytest.raises(fwguard.GuardError):
        fwguard.join_cidrs(ips)
    with pytest.raises(fwguard.GuardError):
        fwguard.join_cidrs(["86.0.0.0/8", "87.0.0.0/8"])


@pytest.mark.parametrize("bad", [3, None, {"prefix": 3}, {"prefix": "not a prefix"}, {"prefix": "10.0.0.0/8"}])
def test_corrupt_mixed_response_not_usable(bad):
    payload = json.dumps({"data": {"prefixes": [{"prefix": "87.240.128.0/18"}, bad]}}).encode()
    assert fwguard.parse_prefixes(payload) == (["87.240.128.0/18"], False)


def test_resource_status_and_gzip_boundary():
    payload = b'{"status":"ok","status_code":200,"data":{"resource":"AS47542","prefixes":[{"prefix":"87.240.128.0/18"}]}}'
    assert fwguard.parse_prefixes(payload, 47541) == ([], False)
    assert fwguard.decode_body(gzip.compress(b"x" * (fwguard.MAX_BODY+1)), {"Content-Encoding":"gzip"}) == b""
    assert fwguard.decode_body(gzip.compress(b"hello")[:-3], {"Content-Encoding":"gzip"}) == b""
    assert fwguard.decode_body(b"x" * fwguard.MAX_BODY, {}) == b""
    assert fwguard.NoRedirect().redirect_request(None, None, 302, "", {}, "http://127.0.0.1/") is None


def test_debug_partial_lookup_retains_applied_and_no_apply(tmp_path: Path, monkeypatch):
    bot = make_bot(tmp_path)
    control = FakeFtControl()
    bot.freeturn.control = control
    bot.debug.vk = {"applied": ["87.240.128.0/18"], "guard":{"mode":"vk"}}
    monkeypatch.setattr(fwguard, "vk_cidrs", lambda **_kwargs: ([], "unreachable"))
    asyncio.run(bot.debug.route(1, 0, "dbg:vk:go"))
    assert bot.debug.vk["applied"] == ["87.240.128.0/18"]
    assert bot.debug.vk["removed"] == []
    assert bot.debug.vk["guard"] == {"mode":"vk"}
    asyncio.run(bot.debug.route(1, 0, "dbg:vk:apply"))
    assert not control.calls


def test_stale_debug_click_never_applies(tmp_path):
    bot = make_bot(tmp_path)
    control = FakeFtControl()
    bot.freeturn.control = control
    bot.state.freeturn.config.port = 56000
    bot.debug.vk = {"cidrs": ["87.240.128.0/18"], "checked_monotonic": time.monotonic() - fwguard.OK_TTL - 10}
    asyncio.run(bot.debug.route(1, 0, "dbg:vk:apply"))
    assert not control.calls


@pytest.mark.parametrize("mode", ["vk:yes", "closed:yes", "open"])
def test_ft_guard_refuses_other_service_port_before_lookup(tmp_path, monkeypatch, mode):
    bot = make_bot(tmp_path)
    control = FakeFtControl()
    bot.freeturn.control = control
    bot.freeturn.state.config.listen_port = bot.state.xray.api_port
    monkeypatch.setattr(fwguard, "vk_cidrs", lambda *_args: pytest.fail("must check ports first"))
    asyncio.run(bot.freeturn.route(1, 0, "ft:fw:"+mode))
    assert not control.calls
    assert i18n.t("FT_CODE_PORT_PROTECTED") in bot.rendered[-1].to_html()


@pytest.mark.parametrize("metadata", [{}, {"status":"ok"}, {"status_code":200}, {"status":"ok","status_code":200}])
def test_live_asn_fetch_requires_success_and_matching_resource(metadata):
    body=json.dumps({**metadata,"data":{"prefixes":[{"prefix":"87.240.128.0/18"}]}}).encode()
    assert fwguard.parse_prefixes(body, 47541) == ([], False)
