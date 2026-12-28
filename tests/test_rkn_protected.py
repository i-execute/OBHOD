from __future__ import annotations

from types import SimpleNamespace

import pytest

from BOT import antiddos
from BOT.rkn_protected import overlaps_protected, protected_ips
from tests.fakes import make_bot


def test_protection_snapshot_canonical_and_only_explicit_endpoints():
    raw = {
        "ssh": {"host": "198.51.100.42"},
        "xray": {
            "sub_address": "203.0.113.8",
            "tunnel_address": "100.64.10.5",
            "tunnel_host": "trusted.example.test",
            "inbounds": [
                {"listen": "::", "socks5": {"enabled": True, "host": "::ffff:198.51.100.42"}},
                {"listen": "2001:db8::4", "socks5": {"enabled": False, "host": "203.0.113.99"}},
                {"listen": "0.0.0.0", "socks5": {"enabled": True, "host": "proxy.example.test"}},
            ],
        },
        "freeturn": {"config": {
            "host": "203.0.113.7", "connect": "[2001:db8::6]:443",
            "socks5": {"enabled": True, "host": "198.51.100.9"},
        }},
        "turn_scan": {"cidrs": ["0.0.0.0/0", "203.0.113.100"]},
        "last_probe": {"ip": "198.51.100.200"},
    }
    expected = ["100.64.10.5", "198.51.100.9", "198.51.100.42", "203.0.113.7", "203.0.113.8", "2001:db8::4", "2001:db8::6"]
    assert protected_ips(raw) == expected
    assert overlaps_protected("198.51.100.0/24", raw)
    assert overlaps_protected("::ffff:198.51.100.0/120", raw)
    assert overlaps_protected("2001:db8::/64", raw)
    assert not overlaps_protected("203.0.113.99", raw)
    assert not overlaps_protected("203.0.113.100", raw)
    assert not overlaps_protected("not-a-network", raw)


@pytest.mark.parametrize("value", ["proxy.example.test:443", "127.0.0.1:0", "http://198.51.100.1:443", "user@198.51.100.1:443", "[fe80::1%eth0]:443", "198.51.100.1:65536", "198.51.100.1:443/path"])
def test_connection_field_does_not_infer_or_resolve_arbitrary_hosts(value):
    assert protected_ips({"freeturn": {"config": {"connect": value}}}) == []


def test_object_and_mapping_snapshot_agree():
    record = SimpleNamespace(ssh=SimpleNamespace(), xray=SimpleNamespace(sub_address="203.0.113.7", tunnel_address="", inbounds=[]),
                             freeturn=SimpleNamespace(config=SimpleNamespace(connect="198.51.100.9:443", host="192.0.2.3", socks5=None)))
    assert protected_ips(record) == ["192.0.2.3", "198.51.100.9", "203.0.113.7"]


@pytest.mark.asyncio
async def test_manual_ban_rejects_network_containing_own_endpoint_but_can_remove_old_overlap(tmp_path):
    bot = make_bot(tmp_path)
    bot.state.xray.sub_address = "5.143.224.42"
    bot.state.ddos = antiddos.Policy().to_dict()
    bot.debug.ddos = None
    await bot.debug._mutate_ddos_entries(7, "manual_bans", "5.143.224.0/24", allow_private=False)
    assert bot.state.ddos["manual_bans"] == []
    assert bot.sent and bot.tr()("DDOS_PROTECTED_ENTRY") in bot.sent[-1].to_html()
    bot.state.ddos = antiddos.Policy(manual_bans=["5.143.224.0/24"]).to_dict()
    await bot.debug._mutate_ddos_entries(7, "manual_bans", "-5.143.224.0/24", allow_private=False)
    assert bot.state.ddos["manual_bans"] == []
    await bot.debug._mutate_ddos_entries(7, "manual_bans", "5.143.225.0/24", allow_private=False)
    assert bot.state.ddos["manual_bans"] == ["5.143.225.0/24"]
