from __future__ import annotations

import json
import os
import stat

import pytest
from pathlib import Path

from BOT import i18n
from BOT.store import SCHEMA, State, Store, StoreError
from BOT.xray import XrayState, new_inbound


def test_state_roundtrip() -> None:
    state = State(xray=XrayState())
    state.ssh.port = 2200
    state.admin_id = 999
    state.log_tail = 500
    state.hostname = "node-a"
    state.sub_port = 2097
    state.cloudflared.installed = True
    state.cloudflared.service = "active"
    state.cloudflared.url = "https://short.trycloudflare.com"
    state.xray.sub_address = "vpn.example.org"
    state.xray.log_level = "debug"
    inbound = new_inbound("vless", 443, "xhttp", "tls")
    inbound.make_client("owner")
    state.xray.add(inbound)
    clone = State.from_dict(state.to_dict())
    assert clone.ssh.port == 2200
    assert clone.admin_id == 999
    assert clone.log_tail == 500
    assert clone.hostname == "node-a"
    assert clone.sub_port == 2097
    assert clone.cloudflared.active and clone.cloudflared.url == "https://short.trycloudflare.com"
    assert clone.xray.sub_address == "vpn.example.org"
    assert clone.xray.log_level == "debug"
    assert clone.xray.inbounds[0].network == "xhttp"
    assert clone.xray.inbounds[0].clients[0].email == "owner"
    assert len(clone.xray.inbounds[0].clients[0].sub_key) == 64


def test_state_from_empty_dict() -> None:
    state = State.from_dict(None)
    assert state.ssh.port == 22
    assert state.log_tail == 200
    assert state.sub_port == 2096
    assert state.xray.inbounds == []
    assert state.xray.version == "latest"
    assert state.xray.install_version() == "latest"
    assert state.xray.pinned().startswith("v26")


def test_save_and_load_permissions(tmp_path: Path) -> None:
    store = Store(tmp_path / "nested" / "state.json")
    state = State()
    state.ssh.port = 2222
    store.save(state)
    assert store.path.is_file()
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(store.path.parent).st_mode) == 0o700
    again = store.load()
    assert again.ssh.port == 2222
    raw = json.loads(store.path.read_text())
    assert raw["ssh"]["port"] == 2222
    assert raw["xray"]["inbounds"] == []
    assert raw["schema"] == SCHEMA


def test_language_roundtrip(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.json")
    state = State()
    assert state.language == i18n.DEFAULT_LANGUAGE
    state.language = "zh"
    store.save(state)
    again = store.load()
    assert again.language == "zh"
    assert again.to_dict()["language"] == "zh"


def test_language_falls_back_to_default(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    path.write_text('{"language": "klingon"}', encoding="utf-8")
    assert Store(path).load().language == i18n.DEFAULT_LANGUAGE
    path.write_text('{"language": "ru-RU"}', encoding="utf-8")
    assert Store(path).load().language == "ru"


def test_load_missing_and_broken(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.json")
    assert store.load().ssh.port == 22
    store.path.write_text("{broken")
    with pytest.raises(StoreError, match="existing state file is invalid"):
        store.load()
    assert store.path.read_text() == "{broken"
    store.path.write_text(json.dumps({"ssh": {"port": 2222}}))
    assert store.load().ssh.port == 2222
    store.path.write_text(json.dumps({"ssh": {"port": 0}}))
    assert store.load().ssh.port == 22
    store.path.write_text(json.dumps({"ssh": {"password": "pw"}}))
    assert not hasattr(store.load().ssh, "password")
    store.path.write_text(json.dumps(["not", "a", "dict"]))
    with pytest.raises(StoreError, match="existing state file is invalid"):
        store.load()


def test_save_is_atomic_and_leaves_no_temp_files(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.json")
    state = State()
    for index in range(5):
        state.log_tail = 100 + index
        store.save(state)
    leftovers = [item.name for item in tmp_path.iterdir() if item.name not in {"state.json", store.marker_path.name}]
    assert leftovers == []
    assert store.load().log_tail == 104


def test_save_overwrites_previous_content(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.json")
    first = State()
    first.ssh.port = 2222
    store.save(first)
    second = State()
    second.ssh.port = 2223
    store.save(second)
    body = store.path.read_text()
    assert "2222" not in body
    assert "2223" in body


def test_sub_port_syncs_into_xray_state(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.json")
    state = State()
    state.sub_port = 2100
    store.save(state)
    assert store.load().xray.sub_port == 2100


def test_scanner_and_config_settings_roundtrip(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.json")
    state = State()
    state.xray.scan_candidates = ["a:443", "b:443"]
    state.xray.scan_sni = "www.google.com"
    state.xray.scan_xver = 2
    state.xray.api_port = 63000
    state.xray.access_log = "/tmp/access.log"
    state.xray.dns_servers = ["1.1.1.1"]
    store.save(state)
    again = store.load()
    assert again.xray.scan_candidates == ["a:443", "b:443"]
    assert again.xray.scan_sni == "www.google.com"
    assert again.xray.scan_xver == 2
    assert again.xray.api_port == 63000
    assert again.xray.access_log == "/tmp/access.log"
    assert again.xray.dns_servers == ["1.1.1.1"]


def test_turn_scan_state_roundtrips(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.json")
    state = State()
    state.turn_scan.cidrs = ["8.8.8.8", "85.217.140.0/24"]
    state.turn_scan.scanned_at = 100
    state.turn_scan.next_scan_at = 10900
    state.turn_scan.error = ""
    store.save(state)
    restored = store.load().turn_scan
    assert restored.cidrs == ["8.8.8.8"]
    assert restored.scanned_at == 100
    assert restored.next_scan_at == 10900


def test_config_defaults_survive_an_old_state_file(tmp_path: Path) -> None:
    from BOT.xray import API_PORT, DEFAULT_ACCESS_LOG, DEFAULT_METRICS

    path = tmp_path / "state.json"
    path.write_text('{"schema": 5, "xray": {"inbounds": []}}', encoding="utf-8")
    state = Store(path).load()
    assert state.xray.api_port == API_PORT
    assert state.xray.access_log == DEFAULT_ACCESS_LOG
    assert state.xray.metrics == DEFAULT_METRICS
    assert state.xray.api_enabled is True
    assert state.xray.scan_candidates == []
    assert state.xray.candidates() == []


def test_language_survives_a_roundtrip(tmp_path: Path) -> None:
    path = tmp_path / "state.json"
    store = Store(path)
    state = State()
    assert state.language == "en"
    store.save(state)
    assert Store(path).load().language == "en"
    state.language = "zh"
    store.save(state)
    assert Store(path).load().language == "zh"
    state.language = "ZH-hans"
    store.save(state)
    assert Store(path).load().language == "zh"


def test_a_long_client_name_keeps_its_traffic_baseline(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.json")
    state = State(xray=XrayState())
    name = "a" * 30 + "-tail-one"
    state.traffic = {name: {"rx": 10, "tx": 20, "%s" % name: 1}}
    store.save(state)
    again = store.load()
    assert name in again.traffic
    assert again.traffic[name]["rx"] == 10


def test_two_names_with_the_same_prefix_never_merge(tmp_path: Path) -> None:
    store = Store(tmp_path / "state.json")
    state = State(xray=XrayState())
    prefix = "b" * 32
    state.traffic = {prefix + "-one": {"rx": 1}, prefix + "-two": {"rx": 2}}
    store.save(state)
    again = store.load()
    assert len(again.traffic) == 2
    assert again.traffic[prefix + "-one"]["rx"] == 1
    assert again.traffic[prefix + "-two"]["rx"] == 2


def test_egress_credentials_roundtrip_and_private_state(tmp_path: Path) -> None:
    from BOT.socks5 import Socks5Config

    store = Store(tmp_path / "state.json")
    state = State()
    first = state.xray.add(new_inbound("vless", 443, "raw", "tls"))
    second = state.xray.add(new_inbound("vless", 444, "raw", "tls"))
    first, second = state.xray.inbounds
    first.socks5 = Socks5Config(enabled=True, host="proxy.example.test", port=4242, username="fixture", password="synthetic-test-secret")
    state.freeturn.config.egress = "proxy"
    state.freeturn.config.socks5 = Socks5Config(enabled=True, host="freeturn.example.test", port=4243, username="fixture", password="synthetic-ft-secret")
    store.save(state)
    recovered = store.load()
    assert recovered.xray.inbounds[0].socks5.to_dict() == first.socks5.to_dict()
    assert recovered.xray.inbounds[1].socks5.enabled is False
    assert recovered.freeturn.config.socks5.to_dict() == state.freeturn.config.socks5.to_dict()
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(store.path.parent).st_mode) == 0o700
    assert "synthetic-test-secret" not in repr(recovered)
    assert "synthetic-ft-secret" not in repr(recovered)
    second.socks5.password = ""
    state.xray.inbounds.remove(first)
    store.save(state)
    assert "synthetic-test-secret" not in store.path.read_text()


@pytest.mark.parametrize("raw", [
    {"xray": {"inbounds": [{"id": 1, "socks5": {"enabled": True, "host": "proxy.example.test", "port": 0}}]}},
    {"xray": {"inbounds": [{"id": 1, "socks5": {"enabled": "true", "host": "proxy.example.test", "port": 1080}}]}},
    {"xray": {"inbounds": [{"id": 1, "socks5": {"host": "proxy.example.test", "port": 1080}}]}},
    {"xray": {"inbounds": [{"id": 1, "socks5": {"enabled": True, "host": "proxy.example.test", "port": 1080, "username": "fixture", "password": None}}]}},
    {"xray": {"inbounds": None}},
    {"freeturn": {"config": {"egress": "prox", "socks5": {"enabled": True}}}},
    {"freeturn": {"config": {"egress": "proxy", "socks5": {"enabled": False}}}},
    {"freeturn": {"config": {"egress": "direct", "socks5": {"enabled": True}}}},
    {"freeturn": {"config": {"egress": "proxy"}}},
    {"xray": {"inbounds": [{"id": 1, "port": 443, "socks5": {"enabled": True, "host": "proxy.example.test", "port": 1080}}, {"id": 1, "port": 444}]}},
    {"xray": {"inbounds": [{"id": 1, "port": 443, "socks5": {"enabled": True, "host": "proxy.example.test", "port": 1080}}, {"id": 2, "port": 443}]}},
    {"xray": {"inbounds": [{"id": 1, "port": 443, "tag": "shared", "socks5": {"enabled": True, "host": "proxy.example.test", "port": 1080}}, {"id": 2, "port": 444, "tag": "shared"}]}},
    {"xray": {"inbounds": [{"id": 1, "port": 443, "socks5": {"enabled": True, "host": "proxy.example.test", "port": 1080, "username": "fixture", "password": "a" * 256}}]}},
    {"freeturn": {"config": {"egress": "proxy", "backend": "external", "socks5": {"enabled": True, "host": "proxy.example.test", "port": 1080}}}},
    {"freeturn": {"config": {"egress": "proxy", "wg_net": "10.20.30.0/31", "socks5": {"enabled": True, "host": "proxy.example.test", "port": 1080}}}},
])
def test_malformed_egress_state_never_loads_as_direct(tmp_path: Path, raw: dict) -> None:
    store = Store(tmp_path / "state.json")
    content = json.dumps(raw)
    store.path.write_text(content)
    with pytest.raises(StoreError):
        store.load()
    assert store.path.read_text() == content


@pytest.mark.parametrize("raw", ['{"xray":{},"xray":{"inbounds":[]}}', '{"schema": NaN}'])
def test_ambiguous_state_never_loads(tmp_path: Path, raw: str) -> None:
    store = Store(tmp_path / "state.json")
    store.path.write_text(raw)
    with pytest.raises(StoreError):
        store.load()
    assert store.path.read_text() == raw


def test_state_rejects_symlink_without_reading_or_chmodding_target(tmp_path: Path) -> None:
    target = tmp_path / "target.json"
    target.write_text('{"ssh":{"port":2222}}')
    target.chmod(0o644)
    store = Store(tmp_path / "state.json")
    store.path.symlink_to(target)
    with pytest.raises(StoreError):
        store.load()
    assert stat.S_IMODE(target.stat().st_mode) == 0o644


def test_failed_atomic_replace_keeps_old_private_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = Store(tmp_path / "state.json")
    first = State()
    first.ssh.port = 2222
    store.save(first)
    old = store.path.read_bytes()
    second = State()
    second.ssh.port = 2223

    def fail(*args, **kwargs):
        raise OSError("synthetic-sensitive-error")

    monkeypatch.setattr("BOT.store.os.replace", fail)
    with pytest.raises(StoreError) as caught:
        store.save(second)
    assert "synthetic-sensitive-error" not in str(caught.value)
    assert store.path.read_bytes() == old
    assert set(tmp_path.iterdir()) == {store.path, store.marker_path}
