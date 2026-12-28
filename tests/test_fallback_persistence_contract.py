from __future__ import annotations

import json
import shlex
import shutil
import sys
from pathlib import Path

import pytest

from BOT.freeturn import FtConfig
from BOT.socks5 import Socks5Config
from BOT.store import State, Store, StoreError
from BOT.xray import new_inbound
from tests.test_installer_transaction import fixture, shell


def proxy(fallback: bool = False, active: str = "") -> Socks5Config:
    return Socks5Config(
        enabled=True, host="198.51.100.10", port=1080,
        username="fixture-user", password="fixture-secret",
        udp_supported=True, fallback_enabled=fallback, active_mode=active,
    )


def configured_state() -> State:
    state = State()
    inbound = new_inbound("vless", 15443, "raw", "reality")
    inbound.make_client("owner")
    inbound.socks5 = proxy()
    state.xray.add(inbound)
    state.xray.sub_address = "203.0.113.8"
    state.xray.sub_port = state.sub_port = 45678
    state.xray.tunnel_enabled = True
    state.xray.tunnel_host = "obhod.tail1234.ts.net:8443"
    state.freeturn.config = FtConfig(egress="proxy", socks5=proxy())
    return state


def stored_proxies(raw: dict) -> tuple[dict, dict]:
    return raw["xray"]["inbounds"][0]["socks5"], raw["freeturn"]["config"]["socks5"]


def set_legacy_state(path: Path, state: State) -> bytes:
    raw = state.to_dict()
    for item in stored_proxies(raw):
        item.pop("fallback_enabled", None)
        item.pop("active_mode", None)
    body = json.dumps(raw, ensure_ascii=True).encode()
    path.write_bytes(body)
    path.chmod(0o600)
    return body


def test_legacy_proxy_policy_defaults_to_no_fallback_without_losing_state(tmp_path):
    store = Store(tmp_path / "state.json")
    state = configured_state()
    before = state.xray.ensure_sub_all()
    raw_body = set_legacy_state(store.path, state)
    migrated = store.load()
    assert store.path.read_bytes() == raw_body
    assert migrated.xray.ensure_sub_all() == before
    for actual in (migrated.xray.inbounds[0].socks5, migrated.freeturn.config.socks5):
        assert actual.enabled is True
        assert actual.fallback_enabled is False
        assert actual.effective_mode == "proxy"
        assert actual.password == "fixture-secret"
    store.save(migrated)
    saved = json.loads(store.path.read_bytes())
    for item in stored_proxies(saved):
        assert item["fallback_enabled"] is False
    assert migrated.xray.sub_port == 45678
    assert migrated.xray.public_base() == "https://obhod.tail1234.ts.net:8443"


@pytest.mark.parametrize("xray_allowed,ft_allowed", ((False, False), (False, True), (True, False), (True, True)))
def test_independent_fallback_choices_survive_save_restart_and_resave(tmp_path, xray_allowed, ft_allowed):
    store = Store(tmp_path / "state.json")
    state = configured_state()
    state.xray.inbounds[0].socks5 = proxy(xray_allowed, "direct" if xray_allowed else "off")
    state.freeturn.config.socks5 = proxy(ft_allowed, "direct" if ft_allowed else "off")
    store.save(state)
    for _ in range(4):
        loaded = store.load()
        assert loaded.xray.inbounds[0].socks5.fallback_enabled is xray_allowed
        assert loaded.freeturn.config.socks5.fallback_enabled is ft_allowed
        assert loaded.xray.inbounds[0].socks5.effective_mode == ("direct" if xray_allowed else "off")
        assert loaded.freeturn.config.socks5.effective_mode == ("direct" if ft_allowed else "off")
        assert loaded.freeturn.config.egress == "proxy"
        store.save(loaded)
    assert store.path.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("target", (0, 1))
@pytest.mark.parametrize("unsafe", ("true", "false", 1, None, [], {}))
def test_store_rejects_malformed_fallback_authorization_without_rewriting(tmp_path, target, unsafe):
    store = Store(tmp_path / "state.json")
    state = configured_state()
    raw = state.to_dict()
    stored_proxies(raw)[target]["fallback_enabled"] = unsafe
    stored_proxies(raw)[target]["active_mode"] = "direct"
    body = json.dumps(raw).encode()
    store.path.write_bytes(body)
    store.path.chmod(0o600)
    with pytest.raises(StoreError):
        store.load()
    assert store.path.read_bytes() == body


@pytest.mark.parametrize("target", (0, 1))
def test_persisted_direct_requires_explicit_fallback_permission(tmp_path, target):
    store = Store(tmp_path / "state.json")
    raw = configured_state().to_dict()
    selected = stored_proxies(raw)[target]
    selected["active_mode"] = "direct"
    selected["fallback_enabled"] = False
    body = json.dumps(raw).encode()
    store.path.write_bytes(body)
    store.path.chmod(0o600)
    with pytest.raises(StoreError):
        store.load()
    assert store.path.read_bytes() == body


@pytest.mark.parametrize("legacy", (False, True))
def test_offline_installer_upgrade_validates_and_preserves_exact_proxy_policy(tmp_path, legacy):
    prefix, source, state_dir, cli, env = fixture(tmp_path)
    shutil.rmtree(source / "BOT")
    shutil.copytree(Path(__file__).resolve().parents[1] / "BOT", source / "BOT", ignore=shutil.ignore_patterns("__pycache__"))
    store = Store(state_dir / "state.json")
    state = configured_state()
    state.xray.ensure_sub_all()
    if legacy:
        original = set_legacy_state(store.path, state)
    else:
        state.xray.inbounds[0].socks5 = proxy(True, "direct")
        state.freeturn.config.socks5 = proxy(False, "off")
        store.path.unlink()
        store.save(state)
        original = store.path.read_bytes()
    result = shell(tmp_path, f"SKIP_DEPS=1\nPYTHON_BIN={shlex.quote(sys.executable)}\nprepare_payload\ninstall_payload\ncommit_install", prefix, source, state_dir, cli, env)
    assert result.returncode == 0, result.stderr
    assert store.path.read_bytes() == original
    restored = store.load()
    assert restored.xray.inbounds[0].socks5.fallback_enabled is not legacy
    assert restored.freeturn.config.socks5.fallback_enabled is False
    assert restored.xray.sub_port == 45678
    assert restored.xray.ensure_sub_all() == state.xray.ensure_sub_all()
    assert "fixture-secret" not in result.stderr + result.stdout


@pytest.mark.parametrize("target", (0, 1))
def test_offline_installer_refuses_unauthorized_direct_route_preserving_state(tmp_path, target):
    prefix, source, state_dir, cli, env = fixture(tmp_path)
    shutil.rmtree(source / "BOT")
    shutil.copytree(Path(__file__).resolve().parents[1] / "BOT", source / "BOT", ignore=shutil.ignore_patterns("__pycache__"))
    store = Store(state_dir / "state.json")
    raw = configured_state().to_dict()
    selected = stored_proxies(raw)[target]
    selected["active_mode"] = "direct"
    selected["fallback_enabled"] = False
    original = json.dumps(raw).encode()
    store.path.write_bytes(original)
    store.path.chmod(0o600)
    result = shell(tmp_path, f"SKIP_DEPS=1\nPYTHON_BIN={shlex.quote(sys.executable)}\nprepare_payload\ninstall_payload\ncommit_install", prefix, source, state_dir, cli, env)
    assert result.returncode == 1
    assert "staged runtime rejected" in result.stderr
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"
    assert store.path.read_bytes() == original
    assert env.read_text() == "old-config"
    assert "fixture-secret" not in result.stderr + result.stdout
