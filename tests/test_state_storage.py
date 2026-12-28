from __future__ import annotations

import json
import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from BOT import store as state_module
from BOT.store import INITIALIZED_MARKER, State, Store, StoreError


def test_legacy_or_fresh_reads_do_not_create_marker_or_change_permissions(tmp_path: Path):
    missing = Store(tmp_path / "nested" / "state.json")
    assert missing.load().ssh.port == 22
    assert not missing.path.parent.exists()
    legacy = Store(tmp_path / "state.json")
    legacy.path.write_text('{"ssh":{"port":2222}}')
    legacy.path.chmod(0o644)
    assert legacy.load().ssh.port == 2222
    assert stat.S_IMODE(legacy.path.stat().st_mode) == 0o644
    assert not legacy.marker_path.exists()


def test_initialized_state_disappearance_fails_closed_until_restored(tmp_path: Path):
    store = Store(tmp_path / "state.json")
    state = State()
    state.ssh.port = 2222
    store.save(state)
    backup = store.path.read_bytes()
    assert store.marker_path.read_bytes() == INITIALIZED_MARKER
    assert stat.S_IMODE(store.marker_path.stat().st_mode) == 0o600
    store.path.unlink()
    with pytest.raises(StoreError, match="initialized state file is missing"):
        store.load()
    with pytest.raises(StoreError, match="initialized state file is missing"):
        store.save(State())
    assert store.marker_path.exists() and not store.path.exists()
    store.path.write_bytes(backup)
    store.path.chmod(0o600)
    assert store.load().ssh.port == 2222


def test_explicit_purge_of_whole_directory_allows_fresh_install(tmp_path: Path):
    store = Store(tmp_path / "state" / "state.json")
    store.save(State())
    store.path.unlink()
    store.marker_path.unlink()
    store.path.parent.rmdir()
    assert store.load().ssh.port == 22
    assert not store.path.parent.exists()


def test_marker_is_not_published_if_state_replace_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    store = Store(tmp_path / "state.json")

    def fail(*args, **kwargs):
        raise OSError("fixture failure")

    monkeypatch.setattr(state_module.os, "replace", fail)
    with pytest.raises(StoreError):
        store.save(State())
    assert not store.path.exists() and not store.marker_path.exists()
    assert not list(tmp_path.iterdir())


def test_marker_publication_failure_never_erases_committed_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    store = Store(tmp_path / "state.json")
    state = State()
    state.ssh.port = 2222
    link = os.link

    def fail(*args, **kwargs):
        raise OSError("fixture failure")

    monkeypatch.setattr(state_module.os, "link", fail)
    with pytest.raises(StoreError):
        store.save(state)
    assert store.path.is_file() and not store.marker_path.exists()
    assert store.load().ssh.port == 2222
    monkeypatch.setattr(state_module.os, "link", link)
    store.save(state)
    assert store.marker_path.read_bytes() == INITIALIZED_MARKER


@pytest.mark.parametrize("kind", ["symlink", "hardlink"])
def test_save_and_load_refuse_unsafe_existing_state_without_overwriting_target(tmp_path: Path, kind: str):
    target = tmp_path / "outside"
    target.write_text('{"ssh":{"port":2222}}')
    store = Store(tmp_path / "state.json")
    if kind == "symlink":
        store.path.symlink_to(target)
    else:
        store.path.hardlink_to(target)
    with pytest.raises(StoreError):
        store.load()
    with pytest.raises(StoreError):
        store.save(State())
    assert target.read_text() == '{"ssh":{"port":2222}}'
    assert not store.marker_path.exists()


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "malformed", "wide-mode"])
def test_unsafe_marker_never_allows_fresh_or_overwrites_existing_state(tmp_path: Path, kind: str):
    store = Store(tmp_path / "state.json")
    store.path.write_text('{"ssh":{"port":2222}}')
    target = tmp_path / "outside"
    target.write_bytes(INITIALIZED_MARKER)
    target.chmod(0o600)
    if kind == "symlink":
        store.marker_path.symlink_to(target)
    elif kind == "hardlink":
        store.marker_path.hardlink_to(target)
    else:
        store.marker_path.write_bytes(b"wrong" if kind == "malformed" else INITIALIZED_MARKER)
        store.marker_path.chmod(0o600 if kind == "malformed" else 0o644)
    with pytest.raises(StoreError):
        store.load()
    with pytest.raises(StoreError):
        store.save(State())
    assert store.path.read_text() == '{"ssh":{"port":2222}}'


def test_symlinked_parent_and_world_writable_directory_are_rejected(tmp_path: Path):
    outside = tmp_path / "outside"
    outside.mkdir()
    parent = tmp_path / "redirected"
    parent.symlink_to(outside, target_is_directory=True)
    unsafe = Store(parent / "state.json")
    with pytest.raises(StoreError):
        unsafe.load()
    with pytest.raises(StoreError):
        unsafe.save(State())
    assert not list(outside.iterdir())
    outside.chmod(0o777)
    unsafe = Store(outside / "state.json")
    with pytest.raises(StoreError):
        unsafe.save(State())


def test_state_size_and_recursion_are_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    store = Store(tmp_path / "state.json")
    monkeypatch.setattr(state_module, "MAX_STATE_BYTES", 32)
    store.path.write_bytes(b" " * 33)
    with pytest.raises(StoreError):
        store.load()
    assert not store.marker_path.exists()
    monkeypatch.setattr(state_module, "MAX_STATE_BYTES", 64 * 1024 * 1024)
    store.path.write_text('{"nested":' + "[" * 5000 + "0" + "]" * 5000 + "}")
    with pytest.raises(StoreError):
        store.load()


@pytest.mark.parametrize("tag", ["api", "dns", "metrics_out", "line\nbreak", "a" * 129])
def test_proxy_state_rejects_reserved_or_unsafe_active_routing_tags(tmp_path: Path, tag: str):
    store = Store(tmp_path / "state.json")
    store.path.write_text(json.dumps({"xray": {"inbounds": [{
        "id": 1, "port": 443, "enable": True, "tag": tag,
        "socks5": {"enabled": True, "host": "proxy.example.test", "port": 1080},
    }]}}))
    with pytest.raises(StoreError):
        store.load()


@pytest.mark.parametrize("flag", ["false", 0, [], {}])
def test_proxy_state_rejects_malformed_explicit_udp_capability(tmp_path: Path, flag):
    store = Store(tmp_path / "state.json")
    store.path.write_text(json.dumps({"freeturn": {"config": {"egress": "proxy", "socks5": {
        "enabled": True, "host": "proxy.example.test", "port": 1080, "udp_supported": flag,
    }}}}))
    with pytest.raises(StoreError):
        store.load()


def test_installer_refuses_missing_initialized_state_without_cleaning_evidence(tmp_path: Path):
    directory = tmp_path / "state"
    directory.mkdir(mode=0o700)
    marker = directory / ".state.json.initialized"
    marker.write_bytes(INITIALIZED_MARKER)
    marker.chmod(0o600)
    stale = directory / ".state-stale.json"
    stale.write_text("fixture")
    installer = Path(__file__).resolve().parents[1] / "Storage" / "obhod_install.sh"
    script = "source %s; DEV=1; PYTHON_BIN=%s; STATE_DIR=%s; heal_state_files" % (
        shlex.quote(str(installer)), shlex.quote(sys.executable), shlex.quote(str(directory)),
    )
    result = subprocess.run(["bash", "-c", script], env={**os.environ, "OBHOD_LIB": "1"}, capture_output=True, text=True, timeout=5)
    assert result.returncode != 0
    assert "file preserved" in result.stderr
    assert marker.read_bytes() == INITIALIZED_MARKER and stale.read_text() == "fixture"
    assert not (directory / "state.json").exists()


def test_depth_scanner_ignores_escaped_quotes_and_brackets_inside_text(tmp_path: Path):
    store = Store(tmp_path / "state.json")
    text = 'fixture " \\ ' + "[" * 5000 + "{" * 5000
    store.path.write_text(json.dumps({"hostname": text}))
    assert store.load().hostname == text[:253]
