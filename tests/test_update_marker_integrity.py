from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from BOT import update_supervisor
from BOT.update import UpdateError
from tests.test_update_transaction import project


@pytest.mark.parametrize("kind", ["malformed", "duplicate", "nan", "wrong-flag", "inconsistent", "symlink", "hardlink", "wide-mode", "oversize", "deep"])
def test_corrupt_update_marker_preserved_and_update_refused_before_fetch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str):
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch)
    marker = updater.marker_path
    marker.parent.mkdir(mode=0o700)
    body = b'{"pending":true}'
    if kind == "malformed":
        body = b"{broken"
    elif kind == "duplicate":
        body = b'{"pending":true,"pending":false}'
    elif kind == "nan":
        body = b'{"pending":false,"time":NaN}'
    elif kind == "wrong-flag":
        body = b'{"pending":"false"}'
    elif kind == "inconsistent":
        body = b'{"pending":false,"supervisor_pending":true}'
    elif kind == "oversize":
        monkeypatch.setattr(update_supervisor, "MARKER_LIMIT", 32)
        body = b" " * 33
    elif kind == "deep":
        body = b'{"pending":false,"nested":' + b"[" * 65 + b"0" + b"]" * 65 + b"}"
    if kind in {"symlink", "hardlink"}:
        original = tmp_path / "outside"
        original.write_bytes(body)
        original.chmod(0o600)
        if kind == "symlink":
            marker.symlink_to(original)
        else:
            marker.hardlink_to(original)
    else:
        marker.write_bytes(body)
        marker.chmod(0o644 if kind == "wide-mode" else 0o600)
    with pytest.raises(UpdateError, match="existing update marker is invalid"):
        asyncio.run(updater.apply("commit"))
    assert not shell.calls and marker.read_bytes() == body
    with pytest.raises(UpdateError, match="existing update marker is invalid"):
        asyncio.run(updater.verify())


def test_valid_legacy_pending_marker_still_blocks_new_update(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch)
    updater.write_marker({"pending": True, "from": old[:7], "to": target[:7]}, required=True)
    with pytest.raises(UpdateError, match="waiting for restart verification"):
        asyncio.run(updater.apply("commit"))
    assert not shell.calls


def test_valid_legacy_completed_marker_allows_update(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch)
    updater.write_marker({"pending": False, "healthy": True, "to": old[:7]}, required=True)
    assert asyncio.run(updater.apply("commit")).ok


def test_marker_writes_refuse_symlinked_parent_without_creating_lock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch)
    outside = tmp_path / "outside-dir"
    outside.mkdir()
    updater.marker_path.parent.symlink_to(outside, target_is_directory=True)
    with pytest.raises(UpdateError):
        updater.write_marker({"pending": True}, required=True)
    updater.patch_marker({"pending": False})
    assert not list(outside.iterdir())


def test_install_lock_owner_is_validated_before_any_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import os
    from BOT import update

    root, updater, shell, old, target, runtime = project(tmp_path, monkeypatch)
    lock = root / ".obhod-install.lock"
    lock.touch(mode=0o600)
    real = os.fstat
    expected = lock.stat()

    def mismatched_owner(fd):
        info = real(fd)
        if (info.st_dev, info.st_ino) == (expected.st_dev, expected.st_ino):
            fields = list(info)
            fields[4] = os.geteuid() + 1
            return os.stat_result(fields)
        return info

    monkeypatch.setattr(update.os, "fstat", mismatched_owner)
    with pytest.raises(UpdateError, match="install lock"):
        asyncio.run(updater.apply("commit"))
    assert not shell.calls and lock.exists()
