from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from BOT import update
from BOT.update import Updater
from tests.test_update import FakeShell


def test_write_probe_does_not_follow_or_remove_fixed_symlink(tmp_path: Path):
    root = tmp_path / "root"
    root.mkdir()
    target = tmp_path / "outside"
    target.write_text("fixture private data")
    fixed = root / ".obhod-write-probe"
    fixed.symlink_to(target)
    assert update.write_probe(root) == (True, "")
    assert target.read_text() == "fixture private data"
    assert fixed.is_symlink()
    assert not list(root.glob(".obhod-write-probe-*"))


def test_write_probe_rejects_symlink_parent_and_unsafe_permissions(tmp_path: Path):
    target = tmp_path / "outside"
    target.mkdir()
    redirected = tmp_path / "redirected"
    redirected.symlink_to(target, target_is_directory=True)
    assert not update.write_probe(redirected)[0]
    assert not update.write_probe(redirected / "nested")[0]
    assert not (target / "nested").exists()
    writable = tmp_path / "world-write"
    writable.mkdir()
    writable.chmod(0o777)
    assert not update.write_probe(writable)[0]


def test_staged_script_is_unique_private_and_does_not_follow_fixed_symlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    stage = tmp_path / "stage"
    stage.mkdir(mode=0o700)
    target = tmp_path / "outside"
    target.write_text("fixture private data")
    symlink = stage / "get.sh.tmp"
    symlink.symlink_to(target)
    other = stage / "get.sh"
    other.symlink_to(target)
    monkeypatch.setenv("OBHOD_STAGE_DIR", str(stage))
    updater = Updater(root=tmp_path)
    first = updater._write_staged_script("fixture one")
    second = updater._write_staged_script("fixture two")
    assert first != second
    assert first.read_text() == "fixture one" and second.read_text() == "fixture two"
    assert first.stat().st_mode & 0o777 == 0o700
    assert target.read_text() == "fixture private data"
    assert symlink.is_symlink() and other.is_symlink()
    updater._remove_staged_script(first)
    assert not first.exists() and second.exists()


def test_staged_script_rejects_symlinked_directory_before_writing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    outside = tmp_path / "outside"
    outside.mkdir()
    stage = tmp_path / "stage"
    stage.symlink_to(outside, target_is_directory=True)
    monkeypatch.setenv("OBHOD_STAGE_DIR", str(stage))
    with pytest.raises(OSError):
        Updater(root=tmp_path)._write_staged_script("fixture")
    assert not list(outside.iterdir())


def test_probe_reinstall_removes_only_its_staged_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    stage = tmp_path / "stage"
    monkeypatch.setenv("OBHOD_STAGE_DIR", str(stage))
    monkeypatch.setattr(update, "fetch_get_body", lambda *args: "bash Storage/obhod_install.sh")
    updater = Updater(shell=FakeShell({"bash": (0, "")}), root=tmp_path)
    assert asyncio.run(updater.probe_reinstall()) == (True, "")
    assert not list(stage.iterdir())


def test_reinstall_queue_does_not_restart_the_bot_before_installer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    stage = tmp_path / "stage"
    monkeypatch.setenv("OBHOD_STAGE_DIR", str(stage))
    monkeypatch.setattr(update, "fetch_get_body", lambda *args: "bash Storage/obhod_install.sh")
    monkeypatch.setattr(update.shutil, "which", lambda binary: f"/usr/bin/{binary}")
    shell = FakeShell({"systemd-run": (0, "")})
    updater = Updater(shell=shell, root=tmp_path)
    result = asyncio.run(updater.reinstall())
    assert "background" in result
    assert len(shell.calls) == 1
    assert "restart" not in repr(shell.calls[0])
    assert len(list(stage.glob("get-*.sh"))) == 1


def test_staged_script_publication_never_replaces_existing_name(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    stage = tmp_path / "stage"
    stage.mkdir(mode=0o700)
    token = "a" * 32
    existing = stage / f"get-{token}.sh"
    existing.write_text("fixture original")
    monkeypatch.setenv("OBHOD_STAGE_DIR", str(stage))
    monkeypatch.setattr(update.secrets, "token_hex", lambda _: token)
    with pytest.raises(FileExistsError):
        Updater(root=tmp_path)._write_staged_script("fixture replacement")
    assert existing.read_text() == "fixture original"
    assert not list(stage.glob(".get-*.tmp"))
