from __future__ import annotations

import asyncio
import os
import shlex
import subprocess
from pathlib import Path

import pytest

from BOT import update
from BOT.shell import ShellOutput
from BOT.update import UpdateError, Updater
from tests.test_installer_transaction import fixture, shell
from tests.test_update_transaction import project


def mark(path: Path) -> Path:
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    marker = path / update.OWNED_DATA_MARKER
    marker.write_bytes(b"OBHOD dedicated directory v1\n" + os.fsencode(path) + b"\n")
    marker.chmod(0o600)
    return marker


def test_update_reset_preserves_nested_custom_log_marker_and_data(tmp_path, monkeypatch):
    root, updater, transaction, old, target, _ = project(tmp_path, monkeypatch)
    logs = root / "data" / "custom-logs"
    marker = mark(logs)
    private = logs / "security.log"
    private.write_text("PRIVATE LOG FIXTURE")
    state = updater.marker_path.parent
    state_marker = mark(state)
    state_file = state / "state.json"
    state_file.write_text("PRIVATE STATE FIXTURE")
    unrelated = root / "obsolete"
    unrelated.write_text("STALE")
    original = transaction.run_argv
    async def dry_clean(argv, stdin=None, timeout=None):
        if argv[0] == "git" and "clean" in argv:
            transaction.calls.append(list(argv))
            simulated = [("-fdn" if arg == "-fd" else arg) for arg in argv]
            result = subprocess.run(simulated, text=True, capture_output=True, timeout=30)
            assert result.returncode == 0, result.stderr
            assert "Would remove obsolete" in result.stdout
            assert not any(item in result.stdout for item in ("custom-logs", "Would remove data/", "Would remove state/"))
            return ShellOutput(text=result.stdout, code=0)
        return await original(argv, stdin=stdin, timeout=timeout)
    monkeypatch.setattr(transaction, "run_argv", dry_clean)
    expected_markers = (marker.read_bytes(), state_marker.read_bytes())
    for version in (target, old):
        asyncio.run(updater._reset(version, []))
        assert private.read_text() == "PRIVATE LOG FIXTURE"
        assert state_file.read_text() == "PRIVATE STATE FIXTURE"
        assert (marker.read_bytes(), state_marker.read_bytes()) == expected_markers
    clean_calls = [argv for argv in transaction.calls if "clean" in argv]
    assert len(clean_calls) == 2
    assert all("/data/custom-logs" in argv and "/state" in argv for argv in clean_calls)


def test_update_rejects_candidate_overlapping_owned_log_directory(tmp_path, monkeypatch):
    root, updater, _, _, _, _ = project(tmp_path, monkeypatch)
    logs = root / "custom-logs"
    mark(logs)
    target_file = logs / "tracked.txt"
    target_file.write_text("candidate")
    subprocess.run(["git", "-C", str(root), "add", str(target_file)], check=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "candidate"], check=True)
    commit = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    with pytest.raises(UpdateError, match="overlaps protected state or credentials"):
        asyncio.run(updater._validate_source_tree(commit))


@pytest.mark.parametrize("kind", ("symlink", "hardlink", "fifo", "wrong-path", "wide", "malformed"))
def test_invalid_owned_directory_marker_refuses_reset_before_git(tmp_path, monkeypatch, kind):
    root, updater, transaction, old, _, _ = project(tmp_path, monkeypatch)
    logs = root / "custom-logs"
    marker = mark(logs)
    original = marker.read_bytes()
    outside = tmp_path / "outside"
    outside.write_bytes(original)
    outside.chmod(0o600)
    if kind == "symlink":
        marker.unlink()
        marker.symlink_to(outside)
    elif kind == "hardlink":
        marker.unlink()
        marker.hardlink_to(outside)
    elif kind == "fifo":
        marker.unlink()
        os.mkfifo(marker, 0o600)
    elif kind == "wrong-path":
        marker.write_bytes(original.replace(os.fsencode(logs), os.fsencode(outside)))
    elif kind == "wide":
        marker.chmod(0o644)
    else:
        marker.write_bytes(b"invalid")
    with pytest.raises(UpdateError, match="ownership could not be verified"):
        asyncio.run(updater._reset(old, []))
    assert not transaction.calls
    assert outside.read_bytes() == original


def test_marker_discovery_never_follows_symlinked_directory(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    marker = mark(outside)
    (root / "link").symlink_to(outside, target_is_directory=True)
    updater = Updater(root=root, state_dir=tmp_path / "state")
    assert updater._protected_paths() == set()
    assert marker.exists()


@pytest.mark.parametrize(("setting", "limit", "error"), [
    ("OWNED_DATA_SCAN_LIMIT", 1, "entry limit"),
    ("OWNED_DATA_DEPTH_LIMIT", 1, "depth limit"),
])
def test_bounded_discovery_refuses_reset_instead_of_missing_marker(tmp_path, monkeypatch, setting, limit, error):
    root, updater, transaction, old, _, _ = project(tmp_path, monkeypatch)
    marker = mark(root / "custom" / "nested")
    monkeypatch.setattr(update, setting, limit)
    with pytest.raises(UpdateError, match=error):
        asyncio.run(updater._reset(old, []))
    assert not transaction.calls
    assert marker.exists()


def test_installer_claim_occurs_after_install_lock_acquisition(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    trace = tmp_path / "claims"
    result = shell(tmp_path, f'''
trace={shlex.quote(str(trace))}
acquire_install_lock() {{ printf 'lock\\n' >> "$trace"; }}
claim_custom_directory() {{ printf 'claim %s\\n' "$1" >> "$trace"; }}
prepare_payload
commit_install
''', prefix, source, state, cli, env)
    assert result.returncode == 0, result.stderr
    lines = trace.read_text().splitlines()
    assert lines[0] == "lock" and lines[1] == "claim state"
