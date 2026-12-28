from __future__ import annotations

import os
import shlex
import sys
from pathlib import Path

import pytest

from tests.test_installer_transaction import fixture, shell

MARKER = ".obhod-owned-directory"


def expected(path: Path) -> bytes:
    return b"OBHOD dedicated directory v1\n" + os.fsencode(path) + b"\n"


def marker_shell(tmp_path, body):
    prefix, source, state, cli, env = fixture(tmp_path)
    return shell(tmp_path, f'''
DEV=0
PYTHON_BIN={shlex.quote(sys.executable)}
managed_dir() {{ :; }}
{body}
''', prefix, source, state, cli, env)


@pytest.mark.parametrize("role", ("state", "log"))
def test_empty_custom_directory_may_be_claimed(tmp_path, role):
    path = tmp_path / "custom"
    path.mkdir(mode=0o700)
    result = marker_shell(tmp_path, f'''
claim_custom_directory {role} {shlex.quote(str(path))}
require_custom_directory {role} {shlex.quote(str(path))}
''')
    assert result.returncode == 0, result.stderr
    marker = path / MARKER
    assert marker.read_bytes() == expected(path)
    assert marker.stat().st_mode & 0o777 == 0o600
    (path / "owned-data").write_text("data")
    result = marker_shell(tmp_path, f"require_custom_directory {role} {shlex.quote(str(path))}")
    assert result.returncode == 0


@pytest.mark.parametrize("role", ("state", "log"))
def test_nonempty_foreign_custom_directory_is_never_claimed_or_wiped(tmp_path, role):
    path = tmp_path / "custom"
    path.mkdir(mode=0o700)
    foreign = path / "foreign.conf"
    foreign.write_text("OTHER SERVICE")
    result = marker_shell(tmp_path, f'''
claim_custom_directory {role} {shlex.quote(str(path))}
require_custom_directory {role} {shlex.quote(str(path))}
die "unexpected destructive continuation"
''')
    assert result.returncode == 1
    assert "not claimed" in result.stdout + result.stderr
    assert "refusing to recursively remove" in result.stderr
    assert not (path / MARKER).exists()
    assert foreign.read_text() == "OTHER SERVICE"


@pytest.mark.parametrize("kind", ("symlink", "hardlink", "fifo", "wide", "malformed", "wrong-path"))
def test_unsafe_ownership_markers_do_not_authorize_deletion(tmp_path, kind):
    path = tmp_path / "custom"
    path.mkdir(mode=0o700)
    marker = path / MARKER
    outside = tmp_path / "outside"
    outside.write_bytes(expected(path))
    outside.chmod(0o600)
    if kind == "symlink":
        marker.symlink_to(outside)
    elif kind == "hardlink":
        marker.hardlink_to(outside)
    elif kind == "fifo":
        os.mkfifo(marker, 0o600)
    else:
        body = b"invalid" if kind == "malformed" else expected(outside) if kind == "wrong-path" else expected(path)
        marker.write_bytes(body)
        marker.chmod(0o644 if kind == "wide" else 0o600)
    before = marker.lstat()
    result = marker_shell(tmp_path, f'''
claim_custom_directory state {shlex.quote(str(path))}
require_custom_directory state {shlex.quote(str(path))}
die "unexpected destructive continuation"
''')
    assert result.returncode == 1
    assert "refusing to recursively remove" in result.stderr
    assert (marker.lstat().st_ino, marker.lstat().st_mode) == (before.st_ino, before.st_mode)
    assert outside.read_bytes() == expected(path)


def test_default_and_missing_directory_requirements_stay_compatible(tmp_path):
    missing = tmp_path / "absent"
    result = marker_shell(tmp_path, f'''
require_custom_directory state /var/lib/obhod
require_custom_directory log /var/log/obhod
require_custom_directory state {shlex.quote(str(missing))}
require_custom_directory log {shlex.quote(str(missing))}
''')
    assert result.returncode == 0, result.stderr
    assert not missing.exists()


@pytest.mark.parametrize("operation", ("nuke-state", "nuke-log", "reinstall", "purge"))
def test_destructive_entrypoints_refuse_unverified_custom_directories_before_side_effects(tmp_path, operation):
    prefix, source, state, cli, env = fixture(tmp_path)
    custom_log = tmp_path / "foreign-logs"
    custom_log.mkdir(mode=0o700)
    foreign = custom_log / "foreign.log"
    foreign.write_text("OTHER SERVICE")
    if operation == "nuke-log":
        marker = state / MARKER
        marker.write_bytes(expected(state))
        marker.chmod(0o600)
    action = "cmd_nuke" if operation.startswith("nuke") else "cmd_reinstall" if operation == "reinstall" else "purge_install"
    result = shell(tmp_path, f'''
DEV=0
PYTHON_BIN={shlex.quote(sys.executable)}
LOG_DIR={shlex.quote(str(custom_log))}
PURGE_ALL=1
require_root() {{ :; }}
managed_dir() {{ :; }}
validate_install_paths() {{ :; }}
assert_owned_install_prefix() {{ :; }}
acquire_install_lock() {{ die "unexpected lock acquisition"; }}
remove_rkn_schedule_service() {{ die "unexpected destructive operation"; }}
{action}
''', prefix, source, state, cli, env)
    assert result.returncode == 1
    assert "refusing to recursively remove unverified custom" in result.stderr
    assert not any(word in result.stderr for word in ("unexpected lock", "unexpected destructive"))
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"
    assert (state / "state.json").read_text() == "private-state-unchanged"
    assert env.read_text() == "old-config"
    assert foreign.read_text() == "OTHER SERVICE"


@pytest.mark.parametrize("role", ("state", "config", "log"))
@pytest.mark.parametrize("operation", ("uninstall", "nuke", "reinstall", "purge"))
def test_destructive_command_never_erases_data_nested_under_prefix(tmp_path, role, operation):
    prefix, source, state, cli, env = fixture(tmp_path)
    nested = prefix / "custom-data"
    nested.mkdir(mode=0o700)
    preserved = nested / "keep"
    preserved.write_text("KEEP DATA")
    if role == "state":
        settings = f"STATE_DIR={shlex.quote(str(nested))}"
    elif role == "config":
        settings = f"CONF_DIR={shlex.quote(str(nested))}\nENV_FILE={shlex.quote(str(nested / 'obhod.env'))}"
    else:
        settings = f"LOG_DIR={shlex.quote(str(nested))}"
    action = {
        "uninstall": "cmd_uninstall", "nuke": "cmd_nuke",
        "reinstall": "cmd_reinstall", "purge": "purge_install",
    }[operation]
    result = shell(tmp_path, f'''
{settings}
PURGE_ALL=1
kill_leftovers() {{ die "unexpected kill"; }}
remove_rkn_schedule_service() {{ die "unexpected service operation"; }}
rm() {{ die "unexpected removal"; }}
{action}
''', prefix, source, state, cli, env)
    assert result.returncode == 1
    assert "persisted data is inside it" in result.stderr
    assert "unexpected" not in result.stderr
    assert preserved.read_text() == "KEEP DATA"
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"


def test_reinstall_retains_nested_custom_log_in_stale_payload_cleanup(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    logs = prefix / "custom-logs"
    logs.mkdir()
    keep = logs / "security.log"
    keep.write_text("OWNED LOG")
    result = shell(tmp_path, f'''
LOG_DIR={shlex.quote(str(logs))}
CMD=reinstall
prepare_payload
install_payload
commit_install
''', prefix, source, state, cli, env)
    assert result.returncode == 0, result.stderr
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'new'\n"
    assert keep.read_text() == "OWNED LOG"


def test_log_directory_must_not_overlap_managed_payload(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    result = shell(tmp_path, f"LOG_DIR={shlex.quote(str(prefix / 'BOT'))}\nvalidate_install_paths", prefix, source, state, cli, env)
    assert result.returncode == 1 and "overlap managed payload" in result.stderr


def test_leftover_selection_uses_literal_prefix_and_exact_owned_arguments(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    trace = tmp_path / "signals"
    result = shell(tmp_path, f'''
PREFIX=/opt/obhod.v1
trace={shlex.quote(str(trace))}
pgrep() {{
  local id command
  while IFS='|' read -r id command; do
    if printf '%s\\n' "$command" | grep -Eq -- "$2"; then printf '%s\\n' "$id"; fi
  done <<'FIXTURES'
101|/opt/obhodXv1/venv/bin/python -m foreign
102|/bin/bash /opt/obhod.v1/venv/bin/python
103|/usr/bin/cat /opt/obhod.v1/venv/bin/python
104|/usr/bin/python3 /opt/obhod.v1/BOT/main.py
105|/usr/bin/python3 /opt/obhodXv1/BOT/main.py
106|/bin/bash -c echo /opt/obhod.v1/BOT/main.py
107|/usr/bin/python3 /opt/obhod.v1/venv/bin/python-other
FIXTURES
}}
is_caller_process() {{ return 1; }}
owned_leftover_process() {{
  case "$1" in
    101) owned_leftover_command "$2" /opt/obhodXv1/venv/bin/python -m foreign ;;
    102) owned_leftover_command "$2" /bin/bash /opt/obhod.v1/venv/bin/python ;;
    103) owned_leftover_command "$2" /usr/bin/cat /opt/obhod.v1/venv/bin/python ;;
    104) owned_leftover_command "$2" /usr/bin/python3 /opt/obhod.v1/BOT/main.py ;;
    105) owned_leftover_command "$2" /usr/bin/python3 /opt/obhodXv1/BOT/main.py ;;
    106) owned_leftover_command "$2" /bin/bash -c echo /opt/obhod.v1/BOT/main.py ;;
    107) owned_leftover_command "$2" /usr/bin/python3 /opt/obhod.v1/venv/bin/python-other ;;
    *) die "unknown synthetic pid" ;;
  esac
}}
kill() {{ printf '%s %s\\n' "$1" "$2" >> "$trace"; }}
sleep() {{ :; }}
kill_leftovers
''', prefix, source, state, cli, env)
    assert result.returncode == 0, result.stderr
    assert trace.read_text().splitlines() == ["-TERM 102", "-KILL 104"]
    assert "2 leftover processes stopped" in result.stdout
