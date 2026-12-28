from __future__ import annotations

import fcntl
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "Storage" / "obhod_install.sh"


def fixture(tmp_path: Path):
    prefix = tmp_path / "app"
    source = tmp_path / "source"
    state = tmp_path / "state"
    cli = tmp_path / "bin" / "obhod"
    env = tmp_path / "etc" / "obhod.env"
    for directory in (prefix / "BOT", prefix / "Storage", prefix / "venv" / "bin", source / "BOT", source / "Storage", state, cli.parent, env.parent):
        directory.mkdir(parents=True, exist_ok=True)
    (prefix / "BOT" / "__init__.py").write_text("VERSION = 'old'\n")
    (source / "BOT" / "__init__.py").write_text("VERSION = 'new'\n")
    (prefix / "Storage" / "old.txt").write_text("old-storage")
    (source / "Storage" / "new.txt").write_text("new-storage")
    (source / "requirements.txt").write_text("fixture\n")
    (prefix / "venv" / "bin" / "python").write_text("old-python")
    (prefix / "venv" / "bin" / "python").chmod(0o700)
    (state / "state.json").write_text("private-state-unchanged")
    cli.write_text("old-cli")
    env.write_text("old-config")
    return prefix, source, state, cli, env


def shell(tmp_path: Path, body: str, prefix: Path, source: Path, state: Path, cli: Path, env: Path):
    script = f'''source {shlex.quote(str(INSTALLER))}
DEV=1
CMD=install
PREFIX={shlex.quote(str(prefix))}
PAYLOAD_DIR={shlex.quote(str(source))}
STATE_DIR={shlex.quote(str(state))}
CLI_BIN={shlex.quote(str(cli))}
ENV_FILE={shlex.quote(str(env))}
CONF_DIR={shlex.quote(str(env.parent))}
SERVICE=""
SKIP_DEPS=0
ui_init
prepare_runtime() {{
  [ "$SKIP_DEPS" = "0" ] || return 0
  TX_RUNTIME="$(mktemp -d "$PREFIX/.obhod-runtime-XXXXXXXX")"
  printf 'OBHOD runtime generation\\n' > "$TX_RUNTIME/.obhod-runtime"
  mkdir -p "$TX_RUNTIME/bin"
  printf 'new-python' > "$TX_RUNTIME/bin/python"
  chmod 700 "$TX_RUNTIME/bin/python"
}}
{body}
'''
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30, cwd=tmp_path, env={**os.environ, "OBHOD_LIB": "1"})


def test_stage_dependency_failure_never_changes_active_install(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    result = shell(tmp_path, '''prepare_runtime() { TX_RUNTIME="$(mktemp -d "$PREFIX/.obhod-runtime-XXXXXXXX")"; die "fixture dependency failure"; }
prepare_payload''', prefix, source, state, cli, env)
    assert result.returncode == 1 and "fixture dependency failure" in result.stderr
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"
    assert (prefix / "venv" / "bin" / "python").read_text() == "old-python"
    assert cli.read_text() == "old-cli" and env.read_text() == "old-config"
    assert not list(prefix.glob(".obhod-stage-*")) and not list(prefix.glob(".obhod-runtime-*"))


def test_failed_activation_restores_payload_runtime_and_config(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    result = shell(tmp_path, '''prepare_payload
install_payload
[ -L "$PREFIX/venv" ]
grep -q "new" "$PREFIX/BOT/__init__.py"
printf 'new-config' > "$ENV_FILE"
die "fixture service restart failure"''', prefix, source, state, cli, env)
    assert result.returncode == 1
    assert "previous OBHOD payload and runtime restored" in result.stdout + result.stderr
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"
    assert (prefix / "Storage" / "old.txt").is_file() and not (prefix / "Storage" / "new.txt").exists()
    assert not (prefix / "venv").is_symlink()
    assert (prefix / "venv" / "bin" / "python").read_text() == "old-python"
    assert cli.read_text() == "old-cli" and env.read_text() == "old-config"
    assert (state / "state.json").read_text() == "private-state-unchanged"
    assert not list(prefix.glob(".obhod-stage-*")) and not list(prefix.glob(".obhod-runtime-*"))


def test_successful_staged_activation_commits_generation_and_preserves_state(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    result = shell(tmp_path, "prepare_payload\ninstall_payload\ncommit_install", prefix, source, state, cli, env)
    assert result.returncode == 0, result.stderr
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'new'\n"
    assert (prefix / "venv").is_symlink() and (prefix / "venv" / "bin" / "python").read_text() == "new-python"
    assert len(list(prefix.glob(".obhod-runtime-*"))) == 1 and not list(prefix.glob(".obhod-stage-*"))
    assert (state / "state.json").read_text() == "private-state-unchanged"
    first_generation = (prefix / "venv").resolve()
    result = shell(tmp_path, "prepare_payload\ninstall_payload\ncommit_install", prefix, source, state, cli, env)
    assert result.returncode == 0, result.stderr
    assert not first_generation.exists()
    assert len(list(prefix.glob(".obhod-runtime-*"))) == 1 and (prefix / "venv").is_symlink()


def test_second_install_fails_without_mutating_previous_runtime_generation(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    assert shell(tmp_path, "prepare_payload\ninstall_payload\ncommit_install", prefix, source, state, cli, env).returncode == 0
    first_generation = (prefix / "venv").resolve()
    result = shell(tmp_path, 'prepare_payload\ninstall_payload\ndie "fixture failed"', prefix, source, state, cli, env)
    assert result.returncode == 1
    assert (prefix / "venv").resolve() == first_generation
    assert len(list(prefix.glob(".obhod-runtime-*"))) == 1 and first_generation.is_dir()


def test_source_install_can_stage_itself_without_erasing_source(tmp_path):
    prefix, _, state, cli, env = fixture(tmp_path)
    (prefix / "requirements.txt").write_text("fixture\n")
    result = shell(tmp_path, "SKIP_DEPS=1\nprepare_payload\ninstall_payload\ncommit_install", prefix, prefix, state, cli, env)
    assert result.returncode == 0, result.stderr
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"
    assert (prefix / "Storage" / "old.txt").is_file()
    assert (prefix / "venv" / "bin" / "python").read_text() == "old-python"


def test_concurrent_install_lock_prevents_any_payload_replacement(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    with (prefix / ".obhod-install.lock").open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = shell(tmp_path, "prepare_payload\ninstall_payload\ncommit_install", prefix, source, state, cli, env)
    assert result.returncode == 1 and "already active" in result.stderr
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"


def test_reinstall_replaces_stale_files_only_after_staging_and_restores_them_on_failure(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    marker = prefix / "stale.txt"
    marker.write_text("stale")
    result = shell(tmp_path, '''CMD=reinstall
prepare_runtime() { die "fixture dependency failed"; }
prepare_payload''', prefix, source, state, cli, env)
    assert result.returncode == 1 and marker.read_text() == "stale"
    result = shell(tmp_path, '''CMD=reinstall
prepare_payload
install_payload
[ ! -e "$PREFIX/stale.txt" ]
die "service fixture failed"''', prefix, source, state, cli, env)
    assert result.returncode == 1 and marker.read_text() == "stale"
    result = shell(tmp_path, "CMD=reinstall\nprepare_payload\ninstall_payload\ncommit_install", prefix, source, state, cli, env)
    assert result.returncode == 0 and not marker.exists()
    assert env.read_text() == "old-config" and (state / "state.json").read_text() == "private-state-unchanged"


def test_service_failure_restores_old_unit_and_checks_old_main_pid(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    unit = tmp_path / "obhod.service"
    unit.write_text("old-unit")
    trace = tmp_path / "service.trace"
    result = shell(tmp_path, f'''prepare_payload
SERVICE={shlex.quote(str(unit))}
transaction_snapshot_external "$SERVICE"
TX_ACTIVE=1
TX_ENABLED=1
systemctl() {{
  printf '%s\\n' "$*" >> {shlex.quote(str(trace))}
  if [ "$1" = restart ] && grep -q '^new-unit$' "$SERVICE"; then return 1; fi
  if [ "$1" = show ]; then
    case "$2" in --property=ActiveState) printf 'inactive\\n' ;; *) printf '456\\n' ;; esac
  fi
}}
sleep() {{ :; }}
install_payload
printf 'new-unit' > "$SERVICE"
systemctl restart obhod.service''', prefix, source, state, cli, env)
    assert result.returncode == 1
    assert unit.read_text() == "old-unit"
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"
    calls = trace.read_text().splitlines()
    assert calls.count("restart obhod.service") == 2
    assert calls.count("show --property=MainPID --value obhod.service") == 3
    assert not list(prefix.glob(".obhod-stage-*"))


def test_stable_service_gate_rejects_restarted_pid(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    counter = tmp_path / "counter"
    counter.write_text("0")
    result = shell(tmp_path, f'''sleep() {{ :; }}
systemctl() {{
  if [ "$1" = show ]; then n="$(cat {shlex.quote(str(counter))})"; n=$((n + 1)); printf '%s' "$n" > {shlex.quote(str(counter))}; printf '%s\\n' "$((400 + n))"; fi
}}
wait_service_ready''', prefix, source, state, cli, env)
    assert result.returncode == 1 and counter.read_text() == "2"


def test_environment_rotation_preserves_other_fields_and_normalizes_managed_duplicates(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    env.write_text('# keep comment\n export BOT_TOKEN = "1:old"\nBOT_TOKEN=1:duplicate\nAPI_ID=7\nAPI_HASH=' + 'a'*32 + '\nADMIN_ID=9\nOBHOD_LOG_LEVEL=DEBUG\nOBHOD_EMOJI=1\nOBHOD_SESSION=stable\nCUSTOM_SETTING=keep\n')
    result = shell(tmp_path, '''PYTHON_BIN=python3
[ "$(env_get BOT_TOKEN)" = '1:duplicate' ]
write_env '42:fixture-new-token' 1234 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb 17
[ "$(env_get BOT_TOKEN)" = '42:fixture-new-token' ]''', prefix, source, state, cli, env)
    assert result.returncode == 0, result.stderr
    data = env.read_text()
    assert data.count("BOT_TOKEN=") == 1 and "1:old" not in data and "1:duplicate" not in data
    assert "OBHOD_LOG_LEVEL=DEBUG" in data and "OBHOD_EMOJI=1" in data and "OBHOD_SESSION=stable" in data
    assert "# keep comment" in data and "CUSTOM_SETTING=keep" in data
    assert env.stat().st_mode & 0o777 == 0o600
    assert "fixture-new-token" not in result.stdout + result.stderr and "b"*32 not in result.stdout + result.stderr


def test_install_override_environment_is_private_and_update_rejects_rotation(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    env.write_text("BOT_TOKEN=1:old\nAPI_ID=7\nAPI_HASH=" + "a"*32 + "\nADMIN_ID=9\nCUSTOM_SETTING=keep\n")
    overrides = {"OBHOD_INSTALL_TOKEN": "42:test-secret", "OBHOD_INSTALL_API_ID": "123", "OBHOD_INSTALL_API_HASH": "b"*32, "OBHOD_INSTALL_ADMIN_ID": "17"}
    common = f'''source {shlex.quote(str(INSTALLER))}
DEV=1
PREFIX={shlex.quote(str(prefix))}
PAYLOAD_DIR={shlex.quote(str(source))}
STATE_DIR={shlex.quote(str(state))}
CLI_BIN={shlex.quote(str(cli))}
ENV_FILE={shlex.quote(str(env))}
CONF_DIR={shlex.quote(str(env.parent))}
SERVICE=""
SKIP_DEPS=1
ASSUME_YES=1
check_python() {{ :; }}
heal_system() {{ :; }}
stop_before_rebuild() {{ :; }}
check_bot_inline_mode() {{ ! env | grep -q '^OBHOD_INSTALL_'; }}
resolve_ports() {{ SUB_PORT=2096; API_PORT=62789; }}
write_service() {{ :; }}
write_rkn_schedule_service() {{ :; }}
summary_box() {{ :; }}
'''
    process = {**os.environ, "OBHOD_LIB": "1", **overrides}
    rejected = subprocess.run(["bash", "-c", common + "CMD=update; cmd_update"], env=process, capture_output=True, text=True, timeout=30)
    assert rejected.returncode == 1 and "only accepted" in rejected.stderr
    assert "1:old" in env.read_text()
    done = subprocess.run(["bash", "-c", common + "CMD=install; cmd_install"], env=process, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, done.stderr
    assert "BOT_TOKEN=42:test-secret" in env.read_text() and "CUSTOM_SETTING=keep" in env.read_text()
    assert not any(value in done.stdout + done.stderr for value in ("42:test-secret", "b"*32))
    invalid = {**process, "OBHOD_INSTALL_TOKEN": "not-valid-sensitive"}
    failed = subprocess.run(["bash", "-c", common + "CMD=install; cmd_install"], env=invalid, capture_output=True, text=True, timeout=30)
    assert failed.returncode == 1 and "not-valid-sensitive" not in failed.stdout + failed.stderr
    assert "BOT_TOKEN=42:test-secret" in env.read_text()


def test_staged_store_semantic_failure_preserves_old_payload(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    (source / "BOT" / "store.py").write_text(
        "import json\nclass Store:\n"
        "    def __init__(self,path): self.path=path\n"
        "    def load(self):\n"
        "        if json.loads(self.path.read_text()).get('unsafe'): raise ValueError('PRIVATE')\n"
    )
    state_path = state / "state.json"
    state_path.write_text('{"unsafe":true}')
    result = shell(tmp_path, f"SKIP_DEPS=1\nPYTHON_BIN={shlex.quote(sys.executable)}\nprepare_payload", prefix, source, state, cli, env)
    assert result.returncode == 1 and "staged runtime rejected" in result.stderr
    assert "PRIVATE" not in result.stderr + result.stdout
    assert state_path.read_text() == '{"unsafe":true}'
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"
    state_path.write_text('{}')
    result = shell(tmp_path, f"SKIP_DEPS=1\nPYTHON_BIN={shlex.quote(sys.executable)}\nprepare_payload\ninstall_payload\ncommit_install", prefix, source, state, cli, env)
    assert result.returncode == 0, result.stderr
    assert state_path.read_text() == '{}'


def test_rebuild_healing_never_touches_routes(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    result = shell(tmp_path, """
DEV=0
CMD=update
heal_state_files() { :; }
ensure_conntrack() { :; }
auto_tune_sysctl() { die "unexpected sysctl"; }
mkdir() { die "unexpected mkdir"; }
systemctl() { die "unexpected systemctl"; }
docker() { die "unexpected docker"; }
heal_system
CMD=reinstall
heal_system
CMD=install
REBUILD=1
heal_system
""", prefix, source, state, cli, env)
    assert result.returncode == 0, result.stderr
    assert result.stdout.count("existing routing runtimes and firewall are preserved") == 3


def test_pending_update_and_hardlinked_lock_preserve_runtime(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    marker = state / "update.json"
    marker.write_text('{"pending":true,"supervisor_pending":true}')
    refused = shell(tmp_path, "prepare_payload", prefix, source, state, cli, env)
    assert refused.returncode == 1 and "awaits recovery" in refused.stderr
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"
    marker.write_text('{"pending":false}')
    lock = prefix / ".obhod-install.lock"
    lock.unlink()
    outside = tmp_path / "private.txt"
    outside.write_text("KEEP")
    lock.hardlink_to(outside)
    result = shell(tmp_path, "prepare_payload", prefix, source, state, cli, env)
    assert result.returncode == 1 and "hard-linked" in result.stderr
    assert outside.read_text() == "KEEP"


def test_owned_xray_nuke_checks_all_units_and_preserves_foreign(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    units = tmp_path / "units"
    units.mkdir()
    def write_unit(ident):
        unit = units / f"obhod-xray-{ident}.service"
        root = f"/etc/obhod/xray/inbounds/inbound-{ident}"
        unit.write_text(f"[Unit]\nDescription=OBHOD Xray Inbound #{ident} (Test)\n[Service]\nWorkingDirectory={root}\nExecStartPre=/bin/mkdir -p /var/log/obhod/xray/inbound-{ident}\nExecStart=/usr/local/bin/xray run -c {root}/config.json\n")
        return unit
    owned1, owned2 = write_unit(1), write_unit(2)
    foreign = units / "obhod-xray-99.service"
    foreign.write_text("[Unit]\nDescription=Unrelated\n[Service]\nExecStart=/foreign/runtime\n")
    log = tmp_path / "commands"
    fixture_cmd = f"""
systemctl() {{
  printf '%s\\n' "$*" >> {shlex.quote(str(log))}
  case "$1" in
    is-active) if [ "$2" = obhod-xray-1.service ] && [ "${{STOPPED:-0}}" = 0 ]; then printf active; else printf inactive; fi ;;
    is-enabled) printf disabled ;;
    stop|disable) STOPPED=1 ;;
  esac
}}
DEV=0
"""
    arg = shlex.quote(str(units))
    summary = shell(tmp_path, fixture_cmd + f"core_xray_summary {arg}", prefix, source, state, cli, env)
    assert summary.returncode == 0 and summary.stdout.endswith("1/2 daemons active")
    log.unlink()
    rejected = shell(tmp_path, fixture_cmd + f"nuke_managed_xray_units {arg}", prefix, source, state, cli, env)
    assert rejected.returncode == 1 and "foreign or modified" in rejected.stderr
    assert owned1.exists() and owned2.exists() and foreign.exists() and not log.exists()
    foreign.rename(units / "unrelated.service")
    done = shell(tmp_path, fixture_cmd + f"nuke_managed_xray_units {arg}", prefix, source, state, cli, env)
    assert done.returncode == 0, done.stderr
    assert not owned1.exists() and not owned2.exists() and (units / "unrelated.service").exists()
    assert "stop obhod-xray-1.service" in log.read_text()
    assert "disable obhod-xray-2.service" in log.read_text()
    assert "unrelated.service" not in log.read_text()


def test_nuke_never_removes_unit_if_stop_is_unconfirmed(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    units = tmp_path / "units"
    units.mkdir()
    unit = units / "obhod-xray-7.service"
    root = "/etc/obhod/xray/inbounds/inbound-7"
    unit.write_text(f"Description=OBHOD Xray Inbound #7\nWorkingDirectory={root}\nExecStartPre=/bin/mkdir -p /var/log/obhod/xray/inbound-7\nExecStart=/usr/local/bin/xray run -c {root}/config.json\n")
    result = shell(tmp_path, f"""
DEV=0
systemctl() {{ case "$1" in is-active) printf active ;; is-enabled) printf disabled ;; esac; }}
nuke_managed_xray_units {shlex.quote(str(units))}
""", prefix, source, state, cli, env)
    assert result.returncode == 1 and "could not confirm" in result.stderr
    assert unit.exists()


def test_nuke_proxy_cleanup_calls_owned_agent_under_lock(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    agent = tmp_path / "freeturn-agent.py"
    lock = tmp_path / "network" / ".freeturn-operation.lock"
    record = tmp_path / "record"
    agent.write_text(
        "from pathlib import Path\n"
        f"log=Path({str(record)!r})\n"
        "def proxy_resources_present(): return True\n"
        "def begin_proxy_transition(mode): log.write_text('guard:'+mode)\n"
        "def disable_proxy_egress(): log.write_text(log.read_text()+'|owned-cleanup')\n"
    )
    body = f"PYTHON_BIN={shlex.quote(sys.executable)}\nnuke_freeturn_egress {shlex.quote(str(agent))} {shlex.quote(str(lock))}"
    result = shell(tmp_path, body, prefix, source, state, cli, env)
    assert result.returncode == 0, result.stderr
    assert record.read_text() == "guard:direct|owned-cleanup"
    fd = os.open(lock, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        retained = shell(tmp_path, body, prefix, source, state, cli, env)
        assert retained.returncode == 1 and "retained its guard" in retained.stderr
    finally:
        os.close(fd)


def test_stage_symlink_and_authenticated_index_do_not_leak_or_mutate(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    stage_parent = tmp_path / "stage"
    stage_parent.mkdir()
    foreign = tmp_path / "foreign"
    foreign.mkdir(mode=0o755)
    before = foreign.stat().st_mode
    (stage_parent / "obhod-stage").symlink_to(foreign, target_is_directory=True)
    arg = shlex.quote(str(stage_parent))
    refused = shell(tmp_path, f"PYTHON_BIN={shlex.quote(sys.executable)}\nensure_stage_dir {arg}", prefix, source, state, cli, env)
    assert refused.returncode == 1 and "unsafe" in refused.stderr
    assert foreign.stat().st_mode == before
    result = shell(tmp_path, """
INDEX_URL=https://secret-user:secret-password@example.invalid/token-value/simple
curl() { die "external probe was attempted"; }
check_index
""", prefix, source, state, cli, env)
    assert result.returncode == 0
    assert not any(value in result.stdout + result.stderr for value in ("secret-user", "secret-password", "token-value"))


def test_conntrack_install_is_additive_and_failure_is_fatal(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    log = tmp_path / "conntrack-log"
    commands = f"""
DEV=0
SKIP_DEPS=0
HAVE=0
command() {{
  if [ "$1" = -v ] && [ "$2" = conntrack ]; then [ "$HAVE" = 1 ]; return; fi
  if [ "$1" = -v ] && [ "$2" = apt-get ]; then return 0; fi
  builtin command "$@"
}}
apt-get() {{
  printf '%s\\n' "$*" >> {shlex.quote(str(log))}
  if [ "$1" = install ]; then HAVE=1; fi
}}
systemctl() {{ die "unexpected systemd operation"; }}
nft() {{ die "unexpected firewall operation"; }}
ensure_conntrack
ensure_conntrack
"""
    result = shell(tmp_path, commands, prefix, source, state, cli, env)
    assert result.returncode == 0, result.stderr
    assert log.read_text().splitlines() == ["update -qq", "install -y -qq conntrack"]
    failed = shell(tmp_path, commands.replace("HAVE=1; fi", "return 1; fi"), prefix, source, state, cli, env)
    assert failed.returncode == 1 and "active runtime was retained" in failed.stderr


def test_run_sh_rejects_managed_installed_tree(tmp_path):
    root = tmp_path / "installed"
    root.mkdir()
    script = root / "run.sh"
    script.write_bytes((ROOT / "run.sh").read_bytes())
    (root / ".obhod-install.lock").write_text("active")
    result = subprocess.run(["bash", str(script)], env={**os.environ, "OBHOD_PYTHON": "/nonexistent"}, capture_output=True, text=True, timeout=5)
    assert result.returncode == 1 and "installed OBHOD tree" in result.stderr
    assert not (root / ".venv").exists()


def test_staged_state_marker_cannot_be_treated_as_fresh_install(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    (source / "BOT" / "store.py").write_text(
        "class Store:\n"
        "    def __init__(self,path): self.path=path\n"
        "    def load(self): return self.path.read_text()\n"
    )
    (state / "state.json").unlink()
    marker = state / ".state.json.initialized"
    marker.write_text("initialized")
    result = shell(tmp_path, f"SKIP_DEPS=1\nPYTHON_BIN={shlex.quote(sys.executable)}\nprepare_payload", prefix, source, state, cli, env)
    assert result.returncode == 1 and "staged runtime rejected" in result.stderr
    assert marker.read_text() == "initialized"
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"


def test_nuke_never_claims_metadata_only_freeturn_or_unmarked_source(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    free_turn = tmp_path / "freeturn"
    free_turn.mkdir()
    units = tmp_path / "units"
    units.mkdir()
    wg = tmp_path / "wg.conf"
    (free_turn / "install.conf").write_text('INSTALL_METHOD=systemd\nBACKEND=new\nVERSION=v1.2.3\nWG_NET=10.13.13.0/24\nLISTEN_PORT=31415\n')
    body = f"PYTHON_BIN={shlex.quote(sys.executable)}\nnuke_freeturn_preflight {shlex.quote(str(units))} {shlex.quote(str(free_turn))} {shlex.quote(str(wg))}"
    result = shell(tmp_path, body, prefix, source, state, cli, env)
    assert result.returncode == 1 and "no verified runtime ownership" in result.stderr
    assert (free_turn / "install.conf").exists()
    foreign = tmp_path / "foreign-cache"
    foreign.mkdir()
    item = foreign / "keep.txt"
    item.write_text("KEEP")
    kept = shell(tmp_path, f"nuke_source_cache {shlex.quote(str(foreign))}", prefix, source, state, cli, env)
    assert kept.returncode == 0 and item.read_text() == "KEEP"
    marked = tmp_path / "owned-cache"
    (marked / "BOT").mkdir(parents=True)
    (marked / "Storage").mkdir()
    (marked / "Storage" / "obhod_install.sh").write_text("fixture")
    (marked / ".obhod-src").write_text("")
    removed = shell(tmp_path, f"nuke_source_cache {shlex.quote(str(marked))}", prefix, source, state, cli, env)
    assert removed.returncode == 0 and not marked.exists()


def test_nuke_refuses_modified_exec_hooks_and_hardlinked_units(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    root = tmp_path / "freeturn"
    root.mkdir()
    units = tmp_path / "units"
    units.mkdir()
    wg = tmp_path / "wg.conf"
    unit = units / "free-turn-proxy.service"
    valid = "[Unit]\nDescription=Free Turn Proxy server\n[Service]\nEnvironmentFile=/opt/free-turn-proxy/run.env\nExecStart=/opt/free-turn-proxy/server $FT_ARGS\n"
    unit.write_text(valid)
    cmd = f"PYTHON_BIN={shlex.quote(sys.executable)}\nnuke_freeturn_preflight {shlex.quote(str(units))} {shlex.quote(str(root))} {shlex.quote(str(wg))}"
    assert shell(tmp_path, cmd, prefix, source, state, cli, env).returncode == 0
    unit.write_text(valid + " ExecStop=/bin/false\n")
    bad = shell(tmp_path, cmd, prefix, source, state, cli, env)
    assert bad.returncode == 1 and "foreign or modified" in bad.stderr
    unit.write_text(valid)
    other = tmp_path / "foreign-unit"
    other.hardlink_to(unit)
    bad = shell(tmp_path, cmd, prefix, source, state, cli, env)
    assert bad.returncode == 1 and other.read_text() == valid
    other.unlink()
    unsafe_root = tmp_path / "redirect"
    unsafe_root.symlink_to(root, target_is_directory=True)
    bad = shell(tmp_path, cmd.replace(shlex.quote(str(root)), shlex.quote(str(unsafe_root))), prefix, source, state, cli, env)
    assert bad.returncode == 1 and "unverified FreeTurn runtime path" in bad.stderr


def test_nuke_authenticates_ft_hooks_not_just_marker(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    wg = tmp_path / "wg.conf"
    rows = ["[Interface]", "# managed-by: free-turn-proxy", "Address = 10.13.13.1/24"]
    for hook, nat, fwd in (("PostUp", "-A", "-I"), ("PostDown", "-D", "-D")):
        rows.extend([
            f"{hook} = iptables -t nat {nat} POSTROUTING -s 10.13.13.0/24 ! -d 10.13.13.0/24 -j MASQUERADE",
            f"{hook} = iptables {fwd} FORWARD -i %i -j ACCEPT",
            f"{hook} = iptables {fwd} FORWARD -o %i -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
            f"{hook} = iptables -t mangle {nat} FORWARD -o %i -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
        ])
    wg.write_text("\n".join(rows) + "\n")
    cmd = f"PYTHON_BIN={shlex.quote(sys.executable)}\nowned_freeturn_wg_conf {shlex.quote(str(wg))}"
    assert shell(tmp_path, cmd, prefix, source, state, cli, env).returncode == 0
    wg.write_text(wg.read_text() + "PreDown = /bin/false\n")
    assert shell(tmp_path, cmd, prefix, source, state, cli, env).returncode != 0


def test_installer_rejects_protected_ancestor_and_duplicate_update_marker(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    parent = tmp_path / "protected"
    parent.mkdir()
    inner = parent / "app"
    inner.mkdir()
    reject = shell(tmp_path, f"PREFIX={shlex.quote(str(inner))}\nSTATE_DIR={shlex.quote(str(parent))}\nvalidate_install_paths", prefix, source, state, cli, env)
    assert reject.returncode == 1 and "must not contain the install prefix" in reject.stderr
    marker = state / "update.json"
    marker.write_text('{"pending":true,"pending":false}')
    result = shell(tmp_path, "prepare_payload", prefix, source, state, cli, env)
    assert result.returncode == 1 and "awaits recovery" in result.stderr
    assert marker.read_text() == '{"pending":true,"pending":false}'

def test_state_changed_after_staging_is_revalidated_before_payload_switch(tmp_path):
    prefix, source, state, cli, env = fixture(tmp_path)
    (source / "BOT" / "store.py").write_text(
        "import json\nclass Store:\n"
        "    def __init__(self,path): self.path=path\n"
        "    def load(self):\n"
        "        if json.loads(self.path.read_text()).get('unsafe'): raise ValueError('PRIVATE')\n"
    )
    state_path = state / "state.json"
    state_path.write_text('{}')
    result = shell(tmp_path, f"""SKIP_DEPS=1
PYTHON_BIN={shlex.quote(sys.executable)}
prepare_payload
printf '{{"unsafe":true}}' > "$STATE_DIR/state.json"
install_payload
commit_install""", prefix, source, state, cli, env)
    assert result.returncode == 1 and "staged runtime rejected" in result.stderr
    assert "PRIVATE" not in result.stderr + result.stdout
    assert state_path.read_text() == '{"unsafe":true}'
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"
    assert cli.read_text() == "old-cli" and env.read_text() == "old-config"
    assert not list(prefix.glob(".obhod-stage-*"))

@pytest.mark.parametrize(("reported_state", "show_status"), (("active", 0), ("inactive", 1)))
def test_rollback_retains_snapshot_without_replacing_running_payload(tmp_path, reported_state, show_status):
    prefix, source, state, cli, env = fixture(tmp_path)
    unit = tmp_path / "obhod.service"
    unit.write_text("old-unit")
    trace = tmp_path / "service.trace"
    result = shell(tmp_path, f"""prepare_payload
SERVICE={shlex.quote(str(unit))}
transaction_snapshot_external "$SERVICE"
systemctl() {{
  printf '%s\\n' "$*" >> {shlex.quote(str(trace))}
  if [ "$1" = show ]; then printf '%s\\n' {shlex.quote(reported_state)}; return {show_status}; fi
  if [ "$1" = stop ]; then return 1; fi
}}
install_payload
printf 'new-unit' > "$SERVICE"
die "fixture activation failed" """, prefix, source, state, cli, env)
    assert result.returncode == 1
    assert "rollback blocked" in result.stderr
    assert (prefix / "BOT" / "__init__.py").read_text() == "VERSION = 'new'\n"
    assert unit.read_text() == "new-unit"
    stages = list(prefix.glob(".obhod-stage-*"))
    assert len(stages) == 1
    assert (stages[0] / "backup" / "BOT" / "__init__.py").read_text() == "VERSION = 'old'\n"
    assert (stages[0] / "backup" / "venv" / "bin" / "python").read_text() == "old-python"
    assert (prefix / "venv").resolve().is_dir()
    assert trace.read_text().splitlines() == [
        "show --property=ActiveState --value obhod.service",
        "stop obhod.service",
        "show --property=ActiveState --value obhod.service",
    ]


@pytest.mark.parametrize(("status", "code", "removed"), [
    ("inactive", 1, False), ("deactivating", 0, False),
    ("active", 0, False), ("inactive", 0, True), ("failed", 0, True),
])
def test_state_healing_requires_confirmed_inactive_service(tmp_path, status, code, removed):
    prefix, source, state, cli, env = fixture(tmp_path)
    (state / "state.json").write_text("{}")
    temporary = state / ".state-current.json"
    marker = state / ".state-marker-current.tmp"
    temporary.write_text("pending-state")
    marker.write_text("pending-marker")
    result = shell(tmp_path, f'''
DEV=0
managed_dir() {{ :; }}
systemctl() {{ printf '%s\\n' {shlex.quote(status)}; return {code}; }}
heal_state_files
''', prefix, source, state, cli, env)
    assert result.returncode == 0, result.stderr
    assert temporary.exists() is not removed and marker.exists() is not removed
    if not removed:
        assert temporary.read_text() == "pending-state" and marker.read_text() == "pending-marker"
    assert (state / "state.json").read_text() == "{}"


@pytest.mark.parametrize(("initial", "initial_code", "after", "after_code", "success"), [
    ("inactive", 1, "inactive", 1, False),
    ("active", 0, "inactive", 1, False),
    ("active", 0, "deactivating", 0, False),
    ("deactivating", 0, "deactivating", 0, False),
    ("active", 0, "inactive", 0, True),
    ("inactive", 0, "inactive", 0, True),
    ("failed", 0, "failed", 0, True),
])
def test_install_never_switches_without_confirmed_service_stop(tmp_path, initial, initial_code, after, after_code, success):
    prefix, source, state, cli, env = fixture(tmp_path)
    result = shell(tmp_path, f'''
prepare_payload
SERVICE={shlex.quote(str(tmp_path / "fake-unit"))}
systemctl() {{
  case "$1" in
    show)
      if [ -f "$STATE_DIR/stop-called" ]; then
        printf '%s\\n' {shlex.quote(after)}; return {after_code}
      fi
      printf '%s\\n' {shlex.quote(initial)}; return {initial_code}
      ;;
    stop) touch "$STATE_DIR/stop-called" ;;
    *) die "unexpected service operation" ;;
  esac
}}
kill_leftovers() {{ touch "$STATE_DIR/leftovers-called"; }}
TX_SWITCH=1
stop_before_rebuild
SERVICE=""
install_payload
commit_install
''', prefix, source, state, cli, env)
    assert (result.returncode == 0) is success, result.stdout + result.stderr
    assert (prefix / "BOT" / "__init__.py").read_text() == ("VERSION = 'new'\n" if success else "VERSION = 'old'\n")
    assert (state / "state.json").read_text() == "private-state-unchanged"
    assert (state / "leftovers-called").exists() is success
    assert env.read_text() == "old-config"
    if not success:
        assert "could not be confirmed" in result.stderr
        assert (prefix / "venv" / "bin" / "python").read_text() == "old-python"
        assert len(list(prefix.glob(".obhod-stage-*"))) == 1
