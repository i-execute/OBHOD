from __future__ import annotations

import os
import pty
import re
import urllib.request
import select
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
INSTALLER = ROOT / "Storage" / "obhod_install.sh"
UNIT = ROOT / "Storage" / "obhod.service"
HASH = "b" * 32


@pytest.fixture(autouse=True)
def installer_test_interpreter(monkeypatch):
    monkeypatch.setenv("OBHOD_PYTHON", os.environ.get("OBHOD_PYTHON", sys.executable))


def run(args: list[str], env: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    merged = dict(os.environ)
    merged.pop("OBHOD_PREFIX", None)
    merged.pop("OBHOD_ENV", None)
    if env:
        merged.update(env)
    return subprocess.run(["bash", str(INSTALLER), *args], capture_output=True, text=True, env=merged, cwd=cwd or ROOT, timeout=120)


def test_shell_syntax() -> None:
    for script in (INSTALLER, ROOT / "run.sh"):
        result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("supports_inline", (True, False))
def test_install_checks_inline_mode_only(supports_inline, monkeypatch, capsys) -> None:
    text = INSTALLER.read_text(encoding="utf-8")
    marker = 'OBHOD_PROBE_TOKEN="$tok" "$py" -c ' + chr(39)
    start = text.index(marker) + len(marker)
    end = text.index("\n" + chr(39) + " || true", start)
    source = text[start:end]
    monkeypatch.setenv("OBHOD_PROBE_TOKEN", "123456:TEST")

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, _size=-1):
            supports = b"true" if supports_inline else b"false"
            return b'{"ok":true,"result":{"id":123456,"supports_inline_queries":' + supports + b'}}'

    calls = []

    def opener(request, timeout):
        calls.append(request.full_url)
        if request.full_url != "https://api.telegram.org/bot123456:TEST/getMe":
            raise AssertionError("unexpected network probe")
        return Response()

    monkeypatch.setattr(urllib.request, "urlopen", opener)
    exec(compile(source, str(INSTALLER), "exec"), {})
    assert calls == ["https://api.telegram.org/bot123456:TEST/getMe"]
    err = capsys.readouterr().err
    assert ("ENABLE INLINE MODE" in err) is not supports_inline
    assert "SERVERLESS" not in err


def test_dev_inline_probe_never_starts_network_helper(tmp_path: Path) -> None:
    helper = tmp_path / "python-fixture"
    marker = tmp_path / "called"
    helper.write_text("#!/bin/sh\ntouch " + shlex.quote(str(marker)) + "\nexit 0\n")
    helper.chmod(0o700)
    script = 'installer="$1"; helper="$2"; set --; source "$installer"; DEV=1; PYTHON_BIN="$helper"; check_bot_inline_mode synthetic-token'
    result = subprocess.run(["bash", "-c", script, "fixture", str(INSTALLER), str(helper)], env={**os.environ, "OBHOD_LIB": "1"}, capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert not marker.exists()


def test_unit_template_placeholders() -> None:
    body = UNIT.read_text()
    assert "@PREFIX@" in body
    assert "@ENV_FILE@" in body
    assert "@STATE_DIR@" in body
    assert "Environment=HOME=/root" in body
    assert "ProtectHome=read-only" in body
    assert "ReadWritePaths=@STATE_DIR@ /var/log -/etc/fail2ban -/etc/ssh" in body
    assert "-/var/lib/xray-manager -/root/.ssh -/home -/opt" in body
    assert "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK" in body
    assert "mkdir -p -m 700 /root/.ssh" in INSTALLER.read_text()
    assert "mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d /etc/fail2ban/action.d" in INSTALLER.read_text()
    assert "ExecStart=@PREFIX@/venv/bin/python -m BOT" in body
    assert "Restart=always" in body


def test_refuses_non_root() -> None:
    if os.geteuid() == 0:
        pytest.skip("running as root")
    result = run(["install"])
    assert result.returncode == 1
    assert "must run as root" in result.stderr
    assert "sudo bash" in result.stderr
    assert "nothing was changed" in result.stderr


def test_refuses_non_root_for_uninstall() -> None:
    if os.geteuid() == 0:
        pytest.skip("running as root")
    result = run(["uninstall"])
    assert result.returncode == 1
    assert "must run as root" in result.stderr


def test_unknown_argument() -> None:
    result = run(["--nope"])
    assert result.returncode == 2
    assert "unknown argument" in result.stderr


def test_help_text() -> None:
    result = run(["--help"])
    assert result.returncode == 0
    assert "usage: bash" in result.stdout
    assert "install" in result.stdout
    assert "--dev" in result.stdout


def test_dev_install_and_uninstall(tmp_path: Path) -> None:
    home = tmp_path / "home"
    payload = tmp_path / "payload"
    (payload / "Storage" / "remote").mkdir(parents=True)
    (payload / "BOT").mkdir(parents=True)
    (payload / "BOT" / "__init__.py").write_text("SENTINEL = 1\n")
    (payload / "requirements.txt").write_text("")
    shutil.copy(INSTALLER, payload / "Storage" / "obhod_install.sh")
    shutil.copy(UNIT, payload / "Storage" / "obhod.service")
    shutil.copy(ROOT / "Storage" / "remote" / "xray_agent.py", payload / "Storage" / "remote" / "xray_agent.py")
    env_conf = home / ".obhod" / "etc" / "obhod.env"
    env_conf.parent.mkdir(parents=True)
    env_conf.write_text(f"BOT_TOKEN=123456:ABC\nAPI_ID=42\nAPI_HASH={HASH}\nADMIN_ID=1000\n")
    env = {"HOME": str(home)}

    install = subprocess.run(
        ["bash", str(payload / "Storage" / "obhod_install.sh"), "install", "--dev", "--yes", "--skip-deps"],
        capture_output=True,
        text=True,
        env={**os.environ, **env},
        timeout=120,
    )
    assert install.returncode == 0, install.stderr
    assert "installed" in install.stdout
    prefix = home / ".obhod" / "app"
    assert (prefix / "BOT" / "__init__.py").is_file()
    assert (prefix / "Storage" / "remote" / "xray_agent.py").is_file()
    assert os.stat(env_conf).st_mode & 0o777 == 0o600
    assert os.stat(home / ".obhod" / "etc").st_mode & 0o777 == env_conf.parent.stat().st_mode & 0o777
    assert os.stat(home / ".obhod" / "state").st_mode & 0o777 == 0o700
    body = env_conf.read_text()
    assert "ADMIN_ID=1000" in body
    assert f"OBHOD_STATE_DIR={home}/.obhod/state" in body

    status = subprocess.run(
        ["bash", str(payload / "Storage" / "obhod_install.sh"), "status", "--dev"],
        capture_output=True,
        text=True,
        env={**os.environ, **env},
        timeout=60,
    )
    assert status.returncode == 0
    assert "config present" in status.stdout

    remove = subprocess.run(
        ["bash", str(payload / "Storage" / "obhod_install.sh"), "uninstall", "--dev"],
        capture_output=True,
        text=True,
        env={**os.environ, **env},
        timeout=60,
    )
    assert remove.returncode == 0
    assert not prefix.exists()
    assert env_conf.is_file()


def test_dev_install_rejects_bad_token(tmp_path: Path) -> None:
    home = tmp_path / "home"
    env_conf = home / ".obhod" / "etc" / "obhod.env"
    env_conf.parent.mkdir(parents=True)
    env_conf.write_text(f"BOT_TOKEN=broken\nAPI_ID=42\nAPI_HASH={HASH}\nADMIN_ID=1000\n")
    result = subprocess.run(
        ["bash", str(INSTALLER), "install", "--dev", "--yes", "--skip-deps"],
        capture_output=True,
        text=True,
        env={**os.environ, "HOME": str(home)},
        timeout=60,
    )
    assert result.returncode == 1
    assert "123456:ABC-DEF" in result.stderr


def test_dev_install_rejects_bad_api_hash(tmp_path: Path) -> None:
    home = tmp_path / "home"
    env_conf = home / ".obhod" / "etc" / "obhod.env"
    env_conf.parent.mkdir(parents=True)
    env_conf.write_text("BOT_TOKEN=1:A\nAPI_ID=42\nAPI_HASH=xyz\nADMIN_ID=1000\n")
    result = subprocess.run(
        ["bash", str(INSTALLER), "install", "--dev", "--yes", "--skip-deps"],
        capture_output=True,
        text=True,
        env={**os.environ, "HOME": str(home)},
        timeout=60,
    )
    assert result.returncode == 1
    assert "32 hex" in result.stderr


def dev_payload(tmp_path: Path) -> tuple[Path, dict[str, str], Path]:
    home = tmp_path / "home"
    payload = tmp_path / "payload"
    (payload / "Storage" / "remote").mkdir(parents=True)
    (payload / "BOT").mkdir(parents=True)
    (payload / "BOT" / "__init__.py").write_text("SENTINEL = 1\n")
    (payload / "requirements.txt").write_text("")
    shutil.copy(INSTALLER, payload / "Storage" / "obhod_install.sh")
    shutil.copy(UNIT, payload / "Storage" / "obhod.service")
    shutil.copy(ROOT / "Storage" / "remote" / "xray_agent.py", payload / "Storage" / "remote" / "xray_agent.py")
    env_conf = home / ".obhod" / "etc" / "obhod.env"
    env_conf.parent.mkdir(parents=True, exist_ok=True)
    env_conf.write_text(f"BOT_TOKEN=123456:ABC\nAPI_ID=42\nAPI_HASH={HASH}\nADMIN_ID=1000\n")
    return payload, {"HOME": str(home)}, env_conf


def dev_run(payload: Path, args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(payload / "Storage" / "obhod_install.sh"), *args],
        capture_output=True,
        text=True,
        env={**os.environ, **env},
        timeout=120,
    )


def test_reinstall_wipes_prefix_and_keeps_credentials(tmp_path: Path) -> None:
    payload, env, env_conf = dev_payload(tmp_path)
    first = dev_run(payload, ["install", "--dev", "--yes", "--skip-deps"], env)
    assert first.returncode == 0, first.stderr
    prefix = Path(env["HOME"]) / ".obhod" / "app"
    marker = prefix / "leftover.txt"
    marker.write_text("old")
    state_dir = Path(env["HOME"]) / ".obhod" / "state"
    assert state_dir.is_dir()
    again = dev_run(payload, ["reinstall", "--dev", "--yes", "--skip-deps"], env)
    assert again.returncode == 0, again.stderr
    assert "reinstalling from scratch" in again.stdout
    assert "removed" in again.stdout
    assert not marker.exists()
    assert (prefix / "BOT" / "__init__.py").is_file()
    assert env_conf.is_file()


def test_reinstall_purge_all_without_fresh_credentials_preserves_installation(tmp_path: Path) -> None:
    payload, env, env_conf = dev_payload(tmp_path)
    first = dev_run(payload, ["install", "--dev", "--yes", "--skip-deps"], env)
    assert first.returncode == 0, first.stderr
    state_dir = Path(env["HOME"]) / ".obhod" / "state"
    prefix = Path(env["HOME"]) / ".obhod" / "app"
    marker = state_dir / "keep"
    marker.write_text("state")
    old = env_conf.read_bytes()
    result = dev_run(payload, ["reinstall", "--dev", "--purge-all", "--skip-deps"], env)
    assert result.returncode == 1
    assert "no terminal to read the credentials" in result.stderr
    assert env_conf.read_bytes() == old
    assert marker.read_text() == "state" and (prefix / "BOT" / "__init__.py").is_file()
    overrides = {"OBHOD_INSTALL_TOKEN": "invalid", "OBHOD_INSTALL_API_ID": "42", "OBHOD_INSTALL_API_HASH": HASH, "OBHOD_INSTALL_ADMIN_ID": "2000"}
    rejected = dev_run(payload, ["reinstall", "--dev", "--yes", "--purge-all", "--skip-deps"], {**env, **overrides})
    assert rejected.returncode == 1 and "bot token" in rejected.stderr
    assert env_conf.read_bytes() == old and marker.exists()


def test_reinstall_purge_all_from_installed_source_uses_validated_new_credentials(tmp_path: Path) -> None:
    payload, env, env_conf = dev_payload(tmp_path)
    first = dev_run(payload, ["install", "--dev", "--yes", "--skip-deps"], env)
    assert first.returncode == 0, first.stderr
    prefix = Path(env["HOME"]) / ".obhod" / "app"
    state_dir = Path(env["HOME"]) / ".obhod" / "state"
    marker = state_dir / "old-state"
    marker.write_text("old")
    overrides = {"OBHOD_INSTALL_TOKEN": "123456:NEW", "OBHOD_INSTALL_API_ID": "43", "OBHOD_INSTALL_API_HASH": HASH, "OBHOD_INSTALL_ADMIN_ID": "2000"}
    result = dev_run(prefix, ["reinstall", "--dev", "--yes", "--purge-all", "--skip-deps"], {**env, **overrides})
    assert result.returncode == 0, result.stderr
    assert "BOT_TOKEN=123456:NEW" in env_conf.read_text()
    assert "ADMIN_ID=2000" in env_conf.read_text()
    assert not marker.exists() and (prefix / "BOT" / "__init__.py").is_file()
    assert not list(prefix.parent.glob(".obhod-purge-source-*"))
    assert "123456:NEW" not in result.stdout + result.stderr and HASH not in result.stdout + result.stderr


def test_reinstall_help_text(tmp_path: Path) -> None:
    result = run(["--help"])
    assert "reinstall" in result.stdout
    assert "--purge-all" in result.stdout


def test_reinstall_refuses_non_root() -> None:
    if os.geteuid() == 0:
        pytest.skip("running as root")
    result = run(["reinstall"])
    assert result.returncode == 1
    assert "must run as root" in result.stderr


def test_reinstall_stops_leftover_processes(tmp_path: Path) -> None:
    payload, env, _ = dev_payload(tmp_path)
    prefix = Path(env["HOME"]) / ".obhod" / "app"
    (prefix / "venv" / "bin").mkdir(parents=True)
    script = prefix / "venv" / "bin" / "python"
    script.write_text("#!/bin/bash\nsleep 300\n")
    script.chmod(0o755)
    proc = subprocess.Popen([str(script)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        result = dev_run(payload, ["reinstall", "--dev", "--yes", "--skip-deps"], env)
        assert result.returncode == 0, result.stderr
        assert "leftover processes stopped" in result.stdout
        assert proc.wait(timeout=15) is not None
    finally:
        if proc.poll() is None:
            proc.kill()

def test_credentials_are_read_from_the_terminal_not_from_a_pipe(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    script = INSTALLER.read_text(encoding="utf-8")
    assert "read -r value </dev/tty" in script
    assert "tty_present()" in script

    pid, fd = pty.fork()
    if pid == 0:
        os.environ["HOME"] = str(home)
        os.execvp(
            "bash",
            ["bash", "-c", "bash %s install --dev --skip-deps < /dev/null" % shlex.quote(str(INSTALLER))],
        )
    answers = ["123456:ABC-DEF", "42", HASH, "1000"]
    seen = ""
    deadline = time.time() + 60
    try:
        while time.time() < deadline and answers:
            ready, _, _ = select.select([fd], [], [], 0.5)
            if not ready:
                continue
            try:
                chunk = os.read(fd, 4096).decode("utf-8", "replace")
            except OSError:
                break
            if not chunk:
                break
            seen += chunk
            if chunk.rstrip().endswith(":"):
                os.write(fd, (answers.pop(0) + "\n").encode())
        while time.time() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.5)
            if not ready:
                done, _status = os.waitpid(pid, os.WNOHANG)
                if done:
                    break
                continue
            try:
                chunk = os.read(fd, 4096).decode("utf-8", "replace")
            except OSError:
                break
            if not chunk:
                break
            seen += chunk
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
    assert not answers, seen
    assert "telegram bot token" in seen
    assert "installed" in seen


def test_a_run_without_any_terminal_stops_before_it_hangs(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    result = subprocess.run(
        ["bash", str(INSTALLER), "install", "--dev", "--skip-deps"],
        capture_output=True,
        text=True,
        stdin=subprocess.DEVNULL,
        env={**os.environ, "HOME": str(home)},
        start_new_session=True,
        timeout=60,
    )
    assert result.returncode == 1
    assert "no terminal to read the credentials" in result.stderr

def test_a_second_install_replaces_everything_without_breaking(tmp_path: Path) -> None:
    payload, env, env_conf = dev_payload(tmp_path)
    first = dev_run(payload, ["install", "--dev", "--yes", "--skip-deps"], env)
    assert first.returncode == 0, first.stderr
    prefix = Path(env["HOME"]) / ".obhod" / "app"
    assert (prefix / "BOT" / "__init__.py").read_text() == "SENTINEL = 1\n"

    (prefix / "BOT" / "stale.py").write_text("OLD = 1\n")
    (prefix / "Storage" / "remote" / "old_agent.py").write_text("OLD = 1\n")
    (payload / "BOT" / "__init__.py").write_text("SENTINEL = 2\n")
    (payload / "BOT" / "fresh.py").write_text("NEW = 1\n")

    second = dev_run(payload, ["install", "--dev", "--yes", "--skip-deps"], env)
    assert second.returncode == 0, second.stderr
    assert "previous install" in second.stdout
    assert "installed over the previous install" in second.stdout
    assert (prefix / "BOT" / "__init__.py").read_text() == "SENTINEL = 2\n"
    assert (prefix / "BOT" / "fresh.py").is_file()
    assert not (prefix / "BOT" / "stale.py").exists()
    assert not (prefix / "Storage" / "remote" / "old_agent.py").exists()
    assert (prefix / "Storage" / "remote" / "xray_agent.py").is_file()
    body = env_conf.read_text()
    assert "BOT_TOKEN=123456:ABC" in body
    assert "ADMIN_ID=1000" in body
    state_dir = Path(env["HOME"]) / ".obhod" / "state"
    assert state_dir.is_dir()

    third = dev_run(payload, ["install", "--dev", "--yes", "--skip-deps"], env)
    assert third.returncode == 0, third.stderr
    assert "installed over the previous install" in third.stdout

def test_broken_runtime_is_replaced_by_staged_generation() -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    assert 'mktemp -d "$PREFIX/.obhod-runtime-' in script
    assert 'validate_bot_import "$TX_RUNTIME/bin/python" "$source"' in script
    assert 'transaction_replace venv "$source/venv"' in script
    assert 'rm -rf "$PREFIX/venv"' not in script

def test_the_plain_output_has_no_escape_codes(tmp_path: Path) -> None:
    payload, env, env_conf = dev_payload(tmp_path)
    result = dev_run(payload, ["install", "--dev", "--yes", "--skip-deps"], env)
    assert result.returncode == 0, result.stderr
    assert "\033[" not in result.stdout
    assert "OBHOD" in result.stdout
    steps = re.findall(r"\[(\d+)/(\d+)\]", result.stdout)
    assert steps
    total = steps[0][1]
    assert [int(number) for number, _ in steps] == list(range(1, len(steps) + 1))
    assert {size for _, size in steps} == {total}
    assert "[1/%s]" % total in result.stdout
    assert "done" in result.stdout
    assert "telegram control bot" in result.stdout


def test_the_token_and_the_hash_are_not_echoed(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    pid, fd = pty.fork()
    if pid == 0:
        os.environ["HOME"] = str(home)
        os.execvp(
            "bash",
            ["bash", "-c", "bash %s install --dev --skip-deps < /dev/null" % shlex.quote(str(INSTALLER))],
        )
    answers = ["123456:ABC-DEF", "42", HASH, "1000"]
    seen = ""
    deadline = time.time() + 60
    try:
        while time.time() < deadline and answers:
            ready, _, _ = select.select([fd], [], [], 0.5)
            if not ready:
                continue
            try:
                chunk = os.read(fd, 4096).decode("utf-8", "replace")
            except OSError:
                break
            seen += chunk
            if chunk.rstrip().endswith(":"):
                if "hidden" in chunk:
                    time.sleep(0.1)
                os.write(fd, (answers.pop(0) + "\n").encode())
        while time.time() < deadline:
            ready, _, _ = select.select([fd], [], [], 0.5)
            if not ready:
                done, _status = os.waitpid(pid, os.WNOHANG)
                if done:
                    break
                continue
            try:
                chunk = os.read(fd, 4096).decode("utf-8", "replace")
            except OSError:
                break
            if not chunk:
                break
            seen += chunk
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.waitpid(pid, 0)
        except OSError:
            pass
    assert "hidden" in seen
    assert HASH not in seen
    assert "ABC-DEF" not in seen


def test_the_installer_picks_another_port_when_one_is_busy(tmp_path: Path) -> None:
    text = INSTALLER.read_text(encoding="utf-8")
    assert "port_listening()" in text
    assert "pick_port()" in text
    assert "resolve_ports" in text
    assert "OBHOD_SUB_PORT=" in text
    assert "OBHOD_API_PORT=" in text


def test_the_installer_never_kills_a_foreign_service(tmp_path: Path) -> None:
    text = INSTALLER.read_text(encoding="utf-8")
    for word in ("kill -9", "fuser -k", "pkill -f", "killall"):
        assert word not in text
    assert "left alone" in text
    assert "nothing is stopped or killed" in text


def test_a_foreign_config_directory_keeps_its_mode(tmp_path: Path) -> None:
    payload, env, env_conf = dev_payload(tmp_path)
    env_conf.parent.mkdir(parents=True, exist_ok=True)
    env_conf.parent.chmod(0o755)
    env_conf.write_text("BOT_TOKEN=123456:ABC\nAPI_ID=42\nAPI_HASH=%s\nADMIN_ID=1000\n" % HASH, encoding="utf-8")
    result = dev_run(payload, ["install", "--dev", "--yes", "--skip-deps"], env)
    assert result.returncode == 0, result.stderr
    assert env_conf.parent.stat().st_mode & 0o777 == 0o755
    assert env_conf.stat().st_mode & 0o777 == 0o600
    assert "the config file itself is 0600" in result.stdout


def test_the_installer_never_chmods_a_shared_directory(tmp_path: Path) -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    assert "ensure_private_dir" in script
    assert 'chmod 700 "$CONF_DIR"' not in script
    assert 'chmod 700 "$STATE_DIR"' not in script
    assert 'chmod 700 "${LOG_DIR:-/var/log/obhod}"' not in script
    shared = ("/tmp", "/var", "/etc", "/usr", "/home", "/root", "/opt", "/")
    body = script.split("ensure_private_dir() {", 1)[1].split("\n}", 1)[0]
    for path in shared:
        assert path in body


def test_private_directory_rejects_relative_path(tmp_path: Path) -> None:
    script = (
        "source {installer}\n"
        "ensure_private_dir relative-state\n"
    ).format(installer=shlex.quote(str(INSTALLER)))
    result = subprocess.run(
        ["bash", "-c", script],
        capture_output=True,
        text=True,
        env={**os.environ, "OBHOD_LIB": "1"},
        cwd=tmp_path,
        timeout=30,
    )
    assert result.returncode != 0
    assert "must be an absolute directory" in result.stderr
    assert not (tmp_path / "relative-state").exists()


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("relative-state", "must be an absolute path"),
        ("/etc", "shared system directory"),
        ("/opt/../etc", "must not contain dot path components"),
    ],
)
def test_managed_paths_reject_unsafe_locations(tmp_path: Path, path: str, message: str) -> None:
    script = (
        "source {installer}\n"
        "DEV=1\n"
        "managed_path install-prefix {path}\n"
    ).format(installer=shlex.quote(str(INSTALLER)), path=shlex.quote(path))
    result = subprocess.run(
        ["bash", "-c", script],
        capture_output=True,
        text=True,
        env={**os.environ, "OBHOD_LIB": "1"},
        cwd=tmp_path,
        timeout=30,
    )
    assert result.returncode != 0
    assert message in result.stderr


def test_managed_paths_reject_symlinks_and_validate_safe_dev_layout(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    rejected = (
        "source {installer}\n"
        "DEV=1\n"
        "managed_dir install-prefix {link}\n"
    ).format(installer=shlex.quote(str(INSTALLER)), link=shlex.quote(str(link)))
    result = subprocess.run(
        ["bash", "-c", rejected],
        capture_output=True,
        text=True,
        env={**os.environ, "OBHOD_LIB": "1"},
        timeout=30,
    )
    assert result.returncode != 0
    assert "symbolic links" in result.stderr
    root = tmp_path / "layout"
    accepted = (
        "source {installer}\n"
        "DEV=1\n"
        "PREFIX={prefix}\n"
        "CONF_DIR={conf}\n"
        "ENV_FILE={env}\n"
        "STATE_DIR={state}\n"
        "validate_install_paths\n"
    ).format(
        installer=shlex.quote(str(INSTALLER)),
        prefix=shlex.quote(str(root / "app")),
        conf=shlex.quote(str(root / "etc")),
        env=shlex.quote(str(root / "etc" / "obhod.env")),
        state=shlex.quote(str(root / "state")),
    )
    result = subprocess.run(
        ["bash", "-c", accepted],
        capture_output=True,
        text=True,
        env={**os.environ, "OBHOD_LIB": "1"},
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    source = INSTALLER.read_text(encoding="utf-8")
    for function in ("cmd_install", "cmd_uninstall", "cmd_nuke", "cmd_update", "purge_install"):
        body = source.split(function + "() {", 1)[1].split("\n}\n", 1)[0]
        assert "validate_install_paths" in body


def test_the_unit_carries_the_product_name() -> None:
    unit = (INSTALLER.parent / "obhod.service").read_text(encoding="utf-8")
    assert "Description=OBHOD telegram control bot" in unit
    assert "FreeTurn control bot" not in unit
    assert "ExecStart=@PREFIX@/venv/bin/python -m BOT" in unit


def test_the_paste_harvest_disables_echo_before_the_clone() -> None:
    script = (ROOT / "get.sh").read_text(encoding="utf-8")
    assert "echo_off()" in script
    assert "echo_on()" in script
    assert "detach_stdin()" in script
    assert "mask_token" in script and "mask_hash" in script
    body = script.split("echo_off\nfetch_source", 1)
    assert len(body) == 2
    assert "trap 'echo_on; cleanup' EXIT" in script
    assert "/dev/null" in script
    assert "existing config at" in script


def test_the_installer_echoes_nothing_while_the_credentials_are_typed() -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    block = script.split("existing config at $ENV_FILE", 1)[1].split("loud_tty", 1)[0] if "existing config at $ENV_FILE" in script else script.split("quiet_tty", 1)[1]
    assert "read_value 'telegram bot token: '" in block
    assert "read_value 'telegram api_hash: '" in block
    assert script.count("quiet_tty") >= 1
    assert "mask_token" in script and "mask_hash" in script
    assert "token: $(mask_token" in script


def test_pip_is_bounded_and_custom_index_details_stay_private() -> None:
    script = INSTALLER.read_text(encoding="utf-8")
    assert "--timeout 20 --retries 2" in script
    assert '"--progress-bar" "off"' in script
    assert 'if [ -t 1 ]; then' in script
    assert "quiet=()" in script
    assert "check_index" in script
    assert "PIP_INDEX_URL" in script
    assert "default package index is not reachable" in script
    assert "dependency installer will validate it privately" in script
    assert '"$TX_STAGE/pip-tooling.log"' in script
    assert '"$TX_STAGE/pip-dependencies.log"' in script


def test_the_unit_starts_the_interpreter_that_actually_exists(tmp_path: Path) -> None:
    venv_prefix = tmp_path / "with-venv"
    (venv_prefix / "venv" / "bin").mkdir(parents=True)
    fake = venv_prefix / "venv" / "bin" / "python"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    bare_prefix = tmp_path / "no-venv"
    bare_prefix.mkdir()
    out_venv = tmp_path / "venv.service"
    out_bare = tmp_path / "bare.service"
    script = (
        "source {installer}\n"
        "ui_init\n"
        "DEV=1\n"
        "PYTHON_BIN=python3\n"
        "ENV_FILE=/etc/obhod/obhod.env\n"
        "STATE_DIR=/var/lib/obhod\n"
        "SKIP_DEPS=1\n"
        "PREFIX={venv}\nrender_unit {out_venv}\n"
        "PREFIX={bare}\nrender_unit {out_bare}\n"
    ).format(
        installer=shlex.quote(str(INSTALLER)),
        venv=shlex.quote(str(venv_prefix)),
        bare=shlex.quote(str(bare_prefix)),
        out_venv=shlex.quote(str(out_venv)),
        out_bare=shlex.quote(str(out_bare)),
    )
    result = subprocess.run(
        ["bash", "-c", script],
        capture_output=True,
        text=True,
        env={**os.environ, "OBHOD_LIB": "1"},
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert "ExecStart=%s -m BOT" % fake in out_venv.read_text(encoding="utf-8")
    bare_unit = out_bare.read_text(encoding="utf-8")
    system_python = shutil.which("python3")
    assert system_python
    assert "ExecStart=%s -m BOT" % system_python in bare_unit
    assert "venv/bin/python" not in bare_unit


def test_without_a_runtime_the_unit_keeps_the_venv_path() -> None:
    script = (
        "source {installer}\n"
        "ui_init\n"
        "ENV_FILE=/etc/obhod/obhod.env\n"
        "STATE_DIR=/var/lib/obhod\n"
        "SKIP_DEPS=0\n"
        "PYTHON_BIN=python3\n"
        "PREFIX=/nonexistent-prefix\n"
        "unit_runtime\n"
    ).format(installer=shlex.quote(str(INSTALLER)))
    result = subprocess.run(
        ["bash", "-c", script],
        capture_output=True,
        text=True,
        env={**os.environ, "OBHOD_LIB": "1"},
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "/nonexistent-prefix/venv/bin/python"


def test_production_uninstall_removes_rkn_and_ddos_units_only(tmp_path: Path) -> None:
    trace = tmp_path / "schedule.trace"
    script = (
        "source {installer}\n"
        "trace={trace}\n"
        "rkn_unit_exists() {{ return 0; }}\n"
        "rkn_unit_owned() {{ return 0; }}\n"
        "systemctl() {{ printf 'systemctl %s\\n' \"$*\" >> \"$trace\"; case \"$1\" in is-active) echo inactive; return 3;; is-enabled) echo disabled; return 1;; esac; }}\n"
        "rm() {{ printf 'rm %s\\n' \"$*\" >> \"$trace\"; }}\n"
        "DEV=0\n"
        "remove_rkn_schedule_service\n"
        "remove_ddos_persistence_unit\n"
        "DEV=1\n"
        "remove_rkn_schedule_service\n"
    ).format(installer=shlex.quote(str(INSTALLER)), trace=shlex.quote(str(trace)))
    result = subprocess.run(
        ["bash", "-c", script],
        capture_output=True,
        text=True,
        env={**os.environ, "OBHOD_LIB": "1"},
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert trace.read_text(encoding="utf-8").splitlines() == [
        "systemctl disable --now obhod-rkn-update.timer",
        "systemctl is-active obhod-rkn-update.timer",
        "systemctl is-enabled obhod-rkn-update.timer",
        "systemctl disable --now obhod-rkn-stats.timer",
        "systemctl is-active obhod-rkn-stats.timer",
        "systemctl is-enabled obhod-rkn-stats.timer",
        "systemctl stop obhod-rkn-update.service",
        "systemctl is-active obhod-rkn-update.service",
        "systemctl stop obhod-rkn-stats.service",
        "systemctl is-active obhod-rkn-stats.service",
        "rm -f -- /etc/systemd/system/obhod-rkn-update.timer /etc/systemd/system/obhod-rkn-stats.timer /etc/systemd/system/obhod-rkn-update.service /etc/systemd/system/obhod-rkn-stats.service",
        "systemctl daemon-reload",
        "systemctl disable --now obhod-ddos.service",
        "rm -f /etc/systemd/system/obhod-ddos.service",
        "systemctl daemon-reload",
    ]


def test_update_recreates_rkn_schedule_units(tmp_path: Path) -> None:
    trace = tmp_path / "update.trace"
    script = (
        "source {installer}\n"
        "trace={trace}\n"
        "DEV=1\n"
        "PREFIX={prefix}\n"
        "STATE_DIR={state}\n"
        "ui_init() {{ :; }}\n"
        "banner() {{ :; }}\n"
        "step() {{ :; }}\n"
        "check_python() {{ :; }}\n"
        "ensure_private_dir() {{ :; }}\n"
        "heal_system() {{ :; }}\n"
        "prepare_payload() {{ :; }}\n"
        "stop_before_rebuild() {{ :; }}\n"
        "install_payload() {{ :; }}\n"
        "write_service() {{ printf 'service\\n' >> \"$trace\"; }}\n"
        "write_rkn_schedule_service() {{ printf 'rkn-schedule\\n' >> \"$trace\"; }}\n"
        "summary_box() {{ :; }}\n"
        "say() {{ :; }}\n"
        "cmd_update\n"
    ).format(
        installer=shlex.quote(str(INSTALLER)),
        trace=shlex.quote(str(trace)),
        prefix=shlex.quote(str(tmp_path / "prefix")),
        state=shlex.quote(str(tmp_path / "state")),
    )
    result = subprocess.run(
        ["bash", "-c", script],
        capture_output=True,
        text=True,
        env={**os.environ, "OBHOD_LIB": "1"},
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert trace.read_text(encoding="utf-8").splitlines() == ["service", "rkn-schedule"]


def test_cmd_update_preserves_corrupt_state_then_copies_full_storage_and_reports_both_cores(tmp_path: Path) -> None:
    payload, env, env_conf = dev_payload(tmp_path)
    shutil.copy2(ROOT / "Storage" / "obhod_setup.py", payload / "Storage" / "obhod_setup.py")
    env_conf.parent.mkdir(parents=True, exist_ok=True)
    env_conf.write_text("BOT_TOKEN=123456:ABC\nAPI_ID=42\nAPI_HASH=%s\nADMIN_ID=1000\nOBHOD_SUB_PORT=2096\nOBHOD_API_PORT=62789\n" % HASH, encoding="utf-8")
    state_dir = Path(env["HOME"]) / ".obhod" / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    (state_dir / "state.json").write_text("{broken-json", encoding="utf-8")
    (state_dir / ".state-stale.json").write_text("tmp", encoding="utf-8")
    res = dev_run(payload, ["update", "--dev", "--skip-deps"], env)
    assert res.returncode != 0
    assert "file preserved" in res.stderr
    assert (state_dir / "state.json").read_text() == "{broken-json"
    assert (state_dir / ".state-stale.json").exists()
    assert not list(state_dir.glob("state.json.corrupt.*"))
    (state_dir / "state.json").write_text('{"schema":9,"xray":{"inbounds":[]}}', encoding="utf-8")
    res = dev_run(payload, ["update", "--dev", "--skip-deps"], env)
    assert res.returncode == 0, res.stderr
    assert "updated" in res.stdout
    assert "xray-core & freeturn" in res.stdout
    prefix = Path(env["HOME"]) / ".obhod" / "app"
    assert (prefix / "Storage" / "obhod_setup.py").is_file()
    assert not (state_dir / ".state-stale.json").exists()
    assert (state_dir / "state.json").read_text() == '{"schema":9,"xray":{"inbounds":[]}}'
    assert not list(state_dir.glob("state.json.corrupt.*"))
    status_res = dev_run(payload, ["status", "--dev"], env)
    assert status_res.returncode == 0
    assert "xray-core:" in status_res.stdout
    assert "freeturn:" in status_res.stdout
    cli_bin = Path(env["HOME"]) / ".obhod" / "bin" / "obhod"
    assert cli_bin.is_file()
    cli_flag_res = subprocess.run([str(cli_bin), "--bad-flag"], capture_output=True, text=True, env=env, timeout=30)
    assert cli_flag_res.returncode == 2
    assert "command-line flags are not supported" in cli_flag_res.stdout
    nuke_res = dev_run(payload, ["nuke", "--dev"], env)
    assert nuke_res.returncode == 0, nuke_res.stderr
    assert "wiped everything in dev mode" in nuke_res.stdout
    assert not prefix.exists()
    assert not env_conf.exists()
    assert not state_dir.exists()
    assert not cli_bin.exists()



def test_installer_does_not_apply_global_optional_sysctl_settings() -> None:
    body = INSTALLER.read_text(encoding="utf-8")
    assert "auto_tune_sysctl" not in body
    assert "sysctl --system" not in body
    assert "99-obhod-auto.conf" not in body
    assert "net.mptcp.enabled =" not in body
    assert "net.ipv4.tcp_migrate_req =" not in body
    assert "net.ipv4.tcp_congestion_control =" not in body
    assert "net.core.default_qdisc =" not in body
