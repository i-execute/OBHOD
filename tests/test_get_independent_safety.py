import fcntl
import os
import pathlib
import shlex
import shutil
import subprocess

import pytest


GET = pathlib.Path(__file__).resolve().parents[1] / "get.sh"


def executable(path, lines):
    path.write_text("#!/bin/sh\n" + lines, encoding="utf-8")
    path.chmod(0o700)


@pytest.fixture
def local_bootstrap(tmp_path):
    source = tmp_path / "source"
    destination = tmp_path / "destination"
    binaries = tmp_path / "bin"
    binaries.mkdir()
    (source / "BOT").mkdir(parents=True)
    (source / "Storage").mkdir()
    (source / "BOT" / "app.py").write_text("VERSION=1\n")
    executable(source / "Storage" / "obhod_install.sh", "exit 0\n")
    executable(binaries / "id", "printf '0\\n'\n")
    env = {
        "PATH": str(binaries) + os.pathsep + os.environ["PATH"],
        "LANG": "C.UTF-8",
        "HOME": str(tmp_path),
        "OBHOD_TOKEN": "123456:fixture-token",
        "OBHOD_API_ID": "12345",
        "OBHOD_API_HASH": "a" * 32,
        "OBHOD_ADMIN_ID": "56789",
        "FIXTURE_SOURCE": str(source),
        "FIXTURE_DEST": str(destination),
        "FIXTURE_ROOT": str(tmp_path),
    }
    return source, destination, binaries, env


def run(fixture, *args, local=True):
    source, dest, _, env = fixture
    argv = ["bash", str(GET), f"--dir={dest}", "--no-tui"]
    if local:
        argv.append(f"--src={source}")
    return subprocess.run(argv + list(args), env=env, input="", text=True,
                          capture_output=True, timeout=30, check=False)


def test_foreign_git_lock_never_removed_before_ownership_check(local_bootstrap):
    _, dest, binaries, _ = local_bootstrap
    (dest / ".git").mkdir(parents=True)
    marker = dest / ".git" / "index.lock"
    marker.write_text("foreign operation")
    real_cp = shlex.quote(shutil.which("cp"))
    executable(binaries / "git", f'for arg do last="$arg"; done\n{real_cp} -a "$FIXTURE_SOURCE" "$last"\n')
    executable(binaries / "curl", 'exit 96\n')
    completed = run(local_bootstrap, "--no-install", local=False)
    assert completed.returncode != 0
    assert marker.read_text() == "foreign operation"


def test_rejected_concurrent_lock_is_never_truncated(local_bootstrap):
    _, dest, _, _ = local_bootstrap
    lock = pathlib.Path(str(dest) + ".obhod-source.lock")
    lock.write_text("owner marker")
    with lock.open("r+") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        completed = run(local_bootstrap, "--no-install")
        assert completed.returncode != 0
    assert lock.read_text() == "owner marker"


def test_credential_values_do_not_reach_source_copy_or_other_helpers(local_bootstrap):
    source, _, binaries, _ = local_bootstrap
    real_cp = shlex.quote(shutil.which("cp"))
    executable(binaries / "cp", f'''
if [ -n "${{OBHOD_TOKEN:-}}${{BOT_TOKEN:-}}${{OBHOD_API_HASH:-}}${{API_HASH:-}}${{OBHOD_INSTALL_TOKEN:-}}${{OBHOD_INSTALL_API_HASH:-}}" ]; then
  printf 'leaked' > "$FIXTURE_ROOT/helper-leak"
fi
exec {real_cp} "$@"
''')
    executable(source / "Storage" / "obhod_install.sh", '''
[ "$OBHOD_INSTALL_TOKEN" = "123456:fixture-token" ] || exit 81
[ "$OBHOD_INSTALL_API_HASH" = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ] || exit 82
[ -z "${OBHOD_TOKEN:-}${BOT_TOKEN:-}${API_HASH:-}${OBHOD_API_HASH:-}" ] || exit 83
exit 0
''')
    result = run(local_bootstrap)
    assert result.returncode == 0, result.stderr
    assert not (source.parent / "helper-leak").exists()


def test_source_promotion_does_not_copy_into_new_foreign_destination(local_bootstrap):
    _, dest, binaries, _ = local_bootstrap
    real_mv = shlex.quote(shutil.which("mv"))
    executable(binaries / "mv", f'''
for argument do
  case "$argument" in
    */.obhod-source-stage-*) stage="$argument" ;;
  esac
  last="$argument"
done
if [ -n "${{stage:-}}" ] && [ "$last" = "$FIXTURE_DEST" ]; then
  mkdir "$FIXTURE_DEST" || exit 96
  printf 'foreign data' > "$FIXTURE_DEST/keep"
fi
exec {real_mv} "$@"
''')
    result = run(local_bootstrap, "--no-install")
    assert result.returncode != 0, result.stdout
    assert (dest / "keep").read_text() == "foreign data"
    assert {p.name for p in dest.iterdir()} == {"keep"}


def test_same_path_source_does_not_skip_runtime_symlink_validation(local_bootstrap):
    source, _, _, env = local_bootstrap
    foreign = source.parent / "foreign-script"
    executable(foreign, "exit 0\n")
    installer = source / "Storage" / "obhod_install.sh"
    installer.unlink()
    installer.symlink_to(foreign)
    result = subprocess.run(
        ["bash", str(GET), f"--dir={source}", f"--src={source}", "--no-tui", "--no-install"],
        env=env, input="", text=True, capture_output=True, timeout=30, check=False,
    )
    assert result.returncode != 0, result.stdout
    assert installer.is_symlink() and foreign.is_file()


def test_failed_promotion_keeps_backup_even_if_new_foreign_destination_has_marker(local_bootstrap):
    source, dest, binaries, _ = local_bootstrap
    assert run(local_bootstrap, "--no-install").returncode == 0
    (dest / "preserve-old").write_text("prior generation")
    (source / "BOT" / "app.py").write_text("VERSION=2\n")
    real_mv = shlex.quote(shutil.which("mv"))
    executable(binaries / "mv", f'''
for argument do
  case "$argument" in
    */.obhod-source-stage-*) stage="$argument" ;;
  esac
  last="$argument"
done
if [ -n "${{stage:-}}" ] && [ "$last" = "$FIXTURE_DEST" ]; then
  mkdir "$FIXTURE_DEST" || exit 96
  printf 'foreign data' > "$FIXTURE_DEST/keep"
  : > "$FIXTURE_DEST/.obhod-src"
fi
exec {real_mv} "$@"
''')
    result = run(local_bootstrap, "--no-install")
    assert result.returncode != 0, result.stdout
    assert (dest / "keep").read_text() == "foreign data"
    backups = list(dest.parent.glob(".obhod-source-backup-*/preserve-old"))
    assert [path.read_text() for path in backups] == ["prior generation"]
