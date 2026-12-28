from __future__ import annotations

import fcntl
import io
import tarfile
import os
import pathlib
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
GET = ROOT / "get.sh"


def executable(path: pathlib.Path, text: str) -> pathlib.Path:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o700)
    return path


@pytest.fixture
def setup(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, dict[str, str]]:
    source = tmp_path / "source"
    (source / "BOT").mkdir(parents=True)
    (source / "Storage").mkdir()
    (source / "BOT" / "app.py").write_text("VERSION = 1\n", encoding="utf-8")
    executable(source / "Storage" / "obhod_install.sh", "#!/bin/sh\nexit 0\n")
    bins = tmp_path / "bin"
    bins.mkdir()
    identity = shutil.which("id")
    assert identity
    executable(bins / "id", "#!/bin/sh\nif [ \"$1\" = '-u' ]; then printf '0\\n'; else exec " + identity + " \"$@\"; fi\n")
    env = dict(LANG="C.UTF-8", PATH=str(bins) + os.pathsep + os.environ.get("PATH", ""), HOME=str(tmp_path), OBHOD_TOKEN="123456:fixture-token", OBHOD_API_ID="123456", OBHOD_API_HASH="a" * 32, OBHOD_ADMIN_ID="12345")
    for key in ("BOT_TOKEN", "API_ID", "API_HASH", "ADMIN_ID", "OBHOD_ENV_FILE", "OBHOD_DIR", "OBHOD_PREFIX", "OBHOD_STATE_DIR", "OBHOD_SRC_DIR"):
        env.pop(key, None)
    return source, tmp_path / "destination", env


def call(source: pathlib.Path, dest: pathlib.Path, env: dict[str, str], *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["bash", str(GET), f"--src={source}", f"--dir={dest}", "--no-tui", *args], env=env, input="", capture_output=True, text=True, timeout=30, check=False)


def test_dry_run_never_writes_credentials_or_sources(setup, tmp_path: pathlib.Path) -> None:
    source, dest, env = setup
    target = tmp_path / "settings" / "secret.env"
    res = call(source, dest, env, "--dry-run", f"--env-file={target}")
    assert res.returncode == 0, res.stderr
    assert not target.parent.exists() and not dest.exists()
    assert "fixture-token" not in res.stdout + res.stderr


def test_unmanaged_and_symlink_destinations_are_preserved(setup, tmp_path: pathlib.Path) -> None:
    source, dest, env = setup
    dest.mkdir()
    marker = dest / "private-file"
    marker.write_text("keep", encoding="utf-8")
    assert call(source, dest, env, "--no-install").returncode != 0
    assert marker.read_text(encoding="utf-8") == "keep"
    link = tmp_path / "link"
    link.symlink_to(dest, target_is_directory=True)
    assert call(source, link, env, "--no-install").returncode != 0
    assert marker.read_text(encoding="utf-8") == "keep"


def test_managed_source_replaced_cleanly_without_local_credentials(setup) -> None:
    source, dest, env = setup
    (source / "auth.session").write_text("private", encoding="utf-8")
    (source / ".env").write_text("private", encoding="utf-8")
    first = call(source, dest, env, "--no-install")
    assert first.returncode == 0, first.stderr
    assert not (dest / "auth.session").exists() and not (dest / ".env").exists()
    (dest / "old-file").write_text("stale", encoding="utf-8")
    (source / "BOT" / "app.py").write_text("VERSION = 2\n", encoding="utf-8")
    second = call(source, dest, env, "--no-install")
    assert second.returncode == 0, second.stderr
    assert (dest / "BOT" / "app.py").read_text(encoding="utf-8") == "VERSION = 2\n"
    assert not (dest / "old-file").exists()


def test_failed_copy_and_concurrent_sync_keep_old_source(setup, tmp_path: pathlib.Path) -> None:
    source, dest, env = setup
    assert call(source, dest, env, "--no-install").returncode == 0
    cp = shutil.which("cp")
    assert cp
    executable(tmp_path / "bin" / "cp", "#!/bin/sh\nexit 13\n")
    (source / "BOT" / "app.py").write_text("VERSION = 2\n", encoding="utf-8")
    assert call(source, dest, env, "--no-install").returncode != 0
    assert (dest / "BOT" / "app.py").read_text(encoding="utf-8") == "VERSION = 1\n"
    (tmp_path / "bin" / "cp").unlink()
    lock = pathlib.Path(str(dest) + ".obhod-source.lock")
    with lock.open("w") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assert call(source, dest, env, "--no-install").returncode != 0
    assert (dest / "BOT" / "app.py").read_text(encoding="utf-8") == "VERSION = 1\n"


def test_failed_installer_does_not_prewrite_env_and_receives_private_defaults(setup, tmp_path: pathlib.Path) -> None:
    source, dest, env = setup
    result = tmp_path / "subprocess-result"
    env["FIXTURE_RESULT"] = str(result)
    target = tmp_path / "config" / "obhod.env"
    target.parent.mkdir()
    target.write_text("OLD=kept\n", encoding="utf-8")
    executable(source / "Storage" / "obhod_install.sh", "#!/bin/sh\n[ \"$OBHOD_INSTALL_TOKEN\" = '123456:fixture-token' ] && [ \"$OBHOD_INSTALL_API_ID\" = 123456 ] && [ \"$OBHOD_INSTALL_ADMIN_ID\" = 12345 ] && [ \"$#\" -ge 2 ] || exit 12\nprintf 'defaults received\\n' > \"$FIXTURE_RESULT\"\nexit 17\n")
    res = call(source, dest, env, f"--env-file={target}")
    assert res.returncode == 17, res.stdout + res.stderr
    assert target.read_text(encoding="utf-8") == "OLD=kept\n"
    assert result.read_text(encoding="utf-8") == "defaults received\n"
    assert "fixture-token" not in res.stdout + res.stderr


def test_noninteractive_update_preserves_credentials_and_forwards_env_path(setup, tmp_path: pathlib.Path) -> None:
    source, dest, env = setup
    target = tmp_path / "existing.env"
    target.write_text("OLD=kept\n", encoding="utf-8")
    env["FIXTURE_ENV_PATH"] = str(target)
    executable(source / "Storage" / "obhod_install.sh", "#!/bin/sh\n[ \"$1\" = update ] && [ \"$2\" = \"--env-file=$FIXTURE_ENV_PATH\" ] && [ -z \"${OBHOD_INSTALL_TOKEN:-}\" ] && [ -z \"${OBHOD_TOKEN:-}\" ] || exit 19\nexit 0\n")
    result = call(source, dest, env, "update", f"--env-file={target}")
    assert result.returncode == 0, result.stdout + result.stderr
    assert target.read_text(encoding="utf-8") == "OLD=kept\n"


def archive_fixture(path: pathlib.Path, invalid: str = "") -> None:
    with tarfile.open(path, "w:gz") as archive:
        for name, body in (("repo/BOT/app.py", b"VERSION=1\n"), ("repo/Storage/obhod_install.sh", b"exit 0\n")):
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(body), 0o644
            archive.addfile(item, io.BytesIO(body))
        if invalid == "traversal":
            item = tarfile.TarInfo("repo/../escape")
            item.size = 1
            archive.addfile(item, io.BytesIO(b"x"))
        elif invalid == "symlink":
            item = tarfile.TarInfo("repo/BOT/link")
            item.type, item.linkname = tarfile.SYMTYPE, "/etc/passwd"
            archive.addfile(item)
        elif invalid == "duplicate":
            item = tarfile.TarInfo("repo/BOT/app.py")
            item.size = 1
            archive.addfile(item, io.BytesIO(b"x"))


@pytest.mark.parametrize("invalid", ["", "traversal", "symlink", "duplicate"])
def test_download_archive_validation_uses_only_local_fixture(setup, tmp_path: pathlib.Path, invalid: str) -> None:
    _, dest, env = setup
    archive = tmp_path / "download.tar.gz"
    archive_fixture(archive, invalid)
    env["FIXTURE_ARCHIVE"] = str(archive)
    executable(tmp_path / "bin" / "git", "#!/bin/sh\nexit 1\n")
    executable(tmp_path / "bin" / "curl", "#!/bin/sh\nfor arg do last=\"$arg\"; done\ncp -- \"$FIXTURE_ARCHIVE\" \"$last\"\n")
    result = subprocess.run(["bash", str(GET), f"--dir={dest}", "--no-install", "--no-tui"], env=env, input="", capture_output=True, text=True, timeout=30, check=False)
    if invalid:
        assert result.returncode != 0 and not dest.exists()
        assert "did not pass validation" in result.stderr
        assert not (tmp_path / "escape").exists()
    else:
        assert result.returncode == 0, result.stdout + result.stderr
        assert (dest / "BOT" / "app.py").read_bytes() == b"VERSION=1\n"


def test_partial_credential_override_does_not_replace_missing_defaults(setup, tmp_path: pathlib.Path) -> None:
    source, dest, env = setup
    target = tmp_path / "config.env"
    target.write_text("OLD=kept\n", encoding="utf-8")
    for key in ("OBHOD_API_ID", "OBHOD_API_HASH", "OBHOD_ADMIN_ID"):
        env.pop(key, None)
    executable(source / "Storage" / "obhod_install.sh", "#!/bin/sh\n[ \"$OBHOD_INSTALL_TOKEN\" = '123456:fixture-token' ] && [ -z \"${OBHOD_INSTALL_API_ID+x}\" ] && [ -z \"${OBHOD_INSTALL_API_HASH+x}\" ] && [ -z \"${OBHOD_INSTALL_ADMIN_ID+x}\" ] || exit 29\nexit 0\n")
    res = call(source, dest, env, f"--env-file={target}")
    assert res.returncode == 0, res.stdout + res.stderr
    assert target.read_text(encoding="utf-8") == "OLD=kept\n"
