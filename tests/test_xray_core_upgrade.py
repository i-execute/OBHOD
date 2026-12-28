from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from pathlib import Path

import pytest

from BOT import release_versions
from BOT.socks5 import Socks5Config
from BOT.xray import inbound_daemon_config, new_inbound
from tests.test_xray_inbound_and_subscription_lifecycle import load_agent_with_root


def installed_files(remote):
    return [Path(remote.CORE), *[Path(folder, name) for folder in (remote.SHARE, str(Path(remote.CORE).parent)) for name in ("geoip.dat", "geosite.dat")]]


def snapshot(remote):
    return {str(path): (path.read_bytes(), stat.S_IMODE(path.stat().st_mode)) for path in installed_files(remote)}


@pytest.fixture
def actual_upgrade(tmp_path):
    old = os.environ.get("OBHOD_OLD_XRAY")
    archive = os.environ.get("OBHOD_UPGRADE_ARCHIVE")
    if not old or not archive:
        pytest.skip("set both verified local Xray executable and upgrade archive")
    remote = load_agent_with_root("xray_core_upgrade", tmp_path / "agent")
    remote.has_systemd = lambda: False
    old = Path(old).resolve()
    for path in installed_files(remote):
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(old if path.name == "xray" else old.parent / path.name, path)
    local_archive = tmp_path / "release.zip"
    shutil.copy2(Path(archive).resolve(), local_archive)
    return remote, local_archive


@pytest.mark.parametrize("legacy_ft", (False, True))
def test_actual_shared_core_upgrade_preserves_incompatible_legacy_config(actual_upgrade, legacy_ft):
    remote, archive = actual_upgrade
    old_bytes = snapshot(remote)
    inbound = new_inbound("vless", 28881, "raw", "none")
    inbound.id, inbound.listen, inbound.enable = 42, "127.0.0.1", True
    inbound.socks5 = Socks5Config(True, "127.0.0.1", 1080)
    config_path = Path(remote.inb_conf_path(42))
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(inbound_daemon_config(inbound, api_port=28882, log_dir=str(config_path.parent), access_log=str(config_path.parent / "access.log")))
    config_path.chmod(0o600)
    ft = Path(remote.path_of("/etc/obhod/freeturn-socks/config.json"))
    ft.parent.mkdir(parents=True, exist_ok=True)
    settings = {"address": "127.0.0.1", "port": 1080}
    ft.write_text(json.dumps({"inbounds": [{"tag": "fixture", "listen": "127.0.0.1", "port": 28883, "protocol": "dokodemo-door", "settings": {"allowedNetwork": "tcp,udp", "followRedirect": True}, "streamSettings": {"sockopt": {"tproxy": "tproxy"}}}],
                              "outbounds": [{"protocol": "socks", "tag": "exit", "settings": {"servers": [settings]} if legacy_ft else settings}]}))
    ft.chmod(0o600)
    prior_configs = [config_path.read_bytes(), ft.read_bytes()]
    wanted = release_versions.XRAY_RECOMMENDED_VERSION
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    if legacy_ft:
        with pytest.raises(remote.ScriptError, match="FreeTurn"):
            remote.install_core(wanted, archive.as_uri(), digest, True)
        assert snapshot(remote) == old_bytes
    else:
        result = remote.install_core(wanted, archive.as_uri(), digest, True)
        assert result["version"] == wanted.removeprefix("v")
        assert snapshot(remote) != old_bytes
    assert [config_path.read_bytes(), ft.read_bytes()] == prior_configs


def test_actual_shared_core_publication_failure_restores_old_files(actual_upgrade, monkeypatch):
    remote, archive = actual_upgrade
    old_bytes = snapshot(remote)
    original_replace = os.replace
    def fail_binary(src, dst):
        if str(dst) == remote.CORE and not str(src).endswith(".previous"):
            raise OSError("fixture publication failure")
        return original_replace(src, dst)
    monkeypatch.setattr(remote.os, "replace", fail_binary)
    with pytest.raises(remote.ScriptError, match="staged or installed safely"):
        remote.install_core(release_versions.XRAY_RECOMMENDED_VERSION, archive.as_uri(), hashlib.sha256(archive.read_bytes()).hexdigest(), True)
    assert snapshot(remote) == old_bytes


def test_shared_core_rejects_foreign_symlink(actual_upgrade, tmp_path):
    remote, archive = actual_upgrade
    target = Path(remote.SHARE, "geoip.dat")
    foreign = tmp_path / "foreign"
    foreign.write_bytes(b"fixture")
    target.unlink()
    target.symlink_to(foreign)
    with pytest.raises(remote.ScriptError, match="symbolic link"):
        remote.install_core(release_versions.XRAY_RECOMMENDED_VERSION, archive.as_uri(), hashlib.sha256(archive.read_bytes()).hexdigest(), True)
    assert target.is_symlink() and foreign.read_bytes() == b"fixture"


def test_actual_running_old_core_survives_atomic_binary_publication(actual_upgrade):
    import subprocess
    from tests.test_xray_egress_runtime import free_port, wait_port

    remote, archive = actual_upgrade
    inbound = new_inbound("vless", free_port(), "raw", "none")
    inbound.id, inbound.listen, inbound.enable = 42, "127.0.0.1", True
    config_path = Path(remote.inb_conf_path(42))
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(inbound_daemon_config(inbound, api_port=free_port(), log_dir=str(config_path.parent), access_log=str(config_path.parent / "access.log")))
    config_path.chmod(0o600)
    env = dict(os.environ, XRAY_LOCATION_ASSET=remote.SHARE)
    process = subprocess.Popen([remote.CORE, "run", "-c", str(config_path)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(inbound.port, process)
        old_exe = os.stat("/proc/%d/exe" % process.pid)
        remote.install_core(release_versions.XRAY_RECOMMENDED_VERSION, archive.as_uri(), hashlib.sha256(archive.read_bytes()).hexdigest(), True)
        assert process.poll() is None
        assert os.stat("/proc/%d/exe" % process.pid).st_ino == old_exe.st_ino
        assert os.stat(remote.CORE).st_ino != old_exe.st_ino
        wait_port(inbound.port, process)
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
