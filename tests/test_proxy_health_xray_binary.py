from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from BOT.socks5 import Socks5Config
from BOT.xray import inbound_daemon_config, new_inbound


@pytest.mark.parametrize("mode", ("proxy", "direct", "off"))
@pytest.mark.parametrize("transport", ("raw", "grpc", "xhttp"))
@pytest.mark.parametrize("auth", (False, True))
def test_pinned_xray_validates_health_transition_config(tmp_path: Path, mode: str, transport: str, auth: bool) -> None:
    binary = os.environ.get("OBHOD_TEST_XRAY_BIN")
    if not binary:
        pytest.skip("set OBHOD_TEST_XRAY_BIN to the verified Xray binary")
    inbound = new_inbound("vless", 23001, transport, "none")
    inbound.id = 1
    inbound.enable = True
    inbound.socks5 = Socks5Config(True, "127.0.0.1", 1080, "test-user" if auth else "", "test-pass" if auth else "", True, True, mode)
    config = json.loads(inbound_daemon_config(inbound, log_dir=str(tmp_path), access_log=str(tmp_path / "access.log")))
    path = tmp_path / "health.json"
    path.write_text(json.dumps(config), encoding="utf-8")
    result = subprocess.run([binary, "run", "-test", "-config", str(path)], capture_output=True, timeout=15, check=False)
    assert result.returncode == 0
    assert config["outbounds"][0]["protocol"] == "blackhole"
    if mode == "direct":
        fallback = next(item for item in config["outbounds"] if item["tag"] == "obhod-fallback-1")
        assert fallback["streamSettings"]["sockopt"]["domainStrategy"] == "ForceIPv4"
        assert "::/0" in fallback["settings"]["finalRules"][0]["ip"]
    if mode == "off":
        assert not any(item["tag"].startswith(("obhod-socks5-", "obhod-fallback-")) for item in config["outbounds"])
