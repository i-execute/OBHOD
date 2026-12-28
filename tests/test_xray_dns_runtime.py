from __future__ import annotations

import contextlib
import json
import os
import socketserver
import subprocess
import threading
from collections import Counter
from pathlib import Path

import pytest

from BOT.socks5 import Socks5Config
from BOT.xray import config_json, inbound_daemon_config, new_inbound
from tests.test_xray_egress_runtime import (
    free_port,
    make_proxy,
    request,
    running_client,
    running_server,
    wait_port,
)


@contextlib.contextmanager
def resolver(host, hits):
    class Resolver(socketserver.BaseRequestHandler):
        def handle(self):
            query, sock = self.request
            if len(query) < 12:
                return
            hits[host] += 1
            index = 12
            while index < len(query) and query[index] != 0:
                index += 1 + query[index]
            if index + 5 > len(query):
                return
            reply = query[:2] + b"\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00" + query[12:index + 5]
            sock.sendto(reply, self.client_address)

    server = socketserver.UDPServer((host, 53), Resolver)
    thread = threading.Thread(target=server.serve_forever, args=(.01,), daemon=True)
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@contextlib.contextmanager
def xray_server(binary, config, path, port):
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    env = dict(os.environ, XRAY_LOCATION_ASSET=str(binary.parent))
    check = subprocess.run([str(binary), "run", "-test", "-c", str(path)], env=env, capture_output=True, timeout=15)
    assert check.returncode == 0, "server configuration failed"
    proc = subprocess.Popen([str(binary), "run", "-c", str(path)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(port, proc)
        yield
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


@pytest.mark.parametrize("dedicated", (False, True))
@pytest.mark.parametrize("mode", ("direct", "proxy", "off"))
def test_actual_configured_dns_is_control_plane_only(tmp_path, dedicated, mode):
    raw = os.environ.get("OBHOD_REAL_XRAY")
    if not raw or os.environ.get("OBHOD_DNS_ISOLATED") != "1":
        pytest.skip("requires a verified Xray binary and an isolated network namespace")
    interfaces = [line.split(":", 1)[0].strip() for line in Path("/proc/net/dev").read_text().splitlines() if ":" in line]
    assert interfaces == ["lo"]
    assert all(line.split()[1] != "00000000" for line in Path("/proc/net/route").read_text().splitlines()[1:])
    binary = Path(raw).resolve()
    inbound = new_inbound("vless", free_port(), "raw", "none")
    inbound.id, inbound.listen, inbound.enable = 42, "127.0.0.1", True
    hits, proxy_hits = Counter(), []
    with resolver("127.0.0.1", hits), resolver("127.0.0.2", hits), running_server(make_proxy(proxy_hits, None, 23456)) as proxy:
        inbound.socks5 = Socks5Config(True, "127.0.0.1", proxy.server_address[1], "", "", True, True, mode)
        dns = ["127.0.0.2"]
        access = str(tmp_path / "access.log")
        if dedicated:
            config = json.loads(inbound_daemon_config(inbound, api_port=free_port(), log_dir=str(tmp_path), access_log=access, dns_servers=dns))
        else:
            config = config_json([inbound], access_log=access, error_log=str(tmp_path / "error.log"), api_port=free_port(), metrics="", dns_servers=dns)
        with xray_server(binary, config, tmp_path / "server.json", inbound.port), running_client(binary, binary.parent, inbound, tmp_path) as client_port:
            request(client_port, 23456, host="fixture.invalid")
        assert hits["127.0.0.1"] == 0
        if mode == "direct":
            assert hits["127.0.0.2"] > 0
            assert not proxy_hits
        elif mode == "proxy":
            assert hits["127.0.0.2"] == 0
            assert any(item[1] == "fixture.invalid" for item in proxy_hits)
        else:
            assert hits["127.0.0.2"] == 0
            assert not proxy_hits
