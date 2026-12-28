from __future__ import annotations

import base64
import contextlib
import json
import os
import socket
import socketserver
import struct
import subprocess
import threading
import time
from pathlib import Path

import pytest

from BOT.socks5 import Socks5Config
from BOT.xray import client_config, inbound_daemon_config, inbound_link, new_inbound
from tests.test_xray_inbound_and_subscription_lifecycle import load_agent_with_root


def free_port(socket_type=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, socket_type) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def read_exact(sock, size):
    result = b""
    while len(result) < size:
        block = sock.recv(size - len(result))
        if not block:
            raise EOFError()
        result += block
    return result


def read_address(sock):
    atyp = read_exact(sock, 1)[0]
    if atyp == 1:
        host = socket.inet_ntop(socket.AF_INET, read_exact(sock, 4))
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, read_exact(sock, 16))
    elif atyp == 3:
        host = read_exact(sock, read_exact(sock, 1)[0]).decode("ascii")
    else:
        raise ValueError("bad address")
    return host, struct.unpack("!H", read_exact(sock, 2))[0]


def address(host, port):
    encoded = host.encode("ascii")
    return bytes([3, len(encoded)]) + encoded + struct.pack("!H", port)


def address_ip(host, port):
    if ":" in host:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, host) + struct.pack("!H", port)
    return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


@contextlib.contextmanager
def running_server(handler):
    server = Server(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def make_target(hits):
    class Target(socketserver.BaseRequestHandler):
        def handle(self):
            sock = self.request
            sock.settimeout(4)
            request = b""
            while b"\r\n\r\n" not in request:
                block = sock.recv(4096)
                if not block:
                    return
                request += block
            hits.append(self.client_address[0])
            body = self.client_address[0].encode("ascii")
            sock.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body)
    return Target


def make_proxy(hits, auth, target_port, *, source="127.0.0.2", auth_attempts=None):
    class Proxy(socketserver.BaseRequestHandler):
        def handle(self):
            sock = self.request
            sock.settimeout(8)
            try:
                version, count = read_exact(sock, 2)
                methods = read_exact(sock, count)
                method = 2 if auth else 0
                if version != 5 or method not in methods:
                    sock.sendall(b"\x05\xff")
                    return
                sock.sendall(bytes([5, method]))
                if auth:
                    if read_exact(sock, 1) != b"\x01":
                        return
                    username = read_exact(sock, read_exact(sock, 1)[0])
                    password = read_exact(sock, read_exact(sock, 1)[0])
                    accepted = (username.decode(), password.decode()) == auth
                    if auth_attempts is not None:
                        auth_attempts.append(accepted)
                    sock.sendall(bytes([1, 0 if accepted else 1]))
                    if not accepted:
                        return
                head = read_exact(sock, 3)
                host, port = read_address(sock)
                hits.append((head[1], host, port, bool(auth)))
                if head != b"\x05\x01\x00" or host != "localhost" or port != target_port:
                    sock.sendall(b"\x05\x02\x00" + address_ip("127.0.0.1", 0))
                    return
                with socket.create_connection(("127.0.0.1", target_port), timeout=3, source_address=(source, 0)) as target:
                    sock.sendall(b"\x05\x00\x00" + address_ip("127.0.0.1", target_port))
                    request = b""
                    while b"\r\n\r\n" not in request:
                        block = sock.recv(4096)
                        if not block:
                            return
                        request += block
                    target.sendall(request)
                    while True:
                        block = target.recv(4096)
                        if not block:
                            return
                        sock.sendall(block)
            except (OSError, EOFError, ValueError):
                return
    return Proxy


def udp_payload(packet):
    if packet[:3] != b"\0\0\0":
        raise ValueError("bad SOCKS UDP datagram")
    atyp = packet[3]
    if atyp == 3:
        size = packet[4]
        start, end = 5, 5 + size
        host = packet[start:end].decode("ascii")
    elif atyp == 1:
        end = 8
        host = socket.inet_ntop(socket.AF_INET, packet[4:end])
    elif atyp == 4:
        end = 20
        host = socket.inet_ntop(socket.AF_INET6, packet[4:end])
    else:
        raise ValueError("bad UDP address")
    port = struct.unpack("!H", packet[end:end + 2])[0]
    return host, port, packet[end + 2:]


def udp_request(client_port, target_port):
    try:
        with socket.create_connection(("127.0.0.1", client_port), timeout=5) as control, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            control.settimeout(4)
            udp.bind(("127.0.0.1", 0))
            udp.settimeout(5)
            control.sendall(b"\x05\x01\x00")
            assert read_exact(control, 2) == b"\x05\x00"
            control.sendall(b"\x05\x03\x00" + address_ip("127.0.0.1", udp.getsockname()[1]))
            head = read_exact(control, 3)
            host, port = read_address(control)
            if head != b"\x05\x00\x00":
                return b""
            if host == "0.0.0.0":
                host = "127.0.0.1"
            udp.sendto(b"\0\0\0" + address("localhost", target_port) + b"fixture-datagram", (host, port))
            packet, _ = udp.recvfrom(4096)
            return udp_payload(packet)[2]
    except (OSError, EOFError):
        return b""


def make_udp_proxy(hits, target_port):
    class Proxy(socketserver.BaseRequestHandler):
        def handle(self):
            sock = self.request
            sock.settimeout(5)
            try:
                version, count = read_exact(sock, 2)
                methods = read_exact(sock, count)
                if version != 5 or 0 not in methods:
                    return
                sock.sendall(b"\x05\x00")
                head = read_exact(sock, 3)
                read_address(sock)
                if head != b"\x05\x03\x00":
                    sock.sendall(b"\x05\x07\x00" + address_ip("127.0.0.1", 0))
                    return
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as outgoing:
                    relay.bind(("127.0.0.1", 0))
                    relay.settimeout(5)
                    outgoing.bind(("127.0.0.2", 0))
                    outgoing.settimeout(4)
                    sock.sendall(b"\x05\x00\x00" + address_ip("127.0.0.1", relay.getsockname()[1]))
                    packet, client = relay.recvfrom(4096)
                    host, port, body = udp_payload(packet)
                    if host != "localhost" or port != target_port:
                        return
                    hits.append((host, port, body))
                    outgoing.sendto(body, ("127.0.0.1", target_port))
                    response, _ = outgoing.recvfrom(4096)
                    relay.sendto(b"\0\0\0" + address_ip("127.0.0.1", target_port) + response, client)
            except (OSError, EOFError, ValueError, IndexError, struct.error):
                return
    return Proxy


@contextlib.contextmanager
def running_udp_target(hits):
    class Target(socketserver.BaseRequestHandler):
        def handle(self):
            body, sock = self.request
            hits.append(self.client_address[0])
            sock.sendto(self.client_address[0].encode("ascii") + b":" + body, self.client_address)
    server = socketserver.UDPServer(("127.0.0.1", 0), Target)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def request(client_port, target_port, host="localhost"):
    try:
        with socket.create_connection(("127.0.0.1", client_port), timeout=10) as sock:
            sock.settimeout(5)
            sock.sendall(b"\x05\x01\x00")
            assert read_exact(sock, 2) == b"\x05\x00"
            sock.sendall(b"\x05\x01\x00" + (address_ip(host, target_port) if host == "127.0.0.1" or ":" in host else address(host, target_port)))
            head = read_exact(sock, 3)
            read_address(sock)
            if head != b"\x05\x00\x00":
                return b""
            sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            response = b""
            while b"\r\n\r\n" not in response:
                block = sock.recv(4096)
                if not block:
                    return response
                response += block
            header, body = response.split(b"\r\n\r\n", 1)
            lengths = [int(line.split(b":", 1)[1]) for line in header.split(b"\r\n") if line.lower().startswith(b"content-length:")]
            if lengths and len(body) < lengths[0]:
                response += read_exact(sock, lengths[0] - len(body))
            return response
    except (OSError, EOFError):
        return b""


def wait_route_log(path, offset, inbound_tag, outbound_tag, timeout=5.0, destination=""):
    markers = ("[%s >> %s]" % (inbound_tag, outbound_tag), "[%s -> %s]" % (inbound_tag, outbound_tag))
    deadline = time.monotonic() + timeout
    while True:
        delta = path.read_text()[offset:]
        if any(destination in line and any(marker in line for marker in markers) for line in delta.splitlines()):
            return delta
        if time.monotonic() >= deadline:
            raise AssertionError("missing fresh %s -> %s access record for %s" % (inbound_tag, outbound_tag, destination or "request"))
        time.sleep(0.05)


def wait_port(port, proc):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError("Xray client exited")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=.2):
                return
        except OSError:
            time.sleep(.05)
    raise AssertionError("Xray client did not start")


@contextlib.contextmanager
def running_client(binary, assets, inbound, root):
    client = inbound.ensure_credential()
    config = client_config(inbound, client, "127.0.0.1")
    port = free_port()
    config["inbounds"][0]["port"] = port
    config.pop("routing", None)
    path = root / ("client-%s.json" % inbound.id)
    path.write_text(json.dumps(config))
    path.chmod(0o600)
    env = dict(os.environ, XRAY_LOCATION_ASSET=str(assets))
    check = subprocess.run([str(binary), "run", "-test", "-c", str(path)], env=env, capture_output=True, timeout=15)
    assert check.returncode == 0, "client configuration failed"
    proc = subprocess.Popen([str(binary), "run", "-c", str(path)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(port, proc)
        yield port
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


@pytest.mark.parametrize("auth", (None, ("fixture-user", "fixture-pass")))
def test_actual_xray_per_inbound_proxy_switch_and_fail_closed(tmp_path, auth):
    raw_binary = os.environ.get("OBHOD_REAL_XRAY")
    if not raw_binary:
        pytest.skip("set OBHOD_REAL_XRAY to a verified local Xray executable")
    binary = Path(raw_binary).resolve()
    assets = binary.parent
    agent = load_agent_with_root("xray_egress_runtime_%s" % bool(auth), tmp_path / "agent")
    agent.CORE, agent.SHARE = str(binary), str(assets)
    agent.has_systemd = lambda: False
    agent.open_ufw_ports = lambda ports: None
    target_hits, proxy_hits = [], []
    one = new_inbound("vless", free_port(), "raw", "none")
    two = new_inbound("vless", free_port(), "raw", "none")
    for ident, inbound in enumerate((one, two), start=1):
        inbound.id, inbound.listen, inbound.enable = ident, "127.0.0.1", True
    api_ports = {i.id: free_port() for i in (one, two)}

    def apply(inbound):
        cfg = inbound_daemon_config(inbound, api_port=api_ports[inbound.id])
        result, _ = agent.cmd_inbound_apply({"id": str(inbound.id), "config_b64": base64.b64encode(cfg.encode()).decode()}, [])
        assert result["daemons"][str(inbound.id)] == "active"
        evidence = result["egress"]["daemons"][str(inbound.id)]
        assert evidence["config"] == "valid", evidence
        assert evidence["routes"][0]["mode"] == ("proxy" if inbound.socks5.enabled else "direct")

    try:
        apply(one)
        apply(two)
        other_config = Path(agent.inb_conf_path(2)).read_bytes()
        other_pid = Path(agent.inb_pid_path(2)).read_bytes()
        old_link = inbound_link(one, "127.0.0.1")
        username, password = auth or ("", "")
        with running_server(make_target(target_hits)) as target, running_client(binary, assets, one, tmp_path) as c1, running_client(binary, assets, two, tmp_path) as c2:
            target_port = target.server_address[1]
            assert not request(c1, target_port)
            assert not request(c2, target_port)
            assert target_hits == []
            with running_server(make_proxy(proxy_hits, auth, target_port)) as proxy:
                one.socks5 = Socks5Config(True, "127.0.0.1", proxy.server_address[1], username, password)
                apply(one)
                assert inbound_link(one, "127.0.0.1") == old_link
                assert request(c1, target_port).endswith(b"127.0.0.2")
                assert target_hits == ["127.0.0.2"]
                assert proxy_hits == [(1, "localhost", target_port, bool(auth))]
                assert not request(c1, target_port, "127.0.0.1")
                access = Path(agent.inb_log_dir(1)) / "access.log"
                before_v6 = access.read_text()
                assert not request(c1, target_port, "2001:db8::1")
                after_v6 = wait_route_log(access, len(before_v6), one.tag, "blocked", destination="2001:db8")
                assert "[%s >> blocked]" % one.tag in after_v6 or "[%s -> blocked]" % one.tag in after_v6
                assert not request(c2, target_port)
                assert "[%s >> direct]" % two.tag in (Path(agent.inb_log_dir(2)) / "access.log").read_text()
                assert "[%s -> blocked]" % one.tag in (Path(agent.inb_log_dir(1)) / "access.log").read_text() or "[%s >> blocked]" % one.tag in (Path(agent.inb_log_dir(1)) / "access.log").read_text()
                assert proxy_hits == [(1, "localhost", target_port, bool(auth))]
                assert Path(agent.inb_conf_path(2)).read_bytes() == other_config
                assert Path(agent.inb_pid_path(2)).read_bytes() == other_pid
                check = subprocess.run([str(binary), "api", "statsquery", "--server=127.0.0.1:%s" % api_ports[one.id], "-pattern", "inbound>>>"], env=dict(os.environ, XRAY_LOCATION_ASSET=str(assets)), capture_output=True, timeout=15)
                assert check.returncode == 0
            access = Path(agent.inb_log_dir(1)) / "access.log"
            before_dead = access.read_text()
            assert not request(c1, target_port)
            after_dead = wait_route_log(access, len(before_dead), one.tag, "obhod-socks5-1")
            assert "[%s >> obhod-socks5-1]" % one.tag in after_dead or "[%s -> obhod-socks5-1]" % one.tag in after_dead
            assert "[%s >> direct]" % one.tag not in after_dead and "[%s -> direct]" % one.tag not in after_dead
            assert target_hits == ["127.0.0.2"]
            assert Path(agent.inb_conf_path(1)).stat().st_mode & 0o777 == 0o600
            one.socks5.enabled = False
            apply(one)
            assert not request(c1, target_port)
            assert target_hits == ["127.0.0.2"]
            assert "[%s >> direct]" % one.tag in (Path(agent.inb_log_dir(1)) / "access.log").read_text()
            assert [entry["tag"] for entry in json.loads(Path(agent.inb_conf_path(1)).read_bytes())["outbounds"]] == ["direct", "blocked"]
            assert Path(agent.inb_conf_path(2)).read_bytes() == other_config
            assert Path(agent.inb_pid_path(2)).read_bytes() == other_pid
            agent.cmd_inbound_remove({"id": "1"}, [])
            assert not Path(agent.inb_conf_path(1)).exists()
            assert agent.inb_daemon_state(2) == "active"
    finally:
        for inbound in (one, two):
            agent.stop_inbound_daemon(inbound.id)



def test_actual_xray_udp_association_and_explicit_udp_block(tmp_path):
    raw_binary = os.environ.get("OBHOD_REAL_XRAY")
    if not raw_binary:
        pytest.skip("set OBHOD_REAL_XRAY to a verified local Xray executable")
    binary = Path(raw_binary).resolve()
    assets = binary.parent
    agent = load_agent_with_root("xray_egress_udp_runtime", tmp_path / "agent")
    agent.CORE, agent.SHARE = str(binary), str(assets)
    agent.has_systemd = lambda: False
    agent.open_ufw_ports = lambda ports: None
    target_hits, proxy_hits = [], []
    inbound = new_inbound("vless", free_port(), "raw", "none")
    inbound.id, inbound.listen, inbound.enable = 3, "127.0.0.1", True
    api_port = free_port()

    def apply():
        cfg = inbound_daemon_config(inbound, api_port=api_port)
        result, _ = agent.cmd_inbound_apply({"id": str(inbound.id), "config_b64": base64.b64encode(cfg.encode()).decode()}, [])
        assert result["daemons"][str(inbound.id)] == "active"
        evidence = result["egress"]["daemons"][str(inbound.id)]
        assert evidence["config"] == "valid", evidence
        assert evidence["routes"][0]["mode"] == ("proxy" if inbound.socks5.enabled else "direct")

    try:
        with running_udp_target(target_hits) as target:
            port = target.server_address[1]
            with running_server(make_udp_proxy(proxy_hits, port)) as proxy:
                inbound.socks5 = Socks5Config(True, "127.0.0.1", proxy.server_address[1], udp_supported=True)
                apply()
                with running_client(binary, assets, inbound, tmp_path) as client_port:
                    assert udp_request(client_port, port) == b"127.0.0.2:fixture-datagram"
                    assert proxy_hits == [("localhost", port, b"fixture-datagram")]
                    assert target_hits == ["127.0.0.2"]
                    inbound.socks5.udp_supported = False
                    apply()
                    access = Path(agent.inb_log_dir(inbound.id)) / "access.log"
                    before_block = access.read_text()
                    assert not udp_request(client_port, port)
                    delta = wait_route_log(access, len(before_block), inbound.tag, "blocked")
                    assert "[%s >> blocked]" % inbound.tag in delta or "[%s -> blocked]" % inbound.tag in delta
                    assert target_hits == ["127.0.0.2"]
                    assert len(proxy_hits) == 1
    finally:
        agent.stop_inbound_daemon(inbound.id)


def test_actual_xray_legacy_monolith_scoped_apply_and_rollback(tmp_path):
    from BOT.xray import config_text

    raw_binary = os.environ.get("OBHOD_REAL_XRAY")
    if not raw_binary:
        pytest.skip("set OBHOD_REAL_XRAY to a verified local Xray executable")
    binary = Path(raw_binary).resolve()
    assets = binary.parent
    agent = load_agent_with_root("xray_egress_legacy_runtime", tmp_path / "agent")
    agent.CORE, agent.SHARE = str(binary), str(assets)
    agent.has_systemd = lambda: False
    agent.open_ufw_ports = lambda ports: None
    target_hits, proxy_hits = [], []
    one = new_inbound("vless", free_port(), "raw", "none")
    two = new_inbound("vless", free_port(), "raw", "none")
    for ident, inbound in enumerate((one, two), start=1):
        inbound.id, inbound.listen, inbound.enable = ident, "127.0.0.1", True
    api_port = free_port()

    def apply(**flags):
        config = config_text([one, two], access_log=str(tmp_path / "access.log"), error_log=str(tmp_path / "error.log"), api_port=api_port, metrics="")
        result, _ = agent.cmd_apply({"config_b64": base64.b64encode(config.encode()).decode(), **flags}, [])
        assert result["service"] == "active"
        assert result["egress"]["legacy"]["config"] == "valid", result["egress"]["legacy"]

    try:
        apply()
        original_direct = Path(agent.CONF).read_bytes()
        original_pid = Path(agent.pid_file()).read_bytes()
        candidate = inbound_daemon_config(one, api_port=free_port())
        with pytest.raises(agent.ScriptError) as rejected:
            agent.cmd_inbound_apply({"id": str(one.id), "config_b64": base64.b64encode(candidate.encode()).decode()}, [])
        assert rejected.value.code == "legacy_migration_required"
        assert Path(agent.CONF).read_bytes() == original_direct
        assert Path(agent.pid_file()).read_bytes() == original_pid
        assert agent.unit_state() == "active"
        assert not Path(agent.inb_conf_path(one.id)).exists()
        with running_server(make_target(target_hits)) as target, running_client(binary, assets, one, tmp_path) as c1, running_client(binary, assets, two, tmp_path) as c2:
            port = target.server_address[1]
            with running_server(make_proxy(proxy_hits, None, port)) as proxy:
                one.socks5 = Socks5Config(True, "127.0.0.1", proxy.server_address[1])
                with pytest.raises(agent.ScriptError):
                    apply(no_restart=True)
                assert Path(agent.CONF).read_bytes() == original_direct
                apply()
                assert request(c1, port).endswith(b"127.0.0.2")
                assert proxy_hits == [(1, "localhost", port, False)]
                assert not request(c2, port)
                assert len(proxy_hits) == 1
                old_proxy = Path(agent.CONF).read_bytes()
                old_backup = Path(agent.CONF + ".bak").read_bytes()
                start = agent.start_core
                one.socks5.enabled = False
                attempts = 0

                def fail_once():
                    nonlocal attempts
                    attempts += 1
                    if attempts == 1:
                        raise agent.ScriptError("start_failed", "fixture failed restart", "start")
                    start()

                agent.start_core = fail_once
                with pytest.raises(agent.ScriptError, match="previous configuration is restored"):
                    apply()
                agent.start_core = start
                assert Path(agent.CONF).read_bytes() == old_proxy
                assert Path(agent.CONF + ".bak").read_bytes() == old_backup
                assert request(c1, port).endswith(b"127.0.0.2")
                assert len(proxy_hits) == 2
                apply()
                assert Path(agent.CONF).read_bytes() == original_direct
                assert not request(c1, port)
                assert len(proxy_hits) == 2
                emergency, _ = agent.cmd_stop({"disable": True}, [])
                assert emergency["legacy_stopped"] and emergency["legacy_disabled"]
                assert agent.unit_state() == "inactive"
                assert Path(agent.legacy_quarantine_path()).exists()
                for command in (agent.cmd_start, agent.cmd_restart):
                    with pytest.raises(agent.ScriptError) as quarantine:
                        command({}, [])
                    assert quarantine.value.code == "legacy_quarantined"
                with pytest.raises(agent.ScriptError) as quarantine:
                    apply(no_restart=True)
                assert quarantine.value.code == "legacy_quarantined"
                agent.start_core()
                assert agent.unit_state() == "active"
                start = agent.start_core

                def blocked_repair():
                    raise agent.ScriptError("start_failed", "fixture failed repair", "start")

                agent.start_core = blocked_repair
                with pytest.raises(agent.ScriptError, match="previous configuration is restored"):
                    apply()
                assert agent.unit_state() == "inactive"
                assert Path(agent.legacy_quarantine_path()).exists()
                agent.start_core = start
                apply()
                assert agent.unit_state() == "active"
                assert not Path(agent.legacy_quarantine_path()).exists()
    finally:
        agent.stop_core()


def test_actual_xray_two_distinct_proxies_repeated_switches_wrong_auth(tmp_path):
    import copy

    raw_binary = os.environ.get("OBHOD_REAL_XRAY")
    if not raw_binary:
        pytest.skip("set OBHOD_REAL_XRAY to a verified local Xray executable")
    binary = Path(raw_binary).resolve()
    assets = binary.parent
    agent = load_agent_with_root("xray_egress_two_proxies", tmp_path / "agent")
    agent.CORE, agent.SHARE = str(binary), str(assets)
    agent.has_systemd = lambda: False
    agent.open_ufw_ports = lambda ports: None
    target_hits, first_hits, second_hits, attempts = [], [], [], []
    inbounds = [new_inbound("vless", free_port(), "raw", "none") for _ in range(3)]
    for ident, inbound in enumerate(inbounds, start=1):
        inbound.id, inbound.listen, inbound.enable = ident + 10, "127.0.0.1", True
    first, second, direct = inbounds
    api_ports = {i.id: free_port() for i in inbounds}

    def apply(inbound):
        config = inbound_daemon_config(inbound, api_port=api_ports[inbound.id])
        result, _ = agent.cmd_inbound_apply({"id": str(inbound.id), "config_b64": base64.b64encode(config.encode()).decode()}, [])
        assert result["daemons"][str(inbound.id)] == "active"
        evidence = result["egress"]["daemons"][str(inbound.id)]
        assert evidence["config"] == "valid", evidence
        assert evidence["routes"][0]["mode"] == ("proxy" if inbound.socks5.enabled else "direct")

    def runtime_identity(inbound):
        return Path(agent.inb_conf_path(inbound.id)).read_bytes(), Path(agent.inb_pid_path(inbound.id)).read_bytes()

    try:
        with running_server(make_target(target_hits)) as target:
            port = target.server_address[1]
            first_auth = ("first-user", "first-password")
            second_auth = ("second-user", "second-password")
            with running_server(make_proxy(second_hits, second_auth, port, source="127.0.0.3")) as p2:
                with running_server(make_proxy(first_hits, first_auth, port, auth_attempts=attempts)) as p1, contextlib.ExitStack() as stack:
                    first.socks5 = Socks5Config(True, "127.0.0.1", p1.server_address[1], *first_auth)
                    second.socks5 = Socks5Config(True, "127.0.0.1", p2.server_address[1], *second_auth)
                    for inbound in inbounds:
                        apply(inbound)
                    good = copy.deepcopy(first.socks5)
                    c1, c2, c3 = [stack.enter_context(running_client(binary, assets, inbound, tmp_path)) for inbound in inbounds]
                    second_identity, direct_identity = runtime_identity(second), runtime_identity(direct)
                    assert request(c1, port).endswith(b"127.0.0.2")
                    assert request(c2, port).endswith(b"127.0.0.3")
                    assert not request(c3, port)
                    assert target_hits == ["127.0.0.2", "127.0.0.3"]
                    assert "[%s >> direct]" % direct.tag in (Path(agent.inb_log_dir(direct.id)) / "access.log").read_text()
                    for _ in range(3):
                        first.socks5.enabled = False
                        apply(first)
                        before = list(target_hits)
                        assert not request(c1, port)
                        assert target_hits == before
                        assert request(c2, port).endswith(b"127.0.0.3")
                        first.socks5 = copy.deepcopy(good)
                        apply(first)
                        assert request(c1, port).endswith(b"127.0.0.2")
                        assert runtime_identity(second) == second_identity
                        assert runtime_identity(direct) == direct_identity
                    first.socks5.password = "fixture-wrong-password"
                    apply(first)
                    count = len(first_hits)
                    before = list(target_hits)
                    assert not request(c1, port)
                    assert attempts[-1] is False and len(first_hits) == count and target_hits == before
                    assert request(c2, port).endswith(b"127.0.0.3")
                    first.socks5 = copy.deepcopy(good)
                    apply(first)
                    assert request(c1, port).endswith(b"127.0.0.2")
                    assert runtime_identity(second) == second_identity
                    assert runtime_identity(direct) == direct_identity
                    p1.shutdown()
                    p1.server_close()
                    before = list(target_hits)
                    assert not request(c1, port)
                    assert target_hits == before
                    assert request(c2, port).endswith(b"127.0.0.3")
                    assert runtime_identity(second) == second_identity
                    assert runtime_identity(direct) == direct_identity
    finally:
        for inbound in inbounds:
            agent.stop_inbound_daemon(inbound.id)


def test_actual_xray_agent_concurrent_toggles_are_serialized(tmp_path):
    import fcntl
    import sys

    raw_binary = os.environ.get("OBHOD_REAL_XRAY")
    if not raw_binary:
        pytest.skip("set OBHOD_REAL_XRAY to a verified local Xray executable")
    binary = Path(raw_binary).resolve()
    root = tmp_path / "agent"
    agent = load_agent_with_root("xray_egress_concurrent", root)
    agent.has_systemd = lambda: False
    core = Path(agent.CORE)
    core.parent.mkdir(parents=True)
    core.symlink_to(binary)
    share = Path(agent.SHARE)
    share.parent.mkdir(parents=True)
    share.symlink_to(binary.parent, target_is_directory=True)
    empty_path = tmp_path / "empty-path"
    empty_path.mkdir()
    env = dict(os.environ, XRAY_ROOT=str(root), XRAY_NO_SYSTEMD="1", XRAY_LOCATION_ASSET=str(binary.parent), PATH=str(empty_path))
    script = Path(__file__).resolve().parents[1] / "Storage/remote/xray_agent.py"
    lock_path = Path(agent.INB_STATE_ROOT).parent / ".transaction.lock"
    one = new_inbound("vless", free_port(), "raw", "none")
    two = new_inbound("vless", free_port(), "raw", "none")
    for n, inbound in enumerate((one, two), start=1):
        inbound.id, inbound.enable, inbound.listen = n + 20, True, "127.0.0.1"
    api_ports = {i.id: free_port() for i in (one, two)}

    def config(inbound):
        return inbound_daemon_config(inbound, api_port=api_ports[inbound.id])

    def launch(inbound, text):
        command = [sys.executable, str(script), "inbound-apply", "--id=" + str(inbound.id), "--config-b64=-"]
        proc = subprocess.Popen(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        proc.stdin.write(base64.b64encode(text.encode()))
        proc.stdin.close()
        proc.stdin = None
        return proc

    def complete(proc):
        stdout, stderr = proc.communicate(timeout=40)
        assert proc.returncode == 0, (stdout[:1000], stderr[:1000])
        output = json.loads(stdout)
        assert output["result"] == "ok"
        return output["data"]

    p = Path(agent.inb_conf_path(one.id))
    other = Path(agent.inb_conf_path(two.id))
    one_pid = Path(agent.inb_pid_path(one.id))
    other_pid = Path(agent.inb_pid_path(two.id))
    pending = []
    try:
        one.socks5 = Socks5Config(True, "127.0.0.1", free_port())
        proxy_config = config(one)
        one.socks5.enabled = False
        direct_config = config(one)
        assert complete(launch(one, proxy_config))["daemons"][str(one.id)] == "active"
        assert complete(launch(two, config(two)))["daemons"][str(two.id)] == "active"
        stable = other.read_bytes(), other_pid.read_bytes()
        for _ in range(3):
            previous = p.read_bytes(), one_pid.read_bytes()
            with open(lock_path, "rb") as lock:
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                pending = [launch(one, text) for text in (direct_config, proxy_config)]
                time.sleep(.25)
                assert all(proc.poll() is None for proc in pending)
                assert (p.read_bytes(), one_pid.read_bytes()) == previous
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            outputs = [complete(proc) for proc in pending]
            pending.clear()
            assert all(data["daemons"][str(one.id)] == "active" for data in outputs)
            deployed = json.loads(p.read_bytes())
            actual_routes = deployed["routing"]
            actual_outbounds = deployed["outbounds"]
            permitted = [json.loads(text) for text in (direct_config, proxy_config)]
            assert any(actual_routes == item["routing"] and actual_outbounds == item["outbounds"] for item in permitted)
            assert agent.process_matches(int(one_pid.read_text()), str(p))
            assert (other.read_bytes(), other_pid.read_bytes()) == stable
            assert agent.process_matches(int(other_pid.read_text()), str(other))
    finally:
        for proc in pending:
            if proc.poll() is None:
                proc.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.communicate(timeout=10)
        for inbound in (one, two):
            agent.stop_inbound_daemon(inbound.id)


def test_actual_xray_route_evidence_rejects_disk_change_without_restart(tmp_path):
    raw_binary = os.environ.get("OBHOD_REAL_XRAY")
    if not raw_binary:
        pytest.skip("set OBHOD_REAL_XRAY to a verified local Xray executable")
    binary = Path(raw_binary).resolve()
    agent = load_agent_with_root("xray_egress_evidence_runtime", tmp_path / "agent")
    agent.CORE, agent.SHARE = str(binary), str(binary.parent)
    agent.has_systemd = lambda: False
    agent.open_ufw_ports = lambda ports: None
    inbound = new_inbound("vless", free_port(), "raw", "none")
    inbound.id, inbound.listen, inbound.enable = 1, "127.0.0.1", True
    inbound.socks5 = Socks5Config(True, "127.0.0.1", free_port())
    api = free_port()
    original = inbound_daemon_config(inbound, api_port=api)

    def apply(config):
        report, _ = agent.cmd_inbound_apply({"id": "1", "config_b64": base64.b64encode(config.encode()).decode()}, [])
        return report["egress"]["daemons"]["1"]

    try:
        assert apply(original)["config"] == "valid"
        config_path = Path(agent.inb_conf_path(1))
        pid = Path(agent.inb_pid_path(1)).read_bytes()
        inbound.socks5.enabled = False
        config_path.write_text(inbound_daemon_config(inbound, api_port=api))
        changed = agent.state_report()["egress"]["daemons"]["1"]
        assert changed["status"] == "active"
        assert changed["config"] == "ambiguous"
        assert changed["routes"][0]["mode"] == "direct"
        assert Path(agent.inb_pid_path(1)).read_bytes() == pid
        restored = apply(original)
        assert restored["config"] == "valid"
        assert restored["routes"][0]["mode"] == "proxy"
    finally:
        agent.stop_inbound_daemon(1)
