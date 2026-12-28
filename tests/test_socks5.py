from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import struct
import subprocess
from dataclasses import asdict
from typing import Any

import pytest

from BOT import socks5
from BOT.socks5 import Socks5Config, Socks5Error, normalize_host, probe_socks5


class DnsServer(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.queries: list[bytes] = []

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, packet: bytes, address: Any) -> None:
        self.queries.append(packet)
        if len(packet) >= 12:
            response = packet[:2] + bytes([packet[2] | 0x80, packet[3]]) + packet[4:]
            self.transport.sendto(response, address)


class UdpRelay(asyncio.DatagramProtocol):
    def __init__(self, target: tuple[Any, ...], behavior: str = "normal") -> None:
        self.target = target
        self.target_wire = socks5._socks_address(target[0]) + struct.pack("!H", target[1])
        self.behavior = behavior
        self.client: Any = None
        self.forwarded = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport

    def datagram_received(self, packet: bytes, address: Any) -> None:
        if address == self.target and self.client is not None:
            header = b"\x00\x00\x00" + self.target_wire
            if self.behavior == "wrong-target":
                header = header[:-2] + struct.pack("!H", self.target[1] ^ 1)
            elif self.behavior == "fragmented":
                header = b"\x00\x00\x01" + self.target_wire
            if self.behavior == "bad-question":
                packet = packet[:13] + b"X" + packet[14:]
            if self.behavior == "wrong-source":
                family = socket.AF_INET6 if ":" in self.target[0] else socket.AF_INET
                with socket.socket(family, socket.SOCK_DGRAM) as sender:
                    sender.sendto(header + packet, self.client)
            else:
                self.transport.sendto(header + packet, self.client)
            return
        header = b"\x00\x00\x00" + self.target_wire
        if not packet.startswith(header):
            return
        self.client = address
        self.forwarded += 1
        self.transport.sendto(packet[len(header):], self.target)


async def read_socks_address(reader: asyncio.StreamReader, atyp: int) -> str:
    if atyp == 1:
        return str(ipaddress.ip_address(await reader.readexactly(4)))
    if atyp == 4:
        return str(ipaddress.ip_address(await reader.readexactly(16)))
    if atyp == 3:
        length = (await reader.readexactly(1))[0]
        return (await reader.readexactly(length)).decode("ascii")
    raise AssertionError("unexpected SOCKS5 address type")


async def close_writer(writer: asyncio.StreamWriter) -> None:
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 0.3)
    except (OSError, TimeoutError):
        writer.transport.abort()


async def copy_stream(source: asyncio.StreamReader, dest: asyncio.StreamWriter) -> None:
    while chunk := await source.read(65536):
        dest.write(chunk)
        await dest.drain()


@pytest.fixture(scope="session")
def tls_cert(tmp_path_factory: pytest.TempPathFactory) -> tuple[str, str]:
    folder = tmp_path_factory.mktemp("socks5-test-tls")
    cert = str(folder / "cert.pem")
    key = str(folder / "key.pem")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=OBHOD loopback test", "-addext", "subjectAltName=IP:127.0.0.1,IP:::1",
        "-keyout", key, "-out", cert,
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


async def mock_proxy(monkeypatch, tls_cert, *, auth: bool = False, password: str = "unit-test-secret", udp: bool = True,
                     behavior: str = "normal", host: str = "127.0.0.1"):
    loop = asyncio.get_running_loop()
    tracker: dict[str, Any] = {"commands": [], "sessions": 0, "tls_connections": 0, "proxy_bytes": 0}
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(*tls_cert)
    client_tls = ssl.create_default_context(cafile=tls_cert[0])
    monkeypatch.setattr(socks5, "_tls_context", lambda: client_tls)
    connections: set[asyncio.Task] = set()

    async def serve_tls(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        connections.add(asyncio.current_task())
        try:
            tracker["tls_connections"] += 1
            await reader.read()
        finally:
            await close_writer(writer)
            connections.discard(asyncio.current_task())

    tls_server = await asyncio.start_server(serve_tls, host, 0, ssl=server_tls)
    tcp_port = tls_server.sockets[0].getsockname()[1]
    dns_transport, dns = await loop.create_datagram_endpoint(DnsServer, local_addr=(host, 0))
    dns_target = dns_transport.get_extra_info("sockname")
    relay_transport, relay = await loop.create_datagram_endpoint(lambda: UdpRelay(dns_target, behavior), local_addr=(host, 0))
    relay_port = relay_transport.get_extra_info("sockname")[1]
    monkeypatch.setattr(socks5, "TCP_PROBE_HOST", host)
    monkeypatch.setattr(socks5, "TCP_PROBE_PORT", tcp_port)
    monkeypatch.setattr(socks5, "DNS_PROBE_HOST", host)
    monkeypatch.setattr(socks5, "DNS_PROBE_PORT", dns_target[1])

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        connections.add(asyncio.current_task())
        tracker["sessions"] += 1
        session = tracker["sessions"]
        try:
            version, count = await reader.readexactly(2)
            methods = await reader.readexactly(count)
            method = 2 if auth else 0
            selected = method if version == 5 and method in methods else 255
            writer.write(bytes([5, selected]))
            await writer.drain()
            if selected == 255:
                return
            if selected == 2:
                auth_version, length = await reader.readexactly(2)
                username = await reader.readexactly(length)
                pass_length = (await reader.readexactly(1))[0]
                supplied = await reader.readexactly(pass_length)
                ok = auth_version == 1 and username == b"unit-user" and supplied == password.encode()
                writer.write(b"\x01\x00" if ok else b"\x01\x01")
                await writer.drain()
                if not ok:
                    return
            head = await reader.readexactly(4)
            assert head[0] == 5 and head[2] == 0
            dest_host = await read_socks_address(reader, head[3])
            dest_port = struct.unpack("!H", await reader.readexactly(2))[0]
            tracker["commands"].append((session, head[1], head[3]))
            bound = socks5._socks_address(host)
            if head[1] == 1:
                assert (dest_host, dest_port) == (host, tcp_port)
                if behavior == "connect-refused":
                    writer.write(b"\x05\x05\x00" + bound + b"\x00\x00")
                    await writer.drain()
                    return
                writer.write(b"\x05\x00\x00" + bound + b"\x00\x01")
                await writer.drain()
                if behavior == "false-success":
                    await reader.read(1)
                    return
                upstream_reader, upstream_writer = await asyncio.open_connection(host, tcp_port)
                try:
                    first = await reader.read(65536)
                    tracker["proxy_bytes"] += len(first)
                    upstream_writer.write(first)
                    await upstream_writer.drain()
                    tasks = [asyncio.create_task(copy_stream(reader, upstream_writer)), asyncio.create_task(copy_stream(upstream_reader, writer))]
                    try:
                        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    finally:
                        for task in tasks:
                            task.cancel()
                        await asyncio.gather(*tasks, return_exceptions=True)
                finally:
                    await close_writer(upstream_writer)
            elif head[1] == 3 and udp:
                assert dest_port == 0 and ipaddress.ip_address(dest_host).is_unspecified
                if behavior == "unspecified-relay":
                    bound = socks5._socks_address(dest_host)
                writer.write(b"\x05\x00\x00" + bound + struct.pack("!H", relay_port))
                await writer.drain()
                if behavior != "closed-control":
                    await reader.read()
            else:
                writer.write(b"\x05\x07\x00" + bound + b"\x00\x00")
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            await close_writer(writer)
            connections.discard(asyncio.current_task())

    server = await asyncio.start_server(handle, host, 0)

    async def cleanup() -> None:
        server.close()
        tls_server.close()
        await asyncio.gather(server.wait_closed(), tls_server.wait_closed())
        relay_transport.close()
        dns_transport.close()
        if connections:
            tasks = list(connections)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    return cleanup, server.sockets[0].getsockname()[1], tracker, relay, dns


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def test_socks5_config_validation_and_safe_repr() -> None:
    config = Socks5Config(True, "[2001:db8::1]", 1080, "unit-user", "unit-test-secret")
    config.validate()
    assert config.host == "2001:db8::1"
    assert "unit-test-secret" not in repr(config)
    assert "unit-user" not in repr(config)
    assert asdict(config)["password"] == "unit-test-secret"
    assert Socks5Config.from_dict(config.to_dict()) == config
    assert normalize_host(" Example.COM. ") == "example.com"
    assert normalize_host("\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444") == "xn--e1afmkfd.xn--p1ai"
    assert normalize_host("127.0.0.1") == "127.0.0.1"
    for host in ("", "bad host", "999.1.1.1", "127.1", "0x7f000001", "[example.com]", "[127.0.0.1]", "fe80::1%lo", "0.0.0.0", "::", "224.0.0.1", "255.255.255.255", "::ffff:0.0.0.0", "host..example", "https://example.com", 123):
        with pytest.raises(Socks5Error, match="host"):
            Socks5Config(True, host, 1080).validate()
    for port in (0, 65536, True, 1080.1, "1e3", "1_080", "\uff11\uff12", "-1", 10 ** 400):
        with pytest.raises(Socks5Error, match="port"):
            Socks5Config(True, "example.com", port).validate()
    for username, password in (("unit-user", ""), ("", "unit-secret"), ("a\n", "b"), ("a", "\u044f" * 128), ("a", "\ud800"), (123, 123)):
        with pytest.raises(Socks5Error, match="authorization"):
            Socks5Config(True, "example.com", 1080, username, password).validate()
    malformed = Socks5Config.from_dict({"enabled": True, "host": "example.com", "port": -1})
    assert malformed.enabled and malformed.port == 0
    with pytest.raises(Socks5Error, match="port"):
        malformed.validate()
    malformed_auth = Socks5Config.from_dict({"enabled": True, "host": "example.com", "port": 1080, "username": {}, "password": {}})
    assert malformed_auth.enabled
    with pytest.raises(Socks5Error, match="authorization"):
        malformed_auth.validate()
    assert Socks5Config(True, "example.com", "1080", udp_supported=[]).validate().udp_supported is None
    assert Socks5Config.from_dict(None).enabled is False
    assert Socks5Config.from_dict({"enabled": True, "host": "example.com"}).port == 0
    for corrupt in ([], {}, {"host": "example.com", "port": 1080}, {"enabled": "false", "host": "example.com"}, {"enabled": 0}, {"enabled": True, "host": "socks://user:secret@example.com"}):
        malformed = Socks5Config.from_dict(corrupt)
        assert malformed.enabled and not malformed.host
        with pytest.raises(Socks5Error, match="host"):
            malformed.validate()


def test_socks5_no_auth_and_auth_probes(monkeypatch, tls_cert) -> None:
    async def scenario() -> None:
        cleanup, port, tracker, _relay, _dns = await mock_proxy(monkeypatch, tls_cert)
        try:
            assert await probe_socks5(Socks5Config(True, "127.0.0.1", port)) is None
            assert [command for _session, command, _atyp in tracker["commands"]] == [1]
            assert tracker["tls_connections"] == 1 and tracker["proxy_bytes"] > 0
        finally:
            await cleanup()
        cleanup, port, tracker, _relay, _dns = await mock_proxy(monkeypatch, tls_cert, auth=True)
        try:
            valid = Socks5Config(True, "127.0.0.1", port, "unit-user", "unit-test-secret")
            assert await probe_socks5(valid) is None
            assert tracker["tls_connections"] == 1
            invalid = Socks5Config(True, "127.0.0.1", port, "unit-user", "wrong-secret")
            with pytest.raises(Socks5Error) as error:
                await probe_socks5(invalid)
            assert "wrong-secret" not in str(error.value)
            assert tracker["tls_connections"] == 1
        finally:
            await cleanup()
    run(scenario())


@pytest.mark.parametrize("auth", [False, True])
@pytest.mark.parametrize("behavior", ["normal", "unspecified-relay"])
def test_socks5_udp_associate_uses_a_fresh_authenticated_control_session(monkeypatch, tls_cert, auth, behavior) -> None:
    async def scenario() -> None:
        cleanup, port, tracker, relay, dns = await mock_proxy(monkeypatch, tls_cert, auth=auth, behavior=behavior)
        try:
            config = Socks5Config(True, "127.0.0.1", port, "unit-user" if auth else "", "unit-test-secret" if auth else "")
            assert await probe_socks5(config, udp_associate=True) is True
            commands = tracker["commands"]
            assert [command for _session, command, _atyp in commands] == [1, 3]
            assert commands[0][0] != commands[1][0]
            assert tracker["tls_connections"] == 1
            assert relay.forwarded == len(dns.queries) == 1
        finally:
            await cleanup()
    run(scenario())


@pytest.mark.parametrize("behavior", ["wrong-target", "fragmented", "bad-question", "wrong-source", "closed-control"])
def test_udp_association_rejects_bad_or_spoofed_replies(monkeypatch, tls_cert, behavior) -> None:
    async def scenario() -> None:
        cleanup, port, tracker, relay, dns = await mock_proxy(monkeypatch, tls_cert, behavior=behavior)
        try:
            assert await probe_socks5(Socks5Config(True, "127.0.0.1", port), udp_associate=True, timeout=0.5) is False
            assert [command for _session, command, _atyp in tracker["commands"]] == [1, 3]
            if behavior != "closed-control":
                assert relay.forwarded == len(dns.queries) == 1
        finally:
            await cleanup()
    run(scenario())


def test_socks5_unsupported_udp_does_not_send_datagrams(monkeypatch, tls_cert) -> None:
    async def scenario() -> None:
        cleanup, port, tracker, relay, dns = await mock_proxy(monkeypatch, tls_cert, udp=False)
        try:
            assert await probe_socks5(Socks5Config(True, "127.0.0.1", port), udp_associate=True) is False
            assert [command for _session, command, _atyp in tracker["commands"]] == [1, 3]
            assert tracker["commands"][0][0] != tracker["commands"][1][0]
            assert relay.forwarded == len(dns.queries) == 0
        finally:
            await cleanup()
    run(scenario())


@pytest.mark.parametrize("behavior", ["connect-refused", "false-success"])
def test_socks5_rejects_connect_failure_or_fake_success(monkeypatch, tls_cert, behavior) -> None:
    async def scenario() -> None:
        cleanup, port, tracker, relay, _dns = await mock_proxy(monkeypatch, tls_cert, behavior=behavior)
        try:
            with pytest.raises(Socks5Error, match="reached or authenticated"):
                await probe_socks5(Socks5Config(True, "127.0.0.1", port), udp_associate=True, timeout=0.5)
            assert [command for _session, command, _atyp in tracker["commands"]] == [1]
            assert tracker["tls_connections"] == relay.forwarded == 0
        finally:
            await cleanup()
    run(scenario())


def test_socks5_ipv6_control_and_relay(monkeypatch, tls_cert) -> None:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
            sock.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 loopback unavailable")

    async def scenario() -> None:
        cleanup, port, tracker, relay, dns = await mock_proxy(monkeypatch, tls_cert, host="::1", behavior="unspecified-relay")
        try:
            assert await probe_socks5(Socks5Config(True, "[::1]", port), udp_associate=True) is True
            assert [atyp for _session, _command, atyp in tracker["commands"]] == [4, 4]
            assert relay.forwarded == len(dns.queries) == 1
        finally:
            await cleanup()
    run(scenario())


@pytest.mark.parametrize("cancel", [False, True])
def test_socks5_timeout_and_cancellation_close_connection(cancel) -> None:
    async def scenario() -> None:
        connection_open = asyncio.Event()
        connection_closed = asyncio.Event()

        async def stall(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                await reader.readexactly(3)
                connection_open.set()
                await reader.read()
            finally:
                await close_writer(writer)
                connection_closed.set()

        server = await asyncio.start_server(stall, "127.0.0.1", 0)
        try:
            config = Socks5Config(True, "127.0.0.1", server.sockets[0].getsockname()[1])
            task = asyncio.create_task(probe_socks5(config, timeout=1 if cancel else 0.1))
            await asyncio.wait_for(connection_open.wait(), 1)
            if cancel:
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                with pytest.raises(Socks5Error, match="reached or authenticated"):
                    await task
            await asyncio.wait_for(connection_closed.wait(), 1)
        finally:
            server.close()
            await server.wait_closed()
    run(scenario())


def test_socks5_unavailable_and_invalid_endpoints_fail_generically() -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        with pytest.raises(Socks5Error) as error:
            run(probe_socks5(Socks5Config(True, "127.0.0.1", port), timeout=0.1))
        assert str(error.value) == "the SOCKS5 proxy could not be reached or authenticated"
    with pytest.raises(Socks5Error):
        run(probe_socks5(Socks5Config(True, "invalid host", 1080)))
