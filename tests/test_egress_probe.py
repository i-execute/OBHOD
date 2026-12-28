from __future__ import annotations

import asyncio
import ipaddress
import json
import ssl
import struct
import subprocess

import pytest

from BOT import egress_probe, socks5
from BOT.egress_probe import EgressProbe, ProbeError, _http_body
from BOT.proxy_health import EgressIdentity
from BOT.socks5 import Socks5Config
from tests.test_socks5 import close_writer, copy_stream, read_socks_address


@pytest.fixture(scope="session")
def tls_cert(tmp_path_factory):
    folder = tmp_path_factory.mktemp("egress-test-tls")
    cert = str(folder / "cert.pem")
    key = str(folder / "key.pem")
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=OBHOD loopback test", "-addext", "subjectAltName=IP:127.0.0.1",
        "-keyout", key, "-out", cert,
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


@pytest.mark.asyncio
async def test_real_https_through_local_socks_auth_and_direct(tls_cert, monkeypatch):
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(*tls_cert)
    client_tls = ssl.create_default_context(cafile=tls_cert[0])
    monkeypatch.setattr(socks5, "_tls_context", lambda: client_tls)
    monkeypatch.setattr(egress_probe, "IP_ENDPOINTS", (("127.0.0.1", "/ip", True),))
    monkeypatch.setattr(egress_probe, "GEO_HOST", "127.0.0.1")
    records = {"proxy": [], "https": []}
    async def serve(reader, writer):
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            peer = writer.get_extra_info("peername")[0]
            records["https"].append((peer, request.splitlines()[0]))
            address = "8.8.8.8" if peer == "127.0.0.2" else "1.1.1.1"
            country = "DE" if peer == "127.0.0.2" else "NL"
            body = json.dumps({"ip": address, "country": country}).encode()
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            await writer.drain()
        finally:
            await close_writer(writer)
    tls = await asyncio.start_server(serve, "127.0.0.1", 0, ssl=server_tls)
    port = tls.sockets[0].getsockname()[1]
    monkeypatch.setattr(egress_probe, "PORT", port)
    async def proxy(reader, writer):
        upstream = None
        try:
            assert await reader.readexactly(3) == b"\x05\x01\x02"
            writer.write(b"\x05\x02")
            await writer.drain()
            head = await reader.readexactly(2)
            assert head[0] == 1
            user = await reader.readexactly(head[1])
            password = await reader.readexactly((await reader.readexactly(1))[0])
            accepted = (user, password) == (b"unit-user", b"unit-secret")
            writer.write(b"\x01\x00" if accepted else b"\x01\x01")
            await writer.drain()
            if not accepted:
                return
            head = await reader.readexactly(4)
            host = await read_socks_address(reader, head[3])
            dest_port = struct.unpack("!H", await reader.readexactly(2))[0]
            assert (head[:3], host, dest_port) == (b"\x05\x01\x00", "127.0.0.1", port)
            records["proxy"].append((host, dest_port))
            remote, upstream = await asyncio.open_connection(host, dest_port, local_addr=("127.0.0.2", 0))
            writer.write(b"\x05\x00\x00\x01" + ipaddress.IPv4Address("127.0.0.1").packed + b"\x00\x01")
            await writer.drain()
            tasks = [asyncio.create_task(copy_stream(reader, upstream)), asyncio.create_task(copy_stream(remote, writer))]
            try:
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            if upstream is not None:
                await close_writer(upstream)
            await close_writer(writer)
    edge = await asyncio.start_server(proxy, "127.0.0.1", 0)
    proxy_config = Socks5Config(True, "127.0.0.1", edge.sockets[0].getsockname()[1], "unit-user", "unit-secret")
    try:
        probe = EgressProbe(timeout=1.0)
        edge_result = await probe.probe(proxy_config)
        host_result = await probe.probe(None)
        assert edge_result.egress == EgressIdentity("8.8.8.8", "DE")
        assert host_result.egress == EgressIdentity("1.1.1.1", "NL")
        assert len(records["proxy"]) == 2
        assert [peer for peer, _ in records["https"]] == ["127.0.0.2", "127.0.0.2", "127.0.0.1", "127.0.0.1"]
        await probe.probe(proxy_config)
        assert len(records["proxy"]) == 3
        monkeypatch.setattr(socks5, "TCP_PROBE_HOST", "127.0.0.1")
        monkeypatch.setattr(socks5, "TCP_PROBE_PORT", port)
        proxy_config.password = "wrong"
        with pytest.raises(ProbeError):
            await probe.probe(proxy_config)
        assert len(records["proxy"]) == 3
    finally:
        edge.close()
        tls.close()
        await edge.wait_closed()
        await tls.wait_closed()
        await asyncio.sleep(0.05)


@pytest.mark.asyncio
async def test_egress_fallback_source_and_geo_never_changes_verified_ip(monkeypatch):
    calls = []
    async def fake(host, path, proxy, timeout):
        calls.append((host, path, proxy))
        if host == egress_probe.IP_ENDPOINTS[0][0]:
            raise ProbeError()
        if host == egress_probe.IP_ENDPOINTS[1][0]:
            return b"8.8.8.8\n"
        if host == egress_probe.GEO_HOST:
            return b'{"ip":"1.1.1.1","country":"NL"}'
        return b'{"success":true,"type":"IPv4","ip":"8.8.8.8","country_code":"DE"}'
    monkeypatch.setattr(egress_probe, "_https_get", fake)
    config = Socks5Config(True, "relay.example.test", 1080)
    probe = EgressProbe()
    result = await probe.probe(config)
    assert result.egress == EgressIdentity("8.8.8.8", "DE")
    assert len(calls) == 4 and all(call[2] is config for call in calls)
    assert (await probe.probe(config)).egress == result.egress
    assert len(calls) == 6


@pytest.mark.asyncio
async def test_unverified_ip_or_geolocation_does_not_invent_country_or_mark_dead(monkeypatch):
    async def bad_body(*args):
        return b'{"ip":"127.0.0.1","country":"DE"}'
    monkeypatch.setattr(egress_probe, "_https_get", bad_body)
    probe = EgressProbe()
    assert (await probe.probe(None)).egress is None
    async def valid_ip(host, *args):
        if host == egress_probe.IP_ENDPOINTS[0][0]:
            return b'{"ip":"8.8.8.8"}'
        raise ProbeError()
    monkeypatch.setattr(egress_probe, "_https_get", valid_ip)
    assert (await probe.probe(None)).egress == EgressIdentity("8.8.8.8")


@pytest.mark.asyncio
async def test_tcp_dead_udp_alive_and_tls_only_provider_unavailable(monkeypatch):
    async def unreachable(*args):
        raise ProbeError()
    async def tls_dead(*args):
        raise socks5.Socks5Error("unreachable")
    async def udp_alive(*args):
        return True
    monkeypatch.setattr(egress_probe, "_https_get", unreachable)
    monkeypatch.setattr(socks5, "_tcp_connect_test", tls_dead)
    monkeypatch.setattr(socks5, "_udp_probe", udp_alive)
    probe = EgressProbe()
    config = Socks5Config(True, "relay.example.test", 1080)
    result = await probe.probe(config, udp_associate=True)
    assert result.egress is None and result.udp_ok is True
    with pytest.raises(ProbeError):
        await probe.probe(config)
    async def tls_alive(*args):
        return None
    monkeypatch.setattr(socks5, "_tcp_connect_test", tls_alive)
    assert (await probe.probe(config)).egress is None


@pytest.mark.asyncio
@pytest.mark.parametrize("wire,expected", [
    (b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", b"abc"),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;foo=bar\r\nabc\r\n0\r\n\r\n", b"abc"),
    (b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc", b"abc"),
    (b"HTTP/1.1 302 Found\r\nLocation: https://bad.test/\r\n\r\n", None),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 1000000000000\r\n\r\n", None),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 2\r\n\r\nabc", None),
    (b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\nabc", None),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n", None),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n99999999\r\n", None),
])
async def test_http_limits_and_chunk_parser(wire, expected):
    stream = asyncio.StreamReader()
    stream.feed_data(wire)
    stream.feed_eof()
    if expected is None:
        with pytest.raises(ProbeError):
            await _http_body(stream)
    else:
        assert await _http_body(stream) == expected


def test_duplicate_json_egress_is_rejected():
    with pytest.raises(ProbeError):
        egress_probe._json(b'{"ip":"8.8.8.8","ip":"1.1.1.1"}')
