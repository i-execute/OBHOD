from __future__ import annotations

import asyncio
import json
import socket
import struct
import time
from typing import Any

from . import socks5
from .proxy_health import EgressIdentity, ProbeResult, country_code, public_ipv4
from .socks5 import Socks5Config

IP_ENDPOINTS = (("api.ipify.org", "/?format=json", True), ("ipv4.icanhazip.com", "/", False))
GEO_HOST = "ipinfo.io"
GEO_SECONDARY_HOST = "ipwho.is"
PORT = 443
MAX_HEADERS = 8192
MAX_BODY = 8192
MAX_CHUNKS = 128


class ProbeError(ValueError):
    def __init__(self, reachable: bool = False) -> None:
        self.reachable = reachable
        super().__init__("egress observation failed")


def _json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProbeError()
        result[key] = value
    return result


def _json(body: bytes) -> dict[str, Any]:
    try:
        parsed = json.loads(body.decode("utf-8"), object_pairs_hook=_json_object)
    except (ValueError, UnicodeError, RecursionError):
        raise ProbeError() from None
    if not isinstance(parsed, dict):
        raise ProbeError()
    return parsed


async def _http_body(reader: asyncio.StreamReader) -> bytes:
    head = await reader.readuntil(b"\r\n\r\n")
    if len(head) > MAX_HEADERS:
        raise ProbeError()
    lines = head[:-4].split(b"\r\n")
    if not lines or not lines[0].startswith((b"HTTP/1.1 200 ", b"HTTP/1.0 200 ")):
        raise ProbeError()
    headers: dict[bytes, bytes] = {}
    for line in lines[1:]:
        key, sep, value = line.partition(b":")
        key = key.strip().lower()
        if not sep or not key or key in headers and key in {b"content-length", b"transfer-encoding", b"content-encoding"}:
            raise ProbeError()
        headers[key] = value.strip().lower()
    if headers.get(b"content-encoding", b"identity") != b"identity":
        raise ProbeError()
    if b"transfer-encoding" in headers:
        if headers[b"transfer-encoding"] != b"chunked" or b"content-length" in headers:
            raise ProbeError()
        result = bytearray()
        for _ in range(MAX_CHUNKS):
            line = await reader.readuntil(b"\r\n")
            token = line[:-2].split(b";", 1)[0]
            if not token or len(token) > 8 or any(char not in b"0123456789abcdefABCDEF" for char in token):
                raise ProbeError()
            size = int(token, 16)
            if size == 0:
                trailer = 0
                while True:
                    line = await reader.readuntil(b"\r\n")
                    trailer += len(line)
                    if trailer > MAX_HEADERS:
                        raise ProbeError()
                    if line == b"\r\n":
                        return bytes(result)
            if len(result) + size > MAX_BODY:
                raise ProbeError()
            result.extend(await reader.readexactly(size))
            if await reader.readexactly(2) != b"\r\n":
                raise ProbeError()
        raise ProbeError()
    if b"content-length" in headers:
        raw = headers[b"content-length"]
        if not raw.isdigit() or len(raw) > 5 or int(raw) > MAX_BODY:
            raise ProbeError()
        return await reader.readexactly(int(raw))
    result = bytearray()
    while True:
        block = await reader.read(min(1024, MAX_BODY + 1 - len(result)))
        if not block:
            return bytes(result)
        result.extend(block)
        if len(result) > MAX_BODY:
            raise ProbeError()


async def _https_get(host: str, path: str, proxy: Socks5Config | None, timeout: float) -> bytes:
    writer = None
    reachable = False
    try:
        async with asyncio.timeout(timeout):
            context = socks5._tls_context()
            if proxy is None:
                reader, writer = await asyncio.open_connection(host, PORT, family=socket.AF_INET, ssl=context, server_hostname=host, limit=MAX_HEADERS)
            else:
                proxy.validate()
                if not proxy.enabled:
                    raise ProbeError()
                reader, writer = await socks5._open_control(proxy)
                target = socks5._socks_address(host) + struct.pack("!H", PORT)
                writer.write(b"\x05\x01\x00" + target)
                await writer.drain()
                status, _, _ = await socks5._read_socks_reply(reader)
                if status:
                    raise ProbeError()
                await writer.start_tls(context, server_hostname=host, ssl_handshake_timeout=timeout)
            reachable = True
            request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: OBHOD\r\nAccept: application/json, text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n".encode("ascii")
            writer.write(request)
            await writer.drain()
            return await _http_body(reader)
    except asyncio.CancelledError:
        raise
    except Exception:
        raise ProbeError(reachable) from None
    finally:
        if writer is not None:
            await socks5._close_writer(writer)


class EgressProbe:
    def __init__(self, *, timeout: float = 2.5, geo_ttl: float = 3600.0, geo_failure_ttl: float = 300.0) -> None:
        self.timeout = timeout
        self.geo_ttl = geo_ttl
        self.geo_failure_ttl = geo_failure_ttl
        self._geo: dict[str, tuple[float, str | None]] = {}

    async def _ip(self, proxy: Socks5Config | None) -> str | None:
        reached = False
        for host, path, use_json in IP_ENDPOINTS:
            try:
                body = await _https_get(host, path, proxy, self.timeout)
            except ProbeError as exc:
                reached = reached or exc.reachable
                continue
            reached = True
            try:
                value = _json(body).get("ip") if use_json else body.decode("ascii").strip()
                return public_ipv4(value)
            except (ProbeError, ValueError, UnicodeError):
                continue
        if reached:
            return None
        if proxy is not None:
            try:
                await socks5._tcp_connect_test(proxy, self.timeout)
                return None
            except (socks5.Socks5Error, OSError, TimeoutError, ValueError, UnicodeError):
                pass
        raise ProbeError()

    async def _country(self, address: str, proxy: Socks5Config | None) -> str | None:
        now = time.monotonic()
        cached = self._geo.get(address)
        if cached is not None and now < cached[0]:
            return cached[1]
        country = None
        try:
            data = _json(await _https_get(GEO_HOST, f"/{address}/json", proxy, min(self.timeout, 1.5)))
            if public_ipv4(data.get("ip")) == address:
                country = country_code(data.get("country"))
        except (ProbeError, ValueError):
            pass
        if country is None:
            try:
                data = _json(await _https_get(GEO_SECONDARY_HOST, f"/{address}?fields=ip,success,type,country_code", proxy, min(self.timeout, 1.5)))
                if data.get("success") is True and data.get("type") == "IPv4" and public_ipv4(data.get("ip")) == address:
                    country = country_code(data.get("country_code"))
            except (ProbeError, ValueError):
                pass
        if len(self._geo) >= 512:
            self._geo.pop(next(iter(self._geo)), None)
        self._geo[address] = (now + (self.geo_ttl if country else self.geo_failure_ttl), country)
        return country

    async def probe(self, proxy: Socks5Config | None, *, udp_associate: bool = False) -> ProbeResult:
        failed = False
        try:
            address = await self._ip(proxy)
        except ProbeError:
            if proxy is None or not udp_associate:
                raise
            failed = True
            address = None
        udp_ok = None
        if proxy is not None and udp_associate:
            try:
                udp_ok = await socks5._udp_probe(proxy, self.timeout)
            except (socks5.Socks5Error, OSError, TimeoutError, ValueError, UnicodeError):
                udp_ok = False
        if failed and udp_ok is not True:
            raise ProbeError()
        if address is None:
            return ProbeResult(None, udp_ok)
        country = await self._country(address, proxy)
        return ProbeResult(EgressIdentity(address, country), udp_ok)
