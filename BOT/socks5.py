from __future__ import annotations

import asyncio
import ipaddress
import re
import secrets
import socket
import ssl
import struct
from dataclasses import dataclass, field
from typing import Any

HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$")
NUMERIC_HOST_RE = re.compile(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+))*\.?$")
ERROR_TEXT = {
    "host": "the SOCKS5 host is invalid",
    "port": "the SOCKS5 port must be between 1 and 65535",
    "auth": "the SOCKS5 authorization settings are invalid",
    "unreachable": "the SOCKS5 proxy could not be reached or authenticated",
    "reply": "the SOCKS5 proxy returned an invalid response",
}
TCP_PROBE_HOST = "example.com"
TCP_PROBE_PORT = 443
DNS_PROBE_HOST = "1.1.1.1"
DNS_PROBE_PORT = 53


class Socks5Error(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code if code in ERROR_TEXT else "unreachable"
        super().__init__(ERROR_TEXT[self.code])


def _valid_port(value: object) -> int:
    if type(value) is int:
        port = value
    elif isinstance(value, str) and re.fullmatch(r"[0-9]{1,5}", value):
        port = int(value)
    else:
        raise Socks5Error("port")
    if not 1 <= port <= 65535:
        raise Socks5Error("port")
    return port


def _stored_port(value: object) -> int:
    try:
        return _valid_port(value)
    except Socks5Error:
        return 0


def _stored_text(value: object, max_chars: int) -> str:
    return value if isinstance(value, str) and len(value) <= max_chars else "\x00"


def _stored_host(value: object) -> str:
    try:
        return normalize_host(value)
    except Socks5Error:
        return ""


def _udp_flag(value: object) -> bool | None:
    return value if type(value) is bool else None


@dataclass(repr=False)
class Socks5Config:
    enabled: bool = False
    host: str = ""
    port: int = 1080
    username: str = ""
    password: str = field(default="", repr=False)
    udp_supported: bool | None = None
    fallback_enabled: bool = False
    active_mode: str = ""

    @property
    def effective_mode(self) -> str:
        if self.enabled is not True:
            return "direct" if self.enabled is False else "off"
        if self.active_mode == "off":
            return "off"
        if self.active_mode == "direct" and self.fallback_enabled is True:
            return "direct"
        return "proxy"

    def __repr__(self) -> str:
        return "Socks5Config(enabled=%r, host_set=%r, port=%r, username_set=%r, password_set=%r, udp_supported=%r)" % (
            bool(self.enabled),
            bool(self.host),
            _stored_port(self.port),
            bool(self.username),
            bool(self.password),
            _udp_flag(self.udp_supported),
        )

    def validate(self) -> "Socks5Config":
        if type(self.enabled) is not bool or type(self.fallback_enabled) is not bool or self.active_mode not in ("", "proxy", "direct", "off"):
            raise Socks5Error("host")
        if not self.enabled:
            return self
        host = normalize_host(self.host)
        port = _valid_port(self.port)
        if not isinstance(self.username, str) or not isinstance(self.password, str):
            raise Socks5Error("auth")
        if bool(self.username) != bool(self.password):
            raise Socks5Error("auth")
        if self.username:
            try:
                user_bytes = self.username.encode("utf-8")
                pass_bytes = self.password.encode("utf-8")
            except UnicodeError:
                raise Socks5Error("auth") from None
            if not 1 <= len(user_bytes) <= 255 or not 1 <= len(pass_bytes) <= 255:
                raise Socks5Error("auth")
            if any(ord(char) < 0x20 or ord(char) == 0x7F for char in self.username + self.password):
                raise Socks5Error("auth")
        self.host = host
        self.port = port
        self.udp_supported = _udp_flag(self.udp_supported)
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled if type(self.enabled) is bool else True,
            "host": _stored_host(self.host) if type(self.enabled) is bool else "",
            "port": _stored_port(self.port),
            "username": _stored_text(self.username, 255),
            "password": _stored_text(self.password, 255),
            "udp_supported": _udp_flag(self.udp_supported),
            "fallback_enabled": self.fallback_enabled is True,
            "active_mode": self.active_mode if self.active_mode in ("", "proxy", "off") or self.active_mode == "direct" and self.fallback_enabled is True else "",
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "Socks5Config":
        if raw is None:
            return cls()
        if not isinstance(raw, dict):
            return cls(enabled=True, port=0)
        data = raw
        enabled = data.get("enabled")
        if type(enabled) is not bool:
            return cls(enabled=True, port=0)
        return cls(
            enabled=enabled,
            host=_stored_host(data.get("host", "")),
            port=_stored_port(data.get("port", 0 if enabled else 1080)),
            username=_stored_text(data.get("username", ""), 255),
            password=_stored_text(data.get("password", ""), 255),
            udp_supported=_udp_flag(data.get("udp_supported")),
            fallback_enabled=data.get("fallback_enabled") is True,
            active_mode=data["active_mode"] if data.get("active_mode") in ("", "proxy", "off") or data.get("active_mode") == "direct" and data.get("fallback_enabled") is True else "",
        )


def normalize_host(value: object) -> str:
    if not isinstance(value, str):
        raise Socks5Error("host")
    text = value.strip()
    bracketed = text.startswith("[") and text.endswith("]")
    if bracketed:
        text = text[1:-1]
    if not text or len(text) > 254 or any(char.isspace() or ord(char) < 0x21 or ord(char) == 0x7F for char in text):
        raise Socks5Error("host")
    if "%" in text:
        raise Socks5Error("host")
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        if bracketed or NUMERIC_HOST_RE.fullmatch(text):
            raise Socks5Error("host") from None
        try:
            ascii_host = text.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise Socks5Error("host") from None
        if ascii_host.endswith("."):
            ascii_host = ascii_host[:-1]
        if not HOST_RE.fullmatch(ascii_host) or NUMERIC_HOST_RE.fullmatch(ascii_host):
            raise Socks5Error("host")
        return ascii_host
    effective = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
    effective = effective or address
    if effective.is_unspecified or effective.is_multicast or str(effective) == "255.255.255.255" or (bracketed and address.version != 6):
        raise Socks5Error("host")
    return str(address)


async def _read_exactly(reader: asyncio.StreamReader, size: int) -> bytes:
    try:
        return await reader.readexactly(size)
    except (asyncio.IncompleteReadError, OSError):
        raise Socks5Error("unreachable") from None


async def _read_address(reader: asyncio.StreamReader, atyp: int) -> str:
    if atyp == 1:
        return socket.inet_ntop(socket.AF_INET, await _read_exactly(reader, 4))
    if atyp == 4:
        return socket.inet_ntop(socket.AF_INET6, await _read_exactly(reader, 16))
    if atyp == 3:
        length = (await _read_exactly(reader, 1))[0]
        if not length:
            raise Socks5Error("reply")
        raw = await _read_exactly(reader, length)
        try:
            return normalize_host(raw.decode("ascii"))
        except (UnicodeError, Socks5Error):
            raise Socks5Error("reply") from None
    raise Socks5Error("reply")


async def _read_socks_reply(reader: asyncio.StreamReader) -> tuple[int, str, int]:
    head = await _read_exactly(reader, 4)
    if head[0] != 5 or head[2] != 0:
        raise Socks5Error("reply")
    address = await _read_address(reader, head[3])
    port = struct.unpack("!H", await _read_exactly(reader, 2))[0]
    return head[1], address, port


def _socks_address(host: str) -> bytes:
    address: ipaddress.IPv4Address | ipaddress.IPv6Address
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        normalized = normalize_host(host)
        encoded = normalized.encode("ascii")
        return b"\x03" + bytes([len(encoded)]) + encoded
    return (b"\x01" if address.version == 4 else b"\x04") + address.packed


def _dns_query(ident: bytes) -> bytes:
    labels = b"".join(bytes([len(label)]) + label for label in (b"example", b"com")) + b"\x00"
    return ident + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + b"\x00\x01\x00\x01"


def _udp_reply_has_dns(packet: bytes, address: bytes, query: bytes) -> bool:
    header = b"\x00\x00\x00" + address
    if not packet.startswith(header):
        return False
    dns = packet[len(header):]
    return (len(dns) >= len(query) and dns[:2] == query[:2] and (dns[2] & 0xF8) == 0x80
            and dns[4:6] == b"\x00\x01" and dns[12:len(query)] == query[12:])


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), timeout=0.25)
    except (OSError, TimeoutError, ValueError):
        writer.transport.abort()
    except asyncio.CancelledError:
        writer.transport.abort()
        raise


async def _open_control(config: Socks5Config) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(config.host, config.port)
    try:
        method = 2 if config.username else 0
        writer.write(bytes([5, 1, method]))
        await writer.drain()
        version, selected = await _read_exactly(reader, 2)
        if version != 5 or selected != method:
            raise Socks5Error("unreachable")
        if method == 2:
            username = config.username.encode("utf-8")
            password = config.password.encode("utf-8")
            writer.write(bytes([1, len(username)]) + username + bytes([len(password)]) + password)
            await writer.drain()
            if await _read_exactly(reader, 2) != b"\x01\x00":
                raise Socks5Error("unreachable")
        return reader, writer
    except BaseException:
        await _close_writer(writer)
        raise


def _tls_context() -> ssl.SSLContext:
    return ssl.create_default_context()


async def _tcp_connect_test(config: Socks5Config, timeout: float) -> None:
    async with asyncio.timeout(timeout):
        reader, writer = await _open_control(config)
        try:
            target = _socks_address(TCP_PROBE_HOST) + struct.pack("!H", TCP_PROBE_PORT)
            writer.write(b"\x05\x01\x00" + target)
            await writer.drain()
            status, _bound_host, _bound_port = await _read_socks_reply(reader)
            if status != 0:
                raise Socks5Error("unreachable")
            await writer.start_tls(_tls_context(), server_hostname=TCP_PROBE_HOST, ssl_handshake_timeout=timeout)
        finally:
            await _close_writer(writer)


async def _udp_associate_test(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bool:
    peer = writer.get_extra_info("peername")
    if not peer:
        return False
    wildcard = "::" if ":" in peer[0] else "0.0.0.0"
    writer.write(b"\x05\x03\x00" + _socks_address(wildcard) + b"\x00\x00")
    await writer.drain()
    status, relay_host, relay_port = await _read_socks_reply(reader)
    if status != 0 or not relay_port or reader.at_eof():
        return False
    try:
        address = ipaddress.ip_address(relay_host)
    except ValueError:
        address = None
    if address is not None and address.is_unspecified:
        relay_host = peer[0]
    elif address is not None and address.is_multicast:
        return False
    loop = asyncio.get_running_loop()
    found = await loop.getaddrinfo(relay_host, relay_port, type=socket.SOCK_DGRAM)
    if not found:
        return False
    family, socktype, proto, _canon, sockaddr = next(
        (item for item in found if item[4][0] == peer[0]), found[0]
    )
    sock = socket.socket(family, socktype, proto)
    try:
        sock.setblocking(False)
        await loop.sock_connect(sock, sockaddr)
        query = _dns_query(secrets.token_bytes(2))
        target = _socks_address(DNS_PROBE_HOST) + struct.pack("!H", DNS_PROBE_PORT)
        await loop.sock_sendall(sock, b"\x00\x00\x00" + target + query)
        response_task = asyncio.create_task(loop.sock_recv(sock, 4096))
        control_task = asyncio.create_task(reader.read(1))
        try:
            done, _ = await asyncio.wait({response_task, control_task}, return_when=asyncio.FIRST_COMPLETED)
            return control_task not in done and not reader.at_eof() and _udp_reply_has_dns(response_task.result(), target, query)
        finally:
            for task in (response_task, control_task):
                task.cancel()
            await asyncio.gather(response_task, control_task, return_exceptions=True)
    finally:
        sock.close()


async def _udp_probe(config: Socks5Config, timeout: float) -> bool:
    async with asyncio.timeout(timeout):
        reader, writer = await _open_control(config)
        try:
            return await _udp_associate_test(reader, writer)
        finally:
            await _close_writer(writer)


async def probe_socks5(
    config: Socks5Config,
    *,
    udp_associate: bool = False,
    timeout: float = 5.0,
) -> bool | None:
    config.validate()
    if not config.enabled:
        raise Socks5Error("host")
    try:
        await _tcp_connect_test(config, timeout)
    except Socks5Error:
        raise
    except (OSError, TimeoutError, ValueError, UnicodeError):
        raise Socks5Error("unreachable") from None
    if not udp_associate:
        return None
    try:
        return await _udp_probe(config, timeout)
    except (Socks5Error, OSError, TimeoutError, ValueError, UnicodeError):
        return False
