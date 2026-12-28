from __future__ import annotations

import fcntl
import http.client
import ipaddress
import os
import secrets
import socket
import stat
import ssl
import time
import json
import re
import urllib.parse
import zlib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable

from .private_fs import open_owned_directory
from .rkn_seed import RKN_SEED_ZHEX, RKN_SOURCES

LEVELS = ("ok", "warn", "bad")
RKN_GUARD_AUTHOR = "Flecksis"
RKN_GUARD_REPO = "https://github.com/Flecksis/rkn-guard"

TABLE = "obhod_ddos"
SET_SYN = "syn_flood"
SET_CONN = "conn_flood"
SET_UDP = "udp_flood"
SET_ICMP = "icmp_flood"
SET_SCAN = "port_scan"
METER_SETS = ("syn_meter", "conn_meter", "udp_meter", "icmp_meter", "scan_meter")
FLOOD_SETS = (SET_SYN, SET_CONN, SET_UDP, SET_ICMP, SET_SCAN)
TUPLE_SETS = frozenset((SET_SYN, SET_CONN, SET_UDP, "syn_meter", "conn_meter", "udp_meter"))
RULE_SCHEMA = "obhod_ddos_v2"
SET_RKN_V4 = "rkn_v4"
SET_RKN_V6 = "rkn_v6"
SET_ALLOW_V4 = "rkn_allow_v4"
SET_ALLOW_V6 = "rkn_allow_v6"
SET_TURN_ALLOW_V4 = "turn_allow_v4"
SET_TURN_ALLOW_V6 = "turn_allow_v6"
SET_BAN_V4 = "manual_ban_v4"
SET_BAN_V6 = "manual_ban_v6"
DEFAULT_PORTS = (22, 443)
MODAT_NETWORKS = (
    ipaddress.ip_network("85.217.140.0/24"),
    ipaddress.ip_network("85.217.149.0/24"),
)
MAX_PORTS = 16
MAX_SET_SIZE = 1 << 20
MAX_WINDOW = 3600
MIN_BURST = 1
MIN_RATE = 1
MIN_V4_PREFIX = 16
MIN_V6_PREFIX = 29
MAX_RKN_V4_ADDRESSES = 1 << 20
MAX_RKN_V6_ADDRESSES = 1 << 102
MAX_RKN_NETWORKS = 65536
MAX_RKN_CACHE_BYTES = 16 * 1024 * 1024
MAX_RKN_REDIRECTS = 3
MIN_MANUAL_V4_PREFIX = 8
MIN_MANUAL_V6_PREFIX = 24
MAX_RKN_BYTES = 4 * 1024 * 1024
MAX_ZHEX_CHARS = 524288
MAX_CUSTOM_ENTRIES = 512
MAX_CUSTOM_SOURCES = 16
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")

PROTECTED_V4 = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("149.154.160.0/20"),
    ipaddress.ip_network("91.108.4.0/22"),
    ipaddress.ip_network("91.108.8.0/22"),
    ipaddress.ip_network("91.108.56.0/22"),
    ipaddress.ip_network("1.1.1.1/32"),
    ipaddress.ip_network("1.0.0.1/32"),
    ipaddress.ip_network("8.8.8.8/32"),
    ipaddress.ip_network("8.8.4.4/32"),
    ipaddress.ip_network("9.9.9.9/32"),
)
PROTECTED_V6 = (
    ipaddress.ip_network("fd7a:115c:a1e0::/48"),
    ipaddress.ip_network("2001:67c:4e8::/48"),
    ipaddress.ip_network("2001:b28:f23d::/48"),
    ipaddress.ip_network("2001:b28:f23f::/48"),
)

SYN_RATE = 180
SYN_BURST = 240
CONN_RATE = 300
CONN_BURST = 360
UDP_RATE = 400
UDP_BURST = 200
ICMP_RATE = 20
ICMP_BURST = 10
SCAN_RATE = 60
BAN_TIMEOUT = 3600
SET_SIZE = 65536

PPS_WARN = 60000
PPS_BAD = 200000
CONNTRACK_WARN = 0.70
CONNTRACK_BAD = 0.90
SET_WARN = 8
SET_BAD = 60
DROP_WARN = 200
DROP_BAD = 5000

PANEL_NAMES = ("3x-ui", "x-ui", "xray-ui", "marzban", "hiddify", "v2board", "xpanel", "sspanel")
PANEL_PORTS = (2053, 2083, 2087, 2096, 8443, 54321)
PROXY_PORTS = (1080, 1081, 3128, 7890, 7891, 8118, 8388, 8880, 9000)
DATASTORE_PORTS = (3306, 5432, 6379, 9042, 11211, 27017, 27018)
RISKY_PORTS = {
    21: "ftp",
    23: "telnet",
    25: "smtp",
    111: "rpcbind",
    135: "msrpc",
    139: "netbios",
    445: "smb",
    2049: "nfs",
    2375: "docker socket",
    2376: "docker tls",
    2379: "etcd",
    5900: "vnc",
    6443: "kubernetes api",
    9100: "node exporter",
    10085: "xray api",
    19999: "netdata",
}
PROBE_RANK = {"bad": 3, "warn": 2, "info": 1}

FIELD = re.compile(r"^[a-z_]{2,24}$")
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


class DDoSerror(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def clamp(value: object, low: int, high: int, fallback: int) -> int:
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return int(fallback)
    return int(max(low, min(number, high)))


def ports_of(raw: object) -> list[int]:
    if isinstance(raw, (list, tuple, set)):
        text = ",".join(str(item) for item in raw)
    else:
        text = str(raw or "")
    out: list[int] = []
    for match in re.finditer(r"(?<![\w-])(\d{1,5})(?!\w)", text):
        value = int(match.group(1))
        if 1 <= value <= 65535 and value not in out:
            out.append(value)
    return out[:MAX_PORTS]


def ports_text(raw: object) -> str:
    ports = ports_of(raw)
    return ",".join(str(item) for item in ports)


LOCAL_V4 = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)
LOCAL_V6 = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

TRANSITION_V6 = tuple(ipaddress.ip_network(value) for value in (
    "::ffff:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16",
))
SOURCE_RESERVED_V4 = tuple(ipaddress.ip_network(value) for value in (
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
))
SOURCE_RESERVED_V6 = tuple(ipaddress.ip_network(value) for value in (
    "100::/64", "2001:2::/48", "2001:db8::/32", "3fff::/20", "5f00::/16",
))


def _transition_network(net: ipaddress._BaseNetwork) -> bool:
    return isinstance(net, ipaddress.IPv6Network) and any(net.overlaps(item) for item in TRANSITION_V6)


def _source_network(token: str) -> ipaddress._BaseNetwork:
    if CONTROL_RE.search(token) or "%" in token:
        raise ValueError("invalid_source_entry")
    net = ipaddress.ip_network(token, strict=True)
    reserved = SOURCE_RESERVED_V4 if net.version == 4 else SOURCE_RESERVED_V6
    minimum = MIN_V4_PREFIX if net.version == 4 else MIN_V6_PREFIX
    if (net.prefixlen < minimum or not net.is_global or net.is_reserved
            or _is_non_global_or_unsafe(net) or _transition_network(net)
            or any(net.overlaps(item) for item in reserved)):
        raise ValueError("unsafe_source_entry")
    return net


def _bounded_collapse(networks: list[ipaddress._BaseNetwork], minimum: int, maximum: int) -> list[str]:
    collapsed = list(ipaddress.collapse_addresses(networks))
    if sum(net.num_addresses for net in collapsed) > maximum:
        raise ValueError("source_coverage_exceeds_limit")
    out: list[str] = []
    for net in collapsed:
        if net.prefixlen < minimum:
            out.extend(str(item) for item in net.subnets(new_prefix=minimum))
        else:
            out.append(str(net))
        if len(out) > MAX_RKN_NETWORKS:
            raise ValueError("source_network_count_exceeds_limit")
    return out


def _is_non_global_or_unsafe(net: ipaddress._BaseNetwork) -> bool:
    if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified or _transition_network(net):
        return True
    if isinstance(net, ipaddress.IPv4Network):
        return any(net.overlaps(loc) for loc in LOCAL_V4)
    return any(net.overlaps(loc) for loc in LOCAL_V6)


def _extra_protected_nets(extra_protected: Iterable[str] | None) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    p4 = list(PROTECTED_V4)
    p6 = list(PROTECTED_V6)
    for item in extra_protected or ():
        token = str(item or "").strip()
        if not token:
            continue
        try:
            net = ipaddress.ip_network(token, strict=False)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv4Network):
            p4.append(net)
        else:
            mapped = net.network_address.ipv4_mapped
            if mapped is not None and net.prefixlen >= 96:
                p4.append(ipaddress.IPv4Network((mapped, net.prefixlen - 96), strict=False))
            p6.append(net)
    return p4, p6


def clean_entry(raw: str, *, allow_private: bool = False) -> str:
    token = str(raw or "").split("#", 1)[0].strip().lstrip("\ufeff")
    if not token or CONTROL_RE.search(token):
        return ""
    try:
        net = ipaddress.ip_network(token, strict=True)
    except ValueError:
        return ""
    if "%" in token or net.is_unspecified or net.is_multicast or _transition_network(net):
        return ""
    if not allow_private:
        if _is_non_global_or_unsafe(net):
            return ""
        if isinstance(net, ipaddress.IPv4Network):
            if net.prefixlen < MIN_MANUAL_V4_PREFIX or any(net.overlaps(p) for p in PROTECTED_V4):
                return ""
        else:
            if net.prefixlen < MIN_MANUAL_V6_PREFIX or any(net.overlaps(p) for p in PROTECTED_V6):
                return ""
    else:
        if isinstance(net, ipaddress.IPv4Network) and net.prefixlen < MIN_MANUAL_V4_PREFIX:
            return ""
        if isinstance(net, ipaddress.IPv6Network) and net.prefixlen < MIN_MANUAL_V6_PREFIX:
            return ""
    if (isinstance(net, ipaddress.IPv4Network) and net.prefixlen == 32) or (
        isinstance(net, ipaddress.IPv6Network) and net.prefixlen == 128
    ):
        return str(net.network_address)
    return str(net)


def parse_entries(raw: Any, *, allow_private: bool = False) -> list[str]:
    if isinstance(raw, str):
        items = [part.strip() for part in raw.replace(";", ",").replace("\n", ",").split(",") if part.strip()]
    elif isinstance(raw, Iterable) and not isinstance(raw, (bytes, bytearray, dict)):
        items = [str(part).strip() for part in raw if str(part).strip()]
    else:
        items = []
    out: list[str] = []
    for item in items:
        cleaned = clean_entry(item, allow_private=allow_private)
        if cleaned and cleaned not in out:
            out.append(cleaned)
            if len(out) >= MAX_CUSTOM_ENTRIES:
                break
    return out


def is_forbidden_exemption(value: object) -> bool:
    try:
        network = ipaddress.ip_network(str(value or ""), strict=False)
    except ValueError:
        return True
    return isinstance(network, ipaddress.IPv4Network) and any(network.overlaps(blocked) for blocked in MODAT_NETWORKS)


def clean_ban_entry(raw: object) -> str:
    token = str(raw or "").strip()
    if not token or CONTROL_RE.search(token) or "%" in token:
        return ""
    try:
        net = ipaddress.ip_network(token, strict=True)
    except ValueError:
        return ""
    if _is_non_global_or_unsafe(net):
        return ""
    minimum = MIN_MANUAL_V4_PREFIX if net.version == 4 else MIN_MANUAL_V6_PREFIX
    if net.prefixlen < minimum:
        return ""
    return str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)


def ban_entries(raw: object) -> list[str]:
    if isinstance(raw, str):
        items = [part.strip() for part in raw.replace(";", ",").replace("\n", ",").split(",") if part.strip()]
    elif isinstance(raw, Iterable) and not isinstance(raw, (bytes, bytearray, dict)):
        items = [str(part).strip() for part in raw if str(part).strip()]
    else:
        items = []
    out: list[str] = []
    for item in items:
        cleaned = clean_ban_entry(item)
        if cleaned and cleaned not in out:
            out.append(cleaned)
            if len(out) >= MAX_CUSTOM_ENTRIES:
                break
    return out


def split_bans(entries: Iterable[str]) -> tuple[list[str], list[str]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for entry in ban_entries(entries):
        net = ipaddress.ip_network(entry, strict=True)
        if isinstance(net, ipaddress.IPv4Network):
            v4.append(net)
        else:
            v6.append(net)
    return [str(net) for net in ipaddress.collapse_addresses(v4)], [str(net) for net in ipaddress.collapse_addresses(v6)]


def turn_entries(entries: Iterable[str] | object) -> list[str]:
    out: list[str] = []
    for entry in parse_entries(entries, allow_private=True):
        network = ipaddress.ip_network(entry, strict=True)
        if network.prefixlen != network.max_prefixlen or _is_non_global_or_unsafe(network) or not network.is_global or is_forbidden_exemption(entry):
            continue
        out.append(str(network.network_address))
    return out[:MAX_CUSTOM_ENTRIES]


def exempt_entries(entries: Iterable[str] | object) -> list[str]:
    if isinstance(entries, (list, tuple, set, frozenset)):
        source: object = list(entries)
    else:
        source = entries
    parsed = parse_entries(source, allow_private=True)
    out: list[str] = []
    for item in parsed:
        if is_forbidden_exemption(item):
            continue
        if item not in out:
            out.append(item)
    return out[:MAX_CUSTOM_ENTRIES]


def entries_csv(entries: Iterable[str], *, allow_private: bool = False) -> str:
    values = exempt_entries(entries) if allow_private else parse_entries(list(entries), allow_private=False)
    return ",".join(values)


def udp_detector_ports(policy: "Policy") -> list[int]:
    blocked = set(ports_of(policy.freeturn_ports))
    return [port for port in policy.ports if int(port) not in blocked]


def split_collapsed_entries(
    entries: Iterable[str],
    *,
    allow_private: bool = False,
    extra_protected: Iterable[str] | None = None,
) -> tuple[list[str], list[str]]:
    p4, p6 = _extra_protected_nets(extra_protected)
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for item in entries:
        cleaned = clean_entry(item, allow_private=allow_private)
        if not cleaned:
            continue
        net = ipaddress.ip_network(cleaned, strict=False)
        if isinstance(net, ipaddress.IPv4Network):
            if not allow_private and any(net.overlaps(p) for p in p4):
                continue
            v4.append(net)
        else:
            if not allow_private and any(net.overlaps(p) for p in p6):
                continue
            v6.append(net)
    return (
        [str(net) for net in ipaddress.collapse_addresses(v4) if not is_forbidden_exemption(str(net))],
        [str(net) for net in ipaddress.collapse_addresses(v6)],
    )


def _source_token(raw: object) -> str:
    return str(raw or "").split("#", 1)[0].strip().lstrip("\ufeff")


def sanitize_rkn_networks(
    lines: Iterable[str],
    *,
    extra_protected: Iterable[str] | None = None,
) -> tuple[list[str], list[str]]:
    p4, p6 = _extra_protected_nets(extra_protected)
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    for count, raw_line in enumerate(lines, start=1):
        if count > MAX_RKN_NETWORKS:
            return [], []
        token = _source_token(raw_line)
        if not token:
            continue
        try:
            net = _source_network(token)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv4Network):
            if any(net.overlaps(p) for p in p4) or is_forbidden_exemption(str(net)):
                continue
            v4.append(net)
        else:
            if any(net.overlaps(p) for p in p6):
                continue
            v6.append(net)
    try:
        return _bounded_collapse(v4, MIN_V4_PREFIX, MAX_RKN_V4_ADDRESSES), _bounded_collapse(v6, MIN_V6_PREFIX, MAX_RKN_V6_ADDRESSES)
    except ValueError:
        return [], []


def validated_source(lines: Iterable[str], *, custom: bool = False) -> tuple[list[str], list[str]]:
    tokens: list[str] = []
    for raw in lines:
        token = _source_token(raw)
        if not token:
            continue
        if len(token) > 160 or custom and "/" not in token:
            raise ValueError("invalid_custom_source" if custom else "invalid_source")
        _source_network(token)
        tokens.append(token)
        if len(tokens) > MAX_RKN_NETWORKS:
            raise ValueError("source_network_count_exceeds_limit")
    if not tokens:
        raise ValueError("empty_source")
    v4, v6 = sanitize_rkn_networks(tokens)
    if not v4 and not v6:
        raise ValueError("empty_or_unsafe_source")
    return v4, v6

def encode_rkn_zhex(v4: Iterable[str], v6: Iterable[str]) -> str:
    entries = [*v4, *v6]
    cv4, cv6 = sanitize_rkn_networks(entries)
    if entries and not (cv4 or cv6):
        raise DDoSerror("RKN source candidate exceeds safety limits")
    payload = json.dumps({"v4": cv4, "v6": cv6}, separators=(",", ":")).encode("utf-8")
    return zlib.compress(payload, 9).hex()


def decode_rkn_zhex(blob: str, *, extra_protected: Iterable[str] | None = None) -> tuple[list[str], list[str]]:
    clean = str(blob or "").strip()
    if not clean or len(clean) > MAX_ZHEX_CHARS:
        return [], []
    try:
        compressed = bytes.fromhex(clean)
        decomp = zlib.decompressobj()
        raw = decomp.decompress(compressed, MAX_RKN_BYTES)
        if not decomp.eof or decomp.unconsumed_tail or decomp.unused_data:
            return [], []
        parsed = json.loads(raw.decode("utf-8"))
    except (ValueError, zlib.error, UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        return [], []
    if not isinstance(parsed, dict) or set(parsed) != {"v4", "v6"}:
        return [], []
    rv4, rv6 = parsed["v4"], parsed["v6"]
    if not isinstance(rv4, list) or not isinstance(rv6, list) or len(rv4) + len(rv6) > MAX_RKN_NETWORKS:
        return [], []
    if any(not isinstance(item, str) or ":" in item for item in rv4) or any(not isinstance(item, str) or ":" not in item for item in rv6):
        return [], []
    return sanitize_rkn_networks([*rv4, *rv6], extra_protected=extra_protected)


@lru_cache(maxsize=1)
def _cached_seed() -> tuple[tuple[str, ...], tuple[str, ...]]:
    v4, v6 = decode_rkn_zhex(RKN_SEED_ZHEX)
    return tuple(v4), tuple(v6)


def seed_rkn_subnets(*, extra_protected: Iterable[str] | None = None) -> tuple[list[str], list[str]]:
    v4, v6 = _cached_seed()
    if not extra_protected:
        return list(v4), list(v6)
    return sanitize_rkn_networks([*v4, *v6], extra_protected=extra_protected)


def normalize_source_url(raw: str) -> str:
    text = str(raw or "").strip()
    if not text or len(text) > 512 or CONTROL_RE.search(text) or any(ch.isspace() for ch in text):
        return ""
    try:
        parsed = urllib.parse.urlsplit(text)
    except ValueError:
        return ""
    if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        return ""
    host = parsed.hostname.lower().rstrip(".")
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal", ".lan")):
        return ""
    ipv6_literal = False
    try:
        addr = ipaddress.ip_address(host)
        _source_network(str(addr))
        ipv6_literal = isinstance(addr, ipaddress.IPv6Address)
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return ""
        if ":" in host or "." not in host or host.endswith((".local", ".internal", ".lan", ".localhost", ".localdomain", ".home.arpa")):
            return ""
        if len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")):
            return ""
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            return ""
    path = parsed.path or "/"
    if host in {"github.com", "www.github.com"}:
        parts = [seg for seg in path.split("/") if seg]
        if len(parts) >= 5 and parts[2] == "blob":
            owner, repo = parts[0], parts[1]
            rest = parts[3:]
            if len(rest) >= 3 and rest[0] == "refs" and rest[1] == "heads":
                rest = rest[2:]
            host = "raw.githubusercontent.com"
            path = "/" + "/".join([owner, repo, *rest])
    elif host == "raw.githubusercontent.com":
        parts = [seg for seg in path.split("/") if seg]
        if len(parts) >= 5 and parts[2] == "refs" and parts[3] == "heads":
            path = "/" + "/".join([parts[0], parts[1], *parts[4:]])
    try:
        port = parsed.port
    except ValueError:
        return ""
    if port == 0 or parsed.netloc.endswith(":"):
        return ""
    port_suffix = f":{port}" if port is not None and port != 443 else ""
    authority = f"[{host}]" if ipv6_literal else host
    return urllib.parse.urlunsplit(("https", authority + port_suffix, path, parsed.query, ""))


def parse_source_urls(raw: Any, limit: int = MAX_CUSTOM_SOURCES) -> list[str]:
    if isinstance(raw, str):
        items = [part.strip() for part in raw.replace(";", ",").replace("\n", ",").split(",") if part.strip()]
    elif isinstance(raw, Iterable) and not isinstance(raw, (bytes, bytearray, dict)):
        items = [str(part).strip() for part in raw if str(part).strip()]
    else:
        items = []
    out: list[str] = []
    for item in items:
        url = normalize_source_url(item)
        if url and url not in out:
            out.append(url)
            if len(out) >= limit:
                break
    return out


def _source_addresses(host: str, port: int) -> list[str]:
    result: list[str] = []
    for _family, _type, _proto, _canon, sockaddr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        address = str(sockaddr[0])
        _source_network(address)
        if address not in result:
            result.append(address)
    if not result:
        raise ValueError("source_dns_empty")
    return result


class _SourceHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, addresses: list[str], timeout: float):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self.addresses = addresses

    def connect(self) -> None:
        deadline = time.monotonic() + float(self.timeout)
        for address in self.addresses:
            raw = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM)
            try:
                raw.settimeout(max(0.1, deadline - time.monotonic()))
                raw.connect((address, self.port, 0, 0) if ":" in address else (address, self.port))
                self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
                return
            except OSError:
                raw.close()
                if time.monotonic() >= deadline:
                    break
        raise OSError("source connection failed")


def _download_source_lines(url: str, timeout: float) -> list[str]:
    clean_url = normalize_source_url(url)
    if not clean_url:
        raise ValueError("invalid_https_source")
    deadline = time.monotonic() + max(2.0, float(timeout))
    for _attempt in range(MAX_RKN_REDIRECTS + 1):
        parsed = urllib.parse.urlsplit(clean_url)
        host = parsed.hostname or ""
        port = parsed.port or 443
        addresses = _source_addresses(host, port)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("source_timeout")
        conn = _SourceHTTPSConnection(host, port, addresses, remaining)
        try:
            target = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
            conn.request("GET", target, headers={"User-Agent": "OBHOD-RKN-Guard/1.0", "Accept-Encoding": "identity", "Accept": "text/plain, application/octet-stream", "Connection": "close"})
            response = conn.getresponse()
            if response.status in (301, 302, 303, 307, 308):
                location = response.getheader("Location") or ""
                clean_url = normalize_source_url(urllib.parse.urljoin(clean_url, location))
                if not clean_url:
                    raise ValueError("unsafe_source_redirect")
                continue
            if response.status != 200 or response.getheader("Content-Encoding", "identity").lower() != "identity":
                raise ValueError("invalid_source_response")
            length = response.getheader("Content-Length")
            transfer = response.getheader("Transfer-Encoding", "").strip().lower()
            if length is not None:
                if not length.isascii() or not length.isdigit() or not 1 <= int(length) <= MAX_RKN_BYTES or transfer:
                    raise ValueError("invalid_source_length")
                expected = int(length)
            elif transfer == "chunked":
                expected = None
            else:
                raise ValueError("unverifiable_source_length")
            chunks: list[bytes] = []
            total = 0
            read_block = getattr(response, "read1", response.read)
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("source_timeout")
                block = read_block(65536)
                if time.monotonic() > deadline:
                    raise TimeoutError("source_timeout")
                if not block:
                    break
                total += len(block)
                if total > MAX_RKN_BYTES:
                    raise ValueError("source_exceeds_size_limit")
                chunks.append(block)
            if not total or expected is not None and total != expected:
                raise ValueError("incomplete_source")
            return b"".join(chunks).decode("utf-8", errors="strict").splitlines()
        finally:
            conn.close()
    raise ValueError("too_many_source_redirects")


def validate_custom_source(lines: Iterable[str]) -> None:
    validated_source(lines, custom=True)

def _cache_descriptor(directory: int, name: str, flags: int = os.O_RDONLY) -> int:
    descriptor = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > MAX_RKN_CACHE_BYTES:
        os.close(descriptor)
        raise DDoSerror("unsafe RKN source cache")
    return descriptor


def _read_source_cache(directory: int, name: str) -> dict[str, Any]:
    try:
        descriptor = _cache_descriptor(directory, name)
    except FileNotFoundError:
        return {}
    with os.fdopen(descriptor, "rb") as stream:
        raw = stream.read(MAX_RKN_CACHE_BYTES + 1)
    if len(raw) > MAX_RKN_CACHE_BYTES:
        raise DDoSerror("RKN source cache exceeds size limit")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise DDoSerror("invalid RKN source cache")
    return data


def _write_source_cache(directory: int, name: str, data: dict[str, Any]) -> None:
    payload = json.dumps(data, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_RKN_CACHE_BYTES:
        raise DDoSerror("RKN source cache exceeds size limit")
    temporary = ".rkn-cache-" + secrets.token_hex(16)
    descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        try:
            os.fsync(directory)
        except OSError:
            raise DDoSerror("RKN source cache replaced but durability unconfirmed; firewall unchanged; retry source update") from None
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def _source_cache_entry(entry: object) -> tuple[list[str], list[str]]:
    if not isinstance(entry, dict):
        raise DDoSerror("invalid RKN source cache entry")
    v4, v6 = entry.get("v4"), entry.get("v6")
    if not isinstance(v4, list) or not isinstance(v6, list) or len(v4) + len(v6) > MAX_RKN_NETWORKS:
        raise DDoSerror("invalid RKN source cache entry")
    if any(not isinstance(item, str) for item in (*v4, *v6)):
        raise DDoSerror("invalid RKN source cache entry")
    return sanitize_rkn_networks([*v4, *v6])


def _source_change_is_safe(previous: object, current: tuple[list[str], list[str]]) -> bool:
    if previous is None:
        return True
    old = _source_cache_entry(previous)
    for former, candidate, allowance in zip(old, current, (1 << 16, 1 << 96)):
        old_size = sum(ipaddress.ip_network(item).num_addresses for item in former)
        new_size = sum(ipaddress.ip_network(item).num_addresses for item in candidate)
        if new_size > max(old_size * 2, old_size + allowance):
            return False
        if len(former) >= 20 and new_size * 4 < old_size:
            return False
    return True


def _strict_source_urls(raw: Iterable[str] | None, limit: int) -> list[str]:
    if raw is None:
        return []
    items = raw.replace(";", ",").replace("\n", ",").split(",") if isinstance(raw, str) else list(raw)
    result: list[str] = []
    for item in items:
        if not str(item or "").strip():
            continue
        url = normalize_source_url(item)
        if not url:
            raise DDoSerror("invalid RKN source configuration; existing protection retained")
        if url not in result:
            result.append(url)
        if len(result) > limit:
            raise DDoSerror("too many RKN sources; existing protection retained")
    return result


def _safe_source_error(exc: Exception) -> str:
    allowed = {
        "source_change_needs_review", "source_network_count_exceeds_limit", "source_coverage_exceeds_limit",
        "invalid_source_entry", "unsafe_source_entry", "invalid_custom_source", "invalid_source",
        "empty_source", "empty_or_unsafe_source", "source_dns_empty", "invalid_https_source",
        "unsafe_source_redirect", "invalid_source_response", "invalid_source_length",
        "unverifiable_source_length", "source_exceeds_size_limit", "incomplete_source",
        "too_many_source_redirects", "source_timeout",
    }
    text = str(exc)
    return text if text in allowed else type(exc).__name__


def fetch_rkn_subnets(
    *,
    custom_sources: Iterable[str] | None = None,
    extra_protected: Iterable[str] | None = None,
    timeout: float = 10.0,
    cache_path: str | Path | None = None,
    disabled_sources: Iterable[str] | None = None,
) -> tuple[list[str], list[str], int, list[str]]:
    sources: list[tuple[str, str]] = list(RKN_SOURCES)
    for index, raw_url in enumerate(_strict_source_urls(custom_sources, MAX_CUSTOM_SOURCES), start=1):
        if all(existing_url != raw_url for _name, existing_url in sources):
            sources.append((f"custom_{index}", raw_url))
    known = {url for _name, url in sources}
    disabled = set(_strict_source_urls(disabled_sources, MAX_CUSTOM_SOURCES + len(RKN_SOURCES)))
    if not disabled <= known:
        raise DDoSerror("unknown disabled RKN source; existing protection retained")
    sources = [(name, url) for name, url in sources if url not in disabled]
    if not sources:
        raise DDoSerror("at least one source must be enabled")
    directory = None
    lock = None
    cache_file = Path(cache_path) if cache_path else None
    cache: dict[str, Any] = {}
    try:
        if cache_file is not None:
            directory = open_owned_directory(cache_file.absolute().parent, create=True, reject_shared=True)
            lock_fd = _cache_descriptor(directory, cache_file.name + ".lock", os.O_CREAT | os.O_RDWR)
            lock = os.fdopen(lock_fd, "rb+")
            fcntl.flock(lock, fcntl.LOCK_EX)
            cache = _read_source_cache(directory, cache_file.name)
        candidate = {url: entry for url, entry in cache.items() if url in known}
        collected: list[str] = []
        for name, url in sources:
            try:
                lines = _download_source_lines(url, timeout=timeout)
                v4, v6 = validated_source(lines, custom=name.startswith("custom_"))
                if not _source_change_is_safe(cache.get(url), (v4, v6)):
                    raise ValueError("source_change_needs_review")
                candidate[url] = {"v4": v4, "v6": v6, "updated_at": int(time.time()), "error": ""}
                collected.extend(v4)
                collected.extend(v6)
                if len(collected) > MAX_RKN_NETWORKS:
                    raise ValueError("source_network_count_exceeds_limit")
            except Exception as exc:
                raise DDoSerror(f"{name}: {_safe_source_error(exc)}; existing protection retained") from None
        v4, v6 = sanitize_rkn_networks(collected, extra_protected=extra_protected)
        if not v4 and not v6:
            raise DDoSerror("empty or unsafe RKN candidate; existing protection retained")
        if directory is not None and cache_file is not None:
            _write_source_cache(directory, cache_file.name, candidate)
        return v4, v6, len(sources), []
    except (OSError, ValueError, UnicodeError):
        raise DDoSerror("RKN source cache or validation failed; existing protection retained") from None
    finally:
        if lock is not None:
            lock.close()
        if directory is not None:
            os.close(directory)


def _parse_bool(value: Any, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in {"0", "false", "no", "off"}


@dataclass
class Policy:
    enabled: bool = True
    syn_rate: int = SYN_RATE
    syn_burst: int = SYN_BURST
    conn_rate: int = CONN_RATE
    conn_burst: int = CONN_BURST
    udp_rate: int = UDP_RATE
    udp_burst: int = UDP_BURST
    icmp_rate: int = ICMP_RATE
    icmp_burst: int = ICMP_BURST
    ban_timeout: int = BAN_TIMEOUT
    set_size: int = SET_SIZE
    ports: list[int] = field(default_factory=lambda: list(DEFAULT_PORTS))
    rkn_enabled: bool = True
    rkn_logging: bool = True
    rkn_allow: list[str] = field(default_factory=list)
    turn_allow: list[str] = field(default_factory=list)
    freeturn_ports: list[int] = field(default_factory=list)
    rkn_exceptions: list[str] = field(default_factory=list)
    manual_bans: list[str] = field(default_factory=list)
    unbanned: list[str] = field(default_factory=list)
    custom_sources: list[str] = field(default_factory=list)
    disabled_sources: list[str] = field(default_factory=list)

    def normalise(self) -> "Policy":
        self.syn_rate = clamp(self.syn_rate, MIN_RATE, 100000, SYN_RATE)
        self.syn_burst = clamp(self.syn_burst, MIN_BURST, 100000, SYN_BURST)
        self.conn_rate = clamp(self.conn_rate, MIN_RATE, 100000, CONN_RATE)
        self.conn_burst = clamp(self.conn_burst, MIN_BURST, 100000, CONN_BURST)
        self.udp_rate = clamp(self.udp_rate, MIN_RATE, 200000, UDP_RATE)
        self.udp_burst = clamp(self.udp_burst, MIN_BURST, 200000, UDP_BURST)
        self.icmp_rate = clamp(self.icmp_rate, MIN_RATE, 10000, ICMP_RATE)
        self.icmp_burst = clamp(self.icmp_burst, MIN_BURST, 10000, ICMP_BURST)
        self.ban_timeout = clamp(self.ban_timeout, 60, MAX_WINDOW * 24, BAN_TIMEOUT)
        self.set_size = clamp(self.set_size, 1024, MAX_SET_SIZE, SET_SIZE)
        self.ports = ports_of(",".join(str(item) for item in self.ports)) or list(DEFAULT_PORTS)
        self.rkn_enabled = bool(self.rkn_enabled)
        self.rkn_logging = bool(self.rkn_logging)
        self.rkn_allow = exempt_entries(self.rkn_allow)
        self.freeturn_ports = ports_of(self.freeturn_ports)
        self.turn_allow = turn_entries(self.turn_allow) if self.freeturn_ports else []
        self.rkn_exceptions = parse_rkn_exceptions(self.rkn_exceptions)
        self.manual_bans = ban_entries(self.manual_bans)
        self.unbanned = exempt_entries(self.unbanned)[:64]
        self.custom_sources = parse_source_urls(self.custom_sources)
        known = {url for _, url in RKN_SOURCES} | set(self.custom_sources)
        self.disabled_sources = [url for url in parse_source_urls(self.disabled_sources, MAX_CUSTOM_SOURCES + len(RKN_SOURCES)) if url in known]
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": bool(self.enabled),
            "syn_rate": int(self.syn_rate),
            "syn_burst": int(self.syn_burst),
            "conn_rate": int(self.conn_rate),
            "conn_burst": int(self.conn_burst),
            "udp_rate": int(self.udp_rate),
            "udp_burst": int(self.udp_burst),
            "icmp_rate": int(self.icmp_rate),
            "icmp_burst": int(self.icmp_burst),
            "ban_timeout": int(self.ban_timeout),
            "set_size": int(self.set_size),
            "ports": list(self.ports),
            "rkn_enabled": bool(self.rkn_enabled),
            "rkn_logging": bool(self.rkn_logging),
            "rkn_allow": list(self.rkn_allow),
            "turn_allow": list(self.turn_allow),
            "freeturn_ports": list(self.freeturn_ports),
            "rkn_exceptions": list(self.rkn_exceptions),
            "manual_bans": list(self.manual_bans),
            "unbanned": list(self.unbanned),
            "custom_sources": list(self.custom_sources),
            "disabled_sources": list(self.disabled_sources),
        }

    def allow_entries(self) -> list[str]:
        return exempt_entries(self.rkn_allow)

    def turn_entries(self) -> list[str]:
        return turn_entries(self.turn_allow) if self.freeturn_ports else []

    def allow_csv(self) -> str:
        return entries_csv(self.allow_entries(), allow_private=True)

    def bans_csv(self) -> str:
        return ",".join(ban_entries(self.manual_bans))

    def unbanned_csv(self) -> str:
        return entries_csv(self.unbanned, allow_private=True)

    def sources_csv(self) -> str:
        return ",".join(parse_source_urls(self.custom_sources))

    @staticmethod
    def from_dict(raw: Any) -> "Policy":
        data = raw if isinstance(raw, dict) else {}
        policy = Policy(
            enabled=_parse_bool(data.get("enabled"), True),
            syn_rate=clamp(data.get("syn_rate"), MIN_RATE, 100000, SYN_RATE),
            syn_burst=clamp(data.get("syn_burst"), MIN_BURST, 100000, SYN_BURST),
            conn_rate=clamp(data.get("conn_rate"), MIN_RATE, 100000, CONN_RATE),
            conn_burst=clamp(data.get("conn_burst"), MIN_BURST, 100000, CONN_BURST),
            udp_rate=clamp(data.get("udp_rate"), MIN_RATE, 200000, UDP_RATE),
            udp_burst=clamp(data.get("udp_burst"), MIN_BURST, 200000, UDP_BURST),
            icmp_rate=clamp(data.get("icmp_rate"), MIN_RATE, 10000, ICMP_RATE),
            icmp_burst=clamp(data.get("icmp_burst"), MIN_BURST, 10000, ICMP_BURST),
            ban_timeout=clamp(data.get("ban_timeout"), 60, MAX_WINDOW * 24, BAN_TIMEOUT),
            set_size=clamp(data.get("set_size"), 1024, MAX_SET_SIZE, SET_SIZE),
            ports=ports_of(raw.get("ports") if isinstance(raw, dict) else ""),
            rkn_enabled=_parse_bool(data.get("rkn_enabled"), True),
            rkn_logging=_parse_bool(data.get("rkn_logging"), True),
            rkn_allow=parse_entries(data.get("rkn_allow"), allow_private=True),
            turn_allow=parse_entries(data.get("turn_allow"), allow_private=True),
            freeturn_ports=ports_of(data.get("freeturn_ports")),
            rkn_exceptions=parse_rkn_exceptions(data.get("rkn_exceptions")),
            manual_bans=ban_entries(data.get("manual_bans")),
            unbanned=parse_entries(data.get("unbanned"), allow_private=True)[:64],
            custom_sources=parse_source_urls(data.get("custom_sources")),
            disabled_sources=parse_source_urls(data.get("disabled_sources"), MAX_CUSTOM_SOURCES + len(RKN_SOURCES)),
        )
        return policy.normalise()


def firewall_policy_differs(left: Policy, right: Policy) -> bool:
    a, b = left.to_dict(), right.to_dict()
    for key in ("custom_sources", "disabled_sources"):
        a.pop(key, None)
        b.pop(key, None)
    for key in ("ports", "rkn_allow", "turn_allow", "freeturn_ports", "rkn_exceptions", "manual_bans", "unbanned"):
        a[key] = sorted(a[key])
        b[key] = sorted(b[key])
    return a != b


def parse_rkn_exceptions(raw):
    items = raw if isinstance(raw, (list, tuple)) else str(raw or "").split(";")
    out = []
    for item in items:
        parts = str(item).strip().split()
        if len(parts) != 3:
            continue
        try:
            address = ipaddress.ip_address(parts[0])
            port = int(parts[2])
        except ValueError:
            continue
        proto = parts[1].lower()
        if address.is_unspecified or address.is_multicast or "%" in str(address) or _transition_network(ipaddress.ip_network(str(address))) or is_forbidden_exemption(str(address)) or proto not in ("tcp", "udp") or not 1 <= port <= 65535:
            continue
        entry = "%s %s %d" % (address, proto, port)
        if entry not in out:
            out.append(entry)
        if len(out) >= 128:
            break
    return out


def ports_set(policy: Policy, ports: Iterable[int] | None = None) -> str:
    values = list(ports if ports is not None else (policy.ports or list(DEFAULT_PORTS)))
    return "{ " + ", ".join(str(int(item)) for item in values) + " }"


def _render_interval_set(name: str, family_type: str, elements: list[str]) -> list[str]:
    if not elements:
        return []
    out = [
        "  set %s {" % name,
        "    type %s;" % family_type,
        "    flags interval;",
        "    auto-merge;",
        "    elements = {",
    ]
    for index in range(0, len(elements), 8):
        chunk = ", ".join(elements[index : index + 8])
        suffix = "," if index + 8 < len(elements) else ""
        out.append("      %s%s" % (chunk, suffix))
    out.extend(["    }", "  }"])
    return out


def _render_simple_set(name: str, kind: str, entries: Iterable[object]) -> list[str]:
    values = ", ".join(str(item) for item in entries)
    return ["  set %s { type %s;%s }" % (name, kind, " elements = { %s };" % values if values else "")]


def nft_table(
    policy: Policy,
    *,
    rkn_v4: Iterable[str] | None = None,
    rkn_v6: Iterable[str] | None = None,
) -> str:
    policy = policy.normalise()
    allow_v4, allow_v6 = split_collapsed_entries(policy.allow_entries(), allow_private=True)
    peers = policy.turn_entries()
    turn_v4 = [item for item in peers if ipaddress.ip_address(item).version == 4]
    turn_v6 = [item for item in peers if ipaddress.ip_address(item).version == 6]
    ban_v4, ban_v6 = split_bans(policy.manual_bans)
    active_rkn_v4: list[str] = []
    active_rkn_v6: list[str] = []
    if policy.rkn_enabled:
        if rkn_v4 is None and rkn_v6 is None:
            active_rkn_v4, active_rkn_v6 = seed_rkn_subnets()
        else:
            active_rkn_v4, active_rkn_v6 = sanitize_rkn_networks([*(rkn_v4 or ()), *(rkn_v6 or ())])

    lines = ["table inet %s {" % TABLE]
    lines.extend(_render_interval_set(SET_ALLOW_V4, "ipv4_addr", allow_v4))
    lines.extend(_render_interval_set(SET_ALLOW_V6, "ipv6_addr", allow_v6))
    for name, kind, entries in (
        ("freeturn_ports", "inet_service", policy.freeturn_ports),
        ("udp_detector_ports", "inet_service", udp_detector_ports(policy)),
        (SET_TURN_ALLOW_V4, "ipv4_addr", turn_v4),
        (SET_TURN_ALLOW_V6, "ipv6_addr", turn_v6),
    ):
        lines.extend(_render_simple_set(name, kind, entries))
    lines.append("  chain %s { }" % RULE_SCHEMA)
    lines.extend(_render_interval_set(SET_BAN_V4, "ipv4_addr", ban_v4))
    lines.extend(_render_interval_set(SET_BAN_V6, "ipv6_addr", ban_v6))
    lines.extend(_render_interval_set(SET_RKN_V4, "ipv4_addr", active_rkn_v4))
    lines.extend(_render_interval_set(SET_RKN_V6, "ipv6_addr", active_rkn_v6))
    exceptions = parse_rkn_exceptions(policy.rkn_exceptions)
    for name in (*FLOOD_SETS, *METER_SETS):
        kind = "ipv4_addr . inet_service" if name in TUPLE_SETS else "ipv4_addr"
        timeout = min(policy.ban_timeout, 60) if name in METER_SETS else policy.ban_timeout
        lines.append("  set %s { type %s; flags dynamic, timeout; timeout %ds; size %d; }" % (name, kind, timeout, policy.set_size))
    lines.extend([
        "  chain input {",
        "    type filter hook input priority -10; policy accept;",
        '    iifname "lo" accept',
        "    ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept",
    ])
    if allow_v4:
        lines.append("    ip saddr @rkn_allow_v4 accept")
    if allow_v6:
        lines.append("    ip6 saddr @rkn_allow_v6 accept")
    lines.extend([
        "    ct state invalid counter drop",
        "    tcp flags & (fin|syn|rst|ack) == 0x0 counter drop",
        "    tcp flags & (fin|syn|psh|rst|ack|urg) == (fin|syn|psh|urg) counter drop",
    ])
    if ban_v4:
        lines.append("    ip saddr @manual_ban_v4 counter drop")
    if ban_v6:
        lines.append("    ip6 saddr @manual_ban_v6 counter drop")
    lines.extend([
        "    ip saddr @turn_allow_v4 udp dport @freeturn_ports accept",
        "    ip6 saddr @turn_allow_v6 udp dport @freeturn_ports accept",
        "    ct state established,related accept",
    ])
    for entry in exceptions:
        address, proto, port = entry.split()
        family = "ip6" if ":" in address else "ip"
        lines.append("    %s saddr %s %s dport %s accept" % (family, address, proto, port))
    for family, set_name, enabled in (("ip", SET_RKN_V4, active_rkn_v4), ("ip6", SET_RKN_V6, active_rkn_v6)):
        if enabled:
            if policy.rkn_logging:
                lines.append('    %s saddr @%s limit rate 10/minute burst 5 packets log prefix "OBHOD-RKN-%s: " level warn' % (family, set_name, "v6" if family == "ip6" else "v4"))
            lines.append("    %s saddr @%s counter drop" % (family, set_name))
    lines.extend([
        "    ct state new tcp flags & (fin|syn|rst|ack) == syn ip saddr . tcp dport @syn_flood counter drop",
        "    ct state new meta l4proto tcp ip saddr . tcp dport @conn_flood counter drop",
        "    udp dport @udp_detector_ports ip saddr . udp dport @udp_flood counter drop",
        "    icmp type echo-request ip saddr @icmp_flood counter drop",
        "    ct state new tcp dport != %s tcp flags & (fin|syn|rst|ack) == syn ip saddr @port_scan counter drop" % ports_set(policy),
        "    ct state new tcp flags & (fin|syn|rst|ack) == syn update @syn_meter { ip saddr . tcp dport limit rate over %d/second burst %d packets } add @syn_flood { ip saddr . tcp dport } counter drop" % (policy.syn_rate, policy.syn_burst),
        "    ct state new meta l4proto tcp update @conn_meter { ip saddr . tcp dport limit rate over %d/second burst %d packets } add @conn_flood { ip saddr . tcp dport } counter drop" % (policy.conn_rate, policy.conn_burst),
        "    udp dport @udp_detector_ports update @udp_meter { ip saddr . udp dport limit rate over %d/second burst %d packets } add @udp_flood { ip saddr . udp dport } counter drop" % (policy.udp_rate, policy.udp_burst),
        "    icmp type echo-request update @icmp_meter { ip saddr limit rate over %d/second burst %d packets } add @icmp_flood { ip saddr } counter drop" % (policy.icmp_rate, policy.icmp_burst),
        "    ct state new tcp dport != %s tcp flags & (fin|syn|rst|ack) == syn update @scan_meter { ip saddr limit rate over 60/second burst 60 packets } add @port_scan { ip saddr } counter drop" % ports_set(policy),
        "    counter accept",
        "  }",
        "}",
    ])
    return "\n".join(lines) + "\n"


def sysctl_values(policy: Policy) -> dict[str, str]:
    return {}


def sysctl_text(policy: Policy) -> str:
    return ""


def parse_counters(raw: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    if not isinstance(raw, dict):
        return out
    for key, value in raw.items():
        name = str(key or "").strip().lower()
        if not FIELD.match(name):
            continue
        try:
            out[name] = max(0, int(value))
        except (TypeError, ValueError):
            continue
    return out


def parse_set(raw: Any, limit: int = 64) -> list[str]:
    out: list[str] = []
    for item in raw if isinstance(raw, list) else []:
        text = str(item or "").strip()[:45]
        if not text:
            continue
        try:
            address = ipaddress.ip_address(text)
        except ValueError:
            continue
        out.append(str(address))
        if len(out) >= limit:
            break
    return out


@dataclass(frozen=True)
class IpRecord:
    address: str
    reason: str
    blocked: bool = True


@dataclass
class Status:
    installed: bool = False
    enabled: bool = True
    table: bool = False
    table_inspection: str = "not_checked"
    policy: Policy = field(default_factory=Policy)
    counters: dict[str, int] = field(default_factory=dict)
    syn_flood: list[str] = field(default_factory=list)
    conn_flood: list[str] = field(default_factory=list)
    udp_flood: list[str] = field(default_factory=list)
    icmp_flood: list[str] = field(default_factory=list)
    scan: list[str] = field(default_factory=list)
    pps: int = 0
    connections: int = 0
    conntrack: int = 0
    conntrack_max: int = 0
    kernel: str = ""
    notice: str = ""
    error: str = ""
    saved_policy_consistency: str = "not_checked"
    live_rate_consistency: str = "not_checked"
    live_rkn_consistency: str = "not_checked"
    reconcile_fingerprint: str = ""
    policy_sha256: str = ""
    transaction_state: str = "none"
    transaction_digest: str = ""
    transaction_policy: Policy = field(default_factory=Policy)
    rkn_enabled: bool = True
    rkn_v4_count: int = 0
    rkn_v6_count: int = 0
    rkn_updated: str = ""
    timer_active: bool = False
    timer_configured: bool = False
    timer_confirmed: bool = False
    timer_active_known: bool = False
    timer_absent: bool = False
    timer_token: str = ""
    timer_mode: str = "unknown"

    @staticmethod
    def from_dict(raw: Any) -> "Status":
        data = raw if isinstance(raw, dict) else {}
        pol = Policy.from_dict(data.get("policy"))
        rkn_flag = data.get("rkn_enabled", pol.rkn_enabled)
        transaction = data.get("policy_transaction") if isinstance(data.get("policy_transaction"), dict) else {}
        status = Status(
            installed=bool(data.get("installed", False)),
            enabled=bool(data.get("enabled", True)),
            table=bool(data.get("table", False)),
            table_inspection=str(data.get("table_inspection", "not_checked") or "not_checked")[:20],
            policy=pol,
            counters=parse_counters(data.get("counters")),
            syn_flood=parse_set(data.get("syn_flood")),
            conn_flood=parse_set(data.get("conn_flood")),
            udp_flood=parse_set(data.get("udp_flood")),
            icmp_flood=parse_set(data.get("icmp_flood")),
            scan=parse_set(data.get("scan")),
            pps=clamp(data.get("pps"), 0, 1 << 40, 0),
            connections=clamp(data.get("connections"), 0, 1 << 32, 0),
            conntrack=clamp(data.get("conntrack"), 0, 1 << 32, 0),
            conntrack_max=clamp(data.get("conntrack_max"), 0, 1 << 32, 0),
            kernel=str(data.get("kernel", "") or "")[:32],
            notice=str(data.get("notice", "") or "")[:120],
            error=str(data.get("error", "") or "")[:160],
            saved_policy_consistency=str(data.get("saved_policy_consistency", "not_checked") or "not_checked")[:20],
            live_rate_consistency=str(data.get("live_rate_consistency", "not_checked") or "not_checked")[:20],
            live_rkn_consistency=(data["live_rkn_consistency"] if data.get("live_rkn_consistency") in ("matched", "mismatch", "unknown", "not_checked") else ("unknown" if data.get("table") is True else "not_checked")),
            reconcile_fingerprint=str(data.get("reconcile_fingerprint", "") or "")[:64],
            policy_sha256=str(data.get("policy_sha256", "") or "")[:64],
            transaction_state=str(transaction.get("state", "none") or "none")[:16],
            transaction_digest=str(transaction.get("sha256", "") or "")[:64],
            transaction_policy=Policy.from_dict(transaction.get("policy")),
            rkn_enabled=_parse_bool(rkn_flag, pol.rkn_enabled),
            rkn_v4_count=clamp(data.get("rkn_v4_count"), 0, 1 << 24, 0),
            rkn_v6_count=clamp(data.get("rkn_v6_count"), 0, 1 << 24, 0),
            rkn_updated=str(data.get("rkn_updated", "") or "")[:40],
            timer_active=data.get("timer_active") is True and data.get("timer_active_known") is True,
            timer_configured=data.get("timer_configured") is True,
            timer_confirmed=data.get("timer_confirmed") is True and data.get("timer_active_known") is True,
            timer_active_known=data.get("timer_active_known") is True,
            timer_absent=data.get("timer_absent") is True and data.get("timer_active_known") is True and data.get("timer_active") is False and data.get("timer_configured") is False,
            timer_token=data["timer_token"] if isinstance(data.get("timer_token"), str) and re.fullmatch(r"absent|[0-9a-f]{64}", data["timer_token"]) else "",
            timer_mode=data["timer_mode"] if data.get("timer_mode") in ("hours", "calendar", "off", "unknown") else "unknown",
        )
        return status

    def dropped(self) -> int:
        return sum(value for key, value in self.counters.items() if "drop" in key)

    def rkn_dropped(self) -> int:
        return int(self.counters.get("rkn_drop", 0))

    def manual_dropped(self) -> int:
        return int(self.counters.get("manual_drop", 0))

    def flood_dropped(self) -> int:
        return sum(
            value
            for key, value in self.counters.items()
            if "drop" in key and key not in {"rkn_drop", "manual_drop"}
        )

    def offenders(self) -> list[str]:
        seen: list[str] = []
        for group in (self.syn_flood, self.conn_flood, self.udp_flood, self.icmp_flood, self.scan):
            for address in group:
                if address not in seen:
                    seen.append(address)
        return seen[:16]

    def attack_ips(self) -> list[str]:
        seen: list[str] = []
        for group in (self.syn_flood, self.conn_flood, self.udp_flood):
            for address in group:
                if address not in seen:
                    seen.append(address)
        return seen

    def ip_records(self) -> list[IpRecord]:
        records: list[IpRecord] = []
        seen: set[str] = set()
        buckets: tuple[tuple[list[str], str], ...] = (
            (self.syn_flood, "syn"),
            (self.conn_flood, "conn"),
            (self.udp_flood, "udp"),
            (self.icmp_flood, "icmp"),
            (self.scan, "scan"),
            (list(self.policy.manual_bans), "manual"),
        )
        for group, reason in buckets:
            for item in group:
                addr = str(item or "").strip()
                if addr and addr not in seen:
                    seen.add(addr)
                    records.append(IpRecord(addr, reason, True))
        for item in [*(self.policy.unbanned or []), *self.policy.allow_entries()]:
            addr = str(item or "").strip()
            if addr and addr not in seen:
                seen.add(addr)
                records.append(IpRecord(addr, "unbanned", False))
        for item in self.policy.turn_entries():
            addr = str(item or "").strip()
            if addr and addr not in seen:
                seen.add(addr)
                records.append(IpRecord(addr, "turn", False))
        return records

    def blocked_count(self) -> int:
        return sum(1 for item in self.ip_records() if item.blocked)

    def pressure(self) -> float:
        if self.conntrack_max <= 0:
            return 0.0
        return min(1.0, float(self.conntrack) / float(self.conntrack_max))

    def reasons(self) -> list[str]:
        out: list[str] = []
        if self.transaction_state != "none":
            out.append("policy_transaction")
        if self.table_inspection == "unknown":
            out.append("table_unknown")
        if self.table and not self.installed:
            out.append("table_unmanaged")
        if self.table and not self.enabled:
            out.append("table_unexpected")
        if self.error:
            out.append("agent_error")
        if not self.installed:
            return out
        if self.enabled and self.saved_policy_consistency in ("mismatch", "unknown"):
            out.append("saved_policy_" + self.saved_policy_consistency)
        if self.enabled and self.table and self.live_rate_consistency in ("mismatch", "unknown"):
            out.append("live_rate_" + self.live_rate_consistency)
        if self.enabled and self.table and self.live_rkn_consistency != "matched":
            out.append("live_rkn_" + ("mismatch" if self.live_rkn_consistency == "mismatch" else "unknown"))
        if self.enabled and not self.table and self.table_inspection != "unknown":
            out.append("table_missing")
        if len(self.syn_flood) >= SET_WARN:
            out.append("syn_flood")
        if len(self.conn_flood) >= SET_WARN:
            out.append("conn_flood")
        if len(self.udp_flood) >= SET_WARN:
            out.append("udp_flood")
        if len(self.scan) >= SET_WARN:
            out.append("port_scan")
        if self.pps >= PPS_WARN:
            out.append("pps")
        if self.pressure() >= CONNTRACK_WARN:
            out.append("conntrack")
        if self.flood_dropped() >= DROP_WARN:
            out.append("drops")
        return out

    def level(self) -> str:
        reasons = self.reasons()
        if any(item in reasons for item in ("table_unknown", "table_unexpected", "table_unmanaged", "agent_error", "policy_transaction")):
            return "warn"
        if not self.installed or not self.enabled:
            return "ok"
        if "table_missing" in reasons:
            return "bad"
        if len(self.syn_flood) >= SET_BAD or len(self.udp_flood) >= SET_BAD:
            return "bad"
        if self.pps >= PPS_BAD or self.pressure() >= CONNTRACK_BAD or self.flood_dropped() >= DROP_BAD:
            return "bad"
        if len(self.conn_flood) >= SET_BAD or len(self.scan) >= SET_BAD:
            return "bad"
        return "warn" if reasons else "ok"

    def under_attack(self) -> bool:
        return bool(self.installed) and self.level() == "bad"

    def event_kind(self) -> str:
        reasons = self.reasons()
        for name in ("syn_flood", "udp_flood", "conn_flood", "pps", "conntrack", "drops", "table_missing", "agent_error"):
            if name in reasons:
                return name
        return "load"

    def headline(self) -> str:
        pieces = ["%d pps" % self.pps]
        if self.conntrack_max:
            pieces.append("conntrack %d/%d" % (self.conntrack, self.conntrack_max))
        if self.syn_flood:
            pieces.append("syn %d" % len(self.syn_flood))
        return ", ".join(pieces)

    def to_dict(self) -> dict[str, Any]:
        return {
            "installed": self.installed,
            "enabled": self.enabled,
            "table": self.table,
            "table_inspection": self.table_inspection,
            "policy": self.policy.to_dict(),
            "counters": dict(self.counters),
            "syn_flood": list(self.syn_flood),
            "conn_flood": list(self.conn_flood),
            "udp_flood": list(self.udp_flood),
            "icmp_flood": list(self.icmp_flood),
            "scan": list(self.scan),
            "pps": int(self.pps),
            "connections": int(self.connections),
            "conntrack": int(self.conntrack),
            "conntrack_max": int(self.conntrack_max),
            "kernel": self.kernel,
            "notice": self.notice,
            "error": self.error,
            "saved_policy_consistency": self.saved_policy_consistency,
            "live_rate_consistency": self.live_rate_consistency,
            "live_rkn_consistency": self.live_rkn_consistency,
            "reconcile_fingerprint": self.reconcile_fingerprint,
            "policy_sha256": self.policy_sha256,
            "policy_transaction": {"state": self.transaction_state, "sha256": self.transaction_digest, "policy": self.transaction_policy.to_dict()},
            "rkn_enabled": bool(self.rkn_enabled),
            "rkn_v4_count": int(self.rkn_v4_count),
            "rkn_v6_count": int(self.rkn_v6_count),
            "rkn_updated": self.rkn_updated,
            "timer_active": bool(self.timer_active),
            "timer_configured": bool(self.timer_configured),
            "timer_confirmed": bool(self.timer_confirmed),
            "timer_active_known": bool(self.timer_active_known),
            "timer_absent": bool(self.timer_absent),
            "timer_token": self.timer_token,
            "timer_mode": self.timer_mode,
        }


@dataclass
class Finding:
    code: str
    port: int = 0
    proto: str = "tcp"
    process: str = ""
    address: str = ""
    severity: str = "warn"

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "port": int(self.port),
            "proto": self.proto,
            "process": self.process,
            "address": self.address,
            "severity": self.severity,
        }


def socket_rows(raw: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[tuple[int, str, str, str]] = set()
    for item in raw if isinstance(raw, list) else []:
        if not isinstance(item, dict):
            continue
        try:
            port = int(item.get("port", 0) or 0)
        except (TypeError, ValueError):
            continue
        proto = str(item.get("proto", "tcp") or "tcp")[:4].lower()
        if not 1 <= port <= 65535 or proto not in {"tcp", "udp"}:
            continue
        process = str(item.get("process", "") or "")[:40].lower()
        address = str(item.get("address", "") or "")[:45]
        key = (port, proto, process, address)
        if key in seen:
            continue
        seen.add(key)
        rows.append({"port": port, "proto": proto, "process": process, "address": address})
    return rows[:512]


def listening_from_proc(tcp_text: str, tcp6_text: str = "", owners: dict[int, str] | None = None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    known = owners or {}
    for body, family in ((tcp_text, 4), (tcp6_text, 6)):
        for line in str(body or "").splitlines()[1:]:
            parts = line.split()
            if len(parts) < 10 or parts[3] != "0A":
                continue
            local = parts[1].split(":")
            if len(local) != 2:
                continue
            try:
                port = int(local[1], 16)
                raw = bytes.fromhex(local[0])
            except ValueError:
                continue
            if family == 4 and len(raw) == 4:
                address = ".".join(str(item) for item in raw[::-1])
            elif family == 6 and len(raw) == 16:
                network_order = b"".join(raw[index : index + 4][::-1] for index in range(0, 16, 4))
                address = ipaddress.IPv6Address(network_order).compressed
            else:
                continue
            inode = parts[9]
            rows.append(
                {
                    "port": port,
                    "proto": "tcp",
                    "process": known.get(_inode_key(inode), ""),
                    "address": address,
                }
            )
    return rows


def _inode_key(inode: str) -> int:
    try:
        return int(inode)
    except (TypeError, ValueError):
        return 0


DECOYS = (21, 23, 2121, 2323, 2222, 3389)
API_PORTS = (10085, 10086, 10087)


def exposure(raw: Any, allow: list[int] | None = None, freeturn_ports: Iterable[int] | None = None) -> list[Finding]:
    permitted = set(allow or [])
    peer_ports = set(ports_of(freeturn_ports or ()))
    findings: list[Finding] = []
    for row in socket_rows(raw):
        port = int(row["port"])
        process = str(row["process"])
        address = str(row["address"])
        wildcard = address in {"0.0.0.0", "::", "*"}
        core_name = any(name in process for name in PANEL_NAMES)
        core_api = port in API_PORTS or ("xray" in process and port in API_PORTS)
        if core_name or port in PANEL_PORTS:
            findings.append(Finding("panel", port, row["proto"], process, address, "bad"))
            continue
        if core_api:
            findings.append(Finding("core_api", port, row["proto"], process, address, "bad"))
            continue
        if port in DATASTORE_PORTS:
            findings.append(Finding("datastore", port, row["proto"], process, address, "bad"))
            continue
        if port in peer_ports and row["proto"] == "udp":
            findings.append(Finding("freeturn_peer", port, row["proto"], process, address, "info"))
            continue
        if port in permitted:
            continue
        if port in RISKY_PORTS:
            findings.append(Finding("risky", port, row["proto"], process, address, "info" if port in DECOYS else "bad"))
            continue
        if port in PROXY_PORTS:
            findings.append(Finding("proxy", port, row["proto"], process, address, "warn" if wildcard else "info"))
            continue
        if probe_worthy(port):
            findings.append(Finding("unexpected", port, row["proto"], process, address, "warn"))
    return findings[:64]


def probe_worthy(port: int) -> bool:
    if port in (80, 443, 22, 25, 53, 587, 993, 995, 2525):
        return False
    if port in RISKY_PORTS or port in PANEL_PORTS or port in DATASTORE_PORTS or port in PROXY_PORTS:
        return False
    return 1024 <= port <= 65535


def exposure_level(findings: list[Finding]) -> str:
    rank = max([PROBE_RANK.get(item.severity, 0) for item in findings] or [0])
    return "bad" if rank >= 3 else ("warn" if rank == 2 else "ok")


def exposure_rows(findings: list[Finding]) -> list[tuple[str, str, str]]:
    return [(item.severity, item.code, "%d/%s" % (item.port, item.proto)) for item in findings]


def exposure_hint(findings: list[Finding]) -> str:
    codes = {item.code for item in findings}
    for code in ("core_api", "datastore", "panel", "risky", "proxy", "unexpected", "freeturn_peer"):
        if code in codes:
            return code
    return ""


def valid_address(value: object) -> str:
    text = str(value or "").strip()
    if not IPV4.match(text):
        return ""
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        return ""
