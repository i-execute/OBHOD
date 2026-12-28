from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from urllib.parse import urlsplit


def _get(obj, name: str, default=None):
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def _literal(value: object, *, endpoint: bool = False) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not isinstance(value, str) or not value or len(value) > 256 or any(ord(char) < 33 or ord(char) == 127 for char in value):
        return None
    candidate = value
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        if not endpoint or any(char in candidate for char in ("/", "@", "?", "#", "\\", "%")):
            return None
        try:
            parts = urlsplit("//" + candidate)
            if not parts.hostname or parts.path or parts.username is not None or not 1 <= (parts.port or 0) <= 65535:
                return None
            address = ipaddress.ip_address(parts.hostname)
        except (ValueError, TypeError):
            return None
    if address.is_unspecified or address.is_multicast or getattr(address, "scope_id", None):
        return None
    return getattr(address, "ipv4_mapped", None) or address


def protected_ips(state) -> list[str]:
    addresses: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()

    def add(value: object, endpoint: bool = False) -> None:
        address = _literal(value, endpoint=endpoint)
        if address is not None:
            addresses.add(address)

    def proxy(settings) -> None:
        if _get(settings, "enabled", False) is True:
            add(_get(settings, "host"))

    xray = _get(state, "xray")
    ft = _get(_get(state, "freeturn"), "config")
    add(_get(_get(state, "ssh"), "host"))
    add(_get(xray, "sub_address"))
    add(_get(xray, "tunnel_address"))
    add(_get(ft, "host"))
    add(_get(ft, "connect"), endpoint=True)
    proxy(_get(ft, "socks5"))
    inbounds = _get(xray, "inbounds", ())
    if isinstance(inbounds, (list, tuple)):
        for inbound in inbounds:
            add(_get(inbound, "listen"))
            proxy(_get(inbound, "socks5"))
    return [str(address) for address in sorted(addresses, key=lambda a: (a.version, int(a)))]


def overlaps_protected(entry: object, state) -> bool:
    try:
        candidate = ipaddress.ip_network(str(entry), strict=False)
    except (ValueError, TypeError):
        return False
    for value in protected_ips(state):
        address = ipaddress.ip_address(value)
        if address.version == candidate.version and address in candidate:
            return True
        if address.version == 4 and candidate.version == 6 and ipaddress.IPv6Address("::ffff:" + value) in candidate:
            return True
    return False
