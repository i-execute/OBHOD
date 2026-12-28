from __future__ import annotations

import secrets
import ipaddress
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable

from . import antiddos, ipscan

MIN_INTERVAL = 3 * 60 * 60
MAX_INTERVAL = 6 * 60 * 60
MAX_RELAYS = 256
RETRY_MIN = 5 * 60
RETRY_MAX = 15 * 60
MAX_ERROR = 120


def interval(randbelow: Callable[[int], int] | None = None) -> int:
    width = MAX_INTERVAL - MIN_INTERVAL + 1
    try:
        offset = int((randbelow or secrets.randbelow)(width))
    except (TypeError, ValueError):
        offset = 0
    return MIN_INTERVAL + max(0, min(width - 1, offset))


def collect(addresses: Iterable[object], hosts: Iterable[object] = (), resolver: Callable[[str], Iterable[str]] | None = None) -> list[str]:
    values: list[str] = []
    for raw in addresses:
        address = ipscan.routable_ip(raw)
        if not address or "%" in address:
            continue
        parsed = ipaddress.ip_address(address)
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
            continue
        if address and not antiddos.is_forbidden_exemption(address) and address not in values:
            values.append(address)
        if len(values) > MAX_RELAYS:
            raise ValueError("relay_limit")
    return values


def active_ports(raw: Iterable[object]) -> list[int]:
    return list(dict.fromkeys(value for value in raw if type(value) is int and 1 <= value <= 65535))


@dataclass
class State:
    cidrs: list[str] = field(default_factory=list)
    scanned_at: int = 0
    next_scan_at: int = 0
    error: str = ""
    ports: list[int] = field(default_factory=list)

    def normalise(self) -> "State":
        try:
            self.cidrs = collect(self.cidrs)
        except (ValueError, TypeError):
            self.cidrs = []
        self.ports = active_ports(self.ports)
        if len(self.ports) != 1:
            self.ports = []
        try:
            self.scanned_at = max(0, int(self.scanned_at or 0))
        except (TypeError, ValueError):
            self.scanned_at = 0
        try:
            self.next_scan_at = max(0, int(self.next_scan_at or 0))
        except (TypeError, ValueError):
            self.next_scan_at = 0
        self.error = str(self.error or "")[:MAX_ERROR]
        return self

    def due(self, now: int | None = None) -> bool:
        point = int(time.time() if now is None else now)
        return not self.next_scan_at or point >= self.next_scan_at or self.next_scan_at > point + MAX_INTERVAL

    def schedule(self, now: int | None = None, randbelow: Callable[[int], int] | None = None) -> int:
        point = int(time.time() if now is None else now)
        self.next_scan_at = point + interval(randbelow)
        return self.next_scan_at

    def record(self, addresses: Iterable[object], hosts: Iterable[object] = (), now: int | None = None, randbelow: Callable[[int], int] | None = None, resolver: Callable[[str], Iterable[str]] | None = None, ports: Iterable[object] = ()) -> list[str]:
        found = collect(addresses, hosts, resolver)
        bound = active_ports(ports)
        if not found or len(bound) != 1:
            self.failed("no_verified_relays", now, randbelow)
            return []
        self.cidrs = found
        self.ports = bound
        self.scanned_at = int(time.time() if now is None else now)
        self.error = ""
        self.schedule(self.scanned_at, randbelow)
        return list(self.cidrs)

    def failed(self, error: object, now: int | None = None, randbelow: Callable[[int], int] | None = None) -> None:
        point = int(time.time() if now is None else now)
        self.error = str(error or "scan_failed")[:MAX_ERROR]
        try:
            offset = int((randbelow or secrets.randbelow)(RETRY_MAX - RETRY_MIN + 1))
        except (TypeError, ValueError):
            offset = 0
        self.next_scan_at = point + RETRY_MIN + max(0, min(RETRY_MAX - RETRY_MIN, offset))

    def to_dict(self) -> dict[str, object]:
        self.normalise()
        return {
            "cidrs": list(self.cidrs),
            "scanned_at": int(self.scanned_at),
            "next_scan_at": int(self.next_scan_at),
            "error": self.error,
            "ports": list(self.ports),
        }

    @classmethod
    def from_dict(cls, raw: object) -> "State":
        data = raw if isinstance(raw, dict) else {}
        return cls(
            cidrs=list(data.get("cidrs") or []) if isinstance(data.get("cidrs"), list) else [],
            scanned_at=data.get("scanned_at", 0),
            next_scan_at=data.get("next_scan_at", 0),
            error=data.get("error", ""),
            ports=list(data.get("ports") or []) if isinstance(data.get("ports"), list) else [],
        ).normalise()
