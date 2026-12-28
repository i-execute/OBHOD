from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import gzip
import ipaddress
import io
import json
import time
import threading
import urllib.error
import urllib.request

API = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS%d"
AGENT = "obhod-fwguard/1"
TIMEOUT = 12.0
MAX_BODY = 262144
OK_TTL = 86400.0
FAIL_TTL = 300.0
MIN_PREFIX = 8
MAX_PREFIXES = 512
MODAT_NETWORKS = (
    ipaddress.ip_network("85.217.140.0/24"),
    ipaddress.ip_network("85.217.149.0/24"),
)
ASNS = (
    (47541, "VKONTAKTE-SPB-AS LLC VK"),
    (47542, "VKONTAKTE-MSK-CDN-AS LLC VK"),
    (47764, "VK-AS LLC VK"),
    (28709, "VKONTAKTE-REGIONAL-CDN LLC VK"),
    (60863, "VK-AS LLC VK"),
    (62243, "VKONTAKTE-SPBZN-AS LLC VK"),
)
CACHE: dict[str, tuple[float, tuple[str, ...], str]] = {}
CACHE_LOCK = threading.Lock()
NONPUBLIC = tuple(ipaddress.ip_network(item) for item in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4",
))


class GuardError(Exception):
    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


def allowed_network(network: object) -> bool:
    return isinstance(network, ipaddress.IPv4Network) and network.prefixlen >= MIN_PREFIX and network.is_global and not any(network.overlaps(blocked) for blocked in (*MODAT_NETWORKS, *NONPUBLIC))


def decode_body(raw: bytes, headers: object) -> bytes:
    if len(raw) >= MAX_BODY:
        return b""
    encoding = str(headers.get("Content-Encoding", "") or "").strip().lower() if hasattr(headers, "get") else ""
    if encoding == "gzip":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                decoded = stream.read(MAX_BODY + 1)
            return decoded if len(decoded) <= MAX_BODY else b""
        except (OSError, EOFError):
            return b""
    return raw if encoding in ("", "identity") else b""


def parse_prefixes(body: bytes, expected_asn: int | None = None) -> tuple[list[str], bool]:
    if len(body) > MAX_BODY:
        return [], False
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, AttributeError, RecursionError):
        return [], False
    if not isinstance(data, dict) or data.get("status", "ok") != "ok" or data.get("status_code", 200) != 200:
        return [], False
    inner = data.get("data")
    if not isinstance(inner, dict) or not isinstance(inner.get("prefixes"), list):
        return [], False
    resource = inner.get("resource")
    if expected_asn is not None and (data.get("status") != "ok" or data.get("status_code") != 200 or str(resource).upper() not in (str(expected_asn), f"AS{expected_asn}")):
        return [], False
    out: list[str] = []
    valid = True
    for item in inner["prefixes"]:
        if not isinstance(item, dict) or not isinstance(item.get("prefix"), str):
            valid = False
            continue
        prefix = item["prefix"].strip()
        try:
            network = ipaddress.ip_network(prefix, strict=True)
        except ValueError:
            valid = False
            continue
        if network.version == 6:
            continue
        if allowed_network(network):
            out.append(str(network))
        elif not any(network.overlaps(blocked) for blocked in MODAT_NETWORKS):
            valid = False
    return out, valid


def prefixes_of(body: bytes) -> list[str]:
    return parse_prefixes(body)[0]


def collapse(items: list[str]) -> list[str]:
    networks = []
    for item in items:
        try:
            network = ipaddress.ip_network(item, strict=True)
        except (ValueError, TypeError):
            continue
        if allowed_network(network):
            networks.append(network)
    merged = list(ipaddress.collapse_addresses(networks))
    return [str(item) for item in merged if allowed_network(item)]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_asn(asn: int, timeout: float = TIMEOUT) -> tuple[list[str], str]:
    request = urllib.request.Request(
        API % asn,
        headers={
            "User-Agent": AGENT,
            "Accept": "application/json",
            "Accept-Encoding": "gzip",
        },
    )
    try:
        with urllib.request.build_opener(NoRedirect()).open(request, timeout=timeout) as response:
            if hasattr(response, "geturl") and response.geturl() != request.full_url:
                return [], "redirected"
            raw = response.read(262144)
            body = decode_body(raw, getattr(response, "headers", None))
    except urllib.error.HTTPError as exc:
        return [], "http_%d" % int(getattr(exc, "code", 0) or 0)
    except (OSError, ValueError):
        return [], "unreachable"
    found, valid = parse_prefixes(body, asn)
    if not valid:
        return [], "invalid_response"
    return (found, "") if found else ([], "no_prefixes")


def join_cidrs(items: list[str]) -> str:
    try:
        networks = [ipaddress.ip_network(item, strict=True) for item in items]
    except (TypeError, ValueError):
        raise GuardError("invalid_prefixes") from None
    if not networks or not all(allowed_network(network) for network in networks):
        raise GuardError("invalid_prefixes")
    merged = list(ipaddress.collapse_addresses(networks))
    if len(merged) > MAX_PREFIXES or not all(allowed_network(network) for network in merged):
        raise GuardError("prefix_limit")
    return ",".join(str(item) for item in merged)


def vk_cidrs(timeout: float = TIMEOUT, use_cache: bool = True) -> tuple[list[str], str]:
    with CACHE_LOCK:
        now = time.monotonic()
        if use_cache:
            hit = CACHE.get("vk")
            if hit and hit[0] > now:
                return list(hit[1]), hit[2]
        collected: list[str] = []
        reason = ""
        with ThreadPoolExecutor(max_workers=len(ASNS)) as pool:
            futures = [pool.submit(fetch_asn, asn, timeout) for asn, _holder in ASNS]
            for future in futures:
                try:
                    found, why = future.result()
                except (OSError, ValueError, TypeError):
                    found, why = [], "invalid_response"
                if why or not found:
                    reason = reason or why or "no_prefixes"
                collected.extend(found)
        if not reason:
            try:
                merged = join_cidrs(collected).split(",")
            except GuardError as exc:
                reason = exc.message
        if reason:
            CACHE["vk"] = (time.monotonic() + FAIL_TTL, (), reason)
            return [], reason
        CACHE["vk"] = (time.monotonic() + OK_TTL, tuple(merged), "")
        return list(merged), ""


def clear() -> None:
    with CACHE_LOCK:
        CACHE.clear()


def holders() -> str:
    return ", ".join("AS%d %s" % (asn, holder) for asn, holder in ASNS)
