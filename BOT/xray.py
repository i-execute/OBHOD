from __future__ import annotations

import base64
import copy
import ipaddress
import hashlib
import json
import re
import secrets
import string
import uuid as uuidlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from time import monotonic
from typing import Any

from . import portguard

from . import i18n, sub_names, subs, xrayrpc
from .dpi import MIN_CORE_TAG as XRAY_VERSION
from .scan import DEFAULT_CANDIDATES
from .socks5 import Socks5Config, Socks5Error

LEGACY_JAIL = "3x-ipl"
DEFAULT_JAIL = "obhod-ipl"


def guard_jail(raw: Any) -> str:
    value = str(raw or "").strip() or DEFAULT_JAIL
    return DEFAULT_JAIL if value == LEGACY_JAIL else value

PROTOCOLS = ("vless",)
NETWORKS = ("raw", "grpc", "xhttp")
DEFAULT_NETWORK = "xhttp"
SECURITIES = ("reality", "tls", "none")
SECURITY_KINDS = (
    "reality",
    "reality-x25519mlkem768",
    "reality-p256mlkem768",
    "reality-mldsa65",
    "reality-mldsa65-x25519mlkem768",
    "tls",
    "tls-x25519mlkem768",
    "tls-p256mlkem768",
)
KIND_ALIASES = {
    "reality-pq": "reality-x25519mlkem768",
    "reality-mldsa": "reality-mldsa65",
    "reality-mldsa-pq": "reality-mldsa65-x25519mlkem768",
    "tls-pq": "tls-x25519mlkem768",
}
PQ_MODES = ("x25519mlkem768", "p256mlkem768")
PQ_HYBRID = "x25519mlkem768"
VLESS_AUTH_MLKEM_MIN = 64
VLESS_MODES = ("native", "xorpub", "random")
VLESS_AUTHS = ("x25519", "mlkem768")
VLESS_COMBOS = tuple("%s/%s" % (mode, auth) for mode in VLESS_MODES for auth in VLESS_AUTHS)
VLESS_TICKETS = ("600s", "0s", "300-600s")
VLESS_CLIENT_MODES = ("0rtt", "1rtt")
XHTTP_MODES = ("auto", "packet-up", "stream-up", "stream-one")
XHTTP_PADDING_PLACEMENTS = ("queryInHeader", "header", "cookie", "query")
XHTTP_PADDING_METHODS = ("repeat-x", "tokenish")
XHTTP_META_PLACEMENTS = ("path", "query", "header", "cookie")
XHTTP_UPLINK_METHODS = ("POST", "PUT", "OPTIONS", "GET")
XHTTP_UPLINK_DATA_PLACEMENTS = ("auto", "body", "header", "cookie")
XHTTP_SESSION_TABLES = ("", "hex", "Base62", "number", "base36", "BASE36", "Alphabet", "ALPHABET", "alphabet", "HEX")
XHTTP_PREDEFINED_TABLES = {
    "ALPHABET": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "Alphabet": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "BASE36": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "Base62": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "HEX": "0123456789ABCDEF",
    "alphabet": "abcdefghijklmnopqrstuvwxyz",
    "base36": "0123456789abcdefghijklmnopqrstuvwxyz",
    "hex": "0123456789abcdef",
    "number": "0123456789",
}
XHTTP_EXTRA_SHARED = (
    "xPaddingBytes",
    "xPaddingObfsMode",
    "xPaddingKey",
    "xPaddingHeader",
    "xPaddingPlacement",
    "xPaddingMethod",
    "uplinkHTTPMethod",
    "sessionIDPlacement",
    "sessionIDKey",
    "seqPlacement",
    "seqKey",
    "uplinkDataPlacement",
    "uplinkDataKey",
    "scMaxEachPostBytes",
)
XHTTP_INPUT_FIELDS: dict[str, tuple[str, str, str, str]] = {
    "padding_bytes": ("xPaddingBytes", "range", "padding", "FLD_XHTTP_PADDING_BYTES"),
    "padding_header": ("xPaddingHeader", "header_token", "padding", "FLD_XHTTP_PADDING_HEADER"),
    "padding_key": ("xPaddingKey", "header_token", "padding", "FLD_XHTTP_PADDING_KEY"),
    "session_key": ("sessionIDKey", "header_token", "session", "FLD_XHTTP_SESSION_KEY"),
    "session_table": ("sessionIDTable", "session_table", "session", "FLD_XHTTP_SESSION_TABLE"),
    "session_length": ("sessionIDLength", "session_length", "session", "FLD_XHTTP_SESSION_LENGTH"),
    "seq_key": ("seqKey", "header_token", "session", "FLD_XHTTP_SEQ_KEY"),
    "uplink_data_key": ("uplinkDataKey", "header_token", "uplink", "FLD_XHTTP_UPLINK_DATA_KEY"),
    "uplink_chunk_size": ("uplinkChunkSize", "chunk_range", "uplink", "FLD_XHTTP_UPLINK_CHUNK_SIZE"),
    "xmux_max_connections": ("xmux.maxConnections", "xmux_range", "pool", "FLD_XHTTP_MAX_CONNECTIONS"),
    "xmux_max_concurrency": ("xmux.maxConcurrency", "xmux_range", "pool", "FLD_XHTTP_MAX_CONCURRENCY"),
    "xmux_c_max_reuse_times": ("xmux.cMaxReuseTimes", "xmux_range", "pool", "FLD_XHTTP_C_MAX_REUSE_TIMES"),
    "xmux_h_max_request_times": ("xmux.hMaxRequestTimes", "xmux_range", "pool", "FLD_XHTTP_H_MAX_REQUEST_TIMES"),
    "xmux_h_max_reusable_secs": ("xmux.hMaxReusableSecs", "xmux_range", "pool", "FLD_XHTTP_H_MAX_REUSABLE_SECS"),
    "xmux_h_keep_alive_period": ("xmux.hKeepAlivePeriod", "signed_integer", "pool", "FLD_XHTTP_H_KEEP_ALIVE_PERIOD"),
    "sc_max_each_post_bytes": ("scMaxEachPostBytes", "chunk_range", "server", "FLD_XHTTP_SC_MAX_EACH_POST_BYTES"),
    "sc_min_posts_interval_ms": ("scMinPostsIntervalMs", "interval_range", "uplink", "FLD_XHTTP_SC_MIN_POSTS_INTERVAL_MS"),
    "sc_max_buffered_posts": ("scMaxBufferedPosts", "positive_integer", "server", "FLD_XHTTP_SC_MAX_BUFFERED_POSTS"),
    "sc_stream_up_server_secs": ("scStreamUpServerSecs", "positive_range", "server", "FLD_XHTTP_SC_STREAM_UP_SERVER_SECS"),
    "server_max_header_bytes": ("serverMaxHeaderBytes", "nonnegative_integer", "server", "FLD_XHTTP_SERVER_MAX_HEADER_BYTES"),
    "headers": ("headers", "headers_json", "client", "FLD_XHTTP_HEADERS"),
    "download_settings": ("downloadSettings", "download_json", "client", "FLD_XHTTP_DOWNLOAD_SETTINGS"),
    "h2_params": ("h2Params", "object_json", "server", "FLD_XHTTP_H2_PARAMS"),
}
XHTTP_INPUT_CODES = {name: "%02x" % index for index, name in enumerate(XHTTP_INPUT_FIELDS)}
XHTTP_INPUT_CODE_FIELDS = {value: key for key, value in XHTTP_INPUT_CODES.items()}


def xhttp_input_context(inbound_id: object, field_name: str) -> str:
    if field_name not in XHTTP_INPUT_CODES:
        raise XrayError("the XHTTP input field is not supported")
    try:
        ident = int(inbound_id)
    except (TypeError, ValueError):
        raise XrayError("the XHTTP inbound ID is invalid") from None
    if ident < 1:
        raise XrayError("the XHTTP inbound ID is invalid")
    return "%d:xh:%s" % (ident, XHTTP_INPUT_CODES[field_name])


def xhttp_input_from_context(context: object) -> tuple[int, str]:
    parts = str(context or "").split(":")
    if len(parts) != 3 or not parts[0].isdigit() or parts[1] != "xh" or parts[2] not in XHTTP_INPUT_CODE_FIELDS:
        return 0, ""
    return int(parts[0]), XHTTP_INPUT_CODE_FIELDS[parts[2]]


FLOWS = ("", "xtls-rprx-vision")
FINGERPRINTS = ("chrome", "firefox", "safari")
LEGACY_FINGERPRINTS = ("edge", "ios", "android", "360", "qq")
DEFAULT_FINGERPRINT = "chrome"
LEGACY_DEFAULT_FINGERPRINT = "firefox"
MASS_FINGERPRINTS: tuple[str, ...] = ()
SYNTHETIC_FINGERPRINTS: tuple[str, ...] = ()
MUX_CONCURRENCY = 8
VISION_FLOW = "xtls-rprx-vision"
VLESS_HANDSHAKE = "mlkem768x25519plus"
DEFAULT_DEST = ""
DEFAULT_SNI = ""
DEFAULT_TAG_PREFIX = "in"
PADDING_RE = re.compile(r"^[0-9]+-[0-9]+-[0-9]+$")
TICKET_RE = re.compile(r"^([0-9]+s|[0-9]+-[0-9]+s)$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SHORT_ID_RE = re.compile(r"^[0-9a-f]{0,16}$")
SUB_ALPHABET = string.ascii_letters + string.digits + "-_"
SUB_PORT = 2096
FUNNEL_PORTS = (8443, 10000)
RANDOM_PORT_MIN = 20000
RANDOM_PORT_MAX = 59999
TUNNEL_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,3}ts\.net(?::(?:443|8443|10000))?$")


def canonical_tunnel_host(host: object) -> str:
    text = str(host or "").strip().lower()
    return text.removesuffix(":443") if TUNNEL_HOST_RE.fullmatch(text) else ""


def random_port(exclude: Any = ()) -> int:
    busy = {int(item) for item in (exclude or ()) if str(item).isdigit()}
    busy.update({80, 443, API_PORT, 11111})
    free = [port for port in range(RANDOM_PORT_MIN, RANDOM_PORT_MAX + 1) if port not in busy and port not in portguard.CRITICAL]
    if not free:
        raise XrayError("no subscription backend port is available")
    return secrets.choice(free)


def random_funnel_port() -> int:
    return secrets.choice(FUNNEL_PORTS)


def current_funnel_port(host: object) -> int:
    text = canonical_tunnel_host(str(host or "").strip().lower().removeprefix("https://").removesuffix("/"))
    if not text:
        return 0
    return int(text.rsplit(":", 1)[-1]) if ":" in text else 443


def other_funnel_port(current: int) -> int:
    for item in FUNNEL_PORTS:
        if int(item) != int(current or 0):
            return int(item)
    return FUNNEL_PORTS[0]


TSKEY_EXTRACT_RE = re.compile(
    r"(tskey-(?:auth|client)-[A-Za-z0-9_]{4,96}(?:-[A-Za-z0-9_]{2,96}){0,6}(?:\?[A-Za-z0-9_=&%-]{1,96})?)"
)
TSKEY_API_RE = re.compile(r"(tskey-api-[A-Za-z0-9_-]{6,160})")
TS_TAGS_FLAG_RE = re.compile(r"--advertise-tags(?:=|\s+)['\"]?([A-Za-z0-9_:,.-]+)['\"]?")
TS_TAG_ITEM_RE = re.compile(r"^tag:[A-Za-z0-9_-]{1,48}$")
TS_HOST_FLAG_RE = re.compile(r"--hostname(?:=|\s+)['\"]?([A-Za-z0-9][A-Za-z0-9-]{0,61})['\"]?")


@dataclass
class TailscaleInput:
    key: str = ""
    exit_node: bool = False
    tags: str = ""
    hostname: str = ""
    kind: str = ""


def normalize_tailscale_tags(raw: object) -> str:
    found: list[str] = []
    for part in str(raw or "").split(","):
        token = part.strip()
        if token and TS_TAG_ITEM_RE.match(token) and token not in found:
            found.append(token)
    return ",".join(found[:8])


def parse_tailscale_input(raw: object) -> TailscaleInput:
    text = str(raw or "").strip()
    if not text:
        return TailscaleInput()
    match = TSKEY_EXTRACT_RE.search(text)
    if not match:
        if TSKEY_API_RE.search(text):
            return TailscaleInput(kind="api_token")
        return TailscaleInput()
    key = match.group(1)
    kind = "oauth" if key.startswith("tskey-client-") else "auth"
    exit_node = "--advertise-exit-node" in text
    tags = ""
    tags_match = TS_TAGS_FLAG_RE.search(text)
    if tags_match:
        tags = normalize_tailscale_tags(tags_match.group(1))
    hostname = ""
    host_match = TS_HOST_FLAG_RE.search(text)
    if host_match:
        hostname = host_match.group(1).lower()
    return TailscaleInput(key=key, exit_node=exit_node, tags=tags, hostname=hostname, kind=kind)


def compact_tailscale_input(raw: object) -> str:
    parsed = parse_tailscale_input(raw)
    if not parsed.key:
        return str(raw or "").strip()
    parts = ["tailscale", "up", "--auth-key=" + parsed.key]
    if parsed.tags:
        parts.append("--advertise-tags=" + parsed.tags)
    if parsed.exit_node:
        parts.append("--advertise-exit-node")
    if parsed.hostname:
        parts.append("--hostname=" + parsed.hostname)
    return " ".join(parts)


def parse_tailnet_input(raw: object) -> tuple[str, bool]:
    parsed = parse_tailscale_input(raw)
    return parsed.key, parsed.exit_node


def tailnet_expiry_days(expiry: object, expired: bool = False, now: datetime | None = None) -> int | None:
    if expired:
        return -1
    raw = str(expiry or "").strip()
    if not raw or raw == "never":
        return None
    cleaned = raw.replace("Z", "+00:00")
    try:
        target = datetime.fromisoformat(cleaned)
        if target.tzinfo is None:
            target = target.replace(tzinfo=timezone.utc)
        ref = now or datetime.now(timezone.utc)
        delta_sec = (target - ref).total_seconds()
        if delta_sec <= 0:
            return -1
        return max(0, int(delta_sec // 86400))
    except ValueError:
        return None


def tailnet_expiry_stage(expiry: object, expired: bool = False, now: datetime | None = None) -> tuple[str, int]:
    days = tailnet_expiry_days(expiry, expired=expired, now=now)
    if days is None:
        return "", 0
    if days < 0:
        return "expired", 0
    if days <= 7:
        return "7d", days
    if days <= 30:
        return "30d", days
    return "", days


def tailnet_expiry_label(expiry: object, expired: bool = False, lang: str = i18n.DEFAULT_LANGUAGE) -> str:
    if expired:
        return i18n.t("TAILNET_EXPIRED", lang)
    raw = str(expiry or "").strip()
    if not raw:
        return i18n.t("UI_NONE", lang)
    if raw == "never":
        return i18n.t("TAILNET_EXPIRY_NEVER", lang)
    cleaned = raw.replace("Z", "+00:00")
    try:
        target = datetime.fromisoformat(cleaned)
        if target.tzinfo is None:
            target = target.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        delta_sec = (target - now).total_seconds()
        if delta_sec <= 0:
            return i18n.t("TAILNET_EXPIRED", lang)
        days = max(0, int(delta_sec // 86400))
        return i18n.t("TAILNET_EXPIRY_DAYS", lang, date=raw[:10], days=days)
    except ValueError:
        return raw[:19]
RECOMMENDED_VERSION = xrayrpc.RECOMMENDED_VERSION
LATEST_CHOICE = "latest"
VERSION_CHOICES = (XRAY_VERSION, LATEST_CHOICE)
LOG_LEVELS = ("debug", "info", "warning", "error")
SUB_SEGMENT_LEN = 64
API_TAG = "api"
API_LISTEN = "127.0.0.1"
API_PORT = 62789
API_SERVICES = ("HandlerService", "LoggerService", "StatsService", "RoutingService")
DNS_TAG = "dns"
DNS_OUTBOUND_TAG = "obhod-dns-upstream"
DEFAULT_ACCESS_LOG = "/var/log/xray/access.log"
DEFAULT_SSH_BANTIME = "7d"
DEFAULT_BANTIME_MIN = 10080
DEFAULT_SSH_MAXRETRY = 3
DEFAULT_IGNOREIP = "127.0.0.1/8 ::1"
DEFAULT_ERROR_LOG = "/var/log/xray/error.log"
DEFAULT_METRICS = "127.0.0.1:11111"
INBOUND_ACCESS_LOG_GLOB = "/var/log/obhod/xray/inbound-*/access.log"
MASK_ADDRESSES = ("", "quarter", "half")

P = 2 ** 255 - 19
A24 = 121665
BASE_POINT = bytes([9] + [0] * 31)

RELEVANT_FIELDS = {
    ("reality", "raw"): ("dest", "sni", "short_id", "spider_x", "fingerprint", "mldsa65"),
    ("reality", "grpc"): ("dest", "sni", "short_id", "spider_x", "fingerprint", "mldsa65", "service"),
    ("reality", "xhttp"): ("dest", "sni", "short_id", "spider_x", "fingerprint", "mldsa65", "path", "host_header", "mode"),
    ("tls", "raw"): ("sni", "alpn", "fingerprint", "cert_file", "key_file"),
    ("tls", "grpc"): ("sni", "alpn", "fingerprint", "cert_file", "key_file", "service"),
    ("tls", "xhttp"): ("sni", "alpn", "fingerprint", "cert_file", "key_file", "path", "host_header", "mode"),
    ("none", "raw"): (),
    ("none", "grpc"): ("service",),
    ("none", "xhttp"): ("path", "host_header", "mode"),
}


class XrayError(Exception):
    pass


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode((text + "=" * (-len(text) % 4)).encode("ascii"))


def _clamp(scalar: bytes) -> int:
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return int.from_bytes(bytes(k), "little")


def x25519(scalar: bytes, point: bytes) -> bytes:
    if len(scalar) != 32 or len(point) != 32:
        raise XrayError("x25519 needs 32 byte keys")
    k = _clamp(scalar)
    u = int.from_bytes(point, "little") & ((1 << 255) - 1)
    x1 = u
    x2, z2, x3, z3 = 1, 0, u, 1
    swap = 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = bit
        a = (x2 + z2) % P
        aa = (a * a) % P
        b = (x2 - z2) % P
        bb = (b * b) % P
        e = (aa - bb) % P
        c = (x3 + z3) % P
        d = (x3 - z3) % P
        da = (d * a) % P
        cb = (c * b) % P
        x3 = pow((da + cb) % P, 2, P)
        z3 = (x1 * pow((da - cb) % P, 2, P)) % P
        x2 = (aa * bb) % P
        z2 = (e * ((aa + A24 * e) % P)) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    result = (x2 * pow(z2, P - 2, P)) % P
    return result.to_bytes(32, "little")


def x25519_keypair() -> tuple[str, str]:
    private = bytearray(secrets.token_bytes(32))
    private[0] &= 248
    private[31] &= 127
    private[31] |= 64
    raw = bytes(private)
    public = x25519(raw, BASE_POINT)
    return _b64url(raw), _b64url(public)


def gen_uuid() -> str:
    return str(uuidlib.uuid4())


def gen_short_id(length: int = 8) -> str:
    length = max(2, min(16, int(length)))
    return secrets.token_hex((length + 1) // 2)[:length]


def gen_spider_x() -> str:
    return "/" + secrets.token_urlsafe(12).rstrip("=")


def gen_sub_segment(length: int = SUB_SEGMENT_LEN) -> str:
    return "".join(secrets.choice(SUB_ALPHABET) for _ in range(int(length)))


HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,200}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
ALPN_RE = re.compile(r"^[a-z0-9./-]{1,20}$")
FILE_RE = re.compile(r"^/[A-Za-z0-9._/-]{1,200}$")


def is_host_like(value: object) -> bool:
    text = str(value or "").strip()
    if not text or len(text) > 253:
        return False
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return bool(HOST_RE.match(text)) and ".." not in text
    if parsed.is_loopback or parsed.is_unspecified or parsed.is_multicast or parsed.is_link_local:
        return False
    return True


def valid_host_name(value: object, label: str = "the server name") -> str:
    text = str(value or "").strip()
    if not text or not HOST_RE.match(text) or ".." in text:
        raise XrayError("%s is not a valid host name" % label)
    return text


def valid_request_path(value: object, label: str = "the path") -> str:
    text = str(value or "").strip() or "/"
    if not text.startswith("/"):
        text = "/" + text
    if not PATH_RE.match(text) or ".." in text:
        raise XrayError("%s is not a safe request path" % label)
    return text


def valid_token(value: object, label: str = "the value") -> str:
    text = str(value or "").strip()
    if text and not TOKEN_RE.match(text):
        raise XrayError("%s may hold only letters, digits, dot, dash and underscore" % label)
    return text


XHTTP_HEADER_TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$")
XHTTP_RANGE_RE = re.compile(r"^([0-9]{1,10})(?:-([0-9]{1,10}))?$")


def valid_xhttp_range(value: object, label: str, minimum: int = 1, maximum: int = 2_147_483_647) -> str:
    text = "" if value is None else str(value).strip()
    if not text:
        return ""
    match = XHTTP_RANGE_RE.fullmatch(text)
    if not match:
        raise XrayError("%s must be an integer or a range such as 100-1000" % label)
    first = int(match.group(1))
    last = int(match.group(2) or match.group(1))
    if first < minimum or last < minimum or first > last or last > maximum:
        raise XrayError("%s is outside the supported range" % label)
    return str(first) if first == last else "%d-%d" % (first, last)


def valid_xhttp_header_token(value: object, label: str) -> str:
    if isinstance(value, bool):
        raise XrayError("%s must be a short HTTP token without spaces" % label)
    text = "" if value is None else str(value).strip()
    if text and not XHTTP_HEADER_TOKEN_RE.fullmatch(text):
        raise XrayError("%s must be a short HTTP token without spaces" % label)
    return text


def valid_xhttp_session_table(value: object) -> str:
    if isinstance(value, bool):
        raise XrayError("the session ID table must contain printable ASCII characters")
    text = "" if value is None else str(value).strip()
    if not text:
        return ""
    charset = XHTTP_PREDEFINED_TABLES.get(text, text)
    if len(charset) < 2 or len(charset) > 128 or any(ord(char) >= 128 or char.isspace() or ord(char) < 33 for char in charset):
        raise XrayError("the session ID table must contain 2-128 printable ASCII characters")
    if len(set(charset)) != len(charset):
        raise XrayError("the session ID table must not contain duplicate characters")
    return text


def valid_xhttp_session_capacity(table: object, length: object) -> str:
    table_text = valid_xhttp_session_table(table)
    if not table_text:
        return ""
    length_text = valid_xhttp_range(length, "sessionIDLength", minimum=1, maximum=256)
    if not length_text:
        raise XrayError("sessionIDLength is required when a session ID table is set")
    charset = XHTTP_PREDEFINED_TABLES.get(table_text, table_text)
    first, _, last = length_text.partition("-")
    lo, hi = int(first), int(last or first)
    room = sum(len(charset) ** exponent for exponent in range(lo, hi + 1))
    if room < 2**31:
        raise XrayError("the session ID alphabet and length provide too few unique IDs")
    return length_text


def valid_xhttp_json_object(value: object, label: str) -> dict[str, Any]:
    if isinstance(value, dict):
        return json.loads(json.dumps(value, ensure_ascii=False))
    text = "" if value is None else str(value).strip()
    if not text:
        return {}
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        raise XrayError("%s must be a JSON object" % label) from None
    if not isinstance(data, dict):
        raise XrayError("%s must be a JSON object" % label)
    return data


def valid_xhttp_headers(value: object) -> dict[str, str]:
    data = valid_xhttp_json_object(value, "headers")
    if len(data) > 32:
        raise XrayError("headers may contain no more than 32 entries")
    result: dict[str, str] = {}
    for name, raw in data.items():
        key = str(name)
        if not XHTTP_HEADER_TOKEN_RE.fullmatch(key) or key.lower() == "host":
            raise XrayError("headers contain an invalid name or the reserved Host header")
        if not isinstance(raw, str) or len(raw) > 256 or any(ord(char) < 32 or ord(char) == 127 for char in raw):
            raise XrayError("header values must be short printable strings")
        result[key] = raw
    return result


def valid_xhttp_download_settings(value: object) -> dict[str, Any]:
    data = valid_xhttp_json_object(value, "downloadSettings")
    if not data:
        return {}
    address = str(data.get("address", "") or "").strip()
    if not address or len(address) > 253 or any(char in address for char in "/?#@"):
        raise XrayError("downloadSettings.address must be a host or IP address")
    try:
        ipaddress.ip_address(address.strip("[]"))
    except ValueError:
        if not HOST_RE.fullmatch(address) or ".." in address:
            raise XrayError("downloadSettings.address must be a host or IP address") from None
    port = data.get("port")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise XrayError("downloadSettings.port must be between 1 and 65535")
    if str(data.get("method", "") or "").lower() != "xhttp":
        raise XrayError('downloadSettings.method must be "xhttp"')
    data["method"] = "xhttp"
    settings = data.get("xhttpSettings")
    if not isinstance(settings, dict):
        raise XrayError("downloadSettings.xhttpSettings must be an object")
    path = settings.get("path", "/")
    if not isinstance(path, str):
        raise XrayError("downloadSettings path must be text")
    settings["path"] = valid_request_path(path, "the download path")
    if settings.get("mode") and str(settings["mode"]) not in XHTTP_MODES:
        raise XrayError("downloadSettings.mode is not supported")
    if settings.get("host"):
        settings["host"] = valid_host_name(settings["host"], "the download host")
    security = str(data.get("security", "none") or "none")
    if security not in SECURITIES:
        raise XrayError("downloadSettings.security is not supported")
    for name in ("tlsSettings", "realitySettings"):
        if name in data and not isinstance(data[name], dict):
            raise XrayError("downloadSettings.%s must be an object" % name)
    for parent in ("tlsSettings", "realitySettings"):
        block = data.get(parent)
        if isinstance(block, dict):
            for name in ("serverName", "serverNames"):
                if name in block:
                    values = block[name] if isinstance(block[name], list) else [block[name]]
                    for server_name in values:
                        if server_name and not HOST_RE.fullmatch(str(server_name)):
                            raise XrayError("downloadSettings.%s.%s contains an invalid host" % (parent, name))
    return data


XHTTP_OPTION_KEYS = frozenset(
    XHTTP_EXTRA_SHARED
    + (
        "sessionIDTable",
        "sessionIDLength",
        "uplinkChunkSize",
        "noGRPCHeader",
        "noSSEHeader",
        "scMinPostsIntervalMs",
        "scMaxBufferedPosts",
        "scStreamUpServerSecs",
        "serverMaxHeaderBytes",
        "headers",
        "downloadSettings",
        "h2Params",
        "xmux",
    )
)
XHTTP_XMUX_KEYS = frozenset(
    ("maxConnections", "maxConcurrency", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs", "hKeepAlivePeriod")
)


def normalize_xhttp_options(raw: object) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    for key in XHTTP_OPTION_KEYS - {"xmux"}:
        value = raw.get(key)
        if isinstance(value, (str, int, bool)):
            out[key] = value
        elif key in {"headers", "downloadSettings", "h2Params"} and isinstance(value, dict):
            out[key] = json.loads(json.dumps(value, ensure_ascii=False))
    xmux = raw.get("xmux")
    if isinstance(xmux, dict):
        values = {
            key: value
            for key, value in xmux.items()
            if key in XHTTP_XMUX_KEYS and isinstance(value, (str, int)) and not isinstance(value, bool)
        }
        if values:
            out["xmux"] = values
    return out


def _wire_range(value: Any) -> Any:
    text = "" if value is None else str(value)
    return int(text) if text.isdigit() else text


def validate_xhttp_options(raw: object, mode: str = "auto") -> dict[str, Any]:
    options = normalize_xhttp_options(raw)
    if mode not in XHTTP_MODES:
        raise XrayError("the XHTTP mode is not supported")

    range_specs = {
        "xPaddingBytes": ("xPaddingBytes", 1, 2_147_483_647),
        "scMaxEachPostBytes": ("scMaxEachPostBytes", 1, 2_147_483_647),
        "sessionIDLength": ("sessionIDLength", 1, 256),
        "uplinkChunkSize": ("uplinkChunkSize", 64, 2_147_483_647),
        "scMinPostsIntervalMs": ("scMinPostsIntervalMs", 0, 2_147_483_647),
        "scStreamUpServerSecs": ("scStreamUpServerSecs", 1, 2_147_483_647),
    }
    for key, (label, minimum, maximum) in range_specs.items():
        if key not in options:
            continue
        value = options[key]
        if isinstance(value, bool):
            raise XrayError("%s must be an integer or a range" % label)
        result = valid_xhttp_range(value, label, minimum=minimum, maximum=maximum)
        if result:
            options[key] = result
        else:
            options.pop(key, None)

    integer_specs = {
        "scMaxBufferedPosts": ("scMaxBufferedPosts", 1, 2_147_483_647),
        "serverMaxHeaderBytes": ("serverMaxHeaderBytes", 0, 2_147_483_647),
    }
    for key, (label, minimum, maximum) in integer_specs.items():
        if key not in options:
            continue
        value = options[key]
        if isinstance(value, bool) or not re.fullmatch(r"[0-9]{1,10}", str(value)):
            raise XrayError("%s must be an integer" % label)
        number = int(value)
        if number < minimum or number > maximum:
            raise XrayError("%s is outside the supported range" % label)
        options[key] = number

    signed_period = options.get("xmux", {}).get("hKeepAlivePeriod") if isinstance(options.get("xmux"), dict) else None
    if signed_period not in (None, ""):
        if isinstance(signed_period, bool) or not re.fullmatch(r"-?[0-9]{1,10}", str(signed_period)):
            raise XrayError("hKeepAlivePeriod must be a signed integer")
        period = int(signed_period)
        if period < -2_147_483_648 or period > 2_147_483_647:
            raise XrayError("hKeepAlivePeriod is outside the supported range")
        options.setdefault("xmux", {})["hKeepAlivePeriod"] = period

    enum_specs = {
        "xPaddingPlacement": XHTTP_PADDING_PLACEMENTS,
        "xPaddingMethod": XHTTP_PADDING_METHODS,
        "sessionIDPlacement": XHTTP_META_PLACEMENTS,
        "seqPlacement": XHTTP_META_PLACEMENTS,
        "uplinkDataPlacement": XHTTP_UPLINK_DATA_PLACEMENTS,
    }
    for key, allowed in enum_specs.items():
        if key in options and str(options[key]) not in allowed:
            raise XrayError("%s is not supported" % key)
    if "uplinkHTTPMethod" in options:
        method = str(options["uplinkHTTPMethod"]).upper()
        if method not in XHTTP_UPLINK_METHODS:
            raise XrayError("uplinkHTTPMethod is not supported")
        options["uplinkHTTPMethod"] = method
    if str(options.get("uplinkHTTPMethod", "POST")).upper() == "GET" and mode != "packet-up":
        raise XrayError("uplinkHTTPMethod can be GET only in packet-up mode")
    if options.get("uplinkDataPlacement") in {"header", "cookie"} and mode != "packet-up":
        raise XrayError("header/cookie uplink data placement is available only in packet-up mode")

    for key in ("xPaddingObfsMode", "noGRPCHeader", "noSSEHeader"):
        if key in options and not isinstance(options[key], bool):
            raise XrayError("%s must be a boolean" % key)
    if "xPaddingObfsMode" in options and not options["xPaddingObfsMode"]:
        options.pop("xPaddingObfsMode", None)

    for key, label in (
        ("xPaddingKey", "xPaddingKey"),
        ("xPaddingHeader", "xPaddingHeader"),
        ("sessionIDKey", "sessionIDKey"),
        ("seqKey", "seqKey"),
        ("uplinkDataKey", "uplinkDataKey"),
    ):
        if key not in options:
            continue
        value = valid_xhttp_header_token(options[key], label)
        if value:
            options[key] = value
        else:
            options.pop(key, None)

    if "sessionIDTable" in options:
        table = valid_xhttp_session_table(options["sessionIDTable"])
        if table:
            options["sessionIDTable"] = table
        else:
            options.pop("sessionIDTable", None)
    if options.get("sessionIDTable"):
        if "sessionIDLength" not in options:
            raise XrayError("sessionIDLength is required when a session ID table is set")
        options["sessionIDLength"] = valid_xhttp_session_capacity(options["sessionIDTable"], options["sessionIDLength"])
    elif "sessionIDLength" in options:
        raise XrayError("sessionIDTable is required when sessionIDLength is set")

    if "headers" in options:
        headers = valid_xhttp_headers(options["headers"])
        if headers:
            options["headers"] = headers
        else:
            options.pop("headers", None)
    if "downloadSettings" in options:
        download = valid_xhttp_download_settings(options["downloadSettings"])
        if download:
            if mode == "stream-one":
                raise XrayError('downloadSettings cannot be used with "stream-one" mode')
            options["downloadSettings"] = download
        else:
            options.pop("downloadSettings", None)
    if "h2Params" in options:
        h2_params = valid_xhttp_json_object(options["h2Params"], "h2Params")
        if h2_params:
            options["h2Params"] = h2_params
        else:
            options.pop("h2Params", None)

    xmux = options.get("xmux")
    if isinstance(xmux, dict):
        clean_xmux: dict[str, Any] = {}
        for key, value in xmux.items():
            if value in (None, ""):
                continue
            if key == "hKeepAlivePeriod":
                clean_xmux[key] = int(value)
                continue
            if key not in XHTTP_XMUX_KEYS:
                continue
            minimum = 1
            result = valid_xhttp_range(value, key, minimum=minimum, maximum=2_147_483_647)
            if result:
                clean_xmux[key] = result
        if clean_xmux.get("maxConnections") and clean_xmux.get("maxConcurrency"):
            raise XrayError("maxConnections and maxConcurrency cannot be used together")
        if clean_xmux:
            options["xmux"] = clean_xmux
        else:
            options.pop("xmux", None)
    return options


def xhttp_extra_settings(inbound: "XrayInbound", client: bool = False) -> dict[str, Any]:
    options = validate_xhttp_options(inbound.xhttp_options, inbound.xhttp_mode or "auto")
    extra: dict[str, Any] = {}
    for key in XHTTP_EXTRA_SHARED:
        if key not in options:
            continue
        value = options[key]
        if key in {"xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod"} and not options.get("xPaddingObfsMode"):
            continue
        if key == "xPaddingObfsMode" and not value:
            continue
        if key == "xPaddingPlacement" and value == "queryInHeader":
            continue
        if key == "xPaddingMethod" and value == "repeat-x":
            continue
        if key == "sessionIDPlacement" and value == "path":
            continue
        if key == "sessionIDKey" and options.get("sessionIDPlacement", "path") == "path":
            continue
        if key == "seqPlacement" and value == "path":
            continue
        if key == "seqKey" and options.get("seqPlacement", "path") == "path":
            continue
        if key == "uplinkHTTPMethod" and value == "POST":
            continue
        if key == "uplinkDataPlacement" and value == "auto":
            continue
        if key == "uplinkDataKey" and options.get("uplinkDataPlacement", "auto") not in {"header", "cookie"}:
            continue
        if key in {"xPaddingBytes", "scMaxEachPostBytes"}:
            extra[key] = _wire_range(value)
        else:
            extra[key] = value

    if client:
        for key in ("sessionIDTable", "sessionIDLength", "uplinkChunkSize", "scMinPostsIntervalMs"):
            if key in options and options[key] not in ("", None):
                extra[key] = _wire_range(options[key]) if key in {"sessionIDLength", "uplinkChunkSize", "scMinPostsIntervalMs"} else options[key]
        if options.get("noGRPCHeader"):
            extra["noGRPCHeader"] = True
        for key in ("headers", "downloadSettings"):
            if options.get(key):
                extra[key] = options[key]
        raw_xmux = options.get("xmux") or {}
        if raw_xmux:
            xmux: dict[str, Any] = {
                "hMaxRequestTimes": "600-900",
                "hMaxReusableSecs": "1800-3000",
            }
            if raw_xmux.get("maxConcurrency") not in (None, ""):
                xmux["maxConcurrency"] = _wire_range(raw_xmux["maxConcurrency"])
            else:
                xmux["maxConnections"] = _wire_range(raw_xmux.get("maxConnections", "3"))
            for key, value in raw_xmux.items():
                if value in (None, ""):
                    continue
                if key in {"maxConnections", "maxConcurrency", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs"}:
                    xmux[key] = _wire_range(value)
                elif key == "hKeepAlivePeriod":
                    xmux[key] = int(value)
            extra["xmux"] = xmux
    else:
        if options.get("noSSEHeader"):
            extra["noSSEHeader"] = True
        for key in ("scMaxBufferedPosts", "scStreamUpServerSecs", "serverMaxHeaderBytes", "h2Params"):
            if key in options:
                value = options[key]
                extra[key] = _wire_range(value) if key == "scStreamUpServerSecs" else value
    return extra

def valid_alpn(value: object) -> list[str]:
    items = [item.strip() for item in str(value or "").replace(" ", ",").split(",") if item.strip()]
    if not items:
        raise XrayError("the alpn list must not be empty")
    if len(items) > 4:
        raise XrayError("the alpn list is too long")
    for item in items:
        if not ALPN_RE.match(item):
            raise XrayError("the alpn value %s is not supported" % item)
    return items


def valid_cert_path(value: object, label: str = "the certificate path") -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    blocked = ("/proc", "/sys", "/dev")
    if not FILE_RE.match(text) or ".." in text.split("/") or text.startswith(blocked):
        raise XrayError("%s must be a simple absolute path" % label)
    return text


def valid_access_log(value: object) -> str:
    text = str(value or "").strip()
    if text.lower() == "none":
        return "none"
    if not text:
        return DEFAULT_ACCESS_LOG
    blocked = ("/proc", "/sys", "/dev")
    if not FILE_RE.match(text) or ".." in text.split("/") or text.startswith(blocked):
        raise XrayError("the access log path must be a simple absolute path or none")
    return text


def valid_dest(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        raise XrayError("the destination must not be empty")
    host = text
    port = "443"
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest.lstrip(":") or "443"
    elif text.count(":") == 1:
        host, port = text.split(":", 1)
    if not str(port).isdigit() or not 1 <= int(port) <= 65535:
        raise XrayError("the destination port must be between 1 and 65535")
    import ipaddress

    try:
        ipaddress.ip_address(host)
    except ValueError:
        host = valid_host_name(host, "the destination host")
    return "%s:%d" % (host, int(port))




def validate_reality_fields(inbound: "XrayInbound") -> None:
    if inbound.security != "reality":
        return
    if not str(inbound.dest or "").strip():
        raise XrayError("a REALITY target must be set and probed before applying this inbound")
    if not str(inbound.sni or "").strip():
        raise XrayError("a REALITY SNI must be set and probed before applying this inbound")
    valid_dest(inbound.dest)
    valid_host_name(inbound.sni, "the REALITY SNI")


def client_fingerprint(inbound: "XrayInbound", client: "XrayClient | None" = None) -> str:
    candidate = str((client.fingerprint if client else "") or inbound.fingerprint or "").strip().lower()
    if candidate in FINGERPRINTS or candidate in LEGACY_FINGERPRINTS:
        return candidate
    return DEFAULT_FINGERPRINT


def sanitize_remark(value: object, limit: int = 40) -> str:
    text = "".join(char for char in str(value or "") if char.isprintable()).strip()
    if not text:
        raise XrayError("the name must not be empty")
    return text[:limit]


def is_sub_segment(value: object) -> bool:
    return isinstance(value, str) and len(value) == SUB_SEGMENT_LEN and all(char in SUB_ALPHABET for char in value)


def valid_sub_segment(value: object) -> str:
    text = str(value or "")
    if len(text) != SUB_SEGMENT_LEN:
        raise XrayError("a subscription segment must be exactly %d characters" % SUB_SEGMENT_LEN)
    for char in text:
        if char not in SUB_ALPHABET:
            raise XrayError("a subscription segment must use the url safe base64 alphabet")
    return text


def valid_email(value: object) -> str:
    text = str(value or "").strip()
    if not EMAIL_RE.match(text):
        raise XrayError("a client name must be letters, digits, dot, dash or underscore, up to 64 characters")
    return text


def valid_short_id(value: object) -> str:
    text = str(value or "").strip().lower()
    if not SHORT_ID_RE.match(text):
        raise XrayError("a short id must be up to 16 hex characters")
    return text


def valid_padding(value: object) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if not PADDING_RE.match(text):
        raise XrayError("padding must look like 100-111-1111")
    return text


def valid_ticket(value: object) -> str:
    text = str(value or "").strip() or "600s"
    if not TICKET_RE.match(text):
        raise XrayError("a ticket must look like 600s or 300-600s")
    return text


def join_authority(host: str, port: int) -> str:
    host = (host or "").strip().strip("[]")
    return "[%s]:%d" % (host, int(port)) if ":" in host else "%s:%d" % (host, int(port))


@dataclass
class VlessEncryption:
    mode: str = "native"
    ticket: str = "600s"
    padding: str = ""
    private_key: str = ""
    public_key: str = ""
    auth: str = ""
    client_mode: str = "1rtt"

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "ticket": self.ticket,
            "padding": self.padding,
            "private_key": self.private_key,
            "public_key": self.public_key,
            "auth": self.auth_kind(),
            "client_mode": self.client_mode,
        }

    @staticmethod
    def from_dict(raw: dict[str, Any] | None) -> "VlessEncryption":
        if raw is not None and not isinstance(raw, dict):
            raise XrayError("the saved VLESS encryption record is invalid")
        data = raw or {}
        for key in ("private_key", "public_key"):
            if data.get(key) is not None and not isinstance(data[key], str):
                raise XrayError("the saved VLESS encryption key is invalid")
        return VlessEncryption(
            mode=str(data.get("mode", "native") or "native"),
            ticket=str(data.get("ticket", "600s") or "600s"),
            padding=str(data.get("padding", "") or ""),
            private_key=str(data.get("private_key", "") or ""),
            public_key=str(data.get("public_key", "") or ""),
            auth=str(data.get("auth", "") or ""),
            client_mode=str(data.get("client_mode", "0rtt") or "0rtt"),
        )

    def generate(self) -> "VlessEncryption":
        if self.mode not in VLESS_MODES:
            raise XrayError("the vless encryption mode must be one of " + ", ".join(VLESS_MODES))
        self.ticket = valid_ticket(self.ticket)
        self.padding = valid_padding(self.padding)
        self.private_key, self.public_key = x25519_keypair()
        return self

    def auth_kind(self) -> str:
        if self.auth in VLESS_AUTHS:
            return self.auth
        if len(self.private_key or "") > VLESS_AUTH_MLKEM_MIN or len(self.public_key or "") > VLESS_AUTH_MLKEM_MIN:
            return "mlkem768"
        return "x25519"

    def label(self) -> str:
        return "%s.%s.%s" % (VLESS_HANDSHAKE, self.mode, self.auth_kind())

    def key_bits(self) -> int:
        return 0 if self.auth_kind() == "mlkem768" else 256

    def set_pair(self, pair: dict[str, Any], auth: str = "") -> "VlessEncryption":
        decryption = str(pair.get("decryption", "") or "").strip()
        encryption = str(pair.get("encryption", "") or "").strip()
        parts = decryption.split(".")
        if parts and parts[0] == VLESS_HANDSHAKE and len(parts) >= 4:
            self.mode = parts[1] if parts[1] in VLESS_MODES else self.mode
            self.ticket = valid_ticket(parts[2])
            key = parts[-1]
            tail = ".".join(parts[3:-1])
            self.padding = tail if tail and PADDING_RE.match(tail) else ""
            self.private_key = key
        self.public_key = encryption.split(".")[-1] if encryption else self.public_key
        wanted = str(auth or pair.get("auth", "") or "").strip().lower()
        if "ml-kem-768" in wanted or "mlkem768" in wanted:
            self.auth = "mlkem768"
        elif "x25519" in wanted:
            self.auth = "x25519"
        elif wanted in VLESS_AUTHS:
            self.auth = wanted
        elif len(self.private_key) > VLESS_AUTH_MLKEM_MIN or len(self.public_key) > VLESS_AUTH_MLKEM_MIN:
            self.auth = "mlkem768"
        else:
            self.auth = "x25519"
        return self

    def decryption(self) -> str:
        parts = [VLESS_HANDSHAKE, self.mode, self.ticket]
        if self.padding:
            parts.append(self.padding)
        parts.append(self.private_key)
        return ".".join(item for item in parts if item)

    def encryption(self, mode: str | None = None) -> str:
        mode = str(mode or self.client_mode or "1rtt")
        if mode not in VLESS_CLIENT_MODES:
            raise XrayError("the client encryption mode must be 0rtt or 1rtt")
        parts = [VLESS_HANDSHAKE, self.mode, mode]
        if self.padding:
            parts.append(self.padding)
        parts.append(self.public_key)
        return ".".join(item for item in parts if item)


@dataclass
class XrayClient:
    email: str = ""
    ident: str = ""
    flow: str = ""
    limit_ip: int = 0
    total_gb: int = 0
    expiry_ms: int = 0
    enable: bool = True
    comment: str = ""
    sub_id: str = ""
    sub_key: str = ""
    short_id: str = ""
    spider_x: str = ""
    fingerprint: str = ""

    def ensure_subscription(self) -> tuple[str, str]:
        if not is_sub_segment(self.sub_id):
            self.sub_id = gen_sub_segment()
        if not is_sub_segment(self.sub_key):
            self.sub_key = gen_sub_segment()
        return self.sub_id, self.sub_key

    def sub_path(self) -> str:
        if not self.sub_id or not self.sub_key:
            return ""
        return "/%s/%s" % (self.sub_id, self.sub_key)

    def to_dict(self) -> dict[str, Any]:
        return {
            "email": self.email,
            "ident": self.ident,
            "flow": self.flow,
            "limit_ip": int(self.limit_ip),
            "total_gb": int(self.total_gb),
            "expiry_ms": int(self.expiry_ms),
            "enable": bool(self.enable),
            "comment": self.comment,
            "sub_id": self.sub_id,
            "sub_key": self.sub_key,
            "short_id": self.short_id,
            "spider_x": self.spider_x,
            "fingerprint": self.fingerprint,
        }

    @staticmethod
    def from_dict(raw: dict[str, Any] | None) -> "XrayClient":
        if raw is not None and not isinstance(raw, dict):
            raise XrayError("the saved client record is invalid")
        data = raw or {}
        for key in ("email", "ident", "sub_id", "sub_key", "short_id", "spider_x", "fingerprint"):
            if data.get(key) is not None and not isinstance(data[key], str):
                raise XrayError("the saved client credential is invalid")
        ident = data.get("ident") or ""
        alias = data.get("id")
        if not ident and alias is not None:
            if not isinstance(alias, str):
                raise XrayError("the saved client identity is invalid")
            ident = alias
        elif ident and isinstance(alias, str) and alias and ident != alias:
            raise XrayError("the saved client identity is ambiguous")
        if "enable" in data and (type(data["enable"]) not in (bool, int) or data["enable"] not in (0, 1)):
            raise XrayError("the saved client enabled state is invalid")
        if not ident and any(data.get(key) for key in ("email", "sub_id", "sub_key", "short_id")):
            raise XrayError("the saved client has no identity; recover the existing credentials")
        return XrayClient(
            email=str(data.get("email", "") or ""),
            ident=ident,
            flow=str(data.get("flow", "")),
            limit_ip=int(data.get("limit_ip", 0) or 0),
            total_gb=int(data.get("total_gb", 0) or 0),
            expiry_ms=int(data.get("expiry_ms", 0) or 0),
            enable=bool(data.get("enable", True)),
            comment=str(data.get("comment", "")),
            sub_id=str(data.get("sub_id", "") or ""),
            sub_key=str(data.get("sub_key", "") or ""),
            short_id=str(data.get("short_id", "") or ""),
            spider_x=str(data.get("spider_x", "") or ""),
            fingerprint=str(data.get("fingerprint", "") or ""),
        )

    def entry(self) -> dict[str, Any]:
        body: dict[str, Any] = {"id": self.ident}
        if self.email:
            body["email"] = self.email
        if self.flow:
            body["flow"] = self.flow
        if self.limit_ip:
            body["limitIp"] = int(self.limit_ip)
        if self.total_gb:
            body["totalGB"] = int(self.total_gb) * 1024 ** 3
        if self.expiry_ms:
            body["expiryTime"] = int(self.expiry_ms)
        body["enable"] = bool(self.enable)
        if self.comment:
            body["comment"] = self.comment
        return body


def inbound_socks_config(data: dict[str, Any]) -> Socks5Config:
    if "socks5" not in data:
        return Socks5Config()
    raw = data["socks5"]
    if not isinstance(raw, dict) or type(raw.get("enabled")) is not bool:
        return Socks5Config(enabled=True, port=0)
    return Socks5Config.from_dict(raw)


@dataclass
class XrayInbound:
    id: int = 0
    remark: str = ""
    protocol: str = "vless"
    port: int = 443
    listen: str = ""
    network: str = DEFAULT_NETWORK
    security: str = "reality"
    tag: str = ""
    enable: bool = False
    clients: list[XrayClient] = field(default_factory=list)
    dest: str = ""
    sni: str = ""
    short_ids: list[str] = field(default_factory=list)
    spider_x: str = ""
    fingerprint: str = DEFAULT_FINGERPRINT
    mldsa65_seed: str = ""
    mldsa65_verify: str = ""
    pq_mode: str = ""
    reality_private: str = ""
    reality_public: str = ""
    alpn: list[str] = field(default_factory=list)
    cert_file: str = ""
    key_file: str = ""
    path: str = "/"
    host_header: str = ""
    xhttp_mode: str = "auto"
    xhttp_options: dict[str, Any] = field(default_factory=dict)
    service_name: str = ""
    multi_mode: bool = False
    dirty: bool = False
    socks5: Socks5Config = field(default_factory=Socks5Config)
    encryption: VlessEncryption = field(default_factory=VlessEncryption)

    def client(self, email: str) -> XrayClient | None:
        for item in self.clients:
            if item.email == email:
                return item
        return None

    def security_kind(self) -> str:
        if self.security == "none":
            return "none"
        base = "tls" if self.security == "tls" else ("reality-mldsa65" if self.mldsa65_seed and self.mldsa65_verify else "reality")
        if base == "tls" and not self.pq_mode:
            return "tls"
        group = self.pq_mode if self.pq_mode in PQ_MODES else ""
        if base == "reality-mldsa65":
            return base + ("-" + group if group else "")
        if base == "tls":
            return base + "-" + group if group else base
        return base + ("-" + group if group else "")

    def effective_short_ids(self) -> list[str]:
        values = [valid_short_id(item) for item in self.short_ids if str(item or "").strip()]
        clients = self.clients if self.clients else [self.ensure_credential()]
        for client in clients:
            short_id = str(client.short_id or "").strip()
            if short_id:
                checked_id = valid_short_id(short_id)
                if checked_id not in values:
                    values.append(checked_id)
        return values or [""]

    def new_client_short_id(self) -> str:
        used = {str(item or "").strip().lower() for item in self.short_ids}
        used.update(str(client.short_id or "").strip().lower() for client in self.clients)
        for _ in range(128):
            candidate = gen_short_id()
            if candidate not in used:
                return candidate
        raise XrayError("could not generate a unique REALITY short id")

    def ensure_credential(self) -> XrayClient:
        wanted_flow = VISION_FLOW if self.supports_vision() else ""
        if self.clients:
            first = self.clients[0]
            if not first.ident:
                first.ident = gen_uuid()
            for client in self.clients:
                if not client.short_id and not self.short_ids:
                    client.short_id = self.new_client_short_id()
            if not first.spider_x:
                first.spider_x = gen_spider_x()
            if not first.fingerprint:
                first.fingerprint = DEFAULT_FINGERPRINT
            if not first.email:
                first.flow = wanted_flow
            return first
        cred = XrayClient(
            email="",
            ident=gen_uuid(),
            flow=wanted_flow,
            short_id=self.new_client_short_id(),
            spider_x=gen_spider_x(),
            fingerprint=DEFAULT_FINGERPRINT,
        )
        self.clients = [cred]
        return cred

    def make_client(self, email: str) -> XrayClient:
        name = valid_email(email)
        if len(self.clients) == 1 and not self.clients[0].email:
            self.clients = []
        if self.client(name) is not None:
            raise XrayError("a client with this name already exists")
        client = XrayClient(email=name, ident=gen_uuid(), short_id=self.new_client_short_id(), spider_x=gen_spider_x(), fingerprint=DEFAULT_FINGERPRINT)
        if self.supports_vision():
            client.flow = VISION_FLOW
        client.ensure_subscription()
        self.clients.append(client)
        return client

    def remove_client(self, email: str) -> bool:
        before = len(self.clients)
        self.clients = [item for item in self.clients if item.email != email]
        return len(self.clients) != before

    def inbound_link(self, host: str, port: int | None = None) -> str:
        return inbound_link(self, host, port)

    def post_quantum(self) -> bool:
        return bool(self.encryption.private_key and self.encryption.public_key)

    def supports_vision(self) -> bool:
        if self.security not in {"reality", "tls"}:
            return False
        if self.network == "raw":
            return True
        return self.network == "xhttp" and self.post_quantum()

    def effective_flow(self, client: XrayClient) -> str:
        flow = str(client.flow or "").strip()
        if flow not in FLOWS:
            return ""
        if flow == VISION_FLOW and not self.supports_vision():
            return ""
        return flow

    def settings(self) -> dict[str, Any]:
        if not self.post_quantum():
            raise XrayError("vless encryption needs a generated post quantum key pair")
        creds = self.clients if self.clients else [self.ensure_credential()]
        clients: list[dict[str, Any]] = []
        for client in creds:
            entry = client.entry()
            flow = self.effective_flow(client)
            if flow:
                entry["flow"] = flow
            else:
                entry.pop("flow", None)
            clients.append(entry)
        return {
            "clients": clients,
            "decryption": self.encryption.decryption(),
        }

    def stream(self) -> dict[str, Any]:
        network = "tcp" if self.network == "raw" else self.network
        stream: dict[str, Any] = {"network": network, "security": self.security, "sockopt": sockopt_block()}
        if self.network == "raw":
            stream["tcpSettings"] = {"acceptProxyProtocol": False, "header": {"type": "none"}}
        if self.network == "grpc":
            stream["grpcSettings"] = {"serviceName": self.service_name or self.tag or "grpc", "multiMode": bool(self.multi_mode)}
        if self.network == "xhttp":
            mode = self.xhttp_mode or "auto"
            if mode not in XHTTP_MODES:
                raise XrayError("the XHTTP mode is not supported")
            settings: dict[str, Any] = {"path": self.path or "/", "mode": mode}
            if self.host_header:
                settings["host"] = self.host_header
            extra = xhttp_extra_settings(self, client=False)
            if extra:
                settings["extra"] = extra
            stream["xhttpSettings"] = settings
        if self.security == "reality":
            names: list[str] = []
            primary_sni = (self.sni or "").strip()
            names.append(primary_sni)
            extra_host = (self.host_header or "").strip()
            if extra_host and extra_host not in names and HOST_RE.match(extra_host):
                names.append(extra_host)
            reality: dict[str, Any] = {
                "show": False,
                "xver": 0,
                "dest": self.dest,
                "serverNames": names,
                "privateKey": self.reality_private,
                "shortIds": self.effective_short_ids(),
                "spiderX": self.spider_x or "/",
            }
            if self.mldsa65_seed:
                reality["mldsa65Seed"] = self.mldsa65_seed
            stream["realitySettings"] = reality
        elif self.security == "tls":
            tls: dict[str, Any] = {"serverName": self.sni, "alpn": self.alpn or ["h2", "http/1.1"]}
            if self.cert_file and self.key_file:
                tls["certificates"] = [{"certificateFile": self.cert_file, "keyFile": self.key_file}]
            stream["tlsSettings"] = tls
        return stream

    def to_json(self) -> dict[str, Any]:
        validate_reality_fields(self)
        return {
            "tag": self.tag or "%s-%d" % (DEFAULT_TAG_PREFIX, self.port),
            "listen": self.listen,
            "port": int(self.port),
            "protocol": self.protocol,
            "settings": self.settings(),
            "streamSettings": self.stream(),
            "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"], "routeOnly": True},
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "remark": self.remark,
            "protocol": self.protocol,
            "port": int(self.port),
            "listen": self.listen,
            "network": self.network,
            "security": self.security,
            "tag": self.tag,
            "enable": bool(self.enable),
            "clients": [item.to_dict() for item in self.clients],
            "dest": self.dest,
            "sni": self.sni,
            "short_ids": list(self.short_ids),
            "spider_x": self.spider_x,
            "fingerprint": self.fingerprint,
            "mldsa65_seed": self.mldsa65_seed,
            "mldsa65_verify": self.mldsa65_verify,
            "pq_mode": self.pq_mode,
            "reality_private": self.reality_private,
            "reality_public": self.reality_public,
            "alpn": list(self.alpn),
            "cert_file": self.cert_file,
            "key_file": self.key_file,
            "path": self.path,
            "host_header": self.host_header,
            "xhttp_mode": self.xhttp_mode,
            "xhttp_options": normalize_xhttp_options(self.xhttp_options),
            "service_name": self.service_name,
            "multi_mode": bool(self.multi_mode),
            "dirty": bool(self.dirty),
            "socks5": self.socks5.to_dict(),
            "encryption": self.encryption.to_dict(),
        }

    @staticmethod
    def from_dict(raw: dict[str, Any] | None) -> "XrayInbound":
        if raw is not None and not isinstance(raw, dict):
            raise XrayError("the saved inbound record is invalid")
        data = raw or {}
        clients = data.get("clients", [])
        if not isinstance(clients, list) or not all(isinstance(item, dict) for item in clients):
            raise XrayError("the saved inbound client list is invalid")
        for key in ("reality_private", "reality_public", "private_key", "public_key", "mldsa65_seed", "mldsa65_verify", "tag"):
            if data.get(key) is not None and not isinstance(data[key], str):
                raise XrayError("the saved inbound credential or tag is invalid")
        for key in ("short_ids", "alpn"):
            values = data.get(key)
            if values is not None and (not isinstance(values, list) or not all(isinstance(item, str) for item in values)):
                raise XrayError("the saved inbound list is invalid")
        if "enable" in data and (type(data["enable"]) not in (bool, int) or data["enable"] not in (0, 1)):
            raise XrayError("the saved inbound enabled state is invalid")
        return XrayInbound(
            id=int(data.get("id", 0) or 0),
            remark=str(data.get("remark", "")),
            protocol=str(data.get("protocol", "vless")),
            port=int(data.get("port", 443) or 443),
            listen=str(data.get("listen", "")),
            network=str(data.get("network", "raw")),
            security=str(data.get("security", "reality")),
            tag=str(data.get("tag", "") or ""),
            enable=bool(data.get("enable", True)),
            clients=[XrayClient.from_dict(item) for item in clients],
            dest=str(data.get("dest", "") or ""),
            sni=str(data.get("sni", "") or ""),
            short_ids=[str(item) for item in data.get("short_ids") or []],
            spider_x=str(data.get("spider_x", "")),
            fingerprint=str(data.get("fingerprint", LEGACY_DEFAULT_FINGERPRINT) or LEGACY_DEFAULT_FINGERPRINT),
            mldsa65_seed=str(data.get("mldsa65_seed", "") or ""),
            mldsa65_verify=str(data.get("mldsa65_verify", "") or ""),
            pq_mode=str(data.get("pq_mode", "") or ""),
            reality_private=str(data.get("reality_private", data.get("private_key", "")) or ""),
            reality_public=str(data.get("reality_public", data.get("public_key", "")) or ""),
            alpn=[str(item) for item in data.get("alpn") or []],
            cert_file=str(data.get("cert_file", "") or ""),
            key_file=str(data.get("key_file", "") or ""),
            path=str(data.get("path", "/")),
            host_header=str(data.get("host_header", "")),
            xhttp_mode=str(data.get("xhttp_mode", "auto") or "auto"),
            xhttp_options=normalize_xhttp_options(data.get("xhttp_options")),
            service_name=str(data.get("service_name", "")),
            multi_mode=bool(data.get("multi_mode", False)),
            dirty=bool(data.get("dirty", False)),
            socks5=inbound_socks_config(data),
            encryption=VlessEncryption.from_dict(data.get("encryption")),
        )


def relevant_fields(security: str, network: str) -> tuple[str, ...]:
    if security not in SECURITIES:
        raise XrayError("security must be one of " + ", ".join(SECURITIES))
    if network not in NETWORKS:
        raise XrayError("network must be one of " + ", ".join(NETWORKS))
    return RELEVANT_FIELDS[(security, network)]


def new_inbound(
    protocol: str = "vless",
    port: int = 443,
    network: str = DEFAULT_NETWORK,
    security: str = "reality",
    remark: str = "",
) -> XrayInbound:
    if protocol not in PROTOCOLS:
        raise XrayError("protocol must be vless")
    if network not in NETWORKS:
        raise XrayError("network must be one of " + ", ".join(NETWORKS))
    if security not in SECURITIES:
        raise XrayError("security must be one of " + ", ".join(SECURITIES))
    inbound = XrayInbound(
        protocol=protocol,
        port=int(port),
        network=network,
        security=security,
        remark=remark or "vless-%d-%s" % (port, network),
    )
    inbound.tag = "in-%d-%s" % (port, network)
    if network == "xhttp":
        inbound.path = "/" + secrets.token_urlsafe(24)
    inbound.encryption = VlessEncryption().generate()
    if security == "reality":
        inbound.reality_private, inbound.reality_public = x25519_keypair()
        inbound.short_ids = []
        inbound.spider_x = gen_spider_x()
        inbound.fingerprint = DEFAULT_FINGERPRINT
        inbound.enable = False
    if security == "tls":
        inbound.alpn = ["h2", "http/1.1"]
    return inbound


def policy_block(levels: tuple[int, ...] = (0,)) -> dict[str, Any]:
    table: dict[str, Any] = {}
    for level in levels:
        table[str(int(level))] = {
            "statsUserUplink": True,
            "statsUserDownlink": True,
            "statsUserOnline": True,
            "connIdle": 300,
            "uplinkOnly": 2,
            "downlinkOnly": 5,
        }
    return {
        "levels": table,
        "system": {
            "statsInboundUplink": True,
            "statsInboundDownlink": True,
            "statsOutboundUplink": False,
            "statsOutboundDownlink": False,
        },
    }


def api_block(tag: str = API_TAG) -> dict[str, Any]:
    return {"tag": tag, "services": list(API_SERVICES)}


def api_inbound(tag: str = API_TAG, port: int = API_PORT) -> dict[str, Any]:
    return {
        "listen": API_LISTEN,
        "port": int(port),
        "protocol": "tunnel",
        "settings": {"rewriteAddress": API_LISTEN},
        "tag": tag,
    }


def socks5_outbound_tag(inbound_id: object) -> str:
    if type(inbound_id) is int:
        ident = inbound_id
    elif isinstance(inbound_id, str) and inbound_id.isascii() and inbound_id.isdecimal() and len(inbound_id) <= 6:
        ident = int(inbound_id)
    else:
        raise XrayError("the inbound id for SOCKS5 routing is invalid")
    if not 1 <= ident <= 100000:
        raise XrayError("the inbound id for SOCKS5 routing is invalid")
    return "obhod-socks5-%d" % ident


def fallback_outbound_tag(inbound_id: object) -> str:
    return socks5_outbound_tag(inbound_id).replace("obhod-socks5-", "obhod-fallback-", 1)


def socks5_endpoint_fingerprint(config: Socks5Config) -> str:
    checked = copy.copy(config)
    checked.validate()
    if not checked.enabled:
        return ""
    payload = {"host": checked.host, "port": int(checked.port), "auth": bool(checked.username)}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def socks5_outbound(inbound: XrayInbound) -> dict[str, Any]:
    config = copy.copy(inbound.socks5)
    try:
        config.validate()
    except Socks5Error as exc:
        raise XrayError(str(exc)) from None
    if not config.enabled:
        raise XrayError("the inbound has no SOCKS5 proxy configured")
    settings: dict[str, Any] = {"address": config.host, "port": int(config.port)}
    if config.username:
        settings["user"] = config.username
        settings["pass"] = config.password
    return {"protocol": "socks", "settings": settings, "tag": socks5_outbound_tag(inbound.id)}


def inbound_routing_tag(inbound: XrayInbound) -> str:
    return inbound.tag or "%s-%d" % (DEFAULT_TAG_PREFIX, int(inbound.port))


def routing_inbounds(inbounds: list[XrayInbound] | None) -> list[XrayInbound]:
    active = [inbound for inbound in (inbounds or []) if inbound.enable]
    if not any(inbound.socks5.enabled for inbound in active):
        return []
    tags: set[str] = {API_TAG, DNS_TAG, DNS_OUTBOUND_TAG, "metrics_out"}
    socks_tags: set[str] = set()
    ids = Counter(inbound.id for inbound in active)
    credentials = {
        value for item in active if item.socks5.enabled
        for value in (item.socks5.username, item.socks5.password)
        if isinstance(value, str) and value
    }
    for inbound in active:
        tag = inbound_routing_tag(inbound)
        if not isinstance(tag, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", tag):
            raise XrayError("inbound routing tags must use 1 to 128 safe ASCII characters")
        if any(secret == tag or (len(secret) >= 8 and secret in tag) for secret in credentials):
            raise XrayError("inbound routing tags cannot contain SOCKS5 credentials")
        if tag in tags:
            raise XrayError("inbound routing tags must be unique and cannot use reserved tags")
        tags.add(tag)
        if inbound.socks5.enabled:
            socks_tag = socks5_outbound_tag(inbound.id)
            if socks_tag in socks_tags or ids[inbound.id] != 1:
                raise XrayError("inbound SOCKS5 routes must have unique ids")
            socks_tags.add(socks_tag)
    return active


def routing_block(tag: str = API_TAG, dns_tag: str = "", proxy_inbounds: list[XrayInbound] | None = None) -> dict[str, Any]:
    rules: list[dict[str, Any]] = [{"type": "field", "inboundTag": [tag], "outboundTag": tag}]
    if dns_tag:
        rules.append({"type": "field", "inboundTag": [dns_tag], "outboundTag": DNS_OUTBOUND_TAG})
    rules.append({"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"})
    rules.append({"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"})
    for inbound in routing_inbounds(proxy_inbounds):
        inbound_tag = inbound_routing_tag(inbound)
        if inbound_tag in {tag, dns_tag, DNS_OUTBOUND_TAG}:
            raise XrayError("the inbound routing tag is reserved")
        if inbound.socks5.enabled:
            rules.append({"type": "field", "inboundTag": [inbound_tag], "ip": ["::/0"], "outboundTag": "blocked"})
            if inbound.socks5.effective_mode == "proxy" and inbound.socks5.udp_supported is False:
                rules.append({"type": "field", "inboundTag": [inbound_tag], "network": "udp", "outboundTag": "blocked"})
        rules.append({
            "type": "field",
            "inboundTag": [inbound_tag],
            "outboundTag": socks5_outbound_tag(inbound.id) if inbound.socks5.effective_mode == "proxy" else "blocked" if inbound.socks5.effective_mode == "off" else fallback_outbound_tag(inbound.id) if inbound.socks5.enabled else "direct",
        })
    return {"domainStrategy": "AsIs", "rules": rules}


def sockopt_block() -> dict[str, Any]:
    return {"tcpMptcp": False, "acceptProxyProtocol": False}


def mux_block(flow: str = "") -> dict[str, Any]:
    if (flow or "").strip() == VISION_FLOW:
        return {}
    return {"enabled": True, "concurrency": MUX_CONCURRENCY}


def mux_ignored(flow: str = "") -> bool:
    return (flow or "").strip() == VISION_FLOW


def client_stream(inbound: XrayInbound, client: XrayClient | None = None) -> dict[str, Any]:
    network = "tcp" if inbound.network == "raw" else inbound.network
    stream: dict[str, Any] = {"network": network, "security": inbound.security, "sockopt": sockopt_block()}
    if inbound.network == "raw":
        stream["tcpSettings"] = {"acceptProxyProtocol": False, "header": {"type": "none"}}
    elif inbound.network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": inbound.service_name or inbound.tag or "grpc",
            "multiMode": bool(inbound.multi_mode),
        }
    elif inbound.network == "xhttp":
        mode = inbound.xhttp_mode or "auto"
        if mode not in XHTTP_MODES:
            raise XrayError("the XHTTP mode is not supported")
        xhttp: dict[str, Any] = {"path": inbound.path or "/", "mode": mode}
        if inbound.host_header:
            xhttp["host"] = inbound.host_header
        extra = xhttp_extra_settings(inbound, client=True)
        if extra:
            xhttp["extra"] = extra
        stream["xhttpSettings"] = xhttp
    if inbound.security == "reality":
        reality: dict[str, Any] = {
            "serverName": inbound.sni,
            "fingerprint": client_fingerprint(inbound, client),
            "publicKey": inbound.reality_public,
            "shortId": client.short_id if client and client.short_id else (inbound.short_ids or [""])[0],
            "spiderX": (client.spider_x if client and client.spider_x else inbound.spider_x) or "/",
        }
        if inbound.mldsa65_verify:
            reality["mldsa65Verify"] = inbound.mldsa65_verify
        stream["realitySettings"] = reality
    elif inbound.security == "tls":
        stream["tlsSettings"] = {
            "serverName": inbound.sni,
            "fingerprint": inbound.fingerprint or DEFAULT_FINGERPRINT,
            "alpn": list(inbound.alpn or ["h2", "http/1.1"]),
        }
    return stream


def client_config(inbound: XrayInbound, client: XrayClient, address: str, port: int | None = None) -> dict[str, Any]:
    validate_reality_fields(inbound)
    if not inbound.post_quantum():
        raise XrayError("the inbound has no post quantum vless key pair")
    remark_head = inbound.remark or inbound.network
    remarks = "%s-%s" % (remark_head, client.email) if client.email else remark_head
    flow = inbound.effective_flow(client)
    settings: dict[str, Any] = {
        "address": address,
        "port": int(port or inbound.port),
        "id": client.ident,
        "encryption": inbound.encryption.encryption(),
    }
    if flow:
        settings["flow"] = flow
    outbound: dict[str, Any] = {
        "protocol": "vless",
        "settings": settings,
        "streamSettings": client_stream(inbound, client),
        "tag": "proxy",
    }
    mux = mux_block(flow) if inbound.network == "raw" else {}
    if mux:
        outbound["mux"] = mux
    return {
        "remarks": remarks,
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"udp": True, "auth": "noauth"},
            }
        ],
        "outbounds": [outbound, {"protocol": "freedom", "tag": "direct"}],
        "routing": {"rules": [{"type": "field", "ip": ["geoip:private"], "outboundTag": "direct"}]},
    }


def outbound_block(proxy_inbounds: list[XrayInbound] | None = None) -> list[dict[str, Any]]:
    outbounds: list[dict[str, Any]] = [
        {
            "protocol": "freedom",
            "settings": {
                "finalRules": [
                    {"action": "block", "ip": ["geoip:private"]},
                    {"action": "allow"},
                ]
            },
            "tag": "direct",
        },
        {"protocol": "blackhole", "settings": {}, "tag": "blocked"},
    ]
    routed = routing_inbounds(proxy_inbounds)
    if routed:
        outbounds.reverse()
        for inbound in routed:
            if inbound.socks5.effective_mode == "proxy":
                outbounds.append(socks5_outbound(inbound))
            elif inbound.socks5.enabled and inbound.socks5.effective_mode == "direct":
                outbounds.append({
                    "protocol": "freedom",
                    "settings": {"finalRules": [{"action": "block", "ip": ["geoip:private", "::/0"]}, {"action": "allow"}]},
                    "streamSettings": {"sockopt": {"domainStrategy": "ForceIPv4"}},
                    "tag": fallback_outbound_tag(inbound.id),
                })
    return outbounds


def log_block(log_level: str = "warning", access: str = DEFAULT_ACCESS_LOG, error: str = DEFAULT_ERROR_LOG, mask: str = "half") -> dict[str, Any]:
    return {
        "loglevel": str(log_level or "warning"),
        "access": access,
        "error": error,
        "dnsLog": False,
        "maskAddress": mask,
    }


def dns_block(servers: list[str], dns_tag: str = "dns") -> dict[str, Any]:
    return {"servers": list(servers), "queryStrategy": "UseIP", "disableCache": False, "tag": dns_tag}


def config_json(
    inbounds: list[XrayInbound],
    log_level: str = "warning",
    access_log: str = DEFAULT_ACCESS_LOG,
    error_log: str = DEFAULT_ERROR_LOG,
    api_enabled: bool = True,
    api_port: int = API_PORT,
    metrics: str = DEFAULT_METRICS,
    dns_servers: list[str] | None = None,
    levels: tuple[int, ...] = (0,),
    mask_address: str = "half",
) -> dict[str, Any]:
    active = [item for item in inbounds if item.enable]
    servers = [str(item).strip() for item in (dns_servers or []) if str(item).strip()]
    config: dict[str, Any] = {
        "log": log_block(log_level, access_log, error_log, mask_address),
        "inbounds": [item.to_json() for item in active],
        "outbounds": outbound_block(active),
        "routing": routing_block(API_TAG, DNS_TAG if servers else "", active),
        "policy": policy_block(levels),
        "stats": {},
    }
    if api_enabled:
        config["api"] = api_block(API_TAG)
        config["inbounds"] = [api_inbound(API_TAG, api_port)] + config["inbounds"]
    if metrics:
        config["metrics"] = {"listen": metrics, "tag": "metrics_out"}
    if servers:
        if any(item.get("tag") in {DNS_TAG, DNS_OUTBOUND_TAG} for item in config["inbounds"]):
            raise XrayError("the inbound routing tag is reserved")
        config["dns"] = dns_block(servers, DNS_TAG)
        config["outbounds"] = config["outbounds"] + [{"protocol": "freedom", "settings": {}, "tag": DNS_OUTBOUND_TAG}]
    return config


def config_text(
    inbounds: list[XrayInbound],
    log_level: str = "warning",
    access_log: str = DEFAULT_ACCESS_LOG,
    error_log: str = DEFAULT_ERROR_LOG,
    api_enabled: bool = True,
    api_port: int = API_PORT,
    metrics: str = DEFAULT_METRICS,
    dns_servers: list[str] | None = None,
    levels: tuple[int, ...] = (0,),
    mask_address: str = "half",
) -> str:
    return json.dumps(
        config_json(inbounds, log_level, access_log, error_log, api_enabled, api_port, metrics, dns_servers, levels, mask_address),
        ensure_ascii=False,
        indent=2,
        sort_keys=False,
    )


def inbound_api_port(inbound_id: int) -> int:
    ident = max(1, int(inbound_id or 1))
    return 62800 + (ident % 2000)


def inbound_daemon_config(
    inbound: XrayInbound,
    log_dir: str = "",
    api_port: int = 0,
    log_level: str = "warning",
    dns_servers: list[str] | None = None,
    mask_address: str = "half",
    access_log: str = DEFAULT_ACCESS_LOG,
) -> str:
    clean_dir = str(log_dir or "").strip().rstrip("/")
    access_path = f"{clean_dir}/access.log" if clean_dir else ""
    error_path = f"{clean_dir}/error.log" if clean_dir else ""
    resolved_api = int(api_port) if int(api_port or 0) > 0 else inbound_api_port(inbound.id)
    servers = [str(item).strip() for item in (dns_servers or []) if str(item).strip()]
    inbound_body = inbound.to_json()
    deployed = copy.copy(inbound)
    deployed.enable = True
    config: dict[str, Any] = {
        "log": log_block(log_level, access_log or access_path or DEFAULT_ACCESS_LOG, error_path, mask_address),
        "api": api_block(API_TAG),
        "inbounds": [api_inbound(API_TAG, resolved_api), inbound_body],
        "outbounds": outbound_block([deployed]),
        "routing": routing_block(API_TAG, DNS_TAG if servers else "", [deployed]),
        "policy": policy_block((0,)),
        "stats": {},
    }
    if servers:
        if any(item.get("tag") in {DNS_TAG, DNS_OUTBOUND_TAG} for item in config["inbounds"]):
            raise XrayError("the inbound routing tag is reserved")
        config["dns"] = dns_block(servers, DNS_TAG)
        config["outbounds"] = config["outbounds"] + [
            {"protocol": "freedom", "settings": {}, "tag": DNS_OUTBOUND_TAG}
        ]
    return json.dumps(config, ensure_ascii=False, indent=2, sort_keys=False)


def _remark_suffix(inbound: XrayInbound, email: str = "") -> str:
    base = inbound.remark or "vless-%d" % inbound.port
    if not email:
        return base
    parts = [base, email]
    if inbound.security != "none":
        parts.append(inbound.security)
    parts.append(inbound.network)
    return "-".join(item for item in parts if item)


def _stream_params(inbound: XrayInbound, params: dict[str, str]) -> None:
    params["type"] = "tcp" if inbound.network == "raw" else inbound.network
    if inbound.network == "raw":
        params["headerType"] = "none"
    if inbound.network == "grpc":
        params["serviceName"] = inbound.service_name or inbound.tag or "grpc"
        params["mode"] = "multi" if inbound.multi_mode else "gun"
    if inbound.network == "xhttp":
        mode = inbound.xhttp_mode or "auto"
        if mode not in XHTTP_MODES:
            raise XrayError("the XHTTP mode is not supported")
        params["path"] = inbound.path or "/"
        params["mode"] = mode
        if inbound.host_header:
            params["host"] = inbound.host_header
        extra = xhttp_extra_settings(inbound, client=True)
        if extra:
            params["extra"] = json.dumps(extra, ensure_ascii=False, separators=(",", ":"))


def _security_params(inbound: XrayInbound, params: dict[str, str], client: XrayClient | None = None) -> None:
    if inbound.security == "reality":
        params["security"] = "reality"
        params["sni"] = inbound.sni
        params["fp"] = client_fingerprint(inbound, client)
        params["pbk"] = inbound.reality_public
        params["sid"] = client.short_id if client and client.short_id else (inbound.short_ids or [""])[0]
        spider = (client.spider_x if client and client.spider_x else inbound.spider_x)
        if spider:
            params["spx"] = spider
        if inbound.mldsa65_verify:
            params["pqv"] = inbound.mldsa65_verify
        return
    if inbound.security == "tls":
        params["security"] = "tls"
        params["sni"] = inbound.sni
        params["fp"] = inbound.fingerprint or DEFAULT_FINGERPRINT
        if inbound.alpn:
            params["alpn"] = ",".join(inbound.alpn)
        return
    params["security"] = "none"


def _query(params: dict[str, str]) -> str:
    from urllib.parse import quote

    pairs = []
    for key, value in params.items():
        if value is None or value == "":
            continue
        pairs.append("%s=%s" % (quote(str(key), safe=""), quote(str(value), safe="")))
    return "&".join(pairs)


def vless_link(inbound: XrayInbound, client: XrayClient, address: str, port: int | None = None) -> str:
    validate_reality_fields(inbound)
    if not inbound.post_quantum():
        raise XrayError("the inbound has no post quantum vless key pair")
    params: dict[str, str] = {}
    _stream_params(inbound, params)
    _security_params(inbound, params, client)
    params["encryption"] = inbound.encryption.encryption()
    flow = inbound.effective_flow(client)
    if flow:
        params["flow"] = flow
    host = join_authority(address, port or inbound.port)
    remark = _remark_suffix(inbound, client.email)
    return "vless://%s@%s?%s#%s" % (client.ident, host, _query(params), _remark_url(remark))


def link_for(inbound: XrayInbound, client: XrayClient, address: str, port: int | None = None) -> str:
    if inbound.protocol != "vless":
        raise XrayError("only vless links are supported")
    return vless_link(inbound, client, address, port)


def inbound_link(inbound: XrayInbound, address: str, port: int | None = None) -> str:
    return link_for(inbound, inbound.ensure_credential(), address, port)


def links_for(inbound: XrayInbound, address: str, port: int | None = None) -> list[tuple[str, str]]:
    return [(item.email, link_for(inbound, item, address, port)) for item in inbound.clients]


def _remark_url(value: str) -> str:
    from urllib.parse import quote

    return quote(value or "", safe="")


def parse_link(raw: str) -> dict[str, Any]:
    text = (raw or "").strip()
    if not text.startswith("vless://"):
        raise XrayError("a link must start with vless://")
    from urllib.parse import parse_qs, unquote, urlparse

    parsed = urlparse(text)
    params = {key: values[0] for key, values in parse_qs(parsed.query).items()}
    encryption = params.get("encryption", "")
    if not encryption:
        raise XrayError("the link has no vless encryption")
    if not encryption.startswith(VLESS_HANDSHAKE + "."):
        raise XrayError("the link uses encryption that is not post quantum: " + encryption)
    return {
        "protocol": "vless",
        "host": parsed.hostname or "",
        "port": parsed.port or 0,
        "user": unquote(parsed.username or ""),
        "remark": unquote(parsed.fragment or ""),
        "params": params,
        "encryption": encryption,
        "post_quantum": True,
        "reality_pq": bool(params.get("pqv")),
    }


def subscription_payload(links: list[str]) -> str:
    body = "\n".join(item for item in links if item)
    return base64.b64encode(body.encode("utf-8")).decode("ascii")


def summary(inbound: XrayInbound, language: str = i18n.DEFAULT_LANGUAGE) -> list[tuple[str, str, str]]:
    lang = i18n.normalize(language)
    rows = [
        ("xray", i18n.t("SUM_PROTOCOL", lang), inbound.protocol),
        ("plug", i18n.t("SUM_PORT", lang), str(inbound.port)),
        ("route", i18n.t("SUM_NETWORK", lang), inbound.network),
        ("shield", i18n.t("SUM_SECURITY", lang), inbound.security_kind()),
        ("key", i18n.t("SUM_ENCRYPTION", lang), inbound.encryption.label()),
    ]
    fields = relevant_fields(inbound.security, inbound.network)
    if "dest" in fields:
        rows.append(("target", i18n.t("FIELD_DEST", lang), inbound.dest))
    if "sni" in fields:
        rows.append(("world", i18n.t("FIELD_SNI", lang), inbound.sni))
    if "short_id" in fields:
        rows.append(("tag", i18n.t("FIELD_SHORT_ID", lang), (inbound.short_ids or [""])[0]))
    if "mldsa65" in fields:
        rows.append(("star", i18n.t("SUM_MLDSA", lang), i18n.t("UI_ON" if inbound.mldsa65_seed else "UI_OFF", lang)))
    if "path" in fields:
        rows.append(("route", i18n.t("FIELD_PATH", lang), inbound.path))
    if "service" in fields:
        rows.append(("module", i18n.t("FIELD_SERVICE", lang), inbound.service_name or inbound.tag))
    if "cert_file" in fields:
        rows.append(("file", i18n.t("FIELD_CERT_FILE", lang), inbound.cert_file or i18n.t("UI_NOT_SET", lang)))
    return rows


@dataclass
class Subscription:
    email: str
    inbound_id: int
    sub_id: str
    sub_key: str
    link: str
    links: list[str] = field(default_factory=list)

    def path(self) -> str:
        return "/%s/%s" % (self.sub_id, self.sub_key)

    def json_path(self) -> str:
        return self.path() + "/json"

    def url(self, address: str, port: int) -> str:
        host = (address or "").strip()
        if not host:
            return ""
        if not host.startswith("http") and not is_host_like(host):
            return ""
        if not host.startswith("http"):
            host = "http://" + join_authority(host, port)
        return host.rstrip("/") + self.path()

    def json_url(self, address: str, port: int) -> str:
        base = self.url(address, port)
        return (base + "/json") if base else ""

    def safe_url(self, address: str, port: int) -> str:
        try:
            return self.url(address, port)
        except (ValueError, XrayError):
            return ""

    def safe_json_url(self, address: str, port: int) -> str:
        try:
            return self.json_url(address, port)
        except (ValueError, XrayError):
            return ""

    def public_url(self, base: str) -> str:
        clean = str(base or "").rstrip("/")
        return (clean + self.path()) if clean else ""

    def public_json_url(self, base: str) -> str:
        clean = str(base or "").rstrip("/")
        return (clean + self.json_path()) if clean else ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "email": self.email,
            "inbound_id": int(self.inbound_id),
            "sub_id": self.sub_id,
            "sub_key": self.sub_key,
            "link": self.link,
            "links": list(self.links),
        }


MAX_TRAFFIC = 4096


def safe_port(value: Any) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return int(SUB_PORT)
    return number if 1 <= number <= 65535 else int(SUB_PORT)


def traffic_map(raw: Any) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    if not isinstance(raw, dict):
        return out
    for key, value in list(raw.items())[:MAX_TRAFFIC]:
        name = str(key or "")[:64]
        if not name or not isinstance(value, dict):
            continue
        try:
            up = max(int(value.get("up") or 0), 0)
            down = max(int(value.get("down") or 0), 0)
        except (TypeError, ValueError):
            continue
        out[name] = {"up": up, "down": down}
    return out


@dataclass
class XrayState:
    inbounds: list[XrayInbound] = field(default_factory=list)
    version: str = LATEST_CHOICE
    log_level: str = "warning"
    scan_targets: list[str] = field(default_factory=list)
    scan_results: list[dict[str, Any]] = field(default_factory=list)
    last_core: dict[str, Any] = field(default_factory=dict)
    sub_port: int = SUB_PORT
    sub_enabled: bool = False
    sub_address: str = ""
    sub_all_id: str = ""
    sub_all_key: str = ""
    fail2ban_enabled: bool = False
    fail2ban_bantime: int = DEFAULT_BANTIME_MIN
    fail2ban_ssh_bantime: str = DEFAULT_SSH_BANTIME
    fail2ban_ssh_maxretry: int = DEFAULT_SSH_MAXRETRY
    fail2ban_ignoreip: str = DEFAULT_IGNOREIP
    fail2ban_jail: str = DEFAULT_JAIL
    scan_candidates: list[str] = field(default_factory=list)
    scan_sni: str = ""
    scan_xver: int = 0
    access_log: str = DEFAULT_ACCESS_LOG
    error_log: str = DEFAULT_ERROR_LOG
    mask_address: str = "half"
    sub_refresh: int = 12
    traffic: dict[str, dict[str, int]] = field(default_factory=dict)
    sub_support_url: str = ""
    sub_announce: str = ""
    tunnel_host: str = ""
    tunnel_enabled: bool = False
    tunnel_backend: str = ""
    tunnel_key_expiry: str = ""
    tunnel_expired: bool = False
    tunnel_exit_node: bool = False
    tunnel_tags: str = ""
    tunnel_approval_url: str = ""
    tunnel_pending_port: int = 0
    tunnel_expiry_notified: str = ""
    tunnel_address: str = ""
    api_enabled: bool = True
    api_port: int = API_PORT
    metrics: str = DEFAULT_METRICS
    dns_servers: list[str] = field(default_factory=list)
    manual_schema: int = 1
    purged_auto_raw: bool = False
    subscription_routes: dict[str, tuple[str, Any]] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "inbounds": [item.to_dict() for item in self.inbounds],
            "version": self.version,
            "log_level": self.log_level,
            "scan_targets": list(self.scan_targets),
            "scan_results": list(self.scan_results),
            "last_core": xrayrpc.strip_egress_proofs(self.last_core),
            "sub_port": int(self.sub_port),
            "sub_enabled": bool(self.sub_enabled),
            "sub_address": self.sub_address,
            "sub_all_id": self.sub_all_id,
            "sub_all_key": self.sub_all_key,
            "fail2ban_enabled": bool(self.fail2ban_enabled),
            "fail2ban_bantime": int(self.fail2ban_bantime),
            "fail2ban_ssh_bantime": self.fail2ban_ssh_bantime,
            "fail2ban_ssh_maxretry": int(self.fail2ban_ssh_maxretry),
            "fail2ban_ignoreip": self.fail2ban_ignoreip,
            "fail2ban_jail": self.fail2ban_jail,
            "scan_candidates": list(self.scan_candidates),
            "scan_sni": self.scan_sni,
            "scan_xver": int(self.scan_xver),
            "access_log": self.access_log,
            "error_log": self.error_log,
            "mask_address": self.mask_address,
            "sub_refresh": int(self.sub_refresh),
            "traffic": {str(key): {"up": int(value.get("up", 0) or 0), "down": int(value.get("down", 0) or 0)} for key, value in list(self.traffic.items())[:MAX_TRAFFIC]},
            "sub_support_url": self.sub_support_url,
            "sub_announce": self.sub_announce,
            "tunnel_host": self.tunnel_host,
            "tunnel_enabled": bool(self.tunnel_enabled),
            "tunnel_backend": self.tunnel_backend,
            "tunnel_key_expiry": self.tunnel_key_expiry,
            "tunnel_expired": bool(self.tunnel_expired),
            "tunnel_exit_node": bool(self.tunnel_exit_node),
            "tunnel_tags": normalize_tailscale_tags(self.tunnel_tags),
            "tunnel_approval_url": self.tunnel_approval_url[:200],
            "tunnel_pending_port": int(self.tunnel_pending_port) if self.tunnel_pending_port in (443, *FUNNEL_PORTS) else 0,
            "tunnel_expiry_notified": self.tunnel_expiry_notified[:64],
            "tunnel_address": str(self.tunnel_address or "")[:64],
            "api_enabled": bool(self.api_enabled),
            "api_port": int(self.api_port),
            "metrics": self.metrics,
            "dns_servers": list(self.dns_servers),
            "manual_schema": int(self.manual_schema or 1),
        }

    @staticmethod
    def from_dict(raw: dict[str, Any] | None) -> "XrayState":
        if raw is not None and not isinstance(raw, dict):
            raise XrayError("the saved Xray state is invalid")
        data = raw or {}
        targets = [str(item) for item in data.get("scan_targets") or []]
        entries = data.get("inbounds", [])
        if not isinstance(entries, list) or not all(isinstance(item, dict) for item in entries):
            raise XrayError("the saved Xray inbound list is invalid")
        loaded = [XrayInbound.from_dict(item) for item in entries]
        return XrayState(
            inbounds=loaded,
            version=str(data.get("version", LATEST_CHOICE) or LATEST_CHOICE),
            log_level=str(data.get("log_level", "warning") or "warning"),
            scan_targets=targets,
            scan_results=[item for item in data.get("scan_results") or [] if isinstance(item, dict)],
            last_core=xrayrpc.strip_egress_proofs(data.get("last_core") or {}),
            sub_port=int(data.get("sub_port", SUB_PORT) or SUB_PORT),
            sub_enabled=bool(data.get("sub_enabled", False)),
            sub_address=str(data.get("sub_address", "") or ""),
            sub_all_id=str(data.get("sub_all_id", "") or ""),
            sub_all_key=str(data.get("sub_all_key", "") or ""),
            fail2ban_enabled=bool(data.get("fail2ban_enabled", False)),
            fail2ban_bantime=int(data.get("fail2ban_bantime", DEFAULT_BANTIME_MIN) or DEFAULT_BANTIME_MIN),
            fail2ban_ssh_bantime=str(data.get("fail2ban_ssh_bantime", DEFAULT_SSH_BANTIME) or DEFAULT_SSH_BANTIME),
            fail2ban_ssh_maxretry=int(data.get("fail2ban_ssh_maxretry", DEFAULT_SSH_MAXRETRY) or DEFAULT_SSH_MAXRETRY),
            fail2ban_ignoreip=str(data.get("fail2ban_ignoreip", DEFAULT_IGNOREIP) or DEFAULT_IGNOREIP),
            fail2ban_jail=guard_jail(data.get("fail2ban_jail")),
            scan_candidates=[str(item) for item in data.get("scan_candidates") or []],
            scan_sni=str(data.get("scan_sni", "") or ""),
            scan_xver=int(data.get("scan_xver", 0) or 0),
            access_log=str(data.get("access_log", DEFAULT_ACCESS_LOG) or DEFAULT_ACCESS_LOG),
            error_log=str(data.get("error_log", DEFAULT_ERROR_LOG) or DEFAULT_ERROR_LOG),
            mask_address=(
                str(data.get("mask_address", "" if raw else "half") or "").lower()
                if str(data.get("mask_address", "" if raw else "half") or "").lower() in MASK_ADDRESSES
                else ("" if raw else "half")
            ),
            sub_refresh=int(data.get("sub_refresh", 12) or 12),
            traffic=traffic_map(data.get("traffic")),
            sub_support_url=str(data.get("sub_support_url", "") or "")[:200],
            sub_announce=str(data.get("sub_announce", "") or "")[:200],
            tunnel_host=str(data.get("tunnel_host", "") or "")[:128],
            tunnel_enabled=bool(data.get("tunnel_enabled", False)),
            tunnel_backend=str(data.get("tunnel_backend", "") or "")[:24],
            tunnel_key_expiry=str(data.get("tunnel_key_expiry", "") or "")[:32],
            tunnel_expired=bool(data.get("tunnel_expired", False)),
            tunnel_exit_node=bool(data.get("tunnel_exit_node", False)),
            tunnel_tags=normalize_tailscale_tags(data.get("tunnel_tags", "")),
            tunnel_approval_url=str(data.get("tunnel_approval_url", "") or "")[:200],
            tunnel_pending_port=int(data["tunnel_pending_port"]) if str(data.get("tunnel_pending_port")) in {"443", "8443", "10000"} else 0,
            tunnel_expiry_notified=str(data.get("tunnel_expiry_notified", "") or "")[:64],
            tunnel_address=str(data.get("tunnel_address", "") or "")[:64],
            api_enabled=bool(data.get("api_enabled", True)),
            api_port=int(data.get("api_port", API_PORT) or API_PORT),
            metrics=str(data.get("metrics", DEFAULT_METRICS) or ""),
            dns_servers=[str(item) for item in data.get("dns_servers") or []],
            manual_schema=1,
            purged_auto_raw=False,
        )

    def inbound(self, ident: object) -> XrayInbound | None:
        try:
            key = int(ident)
        except (TypeError, ValueError):
            return None
        for item in self.inbounds:
            if item.id == key:
                return item
        return None

    def by_remark(self, remark: str) -> XrayInbound | None:
        for item in self.inbounds:
            if item.remark == remark:
                return item
        return None

    def next_id(self) -> int:
        used = {item.id for item in self.inbounds}
        value = 1
        while value in used:
            value += 1
        return value

    def add(self, inbound: XrayInbound) -> XrayInbound:
        for item in self.inbounds:
            if item.port == inbound.port:
                raise XrayError("port %d is already used by inbound %s" % (inbound.port, item.remark))
        inbound.id = self.next_id()
        self.invalidate_subscription_route(inbound.id)
        self.inbounds.append(inbound)
        return inbound

    def remove(self, ident: object) -> bool:
        item = self.inbound(ident)
        if item is None:
            return False
        self.inbounds.remove(item)
        self.invalidate_subscription_route(item.id)
        return True

    def ports(self) -> list[int]:
        return [item.port for item in self.inbounds]

    def enabled(self) -> list[XrayInbound]:
        return [item for item in self.inbounds if item.enable]

    def adopt_scan(self, ident: object, host: str, sni: str, port: int) -> XrayInbound:
        item = self.inbound(ident)
        if item is None:
            raise XrayError("inbound not found")
        host = host.strip()
        sni = sni.strip()
        if not host:
            raise XrayError("a target address is required")
        item.dest = join_authority(host, int(port or 443))
        if sni:
            item.sni = sni
        return item

    def set_reality_keys(self, ident: object, private: str, public: str) -> None:
        item = self.inbound(ident)
        if item is None:
            raise XrayError("inbound not found")
        if item.security != "reality":
            raise XrayError("reality keys need the reality security")
        item.reality_private = private
        item.reality_public = public

    def set_mldsa65(self, ident: object, seed: str, verify: str) -> None:
        item = self.inbound(ident)
        if item is None:
            raise XrayError("inbound not found")
        if item.security != "reality":
            raise XrayError("ml-dsa-65 needs the reality security")
        if not seed or not verify:
            raise XrayError("an ml-dsa-65 key pair needs both a seed and a verify key")
        item.mldsa65_seed = seed
        item.mldsa65_verify = verify

    def switch_security(self, ident: object, kind: str) -> XrayInbound:
        item = self.inbound(ident)
        if item is None:
            raise XrayError("inbound not found")
        name = KIND_ALIASES.get(str(kind or ""), str(kind or ""))
        if name not in SECURITY_KINDS:
            raise XrayError("security must be one of " + ", ".join(SECURITY_KINDS))
        want_tls = name.startswith("tls")
        want_mldsa = "mldsa65" in name
        group = ""
        for mode in PQ_MODES:
            if name.endswith("-" + mode):
                group = mode
        if want_tls:
            if not item.cert_file or not item.key_file:
                raise XrayError("tls needs a certificate and a key, import a certificate first")
        elif not item.reality_private:
            raise XrayError("reality needs a key pair, generate the reality keys first")
        item.security = "tls" if want_tls else "reality"
        item.pq_mode = group
        if not want_mldsa:
            item.mldsa65_seed = ""
            item.mldsa65_verify = ""
        return item

    def clear_mldsa65(self, ident: object) -> None:
        item = self.inbound(ident)
        if item is None:
            raise XrayError("inbound not found")
        item.mldsa65_seed = ""
        item.mldsa65_verify = ""

    def candidates(self) -> list[str]:
        return list(self.scan_candidates) or list(DEFAULT_CANDIDATES)

    def candidates_csv(self) -> str:
        return ",".join(self.candidates())

    def dns_csv(self) -> str:
        return ", ".join(self.dns_servers)

    def protocol_label(self) -> str:
        return PROTOCOLS[0]

    def encryption_label(self) -> str:
        return VLESS_HANDSHAKE

    def pinned(self) -> str:
        return XRAY_VERSION

    def install_version(self) -> str:
        value = str(self.version or LATEST_CHOICE).strip()
        return value if value in VERSION_CHOICES else LATEST_CHOICE

    def ensure_sub_all(self) -> tuple[str, str]:
        id_ok = is_sub_segment(self.sub_all_id)
        key_ok = is_sub_segment(self.sub_all_key)
        if id_ok and key_ok:
            return self.sub_all_id, self.sub_all_key
        for client in self.canonical_clients():
            if not id_ok:
                self.sub_all_id = client.sub_id
                id_ok = True
            if not key_ok:
                self.sub_all_key = client.sub_key
                key_ok = True
            break
        if not id_ok:
            self.sub_all_id = gen_sub_segment()
        if not key_ok:
            self.sub_all_key = gen_sub_segment()
        return self.sub_all_id, self.sub_all_key

    def canonical_clients(self) -> list[Any]:
        found: list[tuple[str, int, Any]] = []
        for inbound in self.inbounds:
            for client in inbound.clients:
                if is_sub_segment(client.sub_id) and is_sub_segment(client.sub_key):
                    found.append((client.email, int(inbound.id), client))
        found.sort(key=lambda item: (item[0], item[1]))
        return [item[2] for item in found]

    def only_client(self) -> list[Any]:
        found: list[Any] = []
        for inbound in self.inbounds:
            if not inbound.enable:
                continue
            for client in inbound.clients:
                if client.sub_id and client.sub_key:
                    found.append(client)
        return found

    def single_email(self) -> str:
        found = self.only_client()
        if not found:
            return ""
        counts: dict[str, int] = {}
        for client in found:
            counts[client.email] = counts.get(client.email, 0) + 1
        best = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
        return best[0][0]

    def usage_of(self, email: str) -> dict[str, int]:
        found = self.traffic.get(str(email or ""))
        if not isinstance(found, dict):
            return {"up": 0, "down": 0}
        try:
            return {"up": max(int(found.get("up") or 0), 0), "down": max(int(found.get("down") or 0), 0)}
        except (TypeError, ValueError):
            return {"up": 0, "down": 0}

    def sub_path_pattern(self) -> str:
        return "/<%d>/<%d>" % (SUB_SEGMENT_LEN, SUB_SEGMENT_LEN)

    def address(self, fallback: str = "") -> str:
        for candidate in (str(self.sub_address or "").strip(), str(fallback or "").strip()):
            if is_host_like(candidate):
                return candidate
        return ""

    def canonical_subscription(self, email: str, skip: Any = None) -> tuple[str, str] | None:
        for inbound in self.inbounds:
            for client in inbound.clients:
                if client is skip:
                    continue
                if client.email == email and client.sub_id and client.sub_key:
                    return client.sub_id, client.sub_key
        return None

    def client_of(self, email: str) -> Any:
        for inbound in self.inbounds:
            if not inbound.enable:
                continue
            for client in inbound.clients:
                if client.email == email:
                    return client
        return None

    def tunnel_base(self) -> str:
        host = canonical_tunnel_host(self.tunnel_host)
        return "https://" + host if self.tunnel_enabled and host else ""

    def public_base(self) -> str:
        return self.tunnel_base()

    def sub_url_host(self, fallback: str = "") -> str:
        if self.tunnel_host and not canonical_tunnel_host(self.tunnel_host):
            return ""
        return self.public_base() or self.address(fallback)

    def metric_parts(self) -> tuple[str, int]:
        text = str(self.metrics or "").strip()
        host, _, port = text.rpartition(":")
        if not port.isdigit():
            return "", 0
        return host, int(port)

    def resolve_ports(self, used: object) -> list[tuple[str, int, int]]:
        taken = {int(item) for item in used if str(item).strip().lstrip("-").isdigit()}
        own = set(int(item) for item in self.ports())
        moves: list[tuple[str, int, int]] = []
        host, metric_port = self.metric_parts()
        if metric_port and (metric_port in taken or metric_port in own):
            found = portguard.free_port(metric_port + 1, own | taken)
            if found and found != metric_port:
                self.metrics = "%s:%d" % (host or "127.0.0.1", found)
                moves.append(("metrics", metric_port, found))
                taken.add(found)
                own.add(found)
        for label, name in (("api", "api_port"), ("sub", "sub_port")):
            if name == "sub_port" and self.tunnel_host and (self.sub_enabled or self.tunnel_enabled):
                continue
            value = int(getattr(self, name) or 0)
            if value not in taken and value not in own:
                continue
            found = portguard.free_port(value + 1, own | taken)
            if not found or found == value:
                continue
            setattr(self, name, found)
            if name == "sub_port":
                self.sub_port = found
            moves.append((label, value, found))
            taken.add(found)
            own.add(found)
        return moves

    @staticmethod
    def subscription_route_revision(inbound: XrayInbound) -> str:
        settings = inbound.socks5.to_dict()
        settings.pop("active_mode", None)
        payload = {
            "id": inbound.id,
            "port": inbound.port,
            "tag": inbound.tag,
            "enabled": inbound.enable,
            "credential": inbound.clients[0].ident if inbound.clients else "",
            "socks5": settings,
        }
        return hashlib.sha256(json.dumps(payload, ensure_ascii=True, sort_keys=True).encode("ascii")).hexdigest()

    def update_subscription_route(self, inbound_id: object, route: Any, expected_revision: str = "") -> bool:
        inbound = self.inbound(inbound_id)
        if inbound is None or not inbound.enable:
            return False
        key = str(inbound.id)
        revision = self.subscription_route_revision(inbound)
        expected = expected_revision or getattr(route, "revision", "")
        if expected and expected != revision:
            return False
        previous = self.subscription_route_label(inbound, ignore_expiry=True)
        self.subscription_routes[key] = (revision, route if sub_names.route_is_fresh(route, monotonic()) else None)
        return previous != self.subscription_route_label(inbound)

    def invalidate_subscription_route(self, inbound_id: object) -> bool:
        return self.subscription_routes.pop(str(inbound_id), None) is not None

    def subscription_route_health(self, inbound: XrayInbound, *, ignore_expiry: bool = False, now: float | None = None) -> Any:
        cached = self.subscription_routes.get(str(inbound.id))
        route = cached[1] if cached is not None and cached[0] == self.subscription_route_revision(inbound) else None
        if not ignore_expiry and not sub_names.route_is_fresh(route, monotonic() if now is None else now):
            return None
        return route

    def subscription_route_label(self, inbound: XrayInbound, *, ignore_expiry: bool = False, now: float | None = None) -> sub_names.RouteLabel:
        route = self.subscription_route_health(inbound, ignore_expiry=ignore_expiry, now=now)
        return sub_names.route_label(route, proxy_configured=bool(inbound.socks5.enabled))

    def publication_link(self, inbound: XrayInbound, client: XrayClient, address: str, label: sub_names.RouteLabel) -> str:
        return sub_names.decorated_link(link_for(inbound, client, address, inbound.port), label, max_length=subs.MAX_LINK)

    def subscriptions(self, address: str = "") -> list[Subscription]:
        host = self.address(address)
        now = monotonic()
        order: list[str] = []
        links: dict[str, list[str]] = {}
        canon: dict[str, tuple[int, str, str]] = {}
        for inbound in self.inbounds:
            if not inbound.enable:
                continue
            label = self.subscription_route_label(inbound, now=now)
            for client in inbound.clients:
                if not client.sub_id or not client.sub_key:
                    continue
                if client.email not in links:
                    order.append(client.email)
                    links[client.email] = []
                    canon[client.email] = (inbound.id, client.sub_id, client.sub_key)
                if not host:
                    continue
                try:
                    link = self.publication_link(inbound, client, host, label)
                except XrayError:
                    link = ""
                if link:
                    links[client.email].append(link)
        out: list[Subscription] = []
        for email in order:
            inbound_id, sub_id, sub_key = canon[email]
            items = links[email]
            out.append(
                Subscription(
                    email=email,
                    inbound_id=inbound_id,
                    sub_id=sub_id,
                    sub_key=sub_key,
                    link=items[0] if items else "",
                    links=items,
                )
            )
        return out

    def subscription_of(self, email: str) -> Subscription | None:
        for item in self.subscriptions():
            if item.email == email:
                return item
        return None

    def rotate_subscription(self, email: str) -> Subscription | None:
        sub_id = gen_sub_segment()
        sub_key = gen_sub_segment()
        found = False
        for inbound in self.inbounds:
            for client in inbound.clients:
                if client.email == email:
                    client.sub_id = sub_id
                    client.sub_key = sub_key
                    found = True
        if not found:
            return None
        return self.subscription_of(email)

    def support_url(self) -> str:
        text = (self.sub_support_url or "").strip()
        if not text.startswith(("http://", "https://")):
            return ""
        return text[:200]

    def announce(self) -> str:
        return " ".join((self.sub_announce or "").split())[:200]

    def publication_items(self, address: str = "", *, now: float | None = None) -> list[tuple[str, sub_names.RouteLabel]]:
        host = self.address(address)
        if not host:
            return []
        now = monotonic() if now is None else now
        out: list[tuple[str, sub_names.RouteLabel]] = []
        seen: set[str] = set()
        for inbound in self.inbounds:
            if not inbound.enable:
                continue
            creds = inbound.clients if inbound.clients else [inbound.ensure_credential()]
            label = self.subscription_route_label(inbound, now=now)
            for client in creds:
                try:
                    link = self.publication_link(inbound, client, host, label)
                except XrayError:
                    continue
                if link and link not in seen:
                    seen.add(link)
                    out.append((link, label))
        return out

    def all_links(self, address: str = "") -> list[str]:
        return [link for link, _ in self.publication_items(address)]

    def client_configs(self, address: str = "", *, now: float | None = None) -> list[dict[str, Any]]:
        host = self.address(address)
        if not host:
            return []
        now = monotonic() if now is None else now
        out: list[dict[str, Any]] = []
        for inbound in self.inbounds:
            if not inbound.enable:
                continue
            creds = inbound.clients if inbound.clients else [inbound.ensure_credential()]
            label = self.subscription_route_label(inbound, now=now)
            for client in creds:
                try:
                    config = client_config(inbound, client, host, inbound.port)
                except XrayError:
                    continue
                try:
                    link = self.publication_link(inbound, client, host, label)
                    config["remarks"] = sub_names.link_remark(link) or sub_names.display_name(
                        _remark_suffix(inbound, client.email), label, sub_names.MAX_LINK_NAME,
                    )
                except XrayError:
                    config["remarks"] = sub_names.display_name(
                        _remark_suffix(inbound, client.email), label, sub_names.MAX_LINK_NAME,
                    )
                out.append(config)
        return out

    def aggregate_entry(self, address: str = "", extra_links: Any = None, refresh: int = 0, title: str = "") -> dict[str, Any]:
        now = monotonic()
        bundle = subs.aggregate(self, extra_links, address, self.sub_port, title=title, now=now)
        quotas: list[dict[str, int]] = []
        seen: set[str] = set()
        for client in self.only_client():
            usage = {"up": 0, "down": 0} if client.email in seen else self.usage_of(client.email)
            seen.add(client.email)
            quotas.append(subs.quota_of(client, usage))
        bundle.quotas = quotas
        entry = subs.entry_of(bundle, refresh or self.sub_refresh)
        entry["configs"] = self.client_configs(address, now=now)
        entry["support_url"] = self.support_url()
        entry["announce"] = self.announce()
        return entry

    def sub_registry(self, address: str = "", extra_links: Any = None, title: str = "") -> dict[str, Any]:
        bundle = self.aggregate_entry(address, extra_links, title=title)
        return {"port": safe_port(self.sub_port), "sub_id_len": SUB_SEGMENT_LEN, "entries": {bundle["path"].split("/")[1]: bundle}}

    def effective_access_log(self) -> str:
        if self.fail2ban_enabled and str(self.access_log or "").lower() == "none":
            return DEFAULT_ACCESS_LOG
        return self.access_log

    def effective_mask_address(self) -> str:
        if self.fail2ban_enabled:
            return ""
        return self.mask_address if self.mask_address in MASK_ADDRESSES else "half"

    def fail2ban_logpath(self, *, per_inbound: bool = True) -> str:
        access = self.effective_access_log()
        if per_inbound and any(item.enable for item in self.inbounds):
            if access not in {"", "none", DEFAULT_ACCESS_LOG}:
                return access
            return INBOUND_ACCESS_LOG_GLOB
        return access if access not in {"", "none"} else DEFAULT_ACCESS_LOG

    def to_config(self) -> str:
        return config_text(
            self.inbounds,
            self.log_level,
            self.effective_access_log(),
            self.error_log,
            self.api_enabled,
            self.api_port,
            self.metrics,
            self.dns_servers,
            tuple(sorted({0})),
            self.effective_mask_address(),
        )
