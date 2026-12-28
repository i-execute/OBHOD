from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import release_versions, releases
from .shell import LocalShell, ShellError, ShellOutput, agent_argv
from .socks5 import Socks5Config, Socks5Error, normalize_host

PROTO = 3
SCRIPT_REPO = "hackdiaz-dev/free-turn-proxy"
PORT_FLOOR = 1024
PORT_CEIL = 65535
MIN_VERSION = release_versions.FREETURN_MIN_VERSION
FALLBACK_VERSION = release_versions.FREETURN_FALLBACK_VERSION
RECOMMENDED_VERSION = FALLBACK_VERSION
DEFAULT_VERSION = FALLBACK_VERSION
RELEASE_URL = "https://github.com/hackdiaz-dev/free-turn-proxy/releases/download/{version}/{asset}"
SCRIPT_URL = RELEASE_URL
PINNED_SCRIPT_SHA256 = dict(release_versions.FREETURN_PINNED_SCRIPT_SHA256)
VERSION_CHOICES = ("latest", MIN_VERSION)
CHECKSUMS_ASSET = "checksums.txt"
CHECKSUMS_HOSTS = ("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")
CHECKSUMS_MAX = 512 * 1024
NAME_MAX = 32
LINK_MAX = 4096
LINKS_MAX = 4096
CHECKSUMS_TIMEOUT = 8.0
CHECKSUMS_OK_TTL = 3600.0
CHECKSUMS_FAIL_TTL = 300.0
CHECKSUMS_CACHE = {}
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
ASSET_BY_ARCH = {
    "x86_64": "server-linux-amd64",
    "amd64": "server-linux-amd64",
    "aarch64": "server-linux-arm64",
    "arm64": "server-linux-arm64",
    "armv7l": "server-linux-armv7",
    "armv7": "server-linux-armv7",
    "armv6l": "server-linux-armv7",
    "i686": "server-linux-386",
    "i386": "server-linux-386",
    "riscv64": "server-linux-riscv64",
}
METHODS = ("systemd", "docker")
BACKENDS = ("new", "external")
EGRESS_MODES = ("direct", "proxy")
MODES = ("udp", "tcp")
TRANSPORTS = ("auto", "udp", "tcp")
OBF_PROFILES = ("rtpopus3", "rtpopus2", "rtpopus", "none")
DNS_MODES = ("auto", "plain", "doh")
TARGETS = ("all", "freeturn", "wg")
DEFAULT_LISTEN_PORT = 56000
DEFAULT_WG_PORT = 51820
DEFAULT_WG_NET = "10.13.13.0/24"
INSTALL_DIR = "/opt/free-turn-proxy"
UNIT_NAME = "free-turn-proxy.service"
CONTAINER_NAME = "free-turn-proxy"
CLIENTS_FILE = INSTALL_DIR + "/auth/clients.json"
OWNER_NAME = "owner"
KCP_DEFAULTS = {
    "nodelay": 1,
    "interval": 20,
    "resend": 2,
    "nc": 1,
    "sndwnd": 512,
    "rcvwnd": 512,
    "mtu": 1200,
    "acknodelay": True,
}
LINK_PREFIX = "freeturn://"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
CID_RE = re.compile(r"^[0-9a-f]{32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
HOSTPORT_RE = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]{1,253}):(\d{1,5})$")

FT_ERROR_CODES = {
    "bad_arg": "wrong arguments for the install script",
    "wg_missing": "the wireguard tools are not installed on the server",
    "port_protected": "that port belongs to ssh or to another module, the guard will not touch it",
    "netstat_missing": "neither ss nor netstat is installed on the server",
    "needs_root": "the install script needs root on the server",
    "not_installed": "freeturn is not installed on the server",
    "unsupported_arch": "the server architecture is not supported by freeturn",
    "no_systemd": "systemd is missing on the server, choose the docker method",
    "docker_failed": "docker could not be installed or started",
    "download_failed": "the freeturn script or the release could not be downloaded",
    "digest_mismatch": "the freeturn script digest does not match the pinned one",
    "wg_unsupported": "the kernel has no wireguard support, use the external backend",
    "wg_install_failed": "wireguard tools could not be installed",
    "wg_conflict": "an existing wireguard setup conflicts with freeturn",
    "backend_locked": "the backend cannot be changed without a wireguard removal first",
    "port_busy": "the udp port is busy on the server",
    "subnet_conflict": "the wireguard subnet overlaps the host network",
    "subnet_full": "the wireguard subnet has no free address left",
    "host_unknown": "the public address could not be detected, set it by hand",
    "exists": "the object already exists",
    "not_found": "the object was not found",
    "owner_protected": "the owner client cannot be removed",
    "start_failed": "the core did not start",
    "internal": "internal error of the install script",
    "transport": "the transport to the install script failed",
    "proto_mismatch": "the install script protocol version does not match",
    "not_pinned": "this freeturn version has no pinned install script yet",
    "socks5_invalid": "the FreeTurn SOCKS5 settings are invalid",
    "socks5_unreachable": "the FreeTurn SOCKS5 endpoint or its UDP relay could not be verified",
    "proxy_unavailable": "the FreeTurn transparent proxy could not be started safely",
    "policy_conflict": "the FreeTurn policy-routing resources conflict with existing system rules",
    "conntrack_unavailable": "the selected FreeTurn connection state could not be safely cleared; install or check conntrack",
}

REMOTE_DIR = Path(__file__).resolve().parent.parent
AGENT_PATH = REMOTE_DIR / "Storage" / "remote" / "freeturn_agent.py"
SCRIPT_B64_PATH = REMOTE_DIR / "Storage" / "remote" / "freeturn_install.b64"


class FtError(Exception):
    def __init__(self, message: str, code: str = "internal") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


def agent_code() -> str:
    try:
        source = AGENT_PATH.read_text(encoding="utf-8")
    except OSError as exc:
        raise FtError(f"the freeturn script is missing next to the bot: {exc}", "internal") from None
    source = release_versions.embed_agent_config("freeturn", source)
    try:
        packed = "".join(SCRIPT_B64_PATH.read_text(encoding="ascii").split())
    except OSError:
        packed = ""
    if packed:
        source = source.replace('BUNDLED_INSTALL_B64 = ""', 'BUNDLED_INSTALL_B64 = "%s"' % packed, 1)
    return source


def normalize_version(version: str = "") -> str:
    text = str(version or "").strip().lower()
    if text in {"", "default", "latest", "auto"}:
        return "latest"
    if text == "local":
        return "local"
    return text if text.startswith("v") else "v" + text


def checksums_url(version: str = FALLBACK_VERSION) -> str:
    tag = version if version.startswith("v") else "v" + version
    return RELEASE_URL.format(version=tag, asset=CHECKSUMS_ASSET)


def allowed_checksums_url(url: str) -> bool:
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    return (
        parts.scheme == "https"
        and (parts.hostname or "").lower() in CHECKSUMS_HOSTS
        and not parts.username
        and not parts.password
        and port in (None, 443)
    )


class ChecksumsRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not allowed_checksums_url(newurl):
            raise ValueError("the FreeTurn checksum redirect is not allowed")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_checksums_url(request: urllib.request.Request, timeout: float):
    opener = urllib.request.build_opener(ChecksumsRedirect)
    return opener.open(request, timeout=timeout)


def digest_of_checksums(body: bytes) -> str:
    try:
        text = body.decode("utf-8", "replace")
    except (UnicodeDecodeError, AttributeError):
        return ""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2 or parts[1] != "install.sh":
            continue
        value = parts[0].strip().lower()
        if DIGEST_RE.match(value):
            return value
    return ""


def fetch_release_digest(version: str, timeout: float = CHECKSUMS_TIMEOUT) -> str:
    url = checksums_url(version)
    if not allowed_checksums_url(url):
        return ""
    request = urllib.request.Request(url, headers={"User-Agent": "obhod-releases/1"})
    try:
        with open_checksums_url(request, timeout=timeout) as response:
            if not allowed_checksums_url(response.geturl()):
                return ""
            body = response.read(CHECKSUMS_MAX + 1)
    except (OSError, ValueError):
        return ""
    if len(body) > CHECKSUMS_MAX:
        return ""
    return digest_of_checksums(body)


def release_digest(version: str) -> str:
    tag = version if version.startswith("v") else "v" + version
    if tag in PINNED_SCRIPT_SHA256:
        return PINNED_SCRIPT_SHA256[tag]
    hit = CHECKSUMS_CACHE.get(tag)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    digest = fetch_release_digest(tag)
    CHECKSUMS_CACHE[tag] = (time.monotonic() + (CHECKSUMS_OK_TTL if digest else CHECKSUMS_FAIL_TTL), digest)
    return digest


def require_supported_version(tag: str) -> None:
    if not re.fullmatch(r"v\d{1,6}\.\d{1,6}\.\d{1,6}", tag):
        raise FtError("the version must be latest or vX.Y.Z", "bad_arg")
    if tuple(map(int, tag[1:].split("."))) < tuple(map(int, MIN_VERSION[1:].split("."))):
        raise FtError("freeturn %s is below the minimum %s" % (tag, MIN_VERSION), "bad_arg")


def resolve_version(version: str = "", lookup: object = None, digest_lookup: object = None) -> tuple[str, str]:
    tag = normalize_version(version)
    if tag == "local":
        return FALLBACK_VERSION, "local"
    if tag != "latest":
        require_supported_version(tag)
        if tag not in PINNED_SCRIPT_SHA256:
            raise FtError("freeturn %s has no pinned install script yet" % tag, "not_pinned")
        return tag, "pinned"
    found, reason = (lookup or (lambda repo: releases.latest_tag(repo)))(SCRIPT_REPO)
    if not found:
        return FALLBACK_VERSION, "fallback"
    require_supported_version(found)
    if found in PINNED_SCRIPT_SHA256 or (digest_lookup or release_digest)(found):
        return found, "api"
    raise FtError("freeturn %s has no published install script digest" % found, "not_pinned")


def script_url(version: str = DEFAULT_VERSION) -> str:
    tag = version if version.startswith("v") else "v" + version
    return SCRIPT_URL.format(version=tag, asset="install.sh")


def script_digest(version: str = DEFAULT_VERSION, digest_lookup: object = None) -> str:
    tag = version if version.startswith("v") else "v" + version
    if tag in PINNED_SCRIPT_SHA256:
        return PINNED_SCRIPT_SHA256[tag]
    return (digest_lookup or release_digest)(tag)


def asset_of_arch(arch: str) -> str:
    return ASSET_BY_ARCH.get(str(arch or "").strip().lower(), "")


def core_url(version: str, arch: str) -> str:
    asset = asset_of_arch(arch)
    if not asset:
        return ""
    return RELEASE_URL.format(version=version if version.startswith("v") else "v" + version, asset=asset)


def is_port(value: object) -> bool:
    text = str(value if value is not None else "").strip()
    if not text.isdigit():
        return False
    return 1 <= int(text) <= 65535


def random_listen_port(exclude: set[int] | None = None) -> int:
    blocked = {22, 2222} | {int(item) for item in (exclude or set()) if isinstance(item, int)}
    for _ in range(64):
        candidate = 56000 + secrets.randbelow(1000)
        if candidate not in blocked:
            return candidate
    return 56000 + secrets.randbelow(1000)


def valid_cidr(value: str) -> bool:
    text = str(value or "").strip()
    if "/" not in text:
        return False
    address, _, size = text.partition("/")
    if not size.isdigit():
        return False
    prefix = int(size)
    octets = address.split(".")
    if len(octets) != 4:
        return False
    numbers = []
    for item in octets:
        if not item.isdigit() or not 0 <= int(item) <= 255:
            return False
        numbers.append(int(item))
    if prefix < 16 or prefix > 29:
        return False
    if prefix == 24 and numbers[3] != 0:
        return False
    if prefix == 16 and (numbers[2] != 0 or numbers[3] != 0):
        return False
    return True


def valid_hex64(value: str) -> bool:
    return bool(HEX64_RE.match(str(value or "").strip().lower()))


def valid_name(value: str) -> bool:
    return bool(NAME_RE.match(str(value or "").strip()))


def valid_host(value: str) -> bool:
    text = str(value or "").strip()
    if not text or len(text) > 253:
        return False
    return bool(HOST_RE.match(text))


def valid_hostport(value: str) -> bool:
    match = HOSTPORT_RE.match(str(value or "").strip())
    if not match:
        return False
    return is_port(match.group(2))


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64url(text: str) -> bytes:
    token = str(text or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]+", token):
        raise FtError("the link payload is not base64url", "bad_link")
    try:
        return base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    except (ValueError, TypeError):
        raise FtError("the link payload cannot be decoded", "bad_link") from None


@dataclass
class FtGuard:
    port: int = 0
    proto: str = "udp"
    backend: str = ""
    mode: str = "unknown"
    rules: int = 0
    cidrs: int = 0

    @staticmethod
    def from_dict(raw: dict[str, Any] | None) -> "FtGuard":
        data = dict(raw or {})
        return FtGuard(
            port=int(data.get("port", 0) or 0),
            proto=str(data.get("proto", "udp") or "udp"),
            backend=str(data.get("backend", "") or ""),
            mode=str(data.get("mode", "unknown") or "unknown"),
            rules=int(data.get("rules", 0) or 0),
            cidrs=int(data.get("cidrs", 0) or 0),
        )


@dataclass
class FtResponse:
    result: str = "err"
    code: str = ""
    msg: str = ""
    stage: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    logs: list[str] = field(default_factory=list)
    proto: int = PROTO

    @property
    def ok(self) -> bool:
        return self.result == "ok"

    def raise_for_status(self) -> None:
        if self.ok:
            return
        text = self.msg or FT_ERROR_CODES.get(self.code, self.code) or "unknown error"
        if self.stage and self.code not in {"bad_arg", "proto_mismatch"}:
            text = "%s (stage %s)" % (text, self.stage)
        raise FtError(text, self.code or "internal")


def parse_response(text: str) -> FtResponse:
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", "replace")
    if text is None:
        text = ""
    else:
        text = str(text)
    payload = ""
    for line in (text or "").splitlines():
        token = line.strip()
        if token.startswith("{") and token.endswith("}"):
            payload = token
    if not payload:
        raise FtError((text or "").strip()[:400] or "the install script returned no answer", "transport")
    try:
        raw = json.loads(payload)
    except ValueError:
        raise FtError("the answer is not parseable: %s" % payload[:200], "transport") from None
    if not isinstance(raw, dict):
        raise FtError("the answer is not an object", "transport")
    response = FtResponse(
        result=str(raw.get("result", "err")),
        code=str(raw.get("code", "") or ""),
        msg=str(raw.get("msg", "") or ""),
        stage=str(raw.get("stage", "") or ""),
        data=raw.get("data") if isinstance(raw.get("data"), dict) else {},
        logs=[str(item)[:400] for item in raw.get("logs") or []][-200:],
        proto=int(raw.get("proto", 0) or 0),
    )
    if response.proto != PROTO:
        raise FtError("the install script speaks protocol %s and the bot expects %s" % (response.proto, PROTO), "proto_mismatch")
    return response


@dataclass
class FtConfig:
    method: str = "systemd"
    backend: str = "new"
    connect: str = ""
    host: str = ""
    listen_port: int = DEFAULT_LISTEN_PORT
    wg_port: int = DEFAULT_WG_PORT
    wg_net: str = DEFAULT_WG_NET
    mode: str = "udp"
    transport: str = "auto"
    obf_profile: str = "rtpopus3"
    version: str = "latest"
    egress: str = "direct"
    socks5: Socks5Config = field(default_factory=Socks5Config)

    @property
    def effective_egress(self) -> str:
        if self.egress != "proxy":
            return "direct"
        mode = self.socks5.effective_mode
        if mode == "direct" and (not self.socks5.enabled or self.socks5.fallback_enabled is not True):
            return "proxy"
        return mode

    def check(self) -> "FtConfig":
        if self.method not in METHODS:
            raise FtError("the install method must be systemd or docker", "bad_arg")
        if self.backend not in BACKENDS:
            raise FtError("the backend must be new or external", "bad_arg")
        if self.egress not in EGRESS_MODES:
            raise FtError("the egress mode must be direct or proxy", "bad_arg")
        if self.mode not in MODES:
            raise FtError("the mode must be udp or tcp", "bad_arg")
        if self.transport not in TRANSPORTS:
            raise FtError("the turn transport must be auto, tcp or udp", "bad_arg")
        if self.obf_profile not in OBF_PROFILES:
            raise FtError("the obfuscation profile is unknown", "bad_arg")
        if not is_port(self.listen_port):
            raise FtError("the listen port is out of range", "bad_arg")
        if self.backend == "new" and self.mode == "tcp":
            raise FtError("the tcp mode needs an external backend", "bad_arg")
        if self.backend == "new":
            if not is_port(self.wg_port):
                raise FtError("the wireguard port is out of range", "bad_arg")
            if not valid_cidr(self.wg_net):
                raise FtError("the wireguard subnet must be a /16 to /29 network address", "bad_arg")
        elif not valid_hostport(self.connect):
            raise FtError("the external endpoint must look like host:port", "bad_arg")
        self.check_egress()
        if self.host and not valid_host(self.host):
            raise FtError("the public address is not usable", "bad_arg")
        if self.connect and not valid_hostport(self.connect):
            raise FtError("the external endpoint must look like host:port", "bad_arg")
        tag = normalize_version(self.version)
        if tag == "latest" or tag == "local":
            return self
        require_supported_version(tag)
        if tag not in PINNED_SCRIPT_SHA256:
            raise FtError(FT_ERROR_CODES["not_pinned"], "not_pinned")
        return self

    def check_egress(self) -> "FtConfig":
        if self.egress not in EGRESS_MODES:
            raise FtError("the egress mode must be direct or proxy", "bad_arg")
        if self.egress == "proxy":
            if self.backend != "new" or self.method != "systemd":
                raise FtError("SOCKS5 egress requires the plan's systemd and WireGuard backends", "socks5_invalid")
            try:
                network = ipaddress.ip_network(str(self.wg_net), strict=True)
            except ValueError:
                raise FtError("the SOCKS5 plan needs a canonical WireGuard IPv4 subnet", "socks5_invalid") from None
            if network.version != 4 or not 16 <= network.prefixlen <= 29:
                raise FtError("the SOCKS5 plan needs a WireGuard IPv4 subnet from /16 to /29", "socks5_invalid")
            self.socks5.enabled = True
            try:
                self.socks5.validate()
            except Socks5Error:
                raise FtError("the SOCKS5 endpoint settings are invalid", "socks5_invalid") from None
        return self

    def free_port(self, used: list[int]) -> "FtConfig":
        taken = {int(item) for item in used}
        port = min(max(int(self.listen_port), PORT_FLOOR), PORT_CEIL)
        for _ in range(PORT_CEIL - PORT_FLOOR + 1):
            if port not in taken:
                self.listen_port = port
                return self
            port = PORT_FLOOR if port >= PORT_CEIL else port + 1
        raise FtError("there is no free port left for the tunnel", "bad_arg")

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "backend": self.backend,
            "connect": self.connect,
            "host": self.host,
            "listen_port": int(self.listen_port),
            "wg_port": int(self.wg_port),
            "wg_net": self.wg_net,
            "mode": self.mode,
            "transport": self.transport,
            "obf_profile": self.obf_profile,
            "version": self.version,
            "egress": self.egress,
            "socks5": self.socks5.to_dict(),
        }

    @property
    def port(self) -> int:
        return int(self.listen_port)

    @port.setter
    def port(self, value: int) -> None:
        self.listen_port = int(value)

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "FtConfig":
        data = raw or {}
        method = str(data.get("method", "systemd") or "systemd")
        backend = str(data.get("backend", "new") or "new")
        mode = str(data.get("mode", "udp") or "udp")
        transport = str(data.get("transport", "auto") or "auto").strip().lower()
        obf = str(data.get("obf_profile", "rtpopus3") or "rtpopus3")
        egress = data.get("egress", "direct")
        if egress not in EGRESS_MODES:
            raise FtError(FT_ERROR_CODES["socks5_invalid"], "socks5_invalid")
        socks5 = Socks5Config.from_dict(data.get("socks5"))
        socks5.enabled = egress == "proxy"
        return cls(
            method=method if method in METHODS else "systemd",
            backend=backend if backend in BACKENDS else "new",
            connect=str(data.get("connect", "") or ""),
            host=str(data.get("host", "") or "")[:253],
            listen_port=int(data.get("listen_port", DEFAULT_LISTEN_PORT) or DEFAULT_LISTEN_PORT),
            wg_port=int(data.get("wg_port", DEFAULT_WG_PORT) or DEFAULT_WG_PORT),
            wg_net=str(data.get("wg_net", DEFAULT_WG_NET) or DEFAULT_WG_NET),
            mode=mode if mode in MODES else "udp",
            transport=transport if transport in TRANSPORTS else "auto",
            obf_profile=obf if obf in OBF_PROFILES else "rtpopus3",
            version=str(data.get("version", "latest") or "latest")[:24],
            egress=egress,
            socks5=socks5,
        )

    def server_argv(self) -> list[str]:
        out = [
            "--method=%s" % self.method,
            "--backend=%s" % self.backend,
            "--listen-port=%d" % int(self.listen_port),
            "--mode=%s" % self.mode,
            "--obf-profile=%s" % self.obf_profile,
            "--version=%s" % self.version,
        ]
        if self.backend == "new":
            out.insert(3, "--wg-port=%d" % int(self.wg_port))
            out.insert(4, "--wg-net=%s" % self.wg_net)
        if self.host:
            out.append("--host=%s" % self.host)
        if self.connect:
            out.append("--connect=%s" % self.connect)
        if self.mode == "tcp":
            for kcp_key in ("nodelay", "interval", "resend", "nc", "sndwnd", "rcvwnd", "mtu"):
                out.append("--kcp-%s=%d" % (kcp_key, int(KCP_DEFAULTS[kcp_key])))
            out.append("--kcp-acknodelay=%s" % ("true" if KCP_DEFAULTS["acknodelay"] else "false"))
        return out


@dataclass
class FtClient:
    name: str = ""
    client_id: str = ""
    owner: bool = False
    ip: str = ""
    pub: str = ""
    handshake: int = 0

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "FtClient":
        data = raw or {}
        name = str(data.get("name", "") or "")[:NAME_MAX]
        if name and not valid_name(name):
            name = ""
        cid = str(data.get("client_id", "") or "").strip().lower()
        return cls(
            name=name,
            client_id=cid if CID_RE.match(cid) else "",
            owner=bool(data.get("self", False)),
            ip=str(data.get("ip", "") or "")[:45],
            pub=str(data.get("pub", "") or "")[:64],
            handshake=int(data.get("hs", 0) or 0),
        )


@dataclass
class FtShare:
    backend: str = ""
    host: str = ""
    port: int = 0
    mode: str = ""
    obf_profile: str = ""
    key_present: bool = False

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "FtShare":
        data = raw or {}
        key = str(data.get("obf_key", "") or "")
        return cls(
            backend=str(data.get("backend", "") or "")[:16],
            host=str(data.get("host", "") or "")[:253],
            port=int(data.get("port", 0) or 0),
            mode=str(data.get("mode", "") or "")[:8],
            obf_profile=str(data.get("obf_profile", "") or "")[:16],
            key_present=valid_hex64(key) or bool(data.get("key_present", False)),
        )

    def peer(self) -> str:
        if not self.host or not self.port:
            return ""
        return "%s:%d" % (self.host, int(self.port))


def endpoint_proof(expected: Socks5Config | None) -> bytes | None:
    if expected is None or expected.effective_mode != "proxy":
        return None
    nonce = secrets.token_hex(16)
    try:
        fields = [nonce, normalize_host(expected.host), int(expected.port), expected.username, expected.password]
        payload = json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    except (Socks5Error, ValueError, TypeError, UnicodeError):
        raise FtError(FT_ERROR_CODES["socks5_invalid"], "socks5_invalid") from None
    return json.dumps({"nonce": nonce, "digest": hashlib.sha256(payload).hexdigest()}, separators=(",", ":")).encode("ascii")


def safe_egress_status(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or not isinstance(value.get("mode"), str) or value["mode"] not in {"direct", "proxy", "blocked", "mismatch"}:
        return {}
    result = {
        "mode": value["mode"],
        "ready": value["mode"] == "direct" and value.get("ready") is True,
        "udp_supported": value.get("udp_supported") if isinstance(value.get("udp_supported"), bool) else None,
    }
    if result["mode"] == "direct" and result["ready"] and value.get("ipv4_only") is True:
        result["ipv4_only"] = True
    if result["mode"] != "direct" and isinstance(value.get("host"), str) and type(value.get("port")) is int and 1 <= value["port"] <= 65535:
        try:
            host = normalize_host(value["host"])
        except Socks5Error:
            return result
        result.update(host=host, port=value["port"])
        if type(value.get("auth")) is bool:
            result["auth"] = value["auth"]
    if result["mode"] == "proxy" and type(value.get("endpoint_verified")) is bool:
        result["endpoint_verified"] = value["endpoint_verified"]
        result["ready"] = (value.get("ready") is True and value["endpoint_verified"] is True
                           and "host" in result and "port" in result and "auth" in result and result["udp_supported"] is not None)
    return result


def verified_proxy_endpoint(status: dict[str, Any], config: Socks5Config) -> bool:
    try:
        return (status.get("mode") == "proxy" and status.get("ready") is True and status.get("endpoint_verified") is True
                and normalize_host(status.get("host")) == normalize_host(config.host) and status.get("port") == config.port
                and type(status.get("port")) is int and type(status.get("auth")) is bool
                and status["auth"] == bool(config.username and config.password)
                and (config.udp_supported is None or status.get("udp_supported") is config.udp_supported))
    except (Socks5Error, ValueError, TypeError):
        return False


@dataclass
class FtState:
    installed: bool = False
    running: bool = False
    listening: bool = False
    listen_ports: list[int] = field(default_factory=list)
    euid: int = -1
    arch: str = ""
    method: str = ""
    version: str = ""
    config: FtConfig = field(default_factory=FtConfig)
    key_present: bool = False
    configured: bool = False
    links: dict[str, str] = field(default_factory=dict)
    egress_status: dict[str, Any] = field(default_factory=dict)

    def remember(self, name: str, link: str) -> None:
        key = str(name or "").strip()
        if not key or len(key) > NAME_MAX or not valid_name(key):
            return
        text = str(link or "").strip()
        if not key or not text or not text.startswith("freeturn://"):
            return
        self.links[key] = text[:LINK_MAX]
        while len(self.links) > LINKS_MAX:
            self.links.pop(next(iter(self.links)))

    def link_values(self) -> list[str]:
        return [text for text in self.links.values() if text.startswith("freeturn://")]

    def active_listen_ports(self) -> list[int]:
        if not self.installed or not self.running or not self.listening:
            return []
        out: list[int] = []
        for value in self.listen_ports:
            if is_port(value) and int(value) not in out:
                out.append(int(value))
        return out

    def to_dict(self) -> dict[str, Any]:
        ports: list[int] = []
        for value in self.listen_ports:
            if is_port(value) and int(value) not in ports:
                ports.append(int(value))
        status = safe_egress_status(self.egress_status)
        status.pop("endpoint_verified", None)
        if status.get("mode") == "proxy":
            status["ready"] = False
        return {
            "installed": bool(self.installed),
            "running": bool(self.running),
            "listening": bool(self.listening),
            "listen_ports": ports if self.listening else [],
            "euid": int(self.euid),
            "arch": self.arch,
            "method": self.method,
            "version": self.version,
            "config": self.config.to_dict(),
            "key_present": bool(self.key_present),
            "transport_schema": 3,
            "links": {str(key)[:NAME_MAX]: str(value)[:LINK_MAX] for key, value in list(self.links.items())[:LINKS_MAX]},
            "egress_status": status,
        }

    @property
    def root(self) -> bool:
        return int(self.euid) == 0

    @property
    def asset(self) -> str:
        return asset_of_arch(self.arch)

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> "FtState":
        data = raw or {}
        config = FtConfig.from_dict(data.get("config"))
        schema = int(data.get("transport_schema", 0) or 0)
        if schema < 3:
            config.transport = "auto"
        cfg_key = str((data.get("config") or {}).get("obf_key", "") or "")
        top_key = str(data.get("obf_key", "") or "")
        owner = data.get("owner") if isinstance(data.get("owner"), dict) else {}
        links: dict[str, str] = {}
        if isinstance(data.get("links"), dict):
            for name, value in list((data.get("links") or {}).items())[:LINKS_MAX]:
                text = str(value)[:LINK_MAX]
                if not text.startswith("freeturn://"):
                    continue
                if schema < 3:
                    text = rewrite_link_transport(text, config.transport)
                links[str(name)[:NAME_MAX]] = text
        owner_link = str(owner.get("link", "") or "").strip()[:LINK_MAX]
        if owner_link.startswith("freeturn://"):
            links[OWNER_NAME] = complete_link(owner_link, config)
        installed = bool(data.get("installed", False) or owner_link)
        running = bool(data.get("running", False))
        listening = bool(data.get("listening", False))
        raw_ports = data.get("listen_ports") if isinstance(data.get("listen_ports"), list) else []
        listen_ports: list[int] = []
        for value in raw_ports:
            if is_port(value) and int(value) not in listen_ports:
                listen_ports.append(int(value))
        egress_status = safe_egress_status(data.get("egress_status"))
        return cls(
            installed=installed,
            running=running,
            listening=listening,
            listen_ports=listen_ports,
            euid=int(data.get("euid", -1) or -1),
            arch=str(data.get("arch", "") or "")[:24],
            method=str(data.get("method", "") or "")[:16],
            version=str(data.get("version", "") or "")[:32],
            config=config,
            key_present=valid_hex64(cfg_key) or valid_hex64(top_key) or bool(data.get("key_present", False)),
            configured=bool((data.get("config") or {}) and data.get("config")),
            links=links,
            egress_status=egress_status,
        )


class FtControl:
    def __init__(self, shell: LocalShell | None = None, timeout: float = 300.0, version: str = "latest") -> None:
        self.shell = shell or LocalShell()
        self.timeout = float(timeout)
        self.version = version

    def script_flags(self, version: str = "") -> tuple[list[str], str]:
        tag, _source = resolve_version(version or self.version)
        out = ["--script-url=%s" % script_url(tag)]
        digest = script_digest(tag)
        if digest:
            out.append("--script-sha256=%s" % digest)
        return out, tag

    def plan_argv(self, argv: list[str], version: str = "") -> list[str]:
        requested = ""
        for item in argv:
            if item.startswith("--version="):
                requested = item.split("=", 1)[1]
                break
        chosen = version or requested or self.version
        flags, tag = self.script_flags(chosen)
        keep = normalize_version(chosen) == "local"
        items = [item for item in argv if not item.startswith("--version=")]
        if requested:
            items.append("--version=%s" % ("local" if keep else tag))
        return items + flags

    async def call(
        self,
        argv: list[str],
        timeout: float | None = None,
        version: str = "",
        stdin: bytes | None = None,
    ) -> FtResponse:
        try:
            planned = await asyncio.to_thread(self.plan_argv, argv, version)
            out: ShellOutput = await self.shell.run_argv(
                agent_argv(planned, agent_code()),
                stdin=stdin,
                timeout=timeout or self.timeout,
            )
        except ShellError as exc:
            raise FtError(exc.message, "transport") from None
        return parse_response(out.text)

    async def firewall(self, mode: str, port: int, cidrs: str = "", proto: str = "udp", timeout: float = 300.0, keep: str = "") -> FtGuard:
        argv = ["fw-guard", "--mode=%s" % mode, "--port=%d" % int(port), "--proto=%s" % str(proto or "udp")]
        if cidrs:
            argv.append("--cidrs=%s" % cidrs)
        if keep:
            argv.append("--keep=%s" % keep)
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(argv, agent_code()), timeout=timeout)
        except ShellError as exc:
            raise FtError(exc.message, "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        return FtGuard.from_dict(response.data)

    async def net_scan(self, target: str, ports: list[int], timeout: float = 240.0) -> dict[str, Any]:
        text = str(target or "").strip()
        if not text or len(text) > 253 or any(char in text for char in " \n\r\t;|&`$"):
            raise FtError("the scan target is not usable", "bad_arg")
        clean = []
        for item in ports or []:
            try:
                number = int(item)
            except (TypeError, ValueError):
                raise FtError("a port must be a number", "bad_arg") from None
            if not 1 <= number <= 65535:
                raise FtError("a port must be between 1 and 65535", "bad_arg")
            clean.append(number)
        if not clean or len(clean) > 128:
            raise FtError("the port list is empty or too long", "bad_arg")
        argv = ["net-scan", "--target=%s" % text, "--ports=%s" % ",".join(str(item) for item in sorted(set(clean)))]
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(argv, agent_code()), timeout=timeout)
        except ShellError as exc:
            raise FtError(exc.message, "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        return dict(response.data or {})

    async def net_ports(self, keep: str = "", timeout: float = 60.0) -> dict[str, Any]:
        clean = []
        for item in str(keep or "").split(","):
            text = item.strip()
            if not text:
                continue
            if not text.isdigit() or not 1 <= int(text) <= 65535:
                raise FtError("a kept port must be a number between 1 and 65535", "bad_arg")
            clean.append(text)
        argv = ["net-ports"]
        if clean:
            argv.append("--keep=%s" % ",".join(clean[:64]))
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(argv, agent_code()), timeout=timeout)
        except ShellError as exc:
            raise FtError(exc.message, "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        return dict(response.data or {})

    async def net_trace(self, target: str, hops: int = 12, timeout: float = 180.0) -> dict[str, Any]:
        text = str(target or "").strip()
        if not text or len(text) > 253 or any(char in text for char in " \n\r\t;|&`$"):
            raise FtError("the trace target is not usable", "bad_arg")
        try:
            count = int(hops)
        except (TypeError, ValueError):
            raise FtError("the hop count must be a number", "bad_arg") from None
        if not 1 <= count <= 20:
            raise FtError("the hop count must be between 1 and 20", "bad_arg")
        argv = ["net-trace", "--target=%s" % text, "--hops=%d" % count]
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(argv, agent_code()), timeout=timeout)
        except ShellError as exc:
            raise FtError(exc.message, "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        return dict(response.data or {})

    async def scripts_list(self, timeout: float = 90.0) -> list[dict[str, Any]]:
        argv = ["scripts-list"]
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(argv, agent_code()), timeout=timeout)
        except ShellError as exc:
            raise FtError(exc.message, "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        return [item for item in response.data.get("files") or [] if isinstance(item, dict)]

    async def scripts_probe(self, url: str, timeout: float = 120.0) -> dict[str, Any]:
        text = str(url or "").strip()
        if not text.startswith("https://github.com/") and not text.startswith("https://raw.githubusercontent.com/"):
            raise FtError("the script address must be https on github", "bad_arg")
        if len(text) > 300 or any(char in text for char in " \n\r\t"):
            raise FtError("the script address is not usable", "bad_arg")
        argv = ["scripts-probe", "--url=%s" % text]
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(argv, agent_code()), timeout=timeout)
        except ShellError as exc:
            raise FtError(exc.message, "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        return dict(response.data or {})

    async def scripts_fetch(self, url: str, digest: str = "", timeout: float = 180.0) -> dict[str, Any]:
        text = str(url or "").strip()
        if not text.startswith("https://github.com/") and not text.startswith("https://raw.githubusercontent.com/"):
            raise FtError("the script address must be https on github", "bad_arg")
        if len(text) > 300 or any(char in text for char in " \n\r\t"):
            raise FtError("the script address is not usable", "bad_arg")
        clean = str(digest or "").strip().lower()
        if clean and not re.fullmatch(r"[0-9a-f]{64}", clean):
            raise FtError("the script digest is not hexadecimal", "bad_arg")
        argv = ["scripts-fetch", "--url=%s" % text]
        if clean:
            argv.append("--sha256=%s" % clean)
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(argv, agent_code()), timeout=timeout)
        except ShellError as exc:
            raise FtError(exc.message, "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        return dict(response.data or {})

    async def wg_peers(self, iface: str = "all", timeout: float = 60.0) -> tuple[list[dict[str, Any]], list[str]]:
        name = str(iface or "all").strip().lower()
        if name not in {"all"} and not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", name):
            raise FtError("the interface name is not usable", "bad_arg")
        argv = ["wg-peers", "--iface=%s" % (name or "all")]
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(argv, agent_code()), timeout=timeout)
        except ShellError as exc:
            raise FtError(exc.message, "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        rows = [item for item in response.data.get("peers") or [] if isinstance(item, dict)]
        names = [str(item) for item in response.data.get("interfaces") or []]
        return rows, names

    async def network_probe(self, expected: Socks5Config | None = None) -> FtState:
        proof = endpoint_proof(expected)
        argv = ["egress-status"] + (["--verify-endpoint"] if proof is not None else [])
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(argv, agent_code()), stdin=proof, timeout=120.0)
        except ShellError:
            raise FtError(FT_ERROR_CODES["transport"], "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        return FtState.from_dict(response.data)

    async def probe(self, expected: Socks5Config | None = None) -> FtState:
        proof = endpoint_proof(expected)
        response = await self.call(["probe"] + (["--verify-endpoint"] if proof is not None else []), timeout=120, stdin=proof)
        response.raise_for_status()
        return FtState.from_dict(response.data)

    async def apply(self, config: FtConfig, update: bool = False, obf_key: str = "") -> FtState:
        config.check()
        argv = ["apply"] + config.server_argv()
        if obf_key:
            if not valid_hex64(obf_key):
                raise FtError("the obfuscation key must be 64 hexadecimal characters", "bad_arg")
            argv.append("--obf-key=%s" % obf_key.strip().lower())
        if update:
            argv.append("--update")
        effective = config.effective_egress
        if effective == "off":
            raise FtError(FT_ERROR_CODES["proxy_unavailable"], "proxy_unavailable")
        runtime_request: dict[str, Any] = {"mode": effective}
        if effective == "proxy":
            runtime_request["wg_net"] = config.wg_net
            runtime_request["socks5"] = config.socks5.to_dict()
        elif config.egress == "proxy":
            runtime_request["ipv4_only"] = True
        runtime_input = json.dumps(runtime_request, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        response = await self.call(argv, timeout=max(self.timeout, 900.0), stdin=runtime_input)
        response.raise_for_status()
        raw = dict(response.data or {})
        def verified(state: FtState) -> FtState:
            status = state.egress_status
            if effective == "proxy" and not verified_proxy_endpoint(status, config.socks5):
                raise FtError(FT_ERROR_CODES["proxy_unavailable"], "proxy_unavailable")
            if effective == "direct" and config.egress == "proxy" and (status.get("mode") != "direct" or status.get("ready") is not True or status.get("ipv4_only") is not True):
                raise FtError(FT_ERROR_CODES["proxy_unavailable"], "proxy_unavailable")
            return state
        if "installed" not in raw:
            probed = await self.probe(config.socks5 if effective == "proxy" else None)
            owner = raw.get("owner") if isinstance(raw.get("owner"), dict) else {}
            owner_link = str(owner.get("link", "") or "").strip()
            if owner_link.startswith("freeturn://"):
                probed.remember(OWNER_NAME, complete_link(owner_link, config))
            if valid_hex64(str(raw.get("obf_key", "") or "")):
                probed.key_present = True
            return verified(probed)
        if not raw.get("config"):
            raw["config"] = config.to_dict()
        return verified(FtState.from_dict(raw))

    async def set_egress(self, config: FtConfig) -> dict[str, Any]:
        config.check_egress()
        effective = config.effective_egress
        if effective == "off":
            await self.block_egress()
            return {"mode": "blocked", "ready": False, "udp_supported": None}
        request: dict[str, Any] = {"mode": effective}
        if effective == "proxy":
            if not isinstance(config.socks5.udp_supported, bool):
                raise FtError(FT_ERROR_CODES["socks5_unreachable"], "socks5_unreachable")
            request["wg_net"] = config.wg_net
            request["socks5"] = config.socks5.to_dict()
        elif config.egress == "proxy":
            request["ipv4_only"] = True
        body = json.dumps(request, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(["egress"], agent_code()), stdin=body, timeout=max(self.timeout, 300.0))
        except ShellError:
            raise FtError(FT_ERROR_CODES["transport"], "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        result = response.data.get("egress_status")
        if (not isinstance(result, dict) or result.get("mode") != effective or result.get("ready") is not True
                or effective == "direct" and config.egress == "proxy" and result.get("ipv4_only") is not True
                or effective == "proxy" and not verified_proxy_endpoint(result, config.socks5)):
            raise FtError(FT_ERROR_CODES["proxy_unavailable"], "proxy_unavailable")
        return safe_egress_status(result)

    async def block_egress(self) -> None:
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(["egress-block"], agent_code()), timeout=max(self.timeout, 300.0))
        except ShellError:
            raise FtError(FT_ERROR_CODES["transport"], "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        status = response.data.get("egress_status")
        if not isinstance(status, dict) or status.get("mode") != "blocked" or status.get("ready") is not False:
            raise FtError(FT_ERROR_CODES["proxy_unavailable"], "proxy_unavailable")

    async def stop(self) -> FtResponse:
        response = await self.call(["stop"], timeout=180)
        response.raise_for_status()
        return response

    async def restart(self) -> FtResponse:
        response = await self.call(["restart"], timeout=240)
        response.raise_for_status()
        return response

    async def logs(self, tail: int = 120) -> list[str]:
        size = max(1, min(int(tail), 2000))
        response = await self.call(["logs", "--tail=%d" % size], timeout=120)
        response.raise_for_status()
        return [str(item) for item in response.data.get("lines") or []][-size:]

    async def relay_peers(self, tail: int = 512) -> tuple[list[str], list[str]]:
        size = max(1, min(int(tail), 2000))
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(["relay-peers", "--tail=%d" % size], agent_code()), timeout=120)
        except ShellError as exc:
            raise FtError(exc.message, "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        addresses = [str(item)[:64] for item in response.data.get("addresses") or []]
        hosts = [str(item)[:253] for item in response.data.get("hosts") or []]
        return addresses[:256], hosts[:128]

    async def turn_listener_scope(self) -> tuple[str, int, str, str, str]:
        try:
            out: ShellOutput = await self.shell.run_argv(agent_argv(["turn-listener"], agent_code()), timeout=60)
        except ShellError:
            raise FtError(FT_ERROR_CODES["transport"], "transport") from None
        response = parse_response(out.text)
        response.raise_for_status()
        state, port = response.data.get("state"), response.data.get("port")
        method, backend, mode = (response.data.get(key) for key in ("method", "backend", "mode"))
        if state == "active" and type(port) is int and 1 <= port <= 65535 and method == "systemd" and backend in BACKENDS and mode in MODES:
            return state, port, method, backend, mode
        if state in {"inactive", "unknown"} and type(port) is int and port == 0:
            return state, port, "", "", ""
        raise FtError("the managed listener observation could not be verified", "transport")

    async def client_list(self) -> tuple[list[FtClient], FtShare]:
        response = await self.call(["client-list"], timeout=120)
        response.raise_for_status()
        clients = [FtClient.from_dict(item) for item in response.data.get("clients") or [] if isinstance(item, dict)]
        return clients, FtShare.from_dict(response.data.get("share"))

    async def client_add(self, name: str) -> tuple[FtClient, str, str]:
        if not valid_name(name):
            raise FtError("the client name must be latin letters, digits, dot, dash or underscore", "bad_arg")
        response = await self.call(["client-add", "--name=%s" % name], timeout=180)
        response.raise_for_status()
        return FtClient.from_dict(response.data.get("client")), str(response.data.get("link", "") or ""), str(response.data.get("conf_b64", "") or "")

    async def client_conf(self, name: str) -> tuple[FtClient, str, str]:
        if not valid_name(name):
            raise FtError("the client name is not usable", "bad_arg")
        response = await self.call(["client-conf", "--name=%s" % name], timeout=120)
        response.raise_for_status()
        return FtClient.from_dict(response.data.get("client")), str(response.data.get("link", "") or ""), str(response.data.get("conf_b64", "") or "")

    async def client_remove(self, name: str) -> FtResponse:
        if not valid_name(name):
            raise FtError("the client name is not usable", "bad_arg")
        response = await self.call(["client-remove", "--name=%s" % name], timeout=180)
        response.raise_for_status()
        return response

    async def uninstall(self, target: str = "all", purge: bool = True) -> FtResponse:
        if target not in TARGETS:
            raise FtError("the uninstall target must be all, freeturn or wg", "bad_arg")
        argv = ["uninstall", "--target=%s" % target]
        if purge:
            argv.append("--purge")
        response = await self.call(argv, timeout=300)
        response.raise_for_status()
        return response


def decode_link(link: str) -> dict[str, Any]:
    text = str(link or "").strip()
    if not text.lower().startswith(LINK_PREFIX):
        raise FtError("the link must start with freeturn://", "bad_link")
    payload = text[len(LINK_PREFIX):]
    raw = unb64url(payload)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise FtError("the link payload is not json", "bad_link") from None
    if not isinstance(data, dict):
        raise FtError("the link payload is not an object", "bad_link")
    if int(data.get("v", 0) or 0) != 1:
        raise FtError("the link version is not supported", "bad_link")
    if not str(data.get("provider", "") or "").strip():
        raise FtError("the link has no provider", "bad_link")
    if not valid_hostport(str(data.get("peer", "") or "")):
        raise FtError("the link has no usable peer", "bad_link")
    key = str(data.get("key", "") or "")
    if key and not valid_hex64(key):
        raise FtError("the link obfuscation key is malformed", "bad_link")
    cid = str(data.get("cid", "") or "")
    if cid and not CID_RE.match(cid.lower()):
        raise FtError("the link client id is malformed", "bad_link")
    return data


def encode_link(fields: dict[str, Any]) -> str:
    body = dict(fields)
    if int(body.get("v", 0) or 0) != 1:
        raise FtError("the link version must be 1", "bad_link")
    for name in ("provider", "peer"):
        if not str(body.get(name, "") or "").strip():
            raise FtError("the link needs a provider and a peer", "bad_link")
    payload = json.dumps(body, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return LINK_PREFIX + b64url(payload)


def complete_link(link: str, config: FtConfig, transport: str = "") -> str:
    data = decode_link(link)
    chosen = transport if transport in TRANSPORTS else (config.transport if getattr(config, "transport", "") in TRANSPORTS else "auto")
    if chosen in {"udp", "tcp"}:
        data.setdefault("transport", chosen)
    elif transport == "auto":
        data.pop("transport", None)
    has_key = valid_hex64(str(data.get("key", "") or ""))
    if has_key and config.obf_profile != "none":
        data.setdefault("obf", config.obf_profile)
    elif not has_key and str(data.get("obf", "") or "") not in {"", "none"}:
        data.pop("obf", None)
    data.setdefault("n", 12)
    data.setdefault("spc", 12)
    if config.mode == "tcp":
        data.setdefault("mode", "tcp")
        data.setdefault("kcp", dict(KCP_DEFAULTS))
    if isinstance(data.get("wg"), str) and data["wg"]:
        data["wg"] = normalize_conf(data["wg"])
    data.setdefault("mcap", False)
    data.setdefault("dns", "auto")
    cleaned = {name: value for name, value in data.items() if value not in ("", None)}
    return encode_link(cleaned)


def rewrite_link_transport(link: str, transport: str = "auto") -> str:
    chosen = transport if transport in TRANSPORTS else "auto"
    try:
        data = decode_link(link)
        if chosen in {"udp", "tcp"}:
            data["transport"] = chosen
        else:
            data.pop("transport", None)
        data.setdefault("n", 12)
        data.setdefault("spc", 12)
        if isinstance(data.get("wg"), str) and data["wg"]:
            data["wg"] = normalize_conf(data["wg"])
        cleaned = {name: value for name, value in data.items() if value not in ("", None)}
        return encode_link(cleaned)
    except FtError:
        return link


def normalize_conf(text: str) -> str:
    cleaned = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    if "\\n" in cleaned and "\n" not in cleaned:
        cleaned = cleaned.replace("\\n", "\n")
    lines = []
    for raw in cleaned.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.lower().startswith("mtu"):
            continue
        lines.append(line)
    return "\n".join(lines)


