from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import release_versions
from .models import SshSettings
from .shell import LocalShell, ShellError, ShellOutput, agent_argv

PROTO = 3
RECOMMENDED_VERSION = release_versions.XRAY_RECOMMENDED_VERSION
DEFAULT_VERSION = RECOMMENDED_VERSION
UNIT_NAME = "xray.service"
CORE_NAME = "xray"

PINNED_SHA256 = dict(release_versions.XRAY_PINNED_SHA256)

ASSET_BY_ARCH = {
    "x86_64": "64",
    "amd64": "64",
    "aarch64": "arm64-v8a",
    "arm64": "arm64-v8a",
    "armv7l": "arm32-v7a",
    "armv7": "arm32-v7a",
    "armv6l": "arm32-v6",
    "i686": "32",
    "i386": "32",
    "s390x": "s390x",
    "riscv64": "riscv64",
}

RELEASE_URL = "https://github.com/XTLS/Xray-core/releases/download/{version}/Xray-linux-{asset}.zip"
DGST_URL = RELEASE_URL + ".dgst"

XRAY_ERROR_CODES = {
    "bad_arg": "wrong arguments",
    "needs_root": "root rights are required on the server",
    "no_python": "python3 is missing on the server",
    "unsupported_arch": "the server architecture is not supported",
    "download_failed": "the core release download failed",
    "digest_mismatch": "the archive digest does not match",
    "unpack_failed": "the core archive could not be unpacked",
    "config_invalid": "the core rejected the configuration",
    "config_missing": "no configuration was supplied",
    "no_systemd": "systemd is missing on the server",
    "start_failed": "the core did not start",
    "not_installed": "the core is not installed",
    "port_busy": "the port is busy on the server, another service holds it, pick another port",
    "not_found": "not found",
    "internal": "internal error of the core script",
    "transport": "the transport to the server failed",
    "proto_mismatch": "the core script protocol version does not match",
}

REMOTE_DIR = Path(__file__).resolve().parent.parent
AGENT_PATH = REMOTE_DIR / "Storage" / "remote" / "xray_agent.py"
SUB_SERVER_PATH = REMOTE_DIR / "Storage" / "remote" / "sub_server.py"


def _load_remote(name: str, path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise XrayError(f"{name} is missing next to the bot: {exc}", "internal") from None


def agent_code() -> str:
    source = _load_remote("core script", AGENT_PATH)
    return release_versions.embed_agent_config("xray", source)


def sub_server_code() -> str:
    return _load_remote("subscription server", SUB_SERVER_PATH)


ARG_LIMIT = 65536


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def payload_arg(flag: str, payload: bytes) -> tuple[str, bytes]:
    encoded = b64(payload)
    if len(encoded) + len(flag) + 4 > ARG_LIMIT:
        return "--%s=-" % flag, encoded.encode("ascii")
    return "--%s=%s" % (flag, encoded), b""


def config_has_socks_auth(payload: bytes) -> bool:
    try:
        config = json.loads(payload)
    except (ValueError, UnicodeError):
        return True
    if not isinstance(config, dict):
        return True
    outbounds = config.get("outbounds", [])
    if not isinstance(outbounds, list):
        return True
    for outbound in outbounds:
        if not isinstance(outbound, dict):
            return True
        if outbound.get("protocol") != "socks":
            continue
        settings = outbound.get("settings")
        if not isinstance(settings, dict):
            return True
        if settings.get("user") or settings.get("pass") or settings.get("users"):
            return True
        servers = settings.get("servers", [])
        if not isinstance(servers, list):
            return True
        for server in servers:
            if not isinstance(server, dict):
                return True
            if server.get("users"):
                return True
    return False


@dataclass
class XrayResponse:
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
        text = self.msg or XRAY_ERROR_CODES.get(self.code, self.code) or "unknown error"
        if self.stage and self.code != "bad_arg":
            text = f"{text} (stage {self.stage})"
        raise XrayError(text, self.code or "internal", self.data)


class XrayError(Exception):
    def __init__(self, message: str, code: str = "internal", data: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.data: dict[str, Any] = dict(data) if isinstance(data, dict) else {}


SUB_PORT = 2096


@dataclass
class TunnelState:
    installed: bool = False
    version: str = ""
    backend: str = "absent"
    hostname: str = ""
    url: str = ""
    funnel: bool = False
    key_expiry: str = ""
    expired: bool = False
    have_node_key: bool = False
    tags: list[str] = field(default_factory=list)
    public_ip: str = ""
    tailscale_ip: str = ""
    approval_url: str = ""
    backend_port: int = 0
    https_port: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "installed": bool(self.installed),
            "version": self.version[:32],
            "backend": self.backend[:24],
            "hostname": self.hostname[:96],
            "url": self.url[:128],
            "funnel": bool(self.funnel),
            "key_expiry": self.key_expiry[:32],
            "expired": bool(self.expired),
            "have_node_key": bool(self.have_node_key),
            "tags": [str(item)[:56] for item in self.tags[:8]],
            "public_ip": self.public_ip[:64],
            "tailscale_ip": self.tailscale_ip[:64],
            "approval_url": self.approval_url[:200],
            "backend_port": self.backend_port,
            "https_port": self.https_port,
        }

    @staticmethod
    def from_dict(raw: dict[str, Any] | None) -> "TunnelState":
        data = raw or {}
        raw_tags = data.get("tags") or []
        return TunnelState(
            installed=bool(data.get("installed", False)),
            version=str(data.get("version", "") or "")[:32],
            backend=str(data.get("backend", "") or "absent")[:24],
            hostname=str(data.get("hostname", "") or "")[:96],
            url=str(data.get("url", "") or "")[:128],
            funnel=bool(data.get("funnel", False)),
            key_expiry=str(data.get("key_expiry", "") or "")[:32],
            expired=bool(data.get("expired", False)),
            have_node_key=bool(data.get("have_node_key", False)),
            tags=[str(item)[:56] for item in raw_tags[:8]] if isinstance(raw_tags, list) else [],
            public_ip=str(data.get("public_ip", "") or "")[:64],
            tailscale_ip=str(data.get("tailscale_ip", "") or "")[:64],
            approval_url=str(data.get("approval_url", "") or "")[:200],
            backend_port=data["backend_port"] if type(data.get("backend_port")) is int and 1 <= data["backend_port"] <= 65535 else 0,
            https_port=data["https_port"] if type(data.get("https_port")) is int and data["https_port"] in {443, 8443, 10000} else 0,
        )

    def healthy(self) -> bool:
        return bool(self.installed and self.funnel and not self.expired and self.url.startswith("https://"))


@dataclass
class SubState:
    installed: bool = False
    registry: str = ""
    unit: str = ""
    entries: int = 0
    port: int = SUB_PORT
    listening: bool = False
    service: str = "absent"
    systemd: bool = False

    @property
    def active(self) -> bool:
        return bool(self.listening)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "SubState":
        raw = raw or {}
        return cls(
            installed=bool(raw.get("installed", False)),
            registry=str(raw.get("registry", "") or ""),
            unit=str(raw.get("unit", "") or ""),
            entries=int(raw.get("entries", 0) or 0),
            port=int(raw.get("port", SUB_PORT) or SUB_PORT),
            listening=bool(raw.get("listening", False)),
            service=str(raw.get("service", "absent") or "absent"),
            systemd=bool(raw.get("systemd", False)),
        )


EGRESS_REPORT_LIMIT = 4096
EGRESS_ID_LIMIT = 2 ** 31 - 1
EGRESS_STATUS = frozenset({"active", "inactive", "absent", "failed", "activating", "deactivating", "reloading", "unknown"})
EGRESS_CONFIG = frozenset({"valid", "missing", "invalid", "ambiguous"})
EGRESS_MODE = frozenset({"proxy", "direct", "blocked", "ambiguous"})
EGRESS_TAG = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
EGRESS_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")


def endpoint_proof_fields(inbound: Any) -> tuple[Any, ...]:
    from .xray import inbound_routing_tag
    config = copy.copy(inbound.socks5)
    config.validate()
    return (inbound.id, inbound_routing_tag(inbound), int(inbound.port), config.host, int(config.port), config.username, config.password, config.udp_supported is False)


def endpoint_proofs(inbounds: Any) -> tuple[bytes | None, dict[int, tuple[Any, ...]]]:
    rows: dict[str, dict[str, str]] = {}
    fields: dict[int, tuple[Any, ...]] = {}
    for inbound in inbounds or ():
        if not inbound.enable or not inbound.socks5.enabled or inbound.socks5.effective_mode != "proxy":
            continue
        try:
            if type(inbound.id) is not int or not 1 <= inbound.id <= 100000 or inbound.id in fields or len(rows) >= EGRESS_REPORT_LIMIT:
                raise ValueError()
            row = endpoint_proof_fields(inbound)
            nonce = secrets.token_hex(16)
            payload = json.dumps([nonce, *row], ensure_ascii=True, separators=(",", ":")).encode("ascii")
        except (ValueError, TypeError, UnicodeError, AttributeError):
            raise XrayError(XRAY_ERROR_CODES["bad_arg"], "bad_arg") from None
        fields[inbound.id] = row
        rows[str(inbound.id)] = {"nonce": nonce, "digest": hashlib.sha256(payload).hexdigest()}
    return (json.dumps(rows, separators=(",", ":")).encode("ascii") if rows else None), fields


def strip_egress_proofs(report: Any) -> dict[str, Any]:
    if not isinstance(report, dict):
        return {}
    result = dict(report)
    if isinstance(result.get("egress"), dict):
        parsed = parse_egress_report(result["egress"])
        for runtime in [parsed.get("legacy", {}), *parsed.get("daemons", {}).values()]:
            for route in runtime.get("routes", []):
                route.pop("endpoint_verified", None)
        result["egress"] = parsed
    return result


def parse_egress_route(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    tag = raw.get("tag")
    port = raw.get("port")
    mode = raw.get("mode")
    outbound = raw.get("outbound_id")
    fingerprint = raw.get("endpoint_fingerprint", "")
    if not isinstance(tag, str) or not EGRESS_TAG.fullmatch(tag) or type(port) is not int or not 1 <= port <= 65535:
        return None
    if not isinstance(mode, str) or mode not in EGRESS_MODE:
        return None
    if outbound is not None and (type(outbound) is not int or not 1 <= outbound <= EGRESS_ID_LIMIT):
        return None
    if not isinstance(fingerprint, str) or (fingerprint and not EGRESS_FINGERPRINT.fullmatch(fingerprint)):
        return None
    if mode == "proxy" and (outbound is None or not fingerprint):
        return None
    if mode != "proxy" and fingerprint:
        return None
    result = {"tag": tag, "port": port, "mode": mode, "outbound_id": outbound, "endpoint_fingerprint": fingerprint}
    if mode == "proxy" and type(raw.get("endpoint_verified")) is bool:
        result["endpoint_verified"] = raw["endpoint_verified"]
    if raw.get("guarded") is True and mode == "direct" and outbound is not None:
        result["guarded"] = True
    return result


def parse_egress_runtime(raw: Any, remaining: int) -> tuple[dict[str, Any], int] | None:
    if not isinstance(raw, dict):
        return None
    status = raw.get("status")
    autostart = raw.get("autostart")
    quarantined = raw.get("quarantined")
    config = raw.get("config")
    rows = raw.get("routes")
    if (not isinstance(status, str) or status not in EGRESS_STATUS or
            (autostart is not None and type(autostart) is not bool) or type(quarantined) is not bool or
            not isinstance(config, str) or config not in EGRESS_CONFIG or not isinstance(rows, list) or len(rows) > remaining):
        return None
    routes = []
    tags: set[str] = set()
    ports: set[int] = set()
    for row in rows:
        parsed = parse_egress_route(row)
        if parsed is None or parsed["tag"] in tags or parsed["port"] in ports:
            config = "ambiguous"
            routes = []
            break
        tags.add(parsed["tag"])
        ports.add(parsed["port"])
        routes.append(parsed)
    return {
        "status": status, "autostart": autostart, "quarantined": quarantined, "config": config, "routes": routes,
    }, remaining - len(rows)


def parse_egress_report(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    daemons = raw.get("daemons")
    if not isinstance(daemons, dict) or len(daemons) > EGRESS_REPORT_LIMIT:
        return {}
    parsed = parse_egress_runtime(raw.get("legacy"), EGRESS_REPORT_LIMIT)
    if parsed is None:
        return {}
    legacy, remaining = parsed
    result: dict[str, Any] = {}
    for key, value in daemons.items():
        if not isinstance(key, str) or not re.fullmatch(r"[1-9][0-9]{0,9}", key) or int(key) > EGRESS_ID_LIMIT:
            return {}
        parsed = parse_egress_runtime(value, remaining)
        if parsed is None:
            return {}
        record, remaining = parsed
        result[key] = record
    return {"legacy": legacy, "daemons": result}


@dataclass
class CoreState:
    installed: bool = False
    version: str = ""
    pinned: str = DEFAULT_VERSION
    core_path: str = ""
    config_path: str = ""
    config_exists: bool = False
    config_digest: str = ""
    inbounds: int = 0
    port: int = 0
    ports: list[int] = field(default_factory=list)
    listening: list[int] = field(default_factory=list)
    service: str = "absent"
    unit: bool = False
    systemd: bool = False
    arch: str = ""
    asset: str = ""
    fallback: bool = False
    fallback_version: str = ""
    daemons: dict[str, str] = field(default_factory=dict)
    egress: dict[str, Any] = field(default_factory=dict)

    @property
    def running(self) -> bool:
        return self.service == "active"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CoreState:
        raw = raw or {}
        return cls(
            installed=bool(raw.get("installed", False)),
            version=str(raw.get("version", "") or ""),
            pinned=str(raw.get("pinned", DEFAULT_VERSION) or DEFAULT_VERSION),
            core_path=str(raw.get("core_path", "") or ""),
            config_path=str(raw.get("config_path", "") or ""),
            config_exists=bool(raw.get("config_exists", False)),
            config_digest=str(raw.get("config_digest", "") or ""),
            inbounds=int(raw.get("inbounds", 0) or 0),
            port=int(raw.get("port", 0) or 0),
            ports=[int(item) for item in raw.get("ports") or []],
            listening=[int(item) for item in raw.get("listening") or []],
            service=str(raw.get("service", "absent") or "absent"),
            unit=bool(raw.get("unit", False)),
            systemd=bool(raw.get("systemd", False)),
            arch=str(raw.get("arch", "") or ""),
            asset=str(raw.get("asset", "") or ""),
            fallback=bool(raw.get("fallback", False)),
            fallback_version=str(raw.get("fallback_version", "") or ""),
            daemons={
                str(key)[:16]: str(value)[:16]
                for key, value in (raw.get("daemons") or {}).items()
            } if isinstance(raw.get("daemons"), dict) else {},
            egress=parse_egress_report(raw.get("egress")),
        )


def parse_response(text: str) -> XrayResponse:
    payload = ""
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            payload = stripped
    if not payload:
        raise XrayError((text or "").strip()[:400] or "the core script returned no answer", "transport")
    try:
        raw = json.loads(payload)
    except ValueError:
        raise XrayError(f"the answer is not parseable: {payload[:200]}", "transport") from None
    if not isinstance(raw, dict):
        raise XrayError("the answer is not an object", "transport")
    response = XrayResponse(
        result=str(raw.get("result", "err")),
        code=str(raw.get("code", "") or ""),
        msg=str(raw.get("msg", "") or ""),
        stage=str(raw.get("stage", "") or ""),
        data=raw.get("data") if isinstance(raw.get("data"), dict) else {},
        logs=[str(item) for item in raw.get("logs") or []],
        proto=int(raw.get("proto", 0) or 0),
    )
    if response.proto != PROTO:
        raise XrayError(f"the core script speaks protocol {response.proto} and the bot expects {PROTO}", "proto_mismatch")
    return response


class XrayControl:
    def __init__(self, shell: LocalShell | None = None, timeout: float = 300.0) -> None:
        self.shell = shell or LocalShell()
        self.timeout = float(timeout)
        self.expected_network_inbounds = None
        self._proof_reports = deque(maxlen=32)

    def remember_proof_scope(self, evidence: dict[str, Any], fields: dict[int, tuple[Any, ...]]) -> None:
        if not hasattr(self, "_proof_reports"):
            self._proof_reports = deque(maxlen=32)
        if evidence and fields:
            self._proof_reports.append((time.monotonic(), evidence, fields))

    def proof_scope(self, evidence: Any) -> dict[int, tuple[Any, ...]]:
        if isinstance(evidence, dict):
            for observed, report, fields in reversed(getattr(self, "_proof_reports", ())):
                if (0 <= time.monotonic() - observed <= 180 and evidence.get("legacy") is report.get("legacy")
                        and evidence.get("daemons") is report.get("daemons")):
                    return fields
        return {}

    async def call(
        self,
        cfg: SshSettings,
        argv: list[str],
        timeout: float | None = None,
        source: str = "",
        stdin: bytes | None = None,
    ) -> XrayResponse:
        try:
            out: ShellOutput = await self.shell.run_argv(
                agent_argv(argv, source or agent_code()),
                stdin=stdin,
                timeout=timeout or self.timeout,
            )
        except ShellError as exc:
            raise XrayError(exc.message, "transport") from None
        return parse_response(out.text)

    async def config_call(self, cfg: SshSettings, argv: list[str], payload: bytes, timeout: float) -> XrayResponse:
        sensitive = config_has_socks_auth(payload)
        try:
            response = await self.call(cfg, [*argv, "--config-b64=-"], timeout=timeout, stdin=base64.b64encode(payload))
            response.raise_for_status()
        except XrayError as exc:
            if sensitive:
                code = exc.code if exc.code in XRAY_ERROR_CODES else "internal"
                raise XrayError(XRAY_ERROR_CODES[code], code) from None
            raise
        if sensitive:
            response.msg = ""
            response.logs = []
            if "output" in response.data:
                response.data["output"] = "" if response.data.get("valid") else XRAY_ERROR_CODES["config_invalid"]
        return response

    async def probe(self, cfg: SshSettings, expected: Any = None) -> CoreState:
        if expected is None and callable(self.expected_network_inbounds):
            expected = self.expected_network_inbounds()
        proof, fields = endpoint_proofs(expected)
        try:
            argv = ["probe"] + (["--egress-proof=-"] if proof is not None else [])
            response = await self.call(cfg, argv, timeout=90, stdin=proof)
            response.raise_for_status()
            state = CoreState.from_dict(response.data)
        except XrayError as exc:
            if proof is not None:
                code = exc.code if exc.code in XRAY_ERROR_CODES else "internal"
                raise XrayError(XRAY_ERROR_CODES[code], code) from None
            raise
        if proof is not None:
            self.remember_proof_scope(state.egress, fields)
        return state

    async def install_core(
        self,
        cfg: SshSettings,
        version: str = "latest",
        url: str = "",
        sha256: str = "",
        force: bool = False,
    ) -> XrayResponse:
        argv = ["install-core", f"--version={version}"]
        if url:
            argv.append(f"--url={url}")
        if sha256:
            argv.append(f"--sha256={sha256}")
        if force:
            argv.append("--force")
        response = await self.call(cfg, argv, timeout=max(self.timeout, 600.0))
        response.raise_for_status()
        return response

    async def apply(self, cfg: SshSettings, config: str, version: str = "latest", restart: bool = True) -> CoreState:
        payload = config.encode("utf-8") if isinstance(config, str) else bytes(config)
        argv = ["apply", f"--version={version}"]
        if not restart:
            argv.append("--no-restart")
        response = await self.config_call(cfg, argv, payload, timeout=max(self.timeout, 600.0))
        return CoreState.from_dict(response.data)

    async def inbound_apply(
        self,
        cfg: SshSettings,
        inbound_id: int,
        config: str,
        remark: str = "",
        version: str = "latest",
    ) -> CoreState:
        payload = config.encode("utf-8") if isinstance(config, str) else bytes(config)
        argv = [
            "inbound-apply",
            f"--id={int(inbound_id)}",
            f"--remark={str(remark or '')[:64]}",
            f"--version={version}",
        ]
        response = await self.config_call(cfg, argv, payload, timeout=max(self.timeout, 600.0))
        return CoreState.from_dict(response.data)

    async def inbound_stop(self, cfg: SshSettings, inbound_id: int) -> CoreState:
        response = await self.call(cfg, ["inbound-stop", f"--id={int(inbound_id)}"], timeout=120)
        response.raise_for_status()
        return CoreState.from_dict(response.data)

    async def inbound_remove(self, cfg: SshSettings, inbound_id: int) -> CoreState:
        response = await self.call(cfg, ["inbound-remove", f"--id={int(inbound_id)}"], timeout=120)
        response.raise_for_status()
        return CoreState.from_dict(response.data)

    async def test_config(self, cfg: SshSettings, config: str) -> tuple[bool, str]:
        payload = config.encode("utf-8") if isinstance(config, str) else bytes(config)
        response = await self.config_call(cfg, ["test-config"], payload, timeout=120)
        return bool(response.data.get("valid", False)), str(response.data.get("output", "") or "")

    async def restart(self, cfg: SshSettings) -> CoreState:
        response = await self.call(cfg, ["restart"], timeout=180)
        response.raise_for_status()
        return CoreState.from_dict(response.data)

    async def stop(self, cfg: SshSettings, *, disable: bool = False) -> CoreState:
        argv = ["stop"]
        if disable:
            argv.append("--disable")
        response = await self.call(cfg, argv, timeout=120)
        response.raise_for_status()
        return CoreState.from_dict(response.data)

    async def start(self, cfg: SshSettings) -> CoreState:
        response = await self.call(cfg, ["start"], timeout=120)
        response.raise_for_status()
        return CoreState.from_dict(response.data)

    async def logs(self, cfg: SshSettings, tail: int = 120) -> list[str]:
        response = await self.call(cfg, ["logs", f"--tail={int(tail)}"], timeout=120)
        response.raise_for_status()
        return [str(item) for item in response.data.get("lines") or []]

    async def x25519(self, cfg: SshSettings) -> tuple[str, str]:
        response = await self.call(cfg, ["x25519"], timeout=60)
        response.raise_for_status()
        return str(response.data.get("private", "") or ""), str(response.data.get("public", "") or "")

    async def mldsa65(self, cfg: SshSettings, auto_install: bool = False) -> tuple[str, str]:
        argv = ["mldsa65"]
        if auto_install:
            argv.append("--auto-install=true")
        response = await self.call(cfg, argv, timeout=max(self.timeout, 300.0) if auto_install else 90)
        response.raise_for_status()
        return str(response.data.get("seed", "") or ""), str(response.data.get("verify", "") or "")

    async def vlessenc(self, cfg: SshSettings, auto_install: bool = False) -> dict[str, Any]:
        argv = ["vlessenc"]
        if auto_install:
            argv.append("--auto-install=true")
        response = await self.call(cfg, argv, timeout=max(self.timeout, 300.0) if auto_install else 90)
        response.raise_for_status()
        data = response.data if isinstance(response.data, dict) else {}
        out: dict[str, Any] = {str(key): value for key, value in data.items() if not isinstance(value, list)}
        items = []
        for item in data.get("items") or []:
            if isinstance(item, dict):
                items.append({str(key): str(value) for key, value in item.items()})
        if items:
            out["items"] = items
        return out

    async def stats(self, cfg: SshSettings, pattern: str = "user>>>") -> dict[str, int]:
        response = await self.call(cfg, ["stats", "--pattern=" + str(pattern)[:64]], timeout=90)
        response.raise_for_status()
        found: dict[str, int] = {}
        for key, value in (response.data.get("stats") or {}).items():
            name = str(key)[:300]
            try:
                found[name] = max(int(value), 0)
            except (TypeError, ValueError):
                continue
        return found

    async def sub_install(self, cfg: SshSettings, port: int = SUB_PORT, domain: str = "") -> SubState:
        payload = sub_server_code().encode("utf-8")
        flag, stdin = payload_arg("server-b64", payload)
        response = await self.call(cfg, ["sub-install", flag, f"--port={int(port)}", "--domain=" + str(domain)[:128]], timeout=180, stdin=stdin)
        response.raise_for_status()
        return SubState.from_dict(response.data)

    async def sub_sync(self, cfg: SshSettings, registry: dict[str, Any], port: int = SUB_PORT, domain: str = "") -> SubState:
        try:
            payload = json.dumps(registry, ensure_ascii=False, sort_keys=True).encode("utf-8")
            response = await self.call(cfg, ["sub-sync", "--registry-b64=-", f"--port={int(port)}", "--domain=" + str(domain)[:128]], timeout=180, stdin=base64.b64encode(payload))
            response.raise_for_status()
            return SubState.from_dict(response.data)
        except XrayError as exc:
            code = exc.code if exc.code in {"bad_arg", "no_domain", "not_installed", "port_busy", "start_failed", "stop_failed", "cancelled", "timeout", "transport", "proto_mismatch", "internal"} else "internal"
            raise XrayError("the subscription publication failed", code) from None
        except Exception:
            raise XrayError("the subscription publication failed", "transport") from None

    async def tunnel_status(self, cfg: SshSettings) -> "TunnelState":
        response = await self.call(cfg, ["tunnel-status"], timeout=90)
        response.raise_for_status()
        return TunnelState.from_dict(response.data)

    async def tunnel_install(self, cfg: SshSettings) -> "TunnelState":
        response = await self.call(cfg, ["tunnel-install"], timeout=900)
        response.raise_for_status()
        return TunnelState.from_dict(response.data)

    async def tunnel_up(
        self,
        cfg: SshSettings,
        key: str = "",
        hostname: str = "",
        port: int = SUB_PORT,
        https_port: int = 0,
        auto_install: bool = False,
        exit_node: bool = False,
        tags: str = "",
    ) -> "TunnelState":
        credential = str(key)
        if len(credential.encode("utf-8")) > 512 or credential and (credential in str(hostname) or credential in str(tags)):
            raise XrayError("the Tailscale credential input is invalid", "bad_arg")
        argv = ["tunnel-up", "--hostname=" + str(hostname)[:96], "--port=%d" % int(port)]
        stdin = credential.encode("utf-8") if credential else None
        if stdin is not None:
            argv.append("--key-stdin=1")
        if https_port:
            argv.append("--https-port=%d" % int(https_port))
        if auto_install:
            argv.append("--auto-install=1")
        if exit_node:
            argv.append("--exit-node=1")
        if tags:
            argv.append("--tags=" + str(tags)[:160])
        try:
            response = await self.call(cfg, argv, timeout=900 if auto_install else 600, stdin=stdin)
            response.raise_for_status()
            return TunnelState.from_dict(response.data)
        except XrayError as exc:
            code = exc.code if exc.code in {"key_expired", "api_key_wrong", "funnel_disabled", "timeout", "bad_arg", "not_installed", "port_busy", "sub_port_busy", "transport", "internal", "cancelled"} else "internal"
            fields = ("key_expiry", "expired", "approval_url", "step", "https_port", "public_ip")
            meta = {name: exc.data[name] for name in fields if name in exc.data} if code == "funnel_disabled" else {}
            raise XrayError("the Tailscale operation failed", code, meta) from None
        except Exception:
            raise XrayError("the Tailscale operation failed", "transport") from None

    async def tunnel_down(self, cfg: SshSettings) -> "TunnelState":
        response = await self.call(cfg, ["tunnel-down"], timeout=180)
        response.raise_for_status()
        return TunnelState.from_dict(response.data)

    async def sub_status(self, cfg: SshSettings, port: int = SUB_PORT) -> SubState:
        response = await self.call(cfg, ["sub-status", f"--port={int(port)}"], timeout=90)
        response.raise_for_status()
        return SubState.from_dict(response.data)

    async def sub_stop(self, cfg: SshSettings, port: int = SUB_PORT) -> SubState:
        response = await self.call(cfg, ["sub-stop", f"--port={int(port)}"], timeout=120)
        response.raise_for_status()
        return SubState.from_dict(response.data)

    async def uninstall(self, cfg: SshSettings, purge: bool = True) -> XrayResponse:
        argv = ["uninstall"]
        if purge:
            argv.append("--purge")
        response = await self.call(cfg, argv, timeout=180)
        response.raise_for_status()
        return response


def release_asset(version: str, asset: str) -> str:
    return RELEASE_URL.format(version=version, asset=asset)


def asset_of_arch(arch: str) -> str:
    return ASSET_BY_ARCH.get(arch, "")


def pinned_digest(arch: str) -> str:
    return PINNED_SHA256.get(ASSET_BY_ARCH.get(arch, ""), "")


def digest_of(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_dgst(body: str, key: str = "SHA2-256") -> str:
    for line in (body or "").splitlines():
        token = line.strip()
        if "=" not in token:
            continue
        name, value = token.split("=", 1)
        if name.strip().upper().replace("_", "-") == key.upper():
            return value.strip().lower()
    return ""


def parse_xray_version(text: str) -> str:
    for line in (text or "").splitlines():
        token = line.strip()
        if token.startswith("Xray"):
            parts = token.split()
            if len(parts) >= 2:
                return parts[1]
    return ""
