from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import stat
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import antiddos, cores, i18n, notify, turnscan
from .cloudflared import CloudflaredState
from .models import SshSettings
from .xrayrpc import strip_egress_proofs
from .private_fs import open_owned_directory
from .socks5 import Socks5Config
from .freeturn import DEFAULT_WG_NET, FtError, FtState
from .xray import API_TAG, DNS_TAG, DNS_OUTBOUND_TAG, DEFAULT_TAG_PREFIX, SUB_PORT, XrayError, XrayState

DEFAULT_TAIL = 200
TRAFFIC_NAME = 64
SCHEMA = 9
MAX_STATE_BYTES = 64 * 1024 * 1024
MAX_STATE_DEPTH = 128
INITIALIZED_MARKER = b"OBHOD state initialized\n"
STATE_TAG = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")

CORES = cores.keys()


class StoreError(Exception):
    pass


@dataclass
class State:
    ssh: SshSettings = field(default_factory=SshSettings)
    admin_id: int = 0
    hostname: str = ""
    log_tail: int = DEFAULT_TAIL
    schema: int = SCHEMA
    sub_port: int = SUB_PORT
    last_probe: dict[str, Any] = field(default_factory=dict)
    language: str = i18n.DEFAULT_LANGUAGE
    language_set: bool = False
    traffic: dict[str, Any] = field(default_factory=dict)
    xray: XrayState = field(default_factory=XrayState)
    cloudflared: CloudflaredState = field(default_factory=CloudflaredState)
    freeturn: FtState = field(default_factory=FtState)
    turn_scan: turnscan.State = field(default_factory=turnscan.State)
    core: str = "xray"
    emoji: bool = False
    notify: dict[str, Any] = field(default_factory=dict)
    ddos: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        effective_sub_port = int(self.xray.sub_port) if int(self.xray.sub_port or 0) not in {0, SUB_PORT} else int(self.sub_port)
        self.sub_port = effective_sub_port
        self.xray.sub_port = effective_sub_port
        return {
            "schema": int(self.schema),
            "ssh": self.ssh.to_dict(),
            "admin_id": int(self.admin_id),
            "hostname": str(self.hostname or "")[:253],
            "log_tail": int(self.log_tail),
            "sub_port": effective_sub_port,
            "last_probe": strip_egress_proofs(self.last_probe),
            "language": i18n.normalize(self.language),
            "language_set": bool(self.language_set),
            "traffic": {str(key)[:TRAFFIC_NAME]: dict(value) for key, value in list(self.traffic.items())[:4096] if isinstance(value, dict)},
            "xray": self.xray.to_dict(),
            "cloudflared": self.cloudflared.to_dict(),
            "freeturn": self.freeturn.to_dict(),
            "turn_scan": self.turn_scan.to_dict(),
            "core": self.core if self.core in CORES else "xray",
            "emoji": bool(self.emoji),
            "notify": notify.Settings.from_dict(self.notify).to_dict(),
            "ddos": antiddos.Policy.from_dict(self.ddos).to_dict(),
        }

    @staticmethod
    def from_dict(raw: dict[str, Any] | None) -> "State":
        data = raw or {}
        top_port = saved_subscription_port(data)
        xray_data = data.get("xray")
        nested_port = saved_subscription_port(xray_data) if isinstance(xray_data, dict) else 0
        state = State(
            ssh=SshSettings.from_dict(data.get("ssh")),
            admin_id=int(data.get("admin_id", 0) or 0),
            hostname=str(data.get("hostname", "") or "")[:253],
            log_tail=int(data.get("log_tail", DEFAULT_TAIL) or DEFAULT_TAIL),
            schema=int(data.get("schema", SCHEMA) or SCHEMA),
            sub_port=top_port or SUB_PORT,
            last_probe=strip_egress_proofs(data.get("last_probe") or {}),
            language=i18n.normalize(data.get("language", i18n.DEFAULT_LANGUAGE)),
            language_set=bool(data.get("language_set", False)),
            traffic={str(key)[:TRAFFIC_NAME]: dict(value) for key, value in list((data.get("traffic") or {}).items())[:4096] if isinstance(value, dict)} if isinstance(data.get("traffic"), dict) else {},
            xray=XrayState.from_dict(data.get("xray")),
            cloudflared=CloudflaredState.from_dict(data.get("cloudflared")),
            freeturn=FtState.from_dict(data.get("freeturn")),
            turn_scan=turnscan.State.from_dict(data.get("turn_scan")),
            core=str(data.get("core", "xray") or "xray"),
            emoji=bool(data.get("emoji", False)),
            notify=notify.Settings.from_dict(data.get("notify")).to_dict(),
            ddos=antiddos.Policy.from_dict(data.get("ddos")).to_dict(),
        )
        if state.core not in CORES:
            state.core = "xray"
        if nested_port not in {0, SUB_PORT}:
            state.sub_port = nested_port
        state.xray.sub_port = state.sub_port
        return state


def saved_subscription_port(raw: dict[str, Any]) -> int:
    port = raw.get("sub_port", 0)
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("invalid subscription port")
    return port


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in state")
        result[key] = value
    return result


def invalid_constant(value: str) -> Any:
    raise ValueError("non-finite value in state")


def state_section(raw: dict[str, Any], key: str) -> dict[str, Any]:
    if key not in raw:
        return {}
    section = raw[key]
    if not isinstance(section, dict):
        raise ValueError("invalid state section")
    return section


def validate_proxy_state(raw: dict[str, Any], enabled: bool | None = None) -> None:
    if "socks5" not in raw:
        if enabled:
            raise ValueError("missing SOCKS5 configuration")
        return
    socks = raw["socks5"]
    if not isinstance(socks, dict):
        raise ValueError("invalid SOCKS5 configuration")
    active = socks.get("enabled")
    if not isinstance(active, bool) or (enabled is not None and enabled != active):
        raise ValueError("invalid SOCKS5 mode")
    if "udp_supported" in socks and socks["udp_supported"] is not None and type(socks["udp_supported"]) is not bool:
        raise ValueError("invalid SOCKS5 UDP capability")
    if "fallback_enabled" in socks and type(socks["fallback_enabled"]) is not bool:
        raise ValueError("invalid SOCKS5 fallback policy")
    if "active_mode" in socks and (socks["active_mode"] not in ("", "proxy", "direct", "off") or active and socks["active_mode"] == "direct" and socks.get("fallback_enabled") is not True):
        raise ValueError("invalid SOCKS5 active mode")
    if active:
        port = socks.get("port")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("invalid SOCKS5 port")
        for key in ("host", "username", "password"):
            if key in socks and not isinstance(socks[key], str):
                raise ValueError("invalid SOCKS5 configuration")
        config = Socks5Config(
            enabled=True,
            host=socks.get("host", ""),
            port=port,
            username=socks.get("username", ""),
            password=socks.get("password", ""),
            udp_supported=socks.get("udp_supported"),
        )
        config.validate()


def validate_egress_state(raw: dict[str, Any]) -> None:
    xray = state_section(raw, "xray")
    if "inbounds" in xray:
        inbounds = xray["inbounds"]
        if not isinstance(inbounds, list) or not all(isinstance(item, dict) for item in inbounds):
            raise ValueError("invalid inbound state")
        for item in inbounds:
            validate_proxy_state(item)
        if any(isinstance(item.get("socks5"), dict) and item["socks5"].get("enabled") is True for item in inbounds):
            ids, ports, tags = set(), set(), set()
            for item in inbounds:
                ident, port = item.get("id"), item.get("port")
                if type(ident) is not int or not 1 <= ident <= 100000 or type(port) is not int or not 1 <= port <= 65535:
                    raise ValueError("invalid inbound identity")
                tag = item.get("tag", "")
                if not isinstance(tag, str) or ("enable" in item and not isinstance(item["enable"], bool)):
                    raise ValueError("invalid inbound identity")
                tag = tag or "%s-%d" % (DEFAULT_TAG_PREFIX, port)
                if item.get("enable", True) and (not STATE_TAG.fullmatch(tag) or tag in {API_TAG, DNS_TAG, DNS_OUTBOUND_TAG, "metrics_out"}):
                    raise ValueError("invalid inbound routing tag")
                if ident in ids or port in ports or tag in tags:
                    raise ValueError("duplicate inbound identity")
                ids.add(ident)
                ports.add(port)
                tags.add(tag)
    freeturn = state_section(state_section(raw, "freeturn"), "config")
    if "egress" in freeturn:
        mode = freeturn["egress"]
        if mode not in ("direct", "proxy"):
            raise ValueError("invalid FreeTurn egress mode")
        validate_proxy_state(freeturn, mode == "proxy")
        if mode == "proxy":
            if freeturn.get("method", "systemd") != "systemd" or freeturn.get("backend", "new") != "new":
                raise ValueError("invalid FreeTurn proxy backend")
            subnet = ipaddress.ip_network(freeturn.get("wg_net", DEFAULT_WG_NET), strict=True)
            if subnet.version != 4 or not 16 <= subnet.prefixlen <= 29:
                raise ValueError("invalid FreeTurn proxy subnet")
    else:
        validate_proxy_state(freeturn, False)


def validate_json_depth(body: bytes) -> None:
    depth = 0
    quoted = False
    escaped = False
    for char in body:
        if quoted:
            if escaped:
                escaped = False
            elif char == 92:
                escaped = True
            elif char == 34:
                quoted = False
        elif char == 34:
            quoted = True
        elif char in (91, 123):
            depth += 1
            if depth > MAX_STATE_DEPTH:
                raise ValueError("the state structure is too deeply nested")
        elif char in (93, 125):
            depth -= 1
            if depth < 0:
                raise ValueError("the state structure is invalid")
    if depth or quoted:
        raise ValueError("the state structure is invalid")


def validate_state_file(info: os.stat_result, limit: int, *, private: bool = False) -> None:
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
            or info.st_mode & (0o077 if private else 0o022) or info.st_size > limit):
        raise ValueError("the state file is unsafe")


def read_state_file(directory: int, name: str, limit: int, *, private: bool = False) -> bytes:
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(handle, "rb") as stream:
        validate_state_file(os.fstat(stream.fileno()), limit, private=private)
        body = stream.read(limit + 1)
    if len(body) > limit:
        raise ValueError("the state file exceeds its limit")
    return body


class Store:
    def __init__(self, path: Path) -> None:
        self.path = Path(path).absolute()

    @property
    def marker_path(self) -> Path:
        return self.path.with_name("." + self.path.name + ".initialized")

    def _initialized(self, directory: int) -> bool:
        try:
            body = read_state_file(directory, self.marker_path.name, len(INITIALIZED_MARKER), private=True)
        except FileNotFoundError:
            return False
        if body != INITIALIZED_MARKER:
            raise ValueError("the state initialization marker is invalid")
        return True

    def _publish_marker(self, directory: int) -> None:
        temporary = ".state-marker-" + secrets.token_hex(16) + ".tmp"
        created = False
        try:
            handle = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600, dir_fd=directory)
            created = True
            with os.fdopen(handle, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(INITIALIZED_MARKER)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, self.marker_path.name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            except FileExistsError:
                if not self._initialized(directory):
                    raise ValueError("the state initialization marker changed")
            os.unlink(temporary, dir_fd=directory)
            created = False
            os.fsync(directory)
        finally:
            if created:
                try:
                    os.unlink(temporary, dir_fd=directory)
                except OSError:
                    pass

    def _read(self, *, required: bool = False) -> tuple[dict[str, Any] | None, State]:
        directory = None
        try:
            try:
                directory = open_owned_directory(self.path.parent, reject_shared=True)
            except FileNotFoundError:
                if required:
                    raise StoreError("the required state directory is missing") from None
                return None, State()
            initialized = self._initialized(directory)
            try:
                body = read_state_file(directory, self.path.name, MAX_STATE_BYTES)
            except FileNotFoundError:
                if initialized:
                    raise StoreError("the initialized state file is missing; restore it before starting OBHOD")
                if required:
                    raise StoreError("the required state file is missing") from None
                return None, State()
            validate_json_depth(body)
            raw = json.loads(body.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=invalid_constant)
            if not isinstance(raw, dict):
                raise ValueError("invalid state object")
            validate_egress_state(raw)
            return raw, State.from_dict(raw)
        except StoreError:
            raise
        except (OSError, ValueError, TypeError, AttributeError, OverflowError, UnicodeError, RecursionError, FtError, XrayError):
            raise StoreError("the existing state file is invalid; restore it before starting OBHOD") from None
        finally:
            if directory is not None:
                os.close(directory)


    def load(self) -> State:
        return self._read()[1]

    def read_raw(self, *, required: bool = True) -> dict[str, Any]:
        raw, _ = self._read(required=required)
        return raw if raw is not None else {}

    def save(self, state: State) -> None:
        temporary = ""
        directory = None
        created = False
        try:
            directory = open_owned_directory(self.path.parent, create=True, private=True, reject_shared=True)
            initialized = self._initialized(directory)
            try:
                existing = os.stat(self.path.name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                if initialized:
                    raise StoreError("the initialized state file is missing; restore it before writing OBHOD state")
            else:
                validate_state_file(existing, MAX_STATE_BYTES)
            raw = state.to_dict()
            validate_egress_state(raw)
            payload = json.dumps(raw, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False).encode("utf-8")
            if len(payload) > MAX_STATE_BYTES:
                raise ValueError("the state file exceeds its limit")
            validate_json_depth(payload)
            temporary = ".state-" + secrets.token_hex(16) + ".json"
            handle = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600, dir_fd=directory)
            created = True
            with os.fdopen(handle, "wb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path.name, src_dir_fd=directory, dst_dir_fd=directory)
            created = False
            os.fsync(directory)
            if not initialized:
                self._publish_marker(directory)
        except StoreError:
            raise
        except (OSError, ValueError, TypeError, AttributeError, OverflowError, UnicodeError, RecursionError, FtError, XrayError):
            raise StoreError("the state file could not be safely written") from None
        finally:
            if created and directory is not None:
                try:
                    os.unlink(temporary, dir_fd=directory)
                except OSError:
                    pass
            if directory is not None:
                os.close(directory)
