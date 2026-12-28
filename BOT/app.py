from __future__ import annotations

import asyncio
import base64
import copy
from datetime import datetime
import hashlib
import inspect
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import socket
import struct
import sys
import time
from typing import Any

from .telegram import TelethonTransport

from . import antiddos, commands, cores, dscreens, ftscreens, i18n, inline, ipscan, network_input, notify, screens, turnscan, ui, vkscreens, xscreens
from .cloudflared import CloudflaredError
from .version import VERSION
from .config import Config, ConfigError
from .dbg import DebugPanel
from .freeturn import FtControl, FtError
from .ftpanel import FtPanel
from .guard import DEFAULT_BANTIME, BanState, GuardClient, SshState, ddos_call, ddos_argv, honey_events
from .models import ModelError, valid_port
from .panel import PanelError, XrayPanel
from .proxy_health_runtime import ProxyHealthRuntime
from .audit import Audit
from .seclog import SecurityLog
from .ratelimit import CALLBACK_LIMIT, CLAIM_LIMIT, EXPENSIVE_LIMIT, INLINE_LIMIT, MESSAGE_LIMIT, Limiter
from .runtime import literal_hostname
from .shell import LocalShell, ShellError
from .store import State, Store
from .update import UpdateError, Updater
from .scan import vps_subnet_cidr
from .xrayrpc import XrayControl, XrayError as RpcError
from .xray import API_PORT, SUB_PORT, canonical_tunnel_host, current_funnel_port, tailnet_expiry_stage
from .vkcalls import VKCallsPanel

log = logging.getLogger("obhod.app")

DRAFT_ID = 1
CLAIM_WINDOW = 900.0
INLINE_DUPLICATE_WINDOW = 8.0
BUSY_QUIET = 5.0
BUSY_TTL = 900.0
RENDER_QUIET = 5.0
LOADING_MARKS = ("xr:", "ft:", "dbg:", "vk:", "upd:", "fb:", "sshd:", "ssh:", "tools:")
LOADING_SKIP = (
    "nav:",
    "lang:",
    "set:",
    "dbg:home",
    "dbg:network",
    "dbg:diagnostics",
    "dbg:protect",
    "vk:home",
    "vk:active",
    "vk:auth",
    "dbg:emoji",
    "dbg:info",
    "dbg:dd:ips",
    "dbg:dd:ntf",
    "dbg:dd:ub:",
    "dbg:dd:rb:",
    "ft:home",
    "xr:home",
    "tools:home",
    "upd:commit:go",
    "upd:release:go",
    "upd:reinstall:go",
)
RENDER_CACHE = 64
DENY_LIMIT = 1
DENY_WINDOW = 60.0
NAVIGATE_LIMIT = 40
NAV_QUIET = 60.0
HOME_QUIET = 3.0
RATE_QUIET = 10.0
UPDATE_QUIET = 10.0
UPDATE_STEP_DELAY = 0.5
NOTIFY_IPSCAN_TIMEOUT = 8.0
TOAST_TIMEOUT = 6.0
ACTION_TIMEOUT = 240.0
JOB_CACHE = 64
TERMINAL_ALERT_TONES = {
    "warn": "124;146;224",
    "bad": "88;98;196",
}


def terminal_alert(message: object, tone: str) -> str:
    text = str(message)
    enabled = os.environ.get("OBHOD_FORCE_COLOR") == "1" or (sys.stderr.isatty() and not os.environ.get("NO_COLOR"))
    rgb = TERMINAL_ALERT_TONES.get(tone, TERMINAL_ALERT_TONES["warn"])
    return "\033[1;38;2;%sm%s\033[0m" % (rgb, text) if enabled else text
CLICK_QUIET = 2.0
ACTION_LOCK_QUIET = 5.0

NAV_PREFIXES = ("nav:", "lang:", "set:", "dbg:dd:ips")
NAV_ROUTES = ("dbg:home", "dbg:network", "dbg:diagnostics", "dbg:protect", "dbg:scan", "dbg:trace", "dbg:vk", "dbg:scr", "dbg:ports", "dbg:dpi", "dbg:ntf", "dbg:hp", "dbg:dd", "dbg:dd:ntf", "dbg:dd:refresh", "dbg:info", "vk:home", "vk:active", "vk:auth", "core:show", "ft:home", "xr:home", "xr:new", "xr:custom:open", "xr:subscan:new", "xr:subscan:custom", "xr:scan", "xr:subs", "xr:core")

def is_navigation(data: str) -> bool:
    if data.startswith(("xr:net:", "ft:net")):
        parts = data.split(":")
        action = parts[3] if parts[0] == "xr" and len(parts) > 3 else parts[2] if parts[0] == "ft" and len(parts) > 2 else ""
        return action in {"", "open", "socks5", "auth", "clear-auth", "cancel"}
    if data.startswith(NAV_PREFIXES):
        return True
    if data in NAV_ROUTES:
        return True
    return False

CONFIRM_STEPS = re.compile(r"^(upd:(commit|release)|fb:(install|reset)|xr:(core|subs:rebuild)|ft:(apply|restart))")

def is_expensive(data: str) -> bool:
    if data.startswith(("nav:", "lang:")):
        return False
    if is_navigation(data):
        return False
    return True


_CACHED_PUBLIC_IP = ""
_NAT_IPV4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
)


def _is_non_routable_ipv4(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if addr.version != 4:
        return True
    if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        return True
    return any(addr in net for net in _NAT_IPV4_NETS)


def _probe_external_ipv4() -> str:
    global _CACHED_PUBLIC_IP
    if _CACHED_PUBLIC_IP:
        return _CACHED_PUBLIC_IP
    if os.geteuid() != 0:
        return ""
    import urllib.request

    for endpoint in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        req = urllib.request.Request(endpoint, headers={"User-Agent": "curl/8.5.0"})
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                raw = resp.read(64).decode("ascii", errors="ignore").strip()
            candidate = ipaddress.ip_address(raw)
        except Exception:
            continue
        if not _is_non_routable_ipv4(candidate):
            _CACHED_PUBLIC_IP = str(candidate)
            return _CACHED_PUBLIC_IP
    return ""


def _rkn_fallback_ready(status: Any) -> bool:
    return bool(status is not None and status.installed and status.enabled and status.table and status.rkn_enabled
                and getattr(status, "timer_absent", False) is True and not status.timer_configured and not status.timer_active)


def public_address() -> str:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return _probe_external_ipv4()
    try:
        sock.settimeout(1.0)
        sock.connect(("198.51.100.1", 53))
        found = sock.getsockname()[0]
    except OSError:
        return _probe_external_ipv4()
    finally:
        sock.close()
    try:
        parsed = ipaddress.ip_address(found)
    except ValueError:
        return _probe_external_ipv4()
    if _is_non_routable_ipv4(parsed):
        return _probe_external_ipv4()
    return str(parsed)


def _extract_event_lang(evt: object, app: Any = None) -> str:
    for attr in ("lang_code", "language_code"):
        val = getattr(evt, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    raw = getattr(evt, "raw", None)
    if isinstance(raw, dict):
        nested_raw = raw.get("raw") if isinstance(raw.get("raw"), dict) else {}
        nested_upd = raw.get("raw_update") if isinstance(raw.get("raw_update"), dict) else {}
        for obj in (
            raw.get("from"),
            raw.get("user"),
            nested_raw.get("from"),
            nested_upd.get("from"),
        ):
            if isinstance(obj, dict):
                code = obj.get("language_code") or obj.get("lang_code")
                if isinstance(code, str) and code.strip():
                    return code.strip()
    getter = getattr(evt, "get", None)
    if callable(getter):
        try:
            sender = getter("from")
        except Exception:
            sender = None
        if isinstance(sender, dict):
            code = sender.get("language_code") or sender.get("lang_code")
            if isinstance(code, str) and code.strip():
                return code.strip()
    who = int(getattr(evt, "from_id", 0) or 0)
    if who > 0 and app is not None:
        mt = getattr(app, "mt", None)
        entities = getattr(mt, "entities", None)
        if isinstance(entities, dict):
            ent = entities.get(("user", who))
            if isinstance(ent, dict):
                code = ent.get("lang_code") or ent.get("language_code")
                if isinstance(code, str) and code.strip():
                    return code.strip()
        users = getattr(app, "_users", None)
        if isinstance(users, dict):
            cached = users.get(who)
            if isinstance(cached, dict):
                code = cached.get("lang_code") or cached.get("language_code")
                if isinstance(code, str) and code.strip():
                    return code.strip()
    return ""


class Bot:
    def __init__(
        self,
        cfg: Config,
        control: XrayControl | None = None,
        guard: GuardClient | None = None,
        shell: LocalShell | None = None,
        updater: Updater | None = None,
    ) -> None:
        self.cfg = cfg
        self.store = Store(cfg.state_dir / "state.json")
        self.state: State = self.store.load()
        self.control = control or XrayControl(shell=shell)
        self.guard = guard or GuardClient(self.control)
        self.xray = XrayPanel(self, self.control)
        self.freeturn = FtPanel(self, FtControl(shell=shell))
        self.debug = DebugPanel(self)
        self.vkcalls = VKCallsPanel(self)
        self.updater = updater or Updater(shell=shell, state_dir=cfg.state_dir)
        self.update_info: dict[str, object] = {}
        self.update_result: dict[str, object] = {}
        self.update_notice: dict[str, object] = {}
        self.update_error = ""
        self.update_system: dict[str, Any] = {}
        self.app: TelethonTransport | None = None
        self.ban: BanState | None = None
        self.sshd: SshState | None = None
        self.busy = False
        self.busy_until = 0.0
        self.render_seen: dict[tuple[int, int], tuple[str, float]] = {}
        self.quiet_marks: dict[str, float] = {}
        self.jobs: dict[Any, Any] = {}
        self.closing = False
        self.started_at = time.monotonic()
        self.limiter = Limiter()
        self.audit = Audit(sink=SecurityLog())
        self.message_limit = MESSAGE_LIMIT
        self.callback_limit = CALLBACK_LIMIT
        self.expensive_limit = EXPENSIVE_LIMIT
        self.inline_limit = INLINE_LIMIT
        self.inline_seen: dict[tuple[str, str, str], float] = {}
        self.subs_lock = asyncio.Lock()
        self.subs_digest = ""
        self.subs_install_pending = False
        self.subs_failed = 0.0
        self.proxy_health_runtime = ProxyHealthRuntime(self)
        self.notify = notify.Centre(notify.Settings.from_dict(self.state.notify))
        self.notify_task: Any = None
        self.turn_scan_task: Any = None
        self._turn_listener_proof: tuple[str, int, float, tuple[Any, ...]] | None = None
        self.notify_seen_bans: set[str] = set()
        self.notify_seen_ssh: set[str] = set()
        self.notify_seen_ddos: set[str] = set()
        self.notify_seen_scan: set[str] = set()
        self.notify_poll_error = ""
        self.notify_poll_at = 0.0
        self.ddos_state: Any = None
        self.ddos_reported = 0.0
        self.cores_warmed = False
        self.xray_warmed = False
        self.lang_probed = False
        self.update_step_delay = UPDATE_STEP_DELAY
        ui.use_icons(self.emoji_enabled)
        self.seed_ports()

    def seed_ports(self) -> None:
        sub = int(getattr(self.cfg, "sub_port", 0) or 0)
        api = int(getattr(self.cfg, "api_port", 0) or 0)
        changed = bool(getattr(self.state.xray, "purged_auto_raw", False))
        if 1 <= sub <= 65535 and int(self.state.sub_port) == SUB_PORT and sub != SUB_PORT and not (self.state.xray.sub_enabled or self.state.xray.tunnel_host):
            self.state.sub_port = sub
            self.state.xray.sub_port = sub
            changed = True
        if 1 <= api <= 65535 and int(self.state.xray.api_port) == API_PORT and api != API_PORT:
            self.state.xray.api_port = api
            changed = True
        if changed:
            self.save()

    def turn_ports(self) -> list[int]:
        ports = turnscan.active_ports(self.state.freeturn.active_listen_ports())
        return ports if ports == [self.state.freeturn.config.listen_port] else []

    def turn_listener_identity(self) -> tuple[Any, ...]:
        state = self.state.freeturn
        plan = state.config
        return (id(state), state.installed, plan.method, plan.backend, plan.mode, plan.listen_port, plan.wg_port, plan.wg_net)

    def turn_listener_verified(self) -> bool:
        proof = self._turn_listener_proof
        return bool(proof and proof[0] == "active" and 0 <= time.monotonic() - proof[2] <= 90 and proof[3] == self.turn_listener_identity() and self.turn_ports() == [proof[1]])

    async def refresh_turn_listener_scope(self) -> str:
        state = self.state.freeturn
        initial = self.turn_listener_identity()
        scope, port = "unknown", 0
        observe = getattr(self.freeturn.control, "turn_listener_scope", None)
        if callable(observe):
            try:
                observed, observed_port, method, backend, mode = await asyncio.wait_for(observe(), 65.0)
                if observed == "active" and type(observed_port) is int and 1 <= observed_port <= 65535 and state.installed and (method, backend, mode, observed_port) == (state.config.method, state.config.backend, state.config.mode, state.config.listen_port):
                    scope, port = "active", observed_port
                elif observed == "inactive" and type(observed_port) is int and observed_port == 0:
                    scope = "inactive"
            except Exception as exc:
                log.debug("managed FreeTurn listener observation failed: %s", type(exc).__name__)
        if initial != self.turn_listener_identity() or self.freeturn.state is not state:
            scope, port = "unknown", 0
        if scope == "active":
            state.running = True
            state.listening = True
            state.listen_ports = [port]
        elif scope == "inactive":
            state.listening = False
            state.listen_ports = []
        self._turn_listener_proof = (scope, port, time.monotonic(), initial)
        return scope

    def turn_policy(self, scan: turnscan.State | None = None) -> antiddos.Policy:
        policy = antiddos.Policy.from_dict(self.state.ddos)
        observed = self.state.turn_scan if scan is None else scan
        plan = self.state.freeturn.config
        ports = self.turn_ports() if self.turn_listener_verified() and plan.method == "systemd" and plan.backend == "new" else []
        policy.freeturn_ports = ports
        policy.turn_allow = turnscan.collect(observed.cidrs) if ports and observed.ports == ports else []
        return policy.normalise()

    @staticmethod
    def turn_status_verified(status: antiddos.Status) -> bool:
        return bool(status.installed and status.enabled and status.table and status.table_inspection == "present" and status.transaction_state == "none" and status.saved_policy_consistency == "matched" and status.live_rate_consistency == "matched" and re.fullmatch(r"[0-9a-f]{64}", status.policy_sha256))

    async def compensate_turn_sync(self, previous: antiddos.Status, confirmed: antiddos.Status) -> None:
        if not self.turn_status_verified(confirmed):
            return
        ports = list(previous.policy.freeturn_ports)
        addresses = list(previous.policy.turn_allow)
        active = self.turn_ports()
        bound = self.state.turn_scan
        if (ports and ports != active) or (addresses and (bound.ports != ports or set(turnscan.collect(bound.cidrs)) != set(addresses))):
            if set(confirmed.policy.freeturn_ports) <= set(active):
                return
            ports, addresses = [], []
        if addresses and turnscan.collect(addresses) != addresses:
            return
        try:
            args = ["turn-sync", "--expected-policy-sha=" + confirmed.policy_sha256, "--freeturn-ports=" + ",".join(map(str, ports)), "--turn-allow=" + ",".join(addresses)]
            restored = await ddos_call(self.guard, self.state.ssh, args, 180)
            self.ddos_state = restored
            self.debug.ddos = restored
            unchanged = copy.deepcopy(restored.policy)
            unchanged.freeturn_ports = list(confirmed.policy.freeturn_ports)
            unchanged.turn_allow = list(confirmed.policy.turn_allow)
            if not self.turn_status_verified(restored) or set(restored.policy.freeturn_ports) != set(ports) or set(restored.policy.turn_allow) != set(addresses) or antiddos.firewall_policy_differs(unchanged, confirmed.policy):
                log.warning("FreeTurn relay compensation unconfirmed")
        except Exception as exc:
            log.warning("FreeTurn relay compensation failed: %s", type(exc).__name__)

    async def _sync_freeturn_ddos(self, scan: turnscan.State | None = None, *, observed: str | None = None) -> bool:
        scope = observed if observed is not None else await self.refresh_turn_listener_scope()
        proof = self._turn_listener_proof
        if scope == "unknown" or proof is None or proof[3] != self.turn_listener_identity() or (scope == "active" and not self.turn_listener_verified()):
            return False
        rejected_sample = bool(scan is not None and (scope != "active" or scan.ports != self.turn_ports()))
        if rejected_sample:
            scan = None
        policy = self.turn_policy(scan)
        active = self.turn_ports()
        if not policy.enabled:
            policy.freeturn_ports = []
            policy.turn_allow = []
        try:
            status = await ddos_call(self.guard, self.state.ssh, ddos_argv("status"), 60)
            self.ddos_state = status
            self.debug.ddos = status
            verified = self.turn_status_verified(status)
            absent = (not status.table and status.table_inspection == "absent" and status.transaction_state == "none" and (not status.installed or not status.enabled))
            if not verified and not (absent and not policy.freeturn_ports and scan is None):
                return False
            if verified and not policy.enabled and active:
                return False
            wanted = (set(policy.freeturn_ports), set(policy.turn_allow))
            previous = (set(status.policy.freeturn_ports), set(status.policy.turn_allow)) if verified else (set(), set())
            if scan is None and policy.freeturn_ports and self.state.turn_scan.ports != policy.freeturn_ports and previous[0] == wanted[0]:
                return False
            changed_status = None
            if proof[3] != self.turn_listener_identity():
                return False
            if wanted != previous:
                args = ["turn-sync", "--expected-policy-sha=" + status.policy_sha256, "--freeturn-ports=" + ",".join(map(str, policy.freeturn_ports)), "--turn-allow=" + ",".join(policy.turn_allow)]
                confirmed = await ddos_call(self.guard, self.state.ssh, args, 180)
                self.ddos_state = confirmed
                self.debug.ddos = confirmed
                observed = (set(confirmed.policy.freeturn_ports), set(confirmed.policy.turn_allow))
                restored = copy.deepcopy(confirmed.policy)
                restored.freeturn_ports = list(status.policy.freeturn_ports)
                restored.turn_allow = list(status.policy.turn_allow)
                if not self.turn_status_verified(confirmed) or observed != wanted or antiddos.firewall_policy_differs(restored, status.policy):
                    return False
                changed_status = confirmed
            if self.turn_ports() != active or proof[3] != self.turn_listener_identity():
                if changed_status is not None:
                    await self.compensate_turn_sync(status, changed_status)
                return False
            previous_policy = self.state.ddos
            previous_scan = self.state.turn_scan
            saved = antiddos.Policy.from_dict(previous_policy)
            saved.freeturn_ports = list(policy.freeturn_ports)
            saved.turn_allow = list(policy.turn_allow)
            self.state.ddos = saved.to_dict()
            if scan is not None:
                self.state.turn_scan = scan
            try:
                if self.state.ddos != previous_policy or scan is not None:
                    self.save()
            except Exception:
                self.state.ddos = previous_policy
                self.state.turn_scan = previous_scan
                if changed_status is not None:
                    await self.compensate_turn_sync(status, changed_status)
                raise
            return not rejected_sample
        except Exception as exc:
            log.warning("FreeTurn relay policy sync failed: %s", type(exc).__name__)
            return False

    async def sync_freeturn_ddos(self, force: bool = False, *, observed: str | None = None) -> bool:
        result = await network_input.finish_transaction(self._sync_freeturn_ddos(observed=observed))
        if not result and self.state.turn_scan.error != "policy_unconfirmed":
            self.state.turn_scan.failed("policy_unconfirmed")
            self.save()
        return result

    async def turn_scan_once(self) -> bool:
        scan = self.state.turn_scan
        scope = await self.refresh_turn_listener_scope()
        if scope == "unknown":
            scan.failed("listener_unconfirmed")
            self.save()
            return False
        plan = self.state.freeturn.config
        ports = self.turn_ports() if plan.method == "systemd" and plan.backend == "new" else []
        if not ports:
            if await self.sync_freeturn_ddos(observed=scope):
                scan.schedule()
            else:
                scan.failed("policy_unconfirmed")
            self.save()
            return False
        previous_ports = antiddos.Policy.from_dict(self.state.ddos).freeturn_ports
        if previous_ports and previous_ports != ports and not await self.sync_freeturn_ddos(observed=scope):
            return False
        control = getattr(self.freeturn, "control", None)
        peers = getattr(control, "relay_peers", None)
        if not callable(peers):
            scan.failed("relay_peers_unavailable")
            self.save()
            return False
        candidate = copy.deepcopy(scan)
        try:
            addresses, _hosts = await asyncio.wait_for(peers(), 130.0)
            found = candidate.record(addresses, ports=ports)
            if not found or self.turn_ports() != ports:
                scan.failed(candidate.error or "listener_changed")
                self.save()
                return False
        except Exception as exc:
            scan.failed(type(exc).__name__)
            self.save()
            log.debug("turn relay scan skipped: %s", type(exc).__name__)
            return False
        if not await network_input.finish_transaction(self._sync_freeturn_ddos(candidate)):
            scan.failed("policy_unconfirmed")
            self.save()
            return False
        return True

    async def turn_scan_start(self) -> None:
        if self.turn_scan_task is not None and not self.turn_scan_task.done():
            return
        self.turn_scan_task = asyncio.create_task(self.turn_scan_loop())

    async def turn_scan_loop(self) -> None:
        while not self.closing:
            try:
                due = self.state.turn_scan.due()
                proof = self._turn_listener_proof
                local_scope = antiddos.Policy.from_dict(self.state.ddos).freeturn_ports
                live_scope = getattr(getattr(self.ddos_state, "policy", None), "freeturn_ports", [])
                refresh = proof is None or self.state.freeturn.installed or bool(local_scope or live_scope)
                if due or refresh:
                    lock = self.action_lock()
                    if lock.locked():
                        await asyncio.sleep(30)
                        continue
                    async with lock:
                        if self.state.turn_scan.due():
                            await self.turn_scan_once()
                        elif refresh:
                            scope = await self.refresh_turn_listener_scope()
                            if scope == "unknown":
                                if self.state.turn_scan.error != "listener_unconfirmed":
                                    self.state.turn_scan.failed("listener_unconfirmed")
                                    self.save()
                            elif scope == "inactive" and (proof is None or proof[0] != "inactive" or local_scope or live_scope):
                                await self.sync_freeturn_ddos(observed=scope)
                                self.save()
                            elif scope == "active" and (proof is None or proof[0] != "active" or proof[1] != self.turn_ports()[0] or local_scope and local_scope != self.turn_ports()):
                                await self.turn_scan_once()
                delay = min(60, max(1, int(self.state.turn_scan.next_scan_at - time.time())))
                await asyncio.sleep(delay)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                self.state.turn_scan.failed(type(exc).__name__)
                self.save()
                log.debug("turn relay loop skipped: %s", type(exc).__name__)
                await asyncio.sleep(30)

    async def stop_background_tasks(self) -> None:
        self.closing = True
        self.proxy_health_runtime.stop()
        tasks = {task for task in (self.notify_task, self.turn_scan_task, self.proxy_health_runtime.task) if task is not None and not task.done()}
        tasks.update(task for task in self.jobs if not task.done() and task is not asyncio.current_task())
        for task in tasks:
            task.cancel()
        deadline = time.monotonic() + 70.0
        interrupted = False
        while tasks and time.monotonic() < deadline:
            try:
                _, tasks = await asyncio.wait(tasks, timeout=max(0.0, deadline - time.monotonic()))
            except asyncio.CancelledError:
                interrupted = True
                tasks = {task for task in tasks if not task.done()}
        if tasks:
            log.warning("shutdown budget elapsed with %d unfinished jobs", len(tasks))
        self.notify_task = None
        self.turn_scan_task = None
        if interrupted:
            raise asyncio.CancelledError

    def is_busy(self) -> bool:
        if not self.busy:
            return False
        return self.busy_until == 0.0 or time.monotonic() < self.busy_until

    def busy_begin(self) -> bool:
        if self.is_busy():
            return False
        self.busy = True
        self.busy_until = time.monotonic() + BUSY_TTL
        return True

    def busy_end(self) -> None:
        self.busy = False
        self.busy_until = 0.0

    def quiet(self, name: str, span: float) -> bool:
        now = time.monotonic()
        last = self.quiet_marks.get(name, 0.0)
        if last and now - last < span:
            return False
        self.quiet_marks[name] = now
        if len(self.quiet_marks) > RENDER_CACHE * 4:
            keep = sorted(self.quiet_marks.items(), key=lambda pair: pair[1])[-RENDER_CACHE:]
            self.quiet_marks = dict(keep)
        return True

    def render_digest(self, rich: object) -> str:
        dump = getattr(rich, "to_html", None)
        try:
            body = dump() if callable(dump) else str(rich)
        except Exception:
            body = ""
        return hashlib.sha256(str(body).encode("utf-8", "replace")).hexdigest()

    @property
    def admin_id(self) -> int:
        return int(self.cfg.admin_id or self.state.admin_id or 0)

    @property
    def language(self) -> str:
        return i18n.normalize(self.state.language)

    @property
    def emoji_enabled(self) -> bool:
        if getattr(self.state, "emoji", None):
            return True
        return bool(getattr(self.cfg, "emoji_default", False))

    def apply_emoji(self) -> bool:
        ui.use_icons(self.emoji_enabled)
        return self.emoji_enabled

    def toggle_emoji(self) -> bool:
        self.state.emoji = not self.emoji_enabled
        self.save()
        ui.use_icons(self.state.emoji)
        self.audit.note(self.admin_id, "emoji", "on" if self.state.emoji else "off")
        return bool(self.state.emoji)

    def claim_open(self) -> bool:
        if self.admin_id:
            return False
        if self.state.admin_id:
            return False
        reached = getattr(self, "started_at", 0.0)
        if not reached:
            return False
        return time.monotonic() - reached <= CLAIM_WINDOW

    def tr(self) -> i18n.Translator:
        return i18n.translator(self.language)

    def address(self) -> str:
        return self.state.xray.sub_address or public_address() or ""

    def subscription_endpoint_signature(self) -> tuple[str, str, str, str]:
        xr = self.state.xray
        return (
            str(xr.sub_address or ""),
            str(xr.tunnel_host or ""),
            str(getattr(xr, "tunnel_address", "") or ""),
            str(self.xray.subscription_tag or ""),
        )

    async def refresh_runtime_identity(self, reason: str = "startup") -> dict[str, str]:
        before = self.subscription_endpoint_signature()
        old_hostname = str(getattr(self.state, "hostname", "") or "")
        fresh_hostname = await asyncio.to_thread(literal_hostname)
        hostname_changed = bool(fresh_hostname and fresh_hostname != old_hostname)
        tag_changed = False
        if fresh_hostname:
            self.state.hostname = fresh_hostname
            tag_changed = self.xray.refresh_hostname_tag(fresh_hostname)
        detected_ip = public_address()
        self.current_egress_ip = detected_ip or ""
        address_changed = self.xray.adopt_public_ip(detected_ip) if detected_ip else False
        try:
            tunnel_changed = await self.xray.refresh_tunnel_meta()
        except Exception as exc:
            log.debug("runtime tunnel identity refresh skipped: %s", type(exc).__name__)
            tunnel_changed = False
        cloudflared_changed = False
        try:
            cloudflared_state = await self.xray.cloudflared.status(self.state.ssh)
            if cloudflared_state.to_dict() != self.state.cloudflared.to_dict():
                self.state.cloudflared = cloudflared_state
                cloudflared_changed = True
        except CloudflaredError as exc:
            log.debug("Cloudflared status refresh skipped: %s", exc.code)
        except Exception as exc:
            log.debug("Cloudflared status refresh skipped: %s", type(exc).__name__)
        after = self.subscription_endpoint_signature()
        endpoint_changed = before[:3] != after[:3]
        publication_changed = before != after
        if hostname_changed or tag_changed or address_changed or tunnel_changed or cloudflared_changed:
            self.save()
        if publication_changed:
            try:
                await self.subs_sync(force=True)
            except Exception as exc:
                log.debug("subscription endpoint refresh skipped: %s", type(exc).__name__)
        should_alert = endpoint_changed and any(before[:3])
        if should_alert:
            target = notify.delivery_target(self) or int(self.admin_id or 0)
            if target:
                try:
                    await self.send(target, xscreens.subscription_endpoint_alert(self.xray.view(), before, after, reason=reason))
                except Exception as exc:
                    log.debug("subscription endpoint alert skipped: %s", type(exc).__name__)
        return {
            "hostname": fresh_hostname,
            "hostname_changed": "yes" if hostname_changed else "no",
            "endpoint_changed": "yes" if endpoint_changed else "no",
            "tailscale_address": after[2],
            "address": after[0],
        }

    def save(self) -> None:
        self.store.save(self.state)

    def subs_payload(self) -> dict[str, Any]:
        return self.state.xray.sub_registry(self.address(), [], title=self.xray.subscription_title())

    async def subs_sync(self, force: bool = False, *, install: bool = False) -> bool:
        async with self.subs_lock:
            state = self.state.xray
            install = install or (self.subs_install_pending and state.sub_enabled)
            tunnel_domain = self.xray.public_domain()
            if not tunnel_domain or state.tunnel_expired:
                return False
            if not (state.sub_enabled or force or install):
                return False
            host = state.address(self.address())
            if not host and not install:
                log.debug("subscription sync skipped: no public Xray address")
                return False
            try:
                port = await self.xray.prepare_sub_port() if install else int(state.sub_port)
                state.ensure_sub_all()
                registry = state.sub_registry(host, [], title=self.xray.subscription_title())
                digest = hashlib.sha256(json.dumps([tunnel_domain, port, registry], ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
                if not (force or install or digest != self.subs_digest):
                    return False
                self.subs_digest = ""
                self.save()
                if install:
                    self.subs_install_pending = True
                    await network_input.finish_transaction(self.control.sub_install(self.state.ssh, port, tunnel_domain))
                    if self.xray.public_domain() != tunnel_domain or state.tunnel_expired or int(state.sub_port) != port:
                        return False
                    host = state.address(self.address())
                    registry = state.sub_registry(host, [], title=self.xray.subscription_title())
                    digest = hashlib.sha256(json.dumps([tunnel_domain, port, registry], ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
                    self.save()
                result = await network_input.finish_transaction(self.control.sub_sync(self.state.ssh, registry, port, tunnel_domain))
                if not (result.installed and result.listening and result.port == port and result.entries == len(registry.get("entries", {}))):
                    self.subs_failed = time.monotonic()
                    self.subs_digest = ""
                    return False
                if self.xray.public_domain() != tunnel_domain or state.tunnel_expired or int(state.sub_port) != port:
                    self.subs_digest = ""
                    return False
                if not state.sub_enabled:
                    state.sub_enabled = True
                    try:
                        self.save()
                    except Exception:
                        state.sub_enabled = False
                        raise
                self.subs_digest = digest
                self.subs_install_pending = False
                self.subs_failed = 0.0
                return True
            except Exception as exc:
                self.subs_digest = ""
                self.subs_failed = time.monotonic()
                log.warning("the Tailscale subscription registry was not pushed: %s", type(exc).__name__)
                return False

    def view(self, notice: str = "", error: str = "", busy: str = "") -> screens.View:
        notice = notice or self.update_notice_text()
        return screens.View(
            state=self.state,
            core=dict(self.xray.core),
            ban=self.ban,
            sshd=self.sshd,
            notice=notice,
            error=error,
            busy=busy,
            lang=self.language,
            emoji_default=bool(getattr(self.cfg, "emoji_default", False)),
            ft_clients=len(getattr(self.freeturn, "clients", []) or []),
        )

    def ban_view(self, notice: str = "", error: str = "") -> screens.View:
        return self.view(notice=notice, error=error)

    def sshd_view(self, notice: str = "", error: str = "") -> screens.View:
        return self.view(notice=notice, error=error)

    async def boot(self) -> TelethonTransport:
        app = TelethonTransport(
            bot_token=self.cfg.bot_token,
            api_id=self.cfg.api_id,
            api_hash=self.cfg.api_hash,
            session_name=self.cfg.session_name,
            state_dir=self.cfg.state_dir,
            timeout=getattr(self.cfg, "connect_timeout", 12.0),
            default_transport="mtproto",
            intake="mtproto",
            app_name="OBHOD",
            app_version=VERSION,
            device_model="desktop",
            system_version="linux",
            mt_host=self.cfg.dc_host,
            mt_port=self.cfg.dc_port,
        )
        app.on_msg(fn=self.on_message)
        app.on_cb(fn=self.on_callback)
        app.on_inline(fn=self.on_inline)
        app.on_update(fn=self.on_chosen)
        self.app = app
        return app

    async def notify_start(self) -> None:
        if self.notify_task is not None and not self.notify_task.done():
            return
        self.notify_task = asyncio.create_task(self.notify_loop())

    async def notify_loop(self, span: float = 30.0) -> None:
        while True:
            try:
                await asyncio.sleep(span)
                if not self.closing and self.proxy_health_runtime.task is not None and self.proxy_health_runtime.task.done():
                    self.proxy_health_runtime.start()
                await self.subs_sync()
                await self.retry_xray_warm()
                await self.notify_poll()
                if (
                    _rkn_fallback_ready(self.ddos_state)
                    and self.quiet("rkn_auto_sync", 43200.0)
                ):
                    await self.debug.auto_sync_rkn(automatic=True)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                self.notify_poll_error = type(exc).__name__
                log.debug("the notification poll failed: %s", exc)

    async def notify_send(self, event: Any, test: bool = False) -> bool:
        target = notify.delivery_target(self)
        if not target:
            return False
        if test:
            t = self.tr()
            payload = dscreens.notify_message(notify.Event(notify.KIND_CORE, address="0.0.0.0", detail=t("NTF_TEST_TITLE")), t)
        else:
            scan_data: dict[str, Any] | None = None
            scan_target = ipscan.scan_ip(getattr(event, "address", ""))
            if scan_target:
                try:
                    scan_data = await asyncio.wait_for(ipscan.full_scan_async(scan_target), NOTIFY_IPSCAN_TIMEOUT)
                except (asyncio.TimeoutError, OSError, ValueError):
                    scan_data = {
                        "target": scan_target,
                        "kind": "ip",
                        "ip": scan_target,
                        "meta": {},
                        "cymru": {},
                        "ports": {"open": [], "best_ms": 0},
                        "error": "network",
                    }
                except Exception as exc:
                    log.debug("automatic IP scan skipped: %s", type(exc).__name__)
                    scan_data = {
                        "target": scan_target,
                        "kind": "ip",
                        "ip": scan_target,
                        "meta": {},
                        "cymru": {},
                        "ports": {"open": [], "best_ms": 0},
                        "error": "network",
                    }
            payload = dscreens.notify_message(event, self.tr(), scan_data)
        try:
            await self.send(target, payload)
        except Exception as exc:
            log.debug("the notification was not delivered: %s", exc)
            return False
        return True

    async def notify_poll(self) -> list[Any]:
        cfg = getattr(self.state, "ssh", None)
        raised: list[Any] = []
        try:
            events = await honey_events(self.guard, cfg, 200)
        except Exception as exc:
            self.notify_poll_error = type(exc).__name__
            events = {}
        for obs in notify.parse_events(events):
            raised.extend(self.notify.observe(obs))
        try:
            ban = await self.guard.status(cfg, int(getattr(self.state.xray, "sub_port", 0) or 0))
        except Exception as exc:
            self.notify_poll_error = type(exc).__name__
            ban = None
        if ban is not None:
            for address in ban.ssh_banned:
                if address not in self.notify_seen_ssh:
                    self.notify_seen_ssh.add(address)
                    raised.extend(self.notify.force(notify.KIND_SSH, address, "banned"))
            for address in ban.banned + ban.honey_banned + ban.sub_banned:
                if address not in self.notify_seen_bans:
                    self.notify_seen_bans.add(address)
                    raised.extend(self.notify.force(notify.KIND_BAN, address, "jail"))
        if len(self.notify_seen_bans) > 4096:
            self.notify_seen_bans = set(list(self.notify_seen_bans)[-2048:])
        if len(self.notify_seen_ssh) > 4096:
            self.notify_seen_ssh = set(list(self.notify_seen_ssh)[-2048:])
        try:
            status = await ddos_call(self.guard, cfg, ddos_argv("status"), 90)
        except Exception as exc:
            self.notify_poll_error = type(exc).__name__
            status = None
        self.ddos_state = status
        if status is not None:
            self.debug.ddos = status
            attack_ips = status.attack_ips()
            new_attackers = [ip for ip in attack_ips if ip not in self.notify_seen_ddos]
            self.notify_seen_ddos = set(attack_ips)
            if status.under_attack() or new_attackers:
                parts: list[str] = []
                if status.syn_flood:
                    parts.append("SYN:%d" % len(status.syn_flood))
                if status.conn_flood:
                    parts.append("CONN:%d" % len(status.conn_flood))
                if status.udp_flood:
                    parts.append("UDP:%d" % len(status.udp_flood))
                if status.pps:
                    parts.append("%d pps" % int(status.pps))
                detail = " · ".join(parts) if parts else status.headline()
                top_source = (new_attackers or status.offenders() or ["0.0.0.0"])[0]
                raised.extend(self.notify.force(notify.KIND_DDOS, top_source, detail))
            new_scanners = [ip for ip in status.scan if ip not in self.notify_seen_scan and ip not in attack_ips]
            self.notify_seen_scan = set(status.scan)
            if new_scanners:
                now_ts = time.time()
                scan_evt = notify.Event(
                    notify.KIND_PORTSCAN,
                    new_scanners[0],
                    detail="nftables",
                    count=len(status.scan),
                    at=now_ts,
                    ports=1,
                    evidence=["nftables"],
                )
                raised.extend(self.notify.deliver(scan_evt, now_ts))
        self.notify_poll_at = time.time()
        if raised:
            outcomes = await asyncio.gather(*(self.notify_send(event) for event in raised), return_exceptions=True)
            for outcome in outcomes:
                if isinstance(outcome, Exception):
                    log.debug("notification delivery skipped: %s", type(outcome).__name__)
        self.notify.drain()
        await self.check_tailscale_expiry_notify()
        return raised

    async def check_tailscale_expiry_notify(self, now: datetime | None = None, refresh: bool = True) -> str:
        xr = self.state.xray
        if not (xr.tunnel_enabled or xr.tunnel_host or xr.tunnel_key_expiry or xr.tunnel_expired):
            return ""
        if refresh and self.quiet("ts_expiry_probe", 21600.0):
            try:
                await self.xray.refresh_tunnel_meta()
            except Exception as exc:
                log.debug("tailscale expiry probe skipped: %s", exc)
        stage, days = tailnet_expiry_stage(xr.tunnel_key_expiry, xr.tunnel_expired, now=now)
        if not stage:
            if xr.tunnel_key_expiry == "never" and xr.tunnel_expiry_notified:
                xr.tunnel_expiry_notified = ""
                self.save()
            return ""
        stamp = "expired" if stage == "expired" else f"{stage}:{str(xr.tunnel_key_expiry)[:10]}"
        if xr.tunnel_expiry_notified == stamp:
            return ""
        target = notify.delivery_target(self) or int(self.admin_id or 0)
        if not target:
            return ""
        try:
            await self.send(target, xscreens.tailscale_expiry_alert(self.xray.view(), stage, days))
        except Exception as exc:
            log.debug("tailscale expiry alert skipped: %s", exc)
            return ""
        xr.tunnel_expiry_notified = stamp
        self.save()
        return stage

    async def freeturn_warmup(self) -> None:
        if self.freeturn.state.config.egress == "proxy" and callable(getattr(self.freeturn.control, "network_probe", None)):
            try:
                await self.freeturn.network_config(discover=True)
            except Exception as exc:
                log.warning("FreeTurn route warmup failed: %s", type(exc).__name__)
            self.freeturn.save()
            return
        probe_fn = getattr(self.freeturn.control, "probe", None)
        if asyncio.iscoroutine(probe_fn):
            probe_fn.close()
            return
        if not callable(probe_fn):
            return
        try:
            state = await probe_fn()
        except Exception as exc:
            log.debug("freeturn warmup skipped: %s", type(exc).__name__)
            if self.freeturn.state.installed and self.freeturn.state.config.egress == "proxy":
                self.freeturn.state.egress_status = {"mode": "mismatch", "ready": False}
                await self.freeturn.ensure_network_consistency()
                self.freeturn.save()
            return
        saved_transport = self.freeturn.draft.transport
        saved_socks5 = copy.deepcopy(self.freeturn.draft.socks5)
        self.freeturn.state = self.freeturn.merge_remote_proxy(state, saved_socks5)
        await self.freeturn.ensure_network_consistency()
        self.freeturn.state.config.transport = saved_transport
        self.freeturn.draft = state.config.from_dict(state.config.to_dict())
        self.freeturn.draft.transport = saved_transport
        if "owner" in state.links:
            self.freeturn.link = state.links["owner"]
            self.freeturn.name = "owner"
        if state.installed and (not isinstance(self.freeturn.control, FtControl) or os.path.isfile("/opt/free-turn-proxy/clients.list")):
            self.freeturn.clients, self.freeturn.share = await self.freeturn._safe_list()
        self.freeturn.save()
        await self.sync_freeturn_ddos()

    def expected_ddos_ports(self) -> list[int]:
        raw: list[int] = list(antiddos.DEFAULT_PORTS)
        ssh_port = int(getattr(getattr(self.state, "ssh", None), "port", 0) or 0)
        if 1 <= ssh_port <= 65535:
            raw.append(ssh_port)
        xr = getattr(self.state, "xray", None)
        if xr is not None:
            sub_port = int(getattr(xr, "sub_port", 0) or 0)
            if 1 <= sub_port <= 65535:
                raw.append(sub_port)
            for item in getattr(xr, "inbounds", []) or []:
                port = int(getattr(item, "port", 0) or 0)
                if 1 <= port <= 65535:
                    raw.append(port)
        ft_state = getattr(self.freeturn, "state", None)
        if ft_state is not None:
            raw.extend(ft_state.active_listen_ports())
        return antiddos.ports_of(raw)

    async def auto_protect(self) -> dict[str, str]:
        outcomes: dict[str, str] = {}
        detected_ip = public_address()
        if detected_ip:
            changed_addr = False
            if not self.state.xray.sub_address:
                self.state.xray.sub_address = detected_ip
                changed_addr = True
            if not self.freeturn.draft.host:
                self.freeturn.draft.host = detected_ip
                self.freeturn.state.config.host = detected_ip
                changed_addr = True
            if changed_addr:
                self.save()
        try:
            policy = self.turn_policy()
            merged_ports = antiddos.ports_of([*policy.ports, *self.expected_ddos_ports()])
            if set(merged_ports) != set(policy.ports):
                policy.ports = merged_ports
            policy = policy.normalise()
            policy_changed = policy.to_dict() != self.state.ddos
            status = await ddos_call(self.guard, self.state.ssh, ddos_argv("status"), 60)
            policy_mismatch = status.installed and antiddos.firewall_policy_differs(policy, status.policy)
            suspicious = (
                status.transaction_state != "none"
                or status.table_inspection == "unknown"
                or (status.table and not status.installed)
                or policy_mismatch
                or status.saved_policy_consistency in ("mismatch", "unknown")
                or status.live_rate_consistency in ("mismatch", "unknown")
                or (status.table and status.live_rkn_consistency != "matched")
            )
            self.ddos_state = status
            self.debug.ddos = status
            if suspicious:
                outcomes["ddos"] = "review"
            else:
                if policy_changed:
                    self.state.ddos = policy.to_dict()
                    self.save()
                if policy.enabled and (not status.installed or not status.table or not status.enabled or policy_mismatch):
                    status = await ddos_call(self.guard, self.state.ssh, ddos_argv("install", policy), 180)
                self.ddos_state = status
                self.debug.ddos = status
                outcomes["ddos"] = "on" if policy.enabled and status.enabled and status.table else "off"
                if self.app is not None and policy.enabled and _rkn_fallback_ready(status) and self.quiet("rkn_auto_sync", 43200.0):
                    await self.track(self.debug.auto_sync_rkn(automatic=True), "rkn_boot_sync")
        except Exception as exc:
            log.debug("auto ddos skipped: %s", exc)
            outcomes["ddos"] = "skip"
        previous_fail2ban = bool(self.state.xray.fail2ban_enabled)
        try:
            sub_port = int(getattr(self.state.xray, "sub_port", 0) or 0)
            ban = await self.guard.status(self.state.ssh, port=sub_port)
            await self.xray.configure_fail2ban_logs(True)
            has_active_inbounds = any(inbound.enable for inbound in self.state.xray.inbounds)
            if not ban.active or has_active_inbounds:
                ban = await self.guard.install(
                    self.state.ssh,
                    port=sub_port,
                    bantime=int(self.state.xray.fail2ban_bantime or DEFAULT_BANTIME),
                    ssh_bantime=self.state.xray.fail2ban_ssh_bantime,
                    ssh_maxretry=int(self.state.xray.fail2ban_ssh_maxretry),
                    ignoreip=self.state.xray.fail2ban_ignoreip,
                    logpath=self.xray.fail2ban_logpath(),
                )
            self.ban = ban
            if not ban.active:
                await self.xray.configure_fail2ban_logs(False)
            self.state.xray.fail2ban_enabled = bool(ban.active)
            self.save()
            outcomes["fail2ban"] = "on" if ban.active else "off"
        except Exception as exc:
            self.state.xray.fail2ban_enabled = previous_fail2ban
            try:
                await self.xray.configure_fail2ban_logs(previous_fail2ban, force=True)
            except Exception as rollback_error:
                log.warning("automatic Fail2Ban log-policy rollback failed: %s", type(rollback_error).__name__)
            log.debug("auto fail2ban skipped: %s", exc)
            outcomes["fail2ban"] = "skip"
        return outcomes

    async def check_inline_mode(self) -> bool:
        if self.app is None:
            return True
        get_me = getattr(self.app, "get_me", None)
        if not callable(get_me):
            return True
        try:
            me = await get_me(refresh=True)
        except TypeError:
            try:
                me = await get_me()
            except Exception:
                return True
        except Exception:
            return True
        if not isinstance(me, dict):
            return True
        supports = me.get("supports_inline_queries")
        if supports is None and "bot_inline_placeholder" in me:
            supports = me.get("bot_inline_placeholder") is not None
        if supports is False:
            banner = i18n.t("TUI_INLINE_WARN", "en")
            print(terminal_alert(banner, "bad"), file=sys.stderr, flush=True)
            log.warning("%s", banner)
            self.inline_enabled = False
            return False
        self.inline_enabled = True
        return True

    async def ensure_subs_warm(self) -> None:
        xr = self.state.xray
        if not (xr.sub_enabled and xr.tunnel_host and xr.sub_port):
            return
        if isinstance(self.xray.control, XrayControl) and os.geteuid() != 0:
            return
        raw_host = canonical_tunnel_host(xr.tunnel_host)
        if not raw_host:
            return
        xr.ensure_sub_all()
        port = int(xr.sub_port)
        https_port = current_funnel_port(raw_host)
        if xr.tunnel_enabled:
            try:
                if isinstance(self.xray.control, XrayControl):
                    current = await self.xray.control.tunnel_status(self.state.ssh)
                    if (canonical_tunnel_host(current.hostname) != raw_host.split(":", 1)[0]
                            or not current.installed or current.expired or current.backend != "Running"):
                        return
                    if current.url and self.xray.confirmed_tunnel_domain(current, port) != raw_host:
                        return
                tunnel = await self.xray.call_tunnel_up("", raw_host.split(":", 1)[0], port, https_port)
                if isinstance(self.xray.control, XrayControl) and self.xray.confirmed_tunnel_domain(tunnel, port) != raw_host:
                    return
            except Exception as exc:
                log.debug("tunnel warmup skipped: %s", type(exc).__name__)
                if isinstance(self.xray.control, XrayControl):
                    return

        try:
            await self.subs_sync(force=True, install=True)
        except Exception as exc:
            log.debug("subs warmup skipped: %s", type(exc).__name__)

    async def ensure_xray_warm(self) -> None:
        if self.xray_warmed:
            return
        if self.state.xray.inbounds or not self.xray.core:
            observed = await self.xray.reconcile_network_startup()
            protected = [item for item in self.state.xray.inbounds if item.socks5.enabled]
            self.xray_warmed = observed and all(
                self.xray.network_route_status.get(item.id) in {"verified", "blocked", "fallback"}
                for item in protected
            )
        else:
            self.xray_warmed = True

    async def retry_xray_warm(self) -> None:
        if self.xray_warmed or not any(item.socks5.enabled for item in self.state.xray.inbounds):
            return
        lock = self.action_lock()
        if lock.locked() or not self.quiet("xray_route_warm_retry", 120.0):
            return
        async with lock:
            await self.ensure_xray_warm()

    async def ensure_cores_warm(self) -> None:
        if self.cores_warmed:
            return
        self.cores_warmed = True
        await self.ensure_xray_warm()
        await self.ensure_subs_warm()
        if self.freeturn.state.config.egress == "proxy" or (not self.freeturn.state.installed and (
            not isinstance(self.freeturn.control, FtControl)
            or self.state.freeturn.configured
            or os.path.isfile("/opt/free-turn-proxy/install.conf")
            or os.path.isfile("/etc/systemd/system/free-turn-proxy.service")
        )):
            await self.freeturn_warmup()

    async def run(self) -> None:
        if any(item.socks5.enabled for item in self.state.xray.inbounds):
            async with self.action_lock():
                try:
                    await asyncio.wait_for(self.ensure_xray_warm(), timeout=100.0)
                except asyncio.TimeoutError:
                    log.warning("Xray pre-auth route reconciliation exceeded its startup budget")
        if self.freeturn.state.installed and self.freeturn.state.config.egress == "proxy":
            async with self.action_lock():
                try:
                    await asyncio.wait_for(network_input.finish_transaction(self.freeturn.network_config()), timeout=450.0)
                except Exception as exc:
                    log.warning("FreeTurn pre-auth route reconciliation failed: %s", type(exc).__name__)
        app = await self.boot()
        try:
            async with self.action_lock():
                connect = getattr(app, "connect", None)
                if callable(connect):
                    await connect()
                await self.verify_update()
                if self.state.xray.inbounds:
                    await self.ensure_xray_warm()
                try:
                    await self.refresh_runtime_identity("startup")
                except Exception as exc:
                    log.debug("startup runtime identity refresh skipped: %s", type(exc).__name__)
                await self.check_inline_mode()
                try:
                    await self.register_commands()
                except Exception as exc:
                    log.warning("the command menu was skipped: %s", exc)
                try:
                    await self.notify_start()
                except Exception as exc:
                    log.warning("the notification poller was skipped: %s", exc)
                try:
                    await self.turn_scan_start()
                except Exception as exc:
                    log.warning("the turn relay scanner was skipped: %s", exc)
                if os.geteuid() == 0:
                    try:
                        await self.track(self.serialized(self.ensure_cores_warm), "cores_warmup")
                        await self.track(self.serialized(self.auto_protect), "auto_protect")
                    except Exception as exc:
                        log.debug("cores warmup not scheduled: %s", exc)
                    if isinstance(self.control, XrayControl):
                        self.proxy_health_runtime.start()
            await app.run()
        finally:
            try:
                await self.stop_background_tasks()
            finally:
                close = getattr(app, "close", None)
                if callable(close):
                    await close()

    async def verify_update(self) -> None:
        if getattr(self.state.xray, "purged_auto_raw", False):
            self.state.xray.purged_auto_raw = False
            try:
                await self.xray.sync_live_and_subs()
            except Exception as exc:
                log.debug("auto raw migration sync skipped: %s", exc)
        try:
            found = await self.updater.verify()
        except (UpdateError, ShellError) as exc:
            log.warning("the update check failed: %s", getattr(exc, "message", exc))
            found = {}
        except Exception as exc:
            log.debug("the update check was skipped: %s", exc)
            found = {}
        self.update_notice = found
        if found:
            await self.report_update(found)
        try:
            await self.check_tailscale_expiry_notify()
        except Exception as exc:
            log.debug("startup tailscale expiry check skipped: %s", exc)

    async def probe_update_daemons(self, bot_state: str = "active") -> list[dict[str, str]]:
        daemons: list[dict[str, str]] = [
            {
                "id": "bot",
                "icon": "bot",
                "state": str(bot_state or "active"),
                "detail": "",
            }
        ]
        try:
            core = await self.xray.control.probe(self.state.ssh)
        except Exception:
            core = None
        if core is not None and (bool(getattr(core, "installed", False)) or bool(self.state.xray.inbounds)):
            if bool(getattr(core, "installed", False)):
                daemons.append(
                    {
                        "id": "xray",
                        "icon": "xray",
                        "state": str(getattr(core, "service", "") or "inactive"),
                        "detail": str(getattr(core, "version", "") or ""),
                    }
                )
            else:
                daemons.append({"id": "xray", "icon": "xray", "state": "missing", "detail": ""})
        ft_check = (
            bool(getattr(self.state.freeturn, "configured", False))
            or Path("/opt/free-turn-proxy/install.conf").exists()
            or Path("/etc/systemd/system/free-turn-proxy.service").exists()
            or not isinstance(self.freeturn.control, FtControl)
        )
        if ft_check:
            try:
                ft_state = await self.freeturn.control.probe()
            except Exception:
                ft_state = None
            if ft_state is not None and (bool(getattr(ft_state, "installed", False)) or bool(getattr(self.state.freeturn, "configured", False))):
                if bool(getattr(ft_state, "installed", False)):
                    daemons.append(
                        {
                            "id": "freeturn",
                            "icon": "calls",
                            "state": "active" if bool(getattr(ft_state, "running", False)) else "inactive",
                            "detail": str(getattr(ft_state, "version", "") or ""),
                        }
                    )
                else:
                    daemons.append({"id": "freeturn", "icon": "calls", "state": "missing", "detail": ""})
        if bool(self.state.xray.sub_enabled):
            try:
                sub_state = await self.xray.control.sub_status(self.state.ssh, int(self.state.xray.sub_port or 0))
            except Exception:
                sub_state = None
            if sub_state is not None:
                port_val = int(getattr(sub_state, "port", 0) or self.state.xray.sub_port or 0)
                daemons.append(
                    {
                        "id": "sub",
                        "icon": "link",
                        "state": "active" if bool(getattr(sub_state, "listening", False)) else "inactive",
                        "detail": f":{port_val}" if port_val else "",
                    }
                )
        if bool(self.state.xray.tunnel_enabled) or bool(self.state.xray.tunnel_host):
            try:
                tun_state = await self.xray.control.tunnel_status(self.state.ssh)
            except Exception:
                tun_state = None
            if tun_state is not None:
                if not bool(getattr(tun_state, "installed", False)):
                    t_status = "missing"
                    t_detail = ""
                elif bool(getattr(tun_state, "expired", False)):
                    t_status = "expired"
                    t_detail = ""
                elif str(getattr(tun_state, "backend", "") or "").strip().lower() == "running":
                    t_status = "active"
                    t_detail = "Funnel" if bool(getattr(tun_state, "funnel", False)) else ""
                else:
                    t_status = "inactive"
                    t_detail = ""
                daemons.append({"id": "tailnet", "icon": "tunnel", "state": t_status, "detail": t_detail})
        try:
            ban_state = await self.guard.status(self.state.ssh, port=0)
        except Exception:
            ban_state = None
        if ban_state is not None and bool(getattr(ban_state, "installed", False)):
            jails = list(getattr(ban_state, "jails", []) or [])
            is_active = bool(getattr(ban_state, "active", False)) or bool(jails)
            daemons.append(
                {
                    "id": "fail2ban",
                    "icon": "shield",
                    "state": "active" if is_active else "inactive",
                    "detail": "",
                }
            )
        return daemons

    async def probe_cores_summary(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        try:
            xr_core = await self.xray.control.probe(self.state.ssh)
        except Exception:
            xr_core = None
        xr_inst = bool(xr_core is not None and getattr(xr_core, "installed", False))
        xr_cfg = bool(self.state.xray.inbounds) or xr_inst
        xr_state = str(getattr(xr_core, "service", "") or "inactive") if xr_inst else "missing"
        xr_ver = str(getattr(xr_core, "version", "") or "") if xr_inst else ""
        out.append({"id": "xray", "configured": xr_cfg, "state": xr_state, "detail": xr_ver})
        ft_disk = Path("/opt/free-turn-proxy/install.conf").exists() or Path("/etc/systemd/system/free-turn-proxy.service").exists()
        ft_probe_needed = bool(getattr(self.state.freeturn, "configured", False)) or ft_disk or not isinstance(self.freeturn.control, FtControl)
        ft_state_obj = None
        if ft_probe_needed:
            try:
                ft_state_obj = await self.freeturn.control.probe()
            except Exception:
                ft_state_obj = None
        ft_inst = bool(ft_state_obj is not None and getattr(ft_state_obj, "installed", False))
        ft_cfg = bool(getattr(self.state.freeturn, "configured", False)) or ft_inst
        ft_state = ("active" if bool(getattr(ft_state_obj, "running", False)) else "inactive") if ft_inst else "missing"
        ft_ver = str(getattr(ft_state_obj, "version", "") or "") if ft_inst else ""
        out.append({"id": "freeturn", "configured": ft_cfg, "state": ft_state, "detail": ft_ver})
        return out

    async def report_update(self, notice: dict[str, object]) -> None:
        owner = int(getattr(self, "admin_id", 0) or 0)
        if not owner or self.app is None:
            return
        saved = dict(self.update_notice or notice or {})
        if not saved:
            return
        if "daemons" not in saved:
            saved["daemons"] = await self.probe_update_daemons(str(saved.get("state") or "active"))
        if "cores_info" not in saved:
            saved["cores_info"] = await self.probe_cores_summary()
        self.update_notice = {}
        upd_chat = int(saved.get("chat_id", 0) or 0)
        upd_msg = int(saved.get("msg_id", 0) or 0)
        if upd_chat > 0 and upd_msg > 0:
            prev_blocks = [str(item) for item in (saved.get("log_blocks") or []) if str(item)]
            fin_block, fin_btns = screens.update_final_block(self.view(), {"repo": saved.get("repo", "")}, "booted", saved)
            prev_blocks.append(fin_block)
            try:
                await self.render(upd_chat, upd_msg, screens.update_cumulative_screen(self.view(), prev_blocks, fin_btns))
            except Exception as exc:
                log.debug("the update message final edit was skipped: %s", exc)
        card = screens.update_verified_screen(self.view(), saved)
        try:
            await self.send(owner, card)
        except Exception as exc:
            self.update_notice = saved
            log.debug("the update notice did not reach the owner: %s", exc)

    def update_notice_html(self) -> str:
        from .ui import esc, ref_link

        data = self.update_notice
        if not data:
            return ""
        self.update_notice = {}
        t = self.tr()
        commit = str(data.get("commit") or data.get("to") or "")[:12]
        linked = ref_link(commit)
        state = screens.service_state_label(data.get("state") or "active", self.language)
        if data.get("healthy"):
            return t("UPD_NOTICE_VERIFIED", commit=linked, state=esc(state))
        return t("UPD_NOTICE_BROKEN", commit=linked)

    def update_notice_text(self) -> str:
        data = self.update_notice
        if not data:
            return ""
        self.update_notice = {}
        t = self.tr()
        commit = str(data.get("commit") or data.get("to") or "")[:12]
        state = screens.service_state_label(data.get("state") or "active", self.language)
        if data.get("healthy"):
            return t("UPD_NOTICE_VERIFIED", commit=commit, state=state)
        return t("UPD_NOTICE_BROKEN", commit=commit)

    async def send(self, chat_id: int, rich: object) -> int:
        if self.app is None:
            return 0
        res = await self.app.send_rich(chat_id, rich, via="mt")
        if isinstance(res, dict):
            return int(res.get("id") or res.get("msg_id") or 0)
        return int(getattr(res, "id", 0) or getattr(res, "msg_id", 0) or 0)

    async def reply(self, chat_id: int, msg_id: int, rich: object) -> int:
        if msg_id:
            await self.render(chat_id, msg_id, rich)
            return 0
        return await self.send(chat_id, rich)

    async def send_progress(self, chat_id: int, rich: object) -> int:
        if "send" in self.__dict__:
            return 0
        if self.app is None:
            return 0
        try:
            res = await self.app.send_rich(chat_id, rich, via="mt")
        except Exception as exc:
            log.warning("progress send failed: %s", exc)
            return 0
        if isinstance(res, dict):
            return int(res.get("id") or res.get("msg_id") or 0)
        return int(getattr(res, "id", 0) or getattr(res, "msg_id", 0) or 0)

    async def render(self, chat_id: int, msg_id: int, rich: object) -> None:
        if self.app is None:
            return
        if not chat_id:
            log.warning("render skipped without a chat target")
            return
        key = (int(chat_id or 0), int(msg_id or 0))
        digest = self.render_digest(rich)
        now = time.monotonic()
        last = self.render_seen.get(key)
        if last and last[0] == digest and now - last[1] < RENDER_QUIET:
            return
        if msg_id:
            try:
                await self.app.edit_rich(chat_id, msg_id, rich, via="mt")
                self.remember_render(key, digest, now)
            except Exception as exc:
                if "message is not modified" in str(exc).lower():
                    self.remember_render(key, digest, now)
                else:
                    log.warning("edit failed for callback message %s/%s: %s", chat_id, msg_id, exc)
            return
        if self.quiet("send:%d" % key[0], RENDER_QUIET):
            try:
                await self.send(chat_id, rich)
                self.remember_render(key, digest, now)
            except Exception as exc:
                log.warning("send failed: %s", exc)

    def remember_render(self, key: tuple[int, int], digest: str, now: float) -> None:
        self.render_seen[key] = (digest, now)
        if len(self.render_seen) > RENDER_CACHE:
            extra = len(self.render_seen) - RENDER_CACHE
            for item in sorted(self.render_seen.items(), key=lambda pair: pair[1][1])[:extra]:
                self.render_seen.pop(item[0], None)

    def answered(self, evt: object) -> bool:
        return bool(getattr(evt, "_obhod_answered", False))

    async def toast(self, evt: object, text: str = "", alert: bool = False) -> None:
        if self.answered(evt):
            return
        try:
            setattr(evt, "_obhod_answered", True)
        except (AttributeError, TypeError):
            pass
        try:
            await asyncio.wait_for(evt.answer(text or self.tr()("TOAST_DONE"), alert=alert), TOAST_TIMEOUT)
        except asyncio.TimeoutError:
            log.debug("the toast answer timed out")
        except Exception as exc:
            log.debug("answer failed: %s", exc)

    async def answer_click(self, evt: object) -> None:
        if not self.quiet("click", CLICK_QUIET):
            return
        await self.toast(evt, "")

    def private_chat(self, evt: object) -> bool:
        who = int(getattr(evt, "from_id", 0) or 0)
        chat_id = int(getattr(evt, "chat_id", 0) or 0)
        return who > 0 and chat_id == who

    def allowed(self, who: int, scope: str = "any", limit: int = 0, window: float = 0.0) -> bool:
        return self.limiter.allow(str(who), scope=scope, limit=limit, window=window)

    async def sync_user_language(self, evt: object) -> None:
        if getattr(self.state, "language_set", False):
            return
        code = _extract_event_lang(evt, self.app)
        if not code:
            return
        detected = i18n.detect_user_language(code)
        changed = self.state.language != detected
        self.state.language = detected
        self.state.language_set = True
        self.save()
        if (
            changed
            and self.app is not None
            and callable(getattr(self.app, "set_my_commands", None))
            and (not isinstance(self.app, TelethonTransport) or bool(getattr(self.app, "connected", False)))
        ):
            try:
                await self.register_commands()
            except Exception:
                pass

    async def guard_admin(self, evt: object) -> bool:
        who = int(getattr(evt, "from_id", 0) or 0)
        bot_id = str(self.cfg.bot_token or "").partition(":")[0]
        raw = getattr(evt, "raw", None)
        if (not who or (bot_id.isdigit() and who == int(bot_id))
                or getattr(evt, "outgoing", False) or getattr(evt, "is_outgoing", False)
                or (isinstance(raw, dict) and raw.get("out"))):
            return False
        if self.admin_id == 0:
            if who > 0 and self.claim_open() and self.private_chat(evt) and self.allowed(who, "claim", CLAIM_LIMIT, 60.0):
                self.state.admin_id = who
                self.save()
                log.info("admin claimed: %s", who)
                await self.sync_user_language(evt)
                return True
        elif who == self.admin_id:
            await self.sync_user_language(evt)
            return True
        raw_chat = getattr(evt, "chat_id", 0)
        chat_id = int(raw_chat or 0) if isinstance(raw_chat, (int, str)) and str(raw_chat).lstrip("-").isdigit() else 0
        log.warning("blocked non-admin: who=%s, chat_id=%s", who, chat_id)
        if self.allowed(str(chat_id or who), "deny", DENY_LIMIT, DENY_WINDOW):
            if chat_id:
                await self.send(chat_id, screens.denied(self.language))
            else:
                await self.toast(evt, self.tr()("DENIED_BODY"), alert=True)
        return False

    def input_values(self, ctx: str = "") -> dict[str, str]:
        state = self.state
        xr = state.xray
        ft_cfg = getattr(self.freeturn, "draft", None) or state.freeturn.config
        dbg = getattr(self, "debug", None)
        values = {
            "ssh_new_port": str(self.sshd.ports[0] if self.sshd and self.sshd.ports else state.ssh.port),
            "ssh_pubkey": "",
            "xr_remark": "",
            "xr_port": "443",
            "xr_sni": "",
            "xr_dest": "",
            "xr_short_id": "",
            "xr_spider_x": "/",
            "xr_fingerprint": "chrome",
            "xr_alpn": "",
            "xr_cert_file": "",
            "xr_key_file": "",
            "xr_path": "",
            "xr_host_header": "",
            "xr_service": "",
            "xr_padding": "",
            "xr_socks5_host": "",
            "xr_socks5_port": "1080",
            "xr_socks5_username": "",
            "xr_socks5_pass": "",
            "xr_mldsa65_seed": "",
            "xr_mldsa65_verify": "",
            "xr_subnet_cidr": self.xray.last_subnet or vps_subnet_cidr(self.address()),
            "dbg_target": str(getattr(dbg, "scan_target", "") or ""),
            "dbg_ports": str(getattr(dbg, "scan_ports", "") or ""),
            "dbg_hops": str(getattr(dbg, "hops", 12) or 12),
            "dbg_ddos_ban": "",
            "dbg_ddos_allow": "",
            "dbg_rkn_source": "",
            "dbg_rkn_exception": "",
            "dbg_rkn_schedule": "",
            "xr_log_level": xr.log_level,
            "xr_scan_targets": ", ".join(xr.scan_targets),
            "xr_scan_manual": "",
            "xr_scan_sni": xr.scan_sni,
            "xr_scan_xver": str(xr.scan_xver),
            "xr_scan_candidates": ", ".join(xr.candidates()),
            "xr_sub_port": str(xr.sub_port),
            "xr_sub_address": xr.sub_address,
            "xr_sub_tag": self.xray.subscription_tag,
            "xr_sub_support": xr.sub_support_url,
            "xr_sub_announce": xr.sub_announce,
            "xr_sub_refresh": str(xr.sub_refresh),
            "xr_bantime": str(xr.fail2ban_bantime),
            "xr_ssh_bantime": xr.fail2ban_ssh_bantime,
            "xr_ssh_maxretry": str(xr.fail2ban_ssh_maxretry),
            "xr_ignoreip": xr.fail2ban_ignoreip,
            "xr_ban_ip": "",
            "xr_dns_servers": xr.dns_csv(),
            "xr_api_port": str(xr.api_port),
            "xr_access_log": xr.access_log,
            "xr_mask_address": xr.mask_address or "off",
            "xr_tunnel_host": xr.tunnel_host,
            "xr_tunnel_key": "",
            "ft_port": str(ft_cfg.listen_port),
            "ft_wg_port": str(ft_cfg.wg_port),
            "ft_wg_net": ft_cfg.wg_net,
            "ft_host": ft_cfg.host or xr.sub_address,
            "ft_connect": ft_cfg.connect,
            "ft_socks5_host": "",
            "ft_socks5_port": "1080",
            "ft_socks5_username": "",
            "ft_socks5_pass": "",
            "ft_key": "",
            "ft_client": "",
        }
        if xr.inbounds:
            inbound = xr.inbounds[0]
            values["xr_remark"] = inbound.remark
            values["xr_port"] = str(inbound.port)
            values["xr_sni"] = inbound.sni
            values["xr_dest"] = inbound.dest
            values["xr_short_id"] = ", ".join(inbound.short_ids)
            values["xr_spider_x"] = inbound.spider_x
            values["xr_fingerprint"] = inbound.fingerprint
            values["xr_alpn"] = ", ".join(inbound.alpn)
            values["xr_cert_file"] = inbound.cert_file
            values["xr_key_file"] = inbound.key_file
            values["xr_path"] = inbound.path
            values["xr_host_header"] = inbound.host_header
            values["xr_service"] = inbound.service_name
            values["xr_padding"] = inbound.encryption.padding
            values["xr_mldsa65_verify"] = inbound.mldsa65_verify
        inbound = self.xray.active_socks5_input(ctx)
        if inbound is not None:
            config = self.xray.socks5_drafts[inbound.id]
            values["xr_socks5_host"] = network_input.safe_host(config.host)
            values["xr_socks5_port"] = str(config.port)
            values["xr_socks5_username"] = "set" if config.username else ""
            values["xr_socks5_pass"] = "set" if config.password else ""
        if self.freeturn.active_network_input(ctx):
            config = self.freeturn.network_draft
            values["ft_socks5_host"] = network_input.safe_host(config.host)
            values["ft_socks5_port"] = str(config.port)
            values["ft_socks5_username"] = "set" if config.username else ""
            values["ft_socks5_pass"] = "set" if config.password else ""
        return values

    def default_scan_target(self) -> str:
        for raw in (self.state.xray.sub_address, getattr(self.state.ssh, "address", ""), getattr(self.state.ssh, "host", "")):
            token = str(raw or "").strip()
            if token and token not in {"127.0.0.1", "localhost", "::1", "0.0.0.0"}:
                return token
        return ""

    @staticmethod
    def unpack_inline_id(token: str) -> dict[str, Any] | None:
        raw_str = str(token or "").strip()
        if not raw_str:
            return None
        padded = raw_str + "=" * ((4 - len(raw_str) % 4) % 4)
        try:
            buf = base64.urlsafe_b64decode(padded)
        except Exception:
            return None
        if len(buf) == 20:
            dc_id, mid, access_hash = struct.unpack("<iqq", buf)
            return {"_": "inputBotInlineMessageID", "dc_id": int(dc_id), "id": int(mid), "access_hash": int(access_hash)}
        if len(buf) == 24:
            dc_id, owner_id, mid, access_hash = struct.unpack("<iqiq", buf)
            return {
                "_": "inputBotInlineMessageID64",
                "dc_id": int(dc_id),
                "owner_id": int(owner_id),
                "id": int(mid),
                "access_hash": int(access_hash),
            }
        return None

    @staticmethod
    def pack_inline_id(mt_id: dict[str, Any]) -> str:
        kind = str(mt_id.get("_") or "")
        try:
            if kind == "inputBotInlineMessageID":
                raw = struct.pack(
                    "<iqq",
                    int(mt_id["dc_id"]),
                    int(mt_id["id"]),
                    int(mt_id["access_hash"]),
                )
                return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
            if kind == "inputBotInlineMessageID64":
                raw = struct.pack(
                    "<iqiq",
                    int(mt_id["dc_id"]),
                    int(mt_id["owner_id"]),
                    int(mt_id["id"]),
                    int(mt_id["access_hash"]),
                )
                return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        except Exception:
            return ""
        return ""

    @staticmethod
    def _callback_int(value: object, positive: bool = False) -> int:
        if isinstance(value, bool):
            return 0
        if isinstance(value, int):
            number = value
        elif isinstance(value, str) and re.fullmatch(r"-?[0-9]+", value.strip()):
            try:
                number = int(value.strip())
            except ValueError:
                return 0
        else:
            return 0
        if not number or (positive and number < 0):
            return 0
        return number

    @classmethod
    def _callback_peer_chat(cls, peer: object) -> int:
        if not isinstance(peer, dict):
            return 0
        kind = str(peer.get("_") or "")
        if kind == "peerUser":
            return cls._callback_int(peer.get("user_id"), positive=True)
        if kind == "peerChat":
            ident = cls._callback_int(peer.get("chat_id"), positive=True)
            return -ident if ident else 0
        if kind == "peerChannel":
            ident = cls._callback_int(peer.get("channel_id"), positive=True)
            return -1000000000000 - ident if ident else 0
        return 0

    @classmethod
    def _callback_target_from_raw(cls, raw: object, chat_id: int = 0, msg_id: int = 0) -> tuple[int, int]:
        if not isinstance(raw, dict):
            return chat_id, msg_id
        sources = [raw]
        for key in ("callback_query", "raw_update", "message"):
            value = raw.get(key)
            if isinstance(value, dict):
                sources.append(value)
        for source in sources:
            message = source.get("message")
            message = message if isinstance(message, dict) else {}
            chat = source.get("chat")
            chat = chat if isinstance(chat, dict) else {}
            message_chat = message.get("chat")
            message_chat = message_chat if isinstance(message_chat, dict) else {}
            raw_chat = cls._callback_int(source.get("chat_id"))
            raw_chat = raw_chat or cls._callback_int(chat.get("id"))
            raw_chat = raw_chat or cls._callback_int(message_chat.get("id"))
            raw_chat = raw_chat or cls._callback_peer_chat(source.get("peer"))
            raw_msg = cls._callback_int(source.get("msg_id"), positive=True)
            raw_msg = raw_msg or cls._callback_int(source.get("message_id"), positive=True)
            raw_msg = raw_msg or cls._callback_int(message.get("message_id"), positive=True)
            raw_msg = raw_msg or cls._callback_int(message.get("id"), positive=True)
            target_chat = chat_id or raw_chat
            target_msg = msg_id or raw_msg
            if target_chat and target_msg:
                return target_chat, target_msg
        return chat_id, msg_id

    def callback_target(self, evt: object) -> tuple[int, int]:
        chat_id = self._callback_int(getattr(evt, "chat_id", 0))
        msg_id = self._callback_int(getattr(evt, "msg_id", 0), positive=True)
        return self._callback_target_from_raw(getattr(evt, "raw", None), chat_id, msg_id)

    def extract_inline_id(self, evt: object) -> Any:
        direct = getattr(evt, "inline_message_id", None)
        if direct:
            return direct
        msg_id = getattr(evt, "msg_id", None)
        if isinstance(msg_id, dict) and str(msg_id.get("_", "")).startswith("inputBotInlineMessageID"):
            return msg_id
        raw = getattr(evt, "raw", None)
        raw_dict = raw if isinstance(raw, dict) else {}
        if raw_dict.get("inline_message_id"):
            return raw_dict["inline_message_id"]
        if isinstance(raw_dict.get("msg_id"), dict) and str(raw_dict["msg_id"].get("_", "")).startswith("inputBotInlineMessageID"):
            return raw_dict["msg_id"]
        for sub_key in ("chosen_inline_result", "callback_query", "raw_update"):
            sub = raw_dict.get(sub_key)
            if isinstance(sub, dict):
                if sub.get("inline_message_id"):
                    return sub["inline_message_id"]
                sub_mid = sub.get("msg_id")
                if isinstance(sub_mid, dict) and str(sub_mid.get("_", "")).startswith("inputBotInlineMessageID"):
                    return sub_mid
        return None

    async def edit_inline_rich(
        self,
        inline_id: Any,
        rich: Any,
        reply_markup: list[list[dict[str, Any]]] | None = None,
        fallback_kbd: list[list[dict[str, Any]]] | None = None,
    ) -> bool:
        if inline_id is None or self.app is None:
            return False
        markup = reply_markup if reply_markup is not None else fallback_kbd
        try:
            return bool(await self.app.edit_inline_rich(inline_id, rich, reply_markup=markup))
        except Exception as exc:
            if "MESSAGE_NOT_MODIFIED" in str(exc) or "message is not modified" in str(exc).lower():
                return True
            log.warning("inline edit failed: %s", type(exc).__name__)
            return False

    async def run_callback_ipscan(
        self,
        inline_id: Any,
        chat_id: int,
        msg_id: int,
        raw_target: str,
        back: str = "",
        retry: str = "",
    ) -> None:
        loading = ipscan.scanning_screen(raw_target, self.language)
        if inline_id is not None:
            await self.edit_inline_rich(inline_id, loading)
        elif chat_id and msg_id:
            await self.render(chat_id, msg_id, loading)
        report = await ipscan.full_scan_async(raw_target, default_target=self.default_scan_target())
        buttons = ipscan.report_buttons(self.language, retry=retry, back=back) if (retry or back) else None
        card, kbd = ipscan.rich_report(report, self.language, buttons)
        if inline_id is not None:
            await self.edit_inline_rich(inline_id, card, reply_markup=kbd)
        elif chat_id and msg_id:
            await self.render(chat_id, msg_id, card)

    async def on_inline(self, evt: object) -> None:
        await self.track(self.handle_inline(evt), "inline")

    async def handle_inline(self, evt: object) -> None:
        query = str(getattr(evt, "query", "") or "")
        src = str(getattr(evt, "src", "mt") or "mt")
        who = int(getattr(evt, "from_id", 0) or 0)
        results: list[dict] = []
        allowed = who > 0 and who == self.admin_id and self.allowed(who, "inline", self.inline_limit, 60.0)
        if allowed:
            stripped = query.strip()
            token, _rest = inline.parse_query(stripped)
            ident, _ctx, _mode = inline.resolve(token) if token else ("", "", "")
            if token and ident:
                peer_type = getattr(evt, "peer_type", None)
                private = type(peer_type).__name__ == "InlineQueryPeerTypeSameBotPM"
                denied = inline.private_field(ident) and not private
                if denied:
                    results = [inline.private_proxy_article(self.language, src, subscription=inline.subscription_field(ident))]
                else:
                    results = inline.results_for(query, src=src, current=self.input_values(_ctx), lang=self.language)
            elif inline.looks_like_input_query(query):
                results = [inline.stale_article("", self.language, src)]
            else:
                results = await ipscan.inline_results(
                    stripped,
                    src=src,
                    lang=self.language,
                    default_target=self.default_scan_target(),
                )
        try:
            await evt.answer(results=results, cache_time=0, is_personal=True)
        except Exception as exc:
            log.warning("inline answer failed: %s", type(exc).__name__)

    async def on_chosen(self, evt: object) -> None:
        utype = str(getattr(evt, "update_type", "") or "")
        if utype not in ("chosen_inline_result", "updateBotInlineSend"):
            return
        raw = getattr(evt, "raw", None)
        raw_dict = raw if isinstance(raw, dict) else {}
        payload = raw_dict.get("chosen_inline_result")
        payload = payload if isinstance(payload, dict) else raw_dict
        raw_upd = raw_dict.get("raw_update")
        raw_upd = raw_upd if isinstance(raw_upd, dict) else {}
        who = int(
            ((payload.get("from") or {}).get("id") if isinstance(payload.get("from"), dict) else 0)
            or payload.get("from_id")
            or raw_upd.get("user_id")
            or getattr(evt, "from_id", 0)
            or 0
        )
        if not self.admin_id or who != self.admin_id:
            log.warning("a foreign user picked an inline result: %s", who)
            return
        if not self.allowed(who, "inline", self.inline_limit, 60.0):
            return
        rid = str(payload.get("result_id") or raw_upd.get("id") or "")
        query = str(payload.get("query") or raw_upd.get("query") or getattr(evt, "query", "") or "")
        if rid.startswith("ipscan:"):
            return
        if inline.PROXY_RESULT_RE.fullmatch(rid):
            picked = inline.consume_proxy_result(rid, query if query else None)
            if picked is not None:
                token, value = picked
                await self.apply_inline_value(token, inline.KIND_INPUT, value, -1, "proxy")
            return
        kind, token, index = inline.parse_option_id(rid)
        if not kind:
            kind, token, index = inline.parse_result_id(rid)
        if not kind:
            log.warning("an inline result id is not recognised: %s", rid[:48])
            return
        if kind == inline.KIND_STALE or inline.private_field(inline.resolve(token)[0]):
            return
        try:
            value = inline.value_for(kind, token, index, query, self.language)
        except inline.InlineError as exc:
            log.warning("the inline value was rejected: %s", exc)
            return
        inline.consume_pending()
        done = asyncio.Event()
        self._marker_event = done
        try:
            await self.apply_inline_value(token, kind, value, index, "chosen")
        finally:
            done.set()

    async def apply_inline_value(self, token: str, kind: str, value: str, index: int, source: str) -> None:
        ident, ctx, _mode = inline.resolve(token)
        if not ident:
            log.warning("an inline token is not registered any more")
            return
        if inline.private_field(ident):
            if source != "proxy":
                return
            if self.is_busy():
                await self.send(self.admin_id, screens.error_screen(self.view(), self.tr()("ERR_INPUT_TITLE"), self.tr()("TOAST_BUSY")))
                return
        elif self.recent_inline(ident, ctx, value):
            log.debug("a duplicate inline value was skipped: %s", ident)
            return
        await self.dispatch_input(self.admin_id, ident, ctx, value)

    def recent_inline(self, ident: str, ctx: str, value: str) -> bool:
        now = time.monotonic()
        stamp = (ident, ctx, inline.input_fingerprint(ident, value))
        for key, moment in list(self.inline_seen.items()):
            if now - moment > INLINE_DUPLICATE_WINDOW:
                del self.inline_seen[key]
        if stamp in self.inline_seen:
            return True
        self.inline_seen[stamp] = now
        return False

    async def on_message(self, evt: object) -> None:
        await self.track(self.handle_message(evt), "msg")

    async def handle_message(self, evt: object) -> None:
        text = str(getattr(evt, "text", "") or "")
        if not await self.guard_admin(evt):
            raw = getattr(evt, "raw", None)
            outgoing = bool(getattr(evt, "outgoing", False) or getattr(evt, "is_outgoing", False) or (isinstance(raw, dict) and raw.get("out")))
            if not outgoing and self.vkcalls.contains_vk_token_url(text):
                chat_id = int(getattr(evt, "chat_id", 0) or 0)
                msg_id = int(getattr(evt, "msg_id", 0) or getattr(evt, "id", 0) or 0)
                await self.vkcalls.schedule_token_delete(chat_id, msg_id, immediate=True)
            return
        who = int(getattr(evt, "from_id", 0) or 0)
        if await self.vkcalls.handle_message(evt, text):
            return
        if not self.allowed(who, "message", self.message_limit, 60.0):
            if self.quiet("rate:%d" % who, RATE_QUIET):
                await self.toast(evt, self.tr()("TOAST_RATE"), alert=True)
            return
        if text.startswith(inline.marker_text()):
            await self.on_marker(evt, text)
            return
        if self.is_busy():
            if self.quiet("busy", BUSY_QUIET):
                await self.toast(evt, self.tr()("TOAST_BUSY"), alert=True)
            return
        if text.strip().startswith("/"):
            await self.on_command(evt)
            return
        from .xray import parse_tailscale_input

        parsed_ts = parse_tailscale_input(text)
        if parsed_ts.key or parsed_ts.kind == "api_token":
            chat_id = int(getattr(evt, "chat_id", 0) or 0)
            msg_id = int(getattr(evt, "msg_id", 0) or getattr(evt, "id", 0) or 0)
            await self.drop_marker(chat_id, msg_id)
            await self.dispatch_input(chat_id, "xr_tunnel_key", "subs", text)
            return
        return

    async def on_command(self, evt: object) -> None:
        if not await self.guard_admin(evt):
            return
        chat_id = int(getattr(evt, "chat_id", 0) or 0)
        cmd = str(getattr(evt, "cmd", "") or "").lower()
        text = str(getattr(evt, "text", "") or "")
        if not cmd and text.startswith("/"):
            cmd = text.split()[0][1:].split("@")[0].lower()
        t = self.tr()
        if cmd == "start" and await self.vkcalls.deep_auth_command(chat_id, text):
            return
        if cmd == "vkcall":
            if chat_id != self.admin_id:
                await self.send(chat_id, vkscreens.home_screen(self.language, error=self.tr()("VKCALLS_PRIVATE_AUTH")))
                return
            await self.send(chat_id, vkscreens.home_screen(self.language, authorized=bool(self.vkcalls.service.token), user_id=self.vkcalls.service.user_id))
            return
        found = commands.known(cmd)
        if found is not None:
            async with self.action_lock():
                await self.command_screen(chat_id, found, t)
            return
        return

    async def command_screen(self, chat_id: int, found: commands.Command, t: i18n.Translator) -> None:
        await self.ensure_cores_warm()
        cards = cores.snapshot(self.state, dict(self.xray.core), len(self.freeturn.clients))
        if found.name == "start":
            await self.send(chat_id, commands.start_screen(t, cards, self.language))
            return
        if found.name in ("wg", "wireguard_whitelist_bypass_raskur"):
            await self.send(chat_id, commands.whitelist_screen(t, cards))
            return
        if found.name in ("vless", "vless_raw_xhttp_reality_raskur"):
            await self.send(chat_id, commands.vless_screen(t, cards))
            return
        await self.send(chat_id, commands.whitelist_screen(t, cards))

    async def register_commands(self) -> bool:
        if self.app is None:
            return False
        payload = commands.menu(self.tr())
        for item in payload:
            if not commands.MENU_RE.match(item["command"]):
                return False
        try:
            await self.app.set_my_commands(commands=payload)
        except Exception as exc:
            log.warning("the command menu was not set: %s", exc)
            return False
        return True

    async def on_marker(self, evt: object, text: str) -> None:
        chat_id = int(getattr(evt, "chat_id", 0) or 0)
        msg_id = int(getattr(evt, "msg_id", 0) or getattr(evt, "id", 0) or 0)
        opaque = inline.proxy_marker_id(text)
        if opaque:
            await self.drop_marker(chat_id, msg_id)
            if chat_id != self.admin_id:
                return
            picked = inline.consume_proxy_result(opaque)
            if picked is not None:
                token, value = picked
                await self.apply_inline_value(token, inline.KIND_INPUT, value, -1, "proxy")
            return
        has_legacy = inline.SEPARATOR in str(text or "")
        token, kind, index, body = inline.parse_payload(text) if has_legacy else ("", "", -1, "")
        pending_evt = getattr(self, "_marker_event", None)
        if not has_legacy and isinstance(pending_evt, asyncio.Event):
            try:
                await asyncio.wait_for(pending_evt.wait(), 0.4)
            except asyncio.TimeoutError:
                pass
        await self.drop_marker(chat_id, msg_id)
        if not has_legacy:
            token, kind, index, body = inline.consume_pending()
        if not token or inline.private_field(inline.resolve(token)[0]):
            return
        if self.is_busy():
            await self.send(chat_id, screens.error_screen(self.view(), self.tr()("ERR_INPUT_TITLE"), self.tr()("TOAST_BUSY")))
            return
        try:
            value = inline.value_from_payload(token, kind, index, body, self.language)
        except inline.InlineError as exc:
            await self.send(chat_id, screens.error_screen(self.view(), self.tr()("ERR_INPUT_TITLE"), str(exc)))
            return
        await self.apply_inline_value(token, kind, value, index, "marker")

    async def dispatch_input(self, chat_id: int, ident: str, ctx: str, value: str) -> None:
        async with self.action_lock():
            await self._dispatch_input(chat_id, ident, ctx, value)

    async def _dispatch_input(self, chat_id: int, ident: str, ctx: str, value: str) -> None:
        if not chat_id or inline.subscription_field(ident) and chat_id != self.admin_id:
            return
        actor = self.admin_id
        try:
            if ident.startswith("ssh_"):
                await self.ssh_input(chat_id, ident, value)
                self.audit.note(actor, "input:%s" % ident, "ok")
                return
            if ident.startswith("ft_"):
                await self.freeturn.apply_input(chat_id, ident, ctx, value)
                self.audit.note(actor, "input:%s" % ident, "ok")
                return
            if ident.startswith("dbg_"):
                await self.debug.apply_input(chat_id, ident, ctx, value)
                self.audit.note(actor, "input:%s" % ident, "ok")
                return
            await self.xray.apply_input(chat_id, ident, ctx, value)
            self.audit.note(actor, "input:%s" % ident, "ok")
        except (PanelError, ModelError, ConfigError, RpcError, ShellError, FtError) as exc:
            self.audit.note(actor, "input:%s" % ident, "failed")
            if ident == "xr_tunnel_key":
                message = self.tr()("DOM_OPERATION_FAILED")
            else:
                message = self.tr()("XR_SOCKS5_INVALID_SETTINGS") if inline.proxy_field(ident) else getattr(exc, "message", str(exc))
            await self.send(chat_id, screens.error_screen(self.view(), self.tr()("ERR_INPUT_TITLE"), message))
        except Exception as exc:
            if ident != "xr_tunnel_key" and not inline.proxy_field(ident):
                raise
            self.audit.note(actor, "input:%s" % ident, "failed")
            log.warning("private network input failed: %s", type(exc).__name__)
            key = "DOM_OPERATION_FAILED" if ident == "xr_tunnel_key" else "XR_SOCKS5_INVALID_SETTINGS"
            await self.send(chat_id, screens.error_screen(self.view(), self.tr()("ERR_INPUT_TITLE"), self.tr()(key)))

    async def drop_marker(self, chat_id: int, msg_id: int) -> None:
        if not msg_id or self.app is None:
            return
        try:
            await self.app.delete_msg(chat_id, msg_id)
        except Exception as exc:
            log.debug("marker delete failed: %s", type(exc).__name__)

    async def ssh_input(self, chat_id: int, ident: str, value: str) -> None:
        text = (value or "").strip()
        if ident == "ssh_new_port":
            port = valid_port(text)
            await self.harden(chat_id, port=port)
            return
        elif ident == "ssh_pubkey":
            await self.add_key(chat_id, text)
            return
        else:
            raise ConfigError(f"unknown ssh field: {ident}")

    async def on_callback(self, evt: object) -> None:
        if not await self.guard_admin(evt):
            return
        if not self.allowed(int(getattr(evt, "from_id", 0) or 0), "callback", self.callback_limit, 60.0):
            if self.quiet("rate:%d" % int(getattr(evt, "from_id", 0) or 0), NAV_QUIET):
                await self.toast(evt, self.tr()("TOAST_RATE"), alert=True)
            return
        data = str(getattr(evt, "data", "") or "")
        chat_id, msg_id = self.callback_target(evt)
        who = int(getattr(evt, "from_id", 0) or 0)
        parts = data.split(":")
        subscription_route = parts[:2] in (["xr", "subs"], ["xr", "dom"], ["nav", "subs"]) or (
            parts[:2] == ["xr", "edit"] and len(parts) > 3 and inline.subscription_field(parts[3])
        )
        if subscription_route and chat_id != who:
            await self.toast(evt, self.tr()("XR_SUBS_PRIVATE"), alert=True)
            return
        if data.startswith(("xr:net:", "ft:net", "ft:socks5", "ft:cyc:egress")) and chat_id != who:
            await self.toast(evt, self.tr()("XR_SOCKS5_PRIVATE"), alert=True)
            return
        if data.startswith("ipscan:"):
            inline_id = self.extract_inline_id(evt)
            target = data.split(":", 2)[2] if data.count(":") >= 2 else "self"
            await self.toast(evt, self.tr()("IPSCAN_TOAST_START"))
            back = "nav:protect" if inline_id is None and chat_id and msg_id else ""
            await self.run_callback_ipscan(inline_id, chat_id, msg_id, target, back=back, retry=data if back else "")
            return
        if data.startswith("ft:") and not (chat_id and msg_id):
            log.warning("FreeTurn callback ignored without an editable source message: %s", data[:48])
            await self.toast(evt, self.tr()("UI_ACTION_FAILED"), alert=True)
            return
        if self.is_busy() and not is_navigation(data) and not CONFIRM_STEPS.match(data):
            if self.quiet("busy", BUSY_QUIET):
                await self.toast(evt, self.tr()("TOAST_BUSY"), alert=True)
            return
        if is_navigation(data) or data.startswith(("nav:", "lang:")):
            if not self.allowed(who, "nav", NAVIGATE_LIMIT, 60.0):
                if self.quiet("rate:%d" % who, NAV_QUIET):
                    await self.toast(evt, self.tr()("TOAST_RATE"), alert=True)
                return
        if is_expensive(data):
            if not data.startswith(("dbg:dd:rkn", "dbg:dd:ub:", "dbg:dd:rb:")) and not self.audit.first_time(int(getattr(evt, "from_id", 0) or 0), data, time.monotonic()):
                await self.toast(evt, self.tr()("TOAST_REPEAT"), alert=True)
                return
            if not self.allowed(int(getattr(evt, "from_id", 0) or 0), "expensive", self.expensive_limit, 120.0):
                self.audit.note(int(getattr(evt, "from_id", 0) or 0), data, "throttled")
                if self.quiet("rate:%d" % int(getattr(evt, "from_id", 0) or 0), RATE_QUIET):
                    await self.toast(evt, self.tr()("TOAST_RATE"), alert=True)
                return
        if self.busy and not is_expensive(data) and not is_navigation(data) and not CONFIRM_STEPS.match(data):
            if self.quiet("busy", BUSY_QUIET):
                await self.toast(evt, self.tr()("TOAST_BUSY"), alert=True)
            return
        busy = False
        if is_expensive(data) or CONFIRM_STEPS.match(data):
            busy = self.busy_begin()
            if not busy:
                if self.quiet("busy", BUSY_QUIET):
                    await self.toast(evt, self.tr()("TOAST_BUSY"), alert=True)
                return
        if msg_id and self.slow_action(data):
            try:
                await self.render(chat_id, msg_id, screens.busy_screen("", self.language))
            except Exception as exc:
                log.debug("the loading screen failed: %s", exc)
        await self.answer_click(evt)
        await self.track(self.finish(self.handle_callback(chat_id, msg_id, data), busy), data)

    async def finish(self, job: Any, busy: bool) -> None:
        try:
            await job
        finally:
            if busy:
                self.busy_end()

    async def idle(self, limit: float = ACTION_TIMEOUT) -> None:
        deadline = time.monotonic() + limit
        while self.jobs and time.monotonic() < deadline:
            await asyncio.gather(*list(self.jobs), return_exceptions=True)

    async def track(self, job: Any, label: str) -> None:
        if self.closing or label == "inline" and len(self.jobs) >= JOB_CACHE:
            if asyncio.iscoroutine(job):
                job.close()
            elif callable(getattr(job, "cancel", None)):
                job.cancel()
            return
        task = asyncio.create_task(job) if asyncio.iscoroutine(job) else job
        self.jobs[task] = label
        task.add_done_callback(self.job_done)

    def job_done(self, task: Any) -> None:
        self.jobs.pop(task, None)
        if task.cancelled():
            return
        error = task.exception()
        if error is not None:
            log.warning("a background job failed: %s", type(error).__name__)

    async def serialized(self, job: Any) -> Any:
        async with self.action_lock():
            return await job()

    async def handle_callback(self, chat_id: int, msg_id: int, data: str) -> None:
        lock = self.action_lock()
        if lock.locked() and not self.quiet("action", ACTION_LOCK_QUIET):
            return
        async with lock:
            await self.run_callback(chat_id, msg_id, data)

    def action_lock(self) -> "asyncio.Lock":
        loop = asyncio.get_running_loop()
        lock = getattr(self, "_action_lock", None)
        if lock is None or getattr(self, "_action_lock_loop", None) is not loop:
            lock = asyncio.Lock()
            self._action_lock = lock
            self._action_lock_loop = loop
        return lock

    async def run_callback(self, chat_id: int, msg_id: int, data: str) -> None:
        try:
            network_route = str(data).startswith(("xr:net:", "ft:net"))
            await asyncio.wait_for(self.route(chat_id, msg_id, data), max(ACTION_TIMEOUT, 1500.0) if network_route else ACTION_TIMEOUT)
        except asyncio.TimeoutError:
            await self.stuck(chat_id, msg_id, data)
            return
        except (PanelError, ModelError, ConfigError, RpcError, ShellError, FtError) as exc:
            message = getattr(exc, "message", str(exc))
            await self.render(chat_id, msg_id, screens.error_screen(self.view(), self.tr()("ERR_TITLE"), message))
            return
        except Exception as exc:
            log.exception("callback failed: %s", data)
            await self.render(chat_id, msg_id, screens.error_screen(self.view(), self.tr()("ERR_CRASH_TITLE"), f"{type(exc).__name__}: {exc}"))
            return
        if data.startswith("xr:") and not data.startswith(("xr:home", "xr:in:nav", "xr:qr:", "xr:net:")):
            try:
                await self.subs_sync()
            except Exception as exc:
                log.debug("the subscription refresh was skipped: %s", exc)

    async def stuck(self, chat_id: int, msg_id: int, data: str) -> None:
        self.busy_end()
        self.audit.note(self.admin_id, data[:32], "timeout")
        try:
            await self.render(chat_id, msg_id, screens.stuck_screen(self.view(), data))
        except Exception as exc:
            log.warning("the stuck screen did not render: %s", exc)

    def slow_action(self, data: str) -> bool:
        text = str(data or "")
        if not text.startswith(LOADING_MARKS) or text.startswith(("xr:qr:", "xr:net:", "ft:net")):
            return False
        return text not in LOADING_SKIP

    async def route(self, chat_id: int, msg_id: int, data: str) -> None:
        try:
            await self.dispatch(chat_id, msg_id, data)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            network_route = str(data).startswith(("xr:net:", "ft:net", "ft:socks5", "ft:cyc:egress"))
            subscription_route = str(data).split(":")[:2] in (["xr", "dom"], ["xr", "subs"])
            if network_route or subscription_route:
                log.warning("private route failed: %s", type(exc).__name__)
            else:
                log.exception("the route %s failed", str(data)[:40])
            self.audit.note(self.admin_id, str(data)[:32], "crash")
            try:
                await self.render(
                    chat_id,
                    msg_id,
                    screens.error_screen(self.view(), self.tr()("ERR_CRASH_TITLE"), self.tr()("XR_SOCKS5_SAVE_FAILED") if network_route else self.tr()("DOM_OPERATION_FAILED") if subscription_route else f"{type(exc).__name__}: {exc}"),
                )
            except Exception as finer:
                log.warning("the crash screen was not shown: %s", finer)

    async def dispatch(self, chat_id: int, msg_id: int, data: str) -> None:
        self.debug.stop_rkn_live(chat_id, msg_id)
        parts = data.split(":")
        head = parts[0] if parts else ""
        if data.startswith("tools:"):
            await self.tools_action(chat_id, msg_id, data)
            return
        if head == "nav":
            await self.navigate(chat_id, msg_id, parts[1] if len(parts) > 1 else "home")
            return
        if head == "lang":
            await self.language_action(chat_id, msg_id, parts[1] if len(parts) > 1 else "", parts[2] if len(parts) > 2 else "")
            return
        if head == "set":
            await self.setting_action(chat_id, msg_id, parts[1] if len(parts) > 1 else "")
            return
        if head == "ssh":
            await self.ssh_action(chat_id, msg_id, parts[1] if len(parts) > 1 else "")
            return
        if head == "fb":
            await self.ban_action(chat_id, msg_id, parts[1] if len(parts) > 1 else "")
            return
        if head == "sshd":
            await self.sshd_action(chat_id, msg_id, parts[1] if len(parts) > 1 else "", parts[2] if len(parts) > 2 else "")
            return
        if head == "xr":
            await self.xray.route(chat_id, msg_id, data)
            return
        if head == "ft":
            await self.freeturn.route(chat_id, msg_id, data)
            return
        if head == "vk":
            await self.vkcalls.route(chat_id, msg_id, data)
            return
        if head == "upd":
            await self.update_action(chat_id, msg_id, parts[1] if len(parts) > 1 else "", parts[2] if len(parts) > 2 else "")
            return
        if head == "core":
            await self.core_action(chat_id, msg_id, parts[1] if len(parts) > 1 else "", parts[2] if len(parts) > 2 else "")
            return
        if head == "dbg":
            await self.debug.route(chat_id, msg_id, data)
            return
        await self.render(chat_id, msg_id, screens.home(self.view(notice=self.tr()("HOME_NOTICE_UNKNOWN"))))

    async def setting_action(self, chat_id: int, msg_id: int, name: str) -> None:
        if name == "emoji":
            value = self.toggle_emoji()
            notice = self.tr()("NAV_EMOJI_ON" if value else "NAV_EMOJI_OFF")
            await self.render(chat_id, msg_id, screens.settings(self.view(notice=notice)))
            return
        await self.render(chat_id, msg_id, screens.settings(self.view()))

    async def language_action(self, chat_id: int, msg_id: int, action: str, code_value: str) -> None:
        choice = code_value or action
        if action == "set" and choice in i18n.LANGUAGES:
            self.state.language = i18n.normalize(choice)
            self.state.language_set = True
            self.save()
            if (
                self.app is not None
                and callable(getattr(self.app, "set_my_commands", None))
                and (not isinstance(self.app, TelethonTransport) or bool(getattr(self.app, "connected", False)))
            ):
                try:
                    await self.register_commands()
                except Exception:
                    pass
            notice = i18n.t("LANG_CHANGED", self.language, name=i18n.t("LANG_NAME", self.language))
            await self.render(chat_id, msg_id, screens.language_screen(self.view(notice=notice)))
            return
        await self.render(chat_id, msg_id, screens.language_screen(self.view()))

    async def navigate(self, chat_id: int, msg_id: int, page: str) -> None:
        if page == "server" or page == "home":
            await self.ensure_cores_warm()
            await self.render(chat_id, msg_id, screens.home(self.view()))
            return
        if page == "ssh":
            await self.render(chat_id, msg_id, screens.sshd_screen(self.view()))
            return
        if page == "settings":
            await self.render(chat_id, msg_id, screens.settings(self.view()))
            return
        if page == "ban":
            await self.render(chat_id, msg_id, screens.ban_screen(self.view()))
            return
        if page == "sshd":
            await self.render(chat_id, msg_id, screens.sshd_screen(self.view()))
            return
        if page == "help":
            await self.render(chat_id, msg_id, screens.help_screen(self.view()))
            return
        if page == "lang":
            await self.render(chat_id, msg_id, screens.language_screen(self.view()))
            return
        if page == "emoji":
            value = self.toggle_emoji()
            notice = self.tr()("NAV_EMOJI_ON" if value else "NAV_EMOJI_OFF")
            await self.render(chat_id, msg_id, screens.settings(self.view(notice=notice)))
            return
        if page == "quick":
            await self.render(chat_id, msg_id, screens.settings(self.view()))
            return
        if page == "xray":
            await self.render(chat_id, msg_id, xscreens.home(self.xray.view()))
            return
        if page == "freeturn":
            await self.render(chat_id, msg_id, ftscreens.home(self.freeturn.view()))
            return
        if page == "core":
            await self.render(chat_id, msg_id, ftscreens.core_screen(self.freeturn.view()))
            return
        if page == "tools":
            await self.debug.route(chat_id, msg_id, "dbg:home")
            return
        if page == "protect":
            await self.debug.route(chat_id, msg_id, "dbg:protect")
            return
        if page == "update":
            await self.update_action(chat_id, msg_id, "show", "")
            return
        await self.render(chat_id, msg_id, screens.home(self.view()))

    async def update_action(self, chat_id: int, msg_id: int, action: str, stage: str) -> None:
        t = self.tr()
        if action in {"", "show", "refresh"}:
            probe_stages = ["probe_sys"]
            base_blocks = list(screens.banner(self.view(), t))
            if msg_id > 0:
                await self.render(
                    chat_id,
                    msg_id,
                    screens.update_cumulative_screen(self.view(), base_blocks + screens.update_live_blocks(self.view(), self.update_info, probe_stages)),
                )
            if not self.update_system or action == "refresh":
                await self.refresh_system()
            probe_stages.append("probe_git")
            if msg_id > 0:
                await self.render(
                    chat_id,
                    msg_id,
                    screens.update_cumulative_screen(self.view(), base_blocks + screens.update_live_blocks(self.view(), self.update_info, probe_stages)),
                )
            await self.refresh_update()
            await self.render(chat_id, msg_id, screens.update_screen(self.view(error=self.update_error), self.update_doc()))
            return
        if action in {"commit", "release"} and stage != "go":
            await self.refresh_update()
            preview: dict[str, object] = {}
            try:
                preview = await self.updater.preview(action)
            except UpdateError as exc:
                self.update_error = exc.message
            repo = str(self.update_info.get("repo") or "i-execute/OBHOD")
            branch = str(self.update_info.get("branch") or "")
            if action == "commit":
                from .ui import esc, ref_link

                commit = str(self.update_info.get("remote") or t("UI_NOT_SET"))
                body = t("UPD_CONFIRM_COMMIT", branch=esc(branch), commit=ref_link(commit, repo))
                target = "upd:commit:go"
            else:
                from .ui import ref_link

                tag = str(self.update_info.get("release") or "")
                if not tag:
                    reason = str(self.update_info.get("release_error") or t("UI_NONE"))
                    await self.render(
                        chat_id,
                        msg_id,
                        screens.update_screen(self.view(error=t("UPD_NO_RELEASE", reason=reason)), self.update_info),
                    )
                    return
                body = t("UPD_CONFIRM_RELEASE", tag=ref_link(tag, repo))
                target = "upd:release:go"
            await self.render(
                chat_id,
                msg_id,
                screens.update_confirm_screen(self.view(), self.update_info, preview, body, target),
            )
            return
        if action in {"commit", "release"} and stage == "go":
            await self.run_update(chat_id, msg_id, action)
            return
        if action == "reinstall":
            if stage != "go":
                await self.render(chat_id, msg_id, screens.update_confirm_screen(self.view(), self.update_info, {}, t("UPD_CONFIRM_REINSTALL"), "upd:reinstall:go"))
                return
            await self.run_update(chat_id, msg_id, "reinstall")
            return
        await self.render(chat_id, msg_id, screens.update_screen(self.view(), self.update_info))

    def update_doc(self) -> dict[str, Any]:
        doc = dict(self.update_info)
        doc["system"] = dict(getattr(self, "update_system", {}) or {})
        return doc

    async def refresh_system(self) -> None:
        try:
            self.update_system = await self.updater.describe()
            self.update_system["can_update"], self.update_system["why_not"] = await self.updater.can_update()
        except Exception as exc:
            log.debug("the system probe failed: %s", exc)
            self.update_system = {}

    async def refresh_update(self) -> None:
        if not self.update_system:
            await self.refresh_system()
        if self.update_info and not self.quiet("upd:check", UPDATE_QUIET):
            return
        self.update_error = ""
        try:
            found = await self.updater.check_all()
            self.update_info = found.to_dict()
        except UpdateError as exc:
            if "not a git checkout" in exc.message:
                self.update_info = {"git": False, "root": str(self.updater.root)}
                self.update_error = ""
            else:
                self.update_error = exc.message
        except (ShellError, OSError) as exc:
            self.update_error = str(exc)

    async def run_update(self, chat_id: int, msg_id: int, mode: str) -> None:
        t = self.tr()
        self.audit.note(self.admin_id, "upd:%s" % mode, "start")
        try:
            if mode == "reinstall":
                reinstall_stages: list[str] = ["reinstall_check"]
                base_blocks = list(screens.banner(self.view(), t))
                if msg_id > 0:
                    await self.render(
                        chat_id,
                        msg_id,
                        screens.update_cumulative_screen(self.view(), base_blocks + screens.update_live_blocks(self.view(), self.update_info, reinstall_stages)),
                    )
                await self.refresh_system()
                probe_ok, probe_reason = True, ""
                try:
                    probe_ok, probe_reason = await self.updater.probe_reinstall()
                except UpdateError as exc:
                    probe_ok, probe_reason = False, exc.message
                if not probe_ok:
                    raise UpdateError(probe_reason or "the reinstall cannot start", "blocked")

                async def on_reinstall_step(stage: str, _payload: dict[str, Any] | None = None) -> None:
                    if stage not in reinstall_stages:
                        reinstall_stages.append(stage)
                    if msg_id > 0:
                        await self.render(
                            chat_id,
                            msg_id,
                            screens.update_cumulative_screen(self.view(), base_blocks + screens.update_live_blocks(self.view(), self.update_info, reinstall_stages)),
                        )

                accepts_reinstall_step = False
                try:
                    r_params = inspect.signature(self.updater.reinstall).parameters
                    accepts_reinstall_step = "on_step" in r_params or any(item.kind == inspect.Parameter.VAR_KEYWORD for item in r_params.values())
                except (TypeError, ValueError):
                    accepts_reinstall_step = False
                tail = await self.updater.reinstall(on_step=on_reinstall_step) if accepts_reinstall_step else await self.updater.reinstall()
                self.update_info = {"git": False}
                self.update_error = ""
                self.update_result = {"ok": True, "mode": "reinstall", "message": tail.splitlines()[-1] if tail.strip() else "", "log": tail.splitlines()[-12:]}
                self.audit.note(self.admin_id, "upd:reinstall", "ok")
                await self.render(chat_id, msg_id, screens.update_result_screen(self.view(), self.update_info, self.update_result))
                return
            step_meta: dict[str, Any] = {}
            handoff_rendered = False
            delay = max(0.0, float(getattr(self, "update_step_delay", UPDATE_STEP_DELAY) or 0.0))
            base_blocks: list[str] = list(screens.banner(self.view(), t))
            seen_stages: list[str] = []
            log_blocks: list[str] = list(base_blocks)

            async def on_step(stage: str, payload: dict[str, Any] | None = None) -> None:
                nonlocal handoff_rendered, log_blocks
                if payload:
                    step_meta.update(payload)
                if stage not in seen_stages:
                    seen_stages.append(stage)
                log_blocks = base_blocks + screens.update_live_blocks(self.view(), self.update_info, seen_stages, step_meta)
                if stage == "restarting":
                    handoff_rendered = True
                    patch_fn = getattr(self.updater, "patch_marker", None)
                    if callable(patch_fn):
                        patch_fn({"chat_id": int(chat_id), "msg_id": int(msg_id), "log_blocks": list(log_blocks)})
                    await self.render(chat_id, msg_id, screens.update_cumulative_screen(self.view(), log_blocks))
                    if delay > 0.0:
                        await asyncio.sleep(delay)
                    return
                await self.render(chat_id, msg_id, screens.update_cumulative_screen(self.view(), log_blocks))
                if delay > 0.0:
                    await asyncio.sleep(delay)

            accepts_step = False
            try:
                params = inspect.signature(self.updater.apply).parameters
                accepts_step = "on_step" in params or any(item.kind == inspect.Parameter.VAR_KEYWORD for item in params.values())
            except (TypeError, ValueError):
                accepts_step = False
            if accepts_step:
                result = await self.updater.apply(mode, on_step=on_step)
            else:
                seen_stages.append("fetch")
                log_blocks = base_blocks + screens.update_live_blocks(self.view(), self.update_info, seen_stages, step_meta)
                await self.render(chat_id, msg_id, screens.update_cumulative_screen(self.view(), log_blocks))
                result = await self.updater.apply(mode)
        except UpdateError as exc:
            self.audit.note(self.admin_id, "upd:%s" % mode, "failed")
            self.update_error = exc.message
            if mode == "reinstall":
                await self.refresh_system()
                hint = self.updater.reinstall_command(str(self.updater.env_file()) if self.updater.env_file().is_file() else "")
                code_value = getattr(exc, "code", "") or "failed"
                await self.render(
                    chat_id,
                    msg_id,
                    screens.update_result_screen(
                        self.view(),
                        self.update_info,
                        {
                            "ok": False,
                            "mode": mode,
                            "message": exc.message,
                            "hint": hint,
                            "readonly": code_value in {"readonly", "blocked"},
                            "failure": exc.to_dict() if hasattr(exc, "to_dict") else {"message": exc.message, "code": code_value},
                            "system": dict(self.update_system),
                        },
                    ),
                )
                return
            await self.render(chat_id, msg_id, screens.update_screen(self.view(error=exc.message), self.update_info))
            return
        except (ShellError, OSError) as exc:
            self.audit.note(self.admin_id, "upd:%s" % mode, "failed")
            self.update_error = str(exc)
            await self.render(chat_id, msg_id, screens.update_screen(self.view(error=self.update_error), self.update_info))
            return
        ok_flag = bool(getattr(result, "ok", False))
        msg_text = str(getattr(result, "message", "") or "")
        restarted_flag = bool(getattr(result, "restarted", False))
        self.audit.note(self.admin_id, "upd:%s" % mode, "ok" if ok_flag else "failed")
        self.update_result = result.to_dict() if hasattr(result, "to_dict") else {"ok": ok_flag}
        self.update_error = ""
        if not ok_flag:
            log_blocks = base_blocks + screens.update_live_blocks(self.view(), self.update_info, seen_stages, step_meta, all_done=False)
            fin_block, fin_btns = screens.update_final_block(self.view(), self.update_info, "failed", self.update_result)
            log_blocks.append(fin_block)
            await self.render(chat_id, msg_id, screens.update_cumulative_screen(self.view(), log_blocks, fin_btns))
            return
        if msg_text == "already up to date":
            log_blocks = base_blocks + screens.update_live_blocks(self.view(), self.update_info, seen_stages, step_meta, all_done=True)
            fin_block, fin_btns = screens.update_final_block(self.view(), self.update_info, "already", self.update_result)
            log_blocks.append(fin_block)
            await self.render(chat_id, msg_id, screens.update_cumulative_screen(self.view(), log_blocks, fin_btns))
            return
        final_meta = dict(step_meta)
        final_meta.setdefault("source", str(getattr(result, "source", "") or ""))
        final_meta.setdefault("target", str(getattr(result, "target", "") or ""))
        final_meta.setdefault("subject", str(getattr(result, "subject", "") or ""))
        if not restarted_flag:
            log_blocks = base_blocks + screens.update_live_blocks(self.view(), self.update_info, seen_stages, final_meta, all_done=True)
            fin_block, fin_btns = screens.update_final_block(self.view(), self.update_info, "manual", final_meta)
            log_blocks.append(fin_block)
            await self.render(chat_id, msg_id, screens.update_cumulative_screen(self.view(), log_blocks, fin_btns))
        elif not handoff_rendered:
            if "restarting" not in seen_stages:
                seen_stages.append("restarting")
            log_blocks = base_blocks + screens.update_live_blocks(self.view(), self.update_info, seen_stages, final_meta)
            patch_fn = getattr(self.updater, "patch_marker", None)
            if callable(patch_fn):
                patch_fn({"chat_id": int(chat_id), "msg_id": int(msg_id), "log_blocks": list(log_blocks)})
            await self.render(chat_id, msg_id, screens.update_cumulative_screen(self.view(), log_blocks))

    async def ssh_action(self, chat_id: int, msg_id: int, action: str) -> None:
        await self.render(chat_id, msg_id, screens.ssh_settings(self.view()))

    async def core_action(self, chat_id: int, msg_id: int, action: str, name: str) -> None:
        t = self.tr()
        if action == "set" and name in {"xray", "freeturn"}:
            self.freeturn.set_core(name)
            label = t("CORE_BTN_FREETURN") if name == "freeturn" else t("CORE_BTN_XRAY")
            self.audit.note(self.admin_id, "core:set", "ok", name)
            await self.render(chat_id, msg_id, ftscreens.core_screen(self.freeturn.view(notice=t("CORE_SWITCHED", name=label))))
            return
        await self.render(chat_id, msg_id, ftscreens.core_screen(self.freeturn.view()))

    async def ban_action(self, chat_id: int, msg_id: int, action: str) -> None:
        t = self.tr()
        port = int(self.state.xray.sub_port)
        self.audit.note(self.admin_id, "ban:%s" % action, "start")
        if action == "install":
            await self.render(
                chat_id,
                msg_id,
                screens.busy_screen(t("BUSY_FB_ENABLE"), self.language, [t("BUSY_STEP_JAIL"), t("BUSY_STEP_CHECK"), t("BUSY_STEP_RESTART")]),
            )
            previous_fail2ban = bool(self.state.xray.fail2ban_enabled)
            try:
                await self.xray.configure_fail2ban_logs(True)
                self.ban = await self.guard.install(
                    self.state.ssh,
                    port=port,
                    bantime=int(self.state.xray.fail2ban_bantime or DEFAULT_BANTIME),
                    ssh_bantime=self.state.xray.fail2ban_ssh_bantime,
                    ssh_maxretry=int(self.state.xray.fail2ban_ssh_maxretry),
                    ignoreip=self.state.xray.fail2ban_ignoreip,
                    logpath=self.xray.fail2ban_logpath(),
                )
            except (RpcError, PanelError) as exc:
                try:
                    await self.xray.configure_fail2ban_logs(previous_fail2ban)
                except Exception as rollback_error:
                    log.warning("Fail2Ban install log-policy rollback failed: %s", type(rollback_error).__name__)
                self.state.xray.fail2ban_enabled = previous_fail2ban
                self.save()
                await self.render(chat_id, msg_id, screens.ban_screen(self.view(error=exc.message if hasattr(exc, "message") else str(exc))))
                return
            active = bool(getattr(self.ban, "active", False))
            if not active:
                await self.xray.configure_fail2ban_logs(False)
            self.state.xray.fail2ban_enabled = active
            self.save()
            await self.render(chat_id, msg_id, screens.ban_screen(self.view(notice=t("FB_NOTICE_ON"))))
            return
        if action == "remove":
            try:
                self.ban = await self.guard.remove(self.state.ssh, port=port)
            except RpcError as exc:
                await self.render(chat_id, msg_id, screens.ban_screen(self.view(error=exc.message)))
                return
            try:
                await self.xray.configure_fail2ban_logs(False)
            except Exception as exc:
                log.warning("could not restore private Xray log masking after Fail2Ban removal: %s", type(exc).__name__)
            self.state.xray.fail2ban_enabled = False
            self.save()
            await self.render(chat_id, msg_id, screens.ban_screen(self.view(notice=t("FB_NOTICE_OFF"))))
            return
        if action == "reset":
            try:
                await self.xray.configure_fail2ban_logs(True)
                self.ban = await self.guard.remove(self.state.ssh, port=port)
                self.ban = await self.guard.install(
                    self.state.ssh,
                    port=port,
                    bantime=int(self.state.xray.fail2ban_bantime or DEFAULT_BANTIME),
                    ssh_bantime=self.state.xray.fail2ban_ssh_bantime,
                    ssh_maxretry=int(self.state.xray.fail2ban_ssh_maxretry),
                    ignoreip=self.state.xray.fail2ban_ignoreip,
                    logpath=self.xray.fail2ban_logpath(),
                )
            except (RpcError, PanelError) as exc:
                await self.render(chat_id, msg_id, screens.ban_screen(self.view(error=exc.message if hasattr(exc, "message") else str(exc))))
                return
            self.state.xray.fail2ban_enabled = bool(getattr(self.ban, "active", False))
            self.save()
            await self.render(chat_id, msg_id, screens.ban_screen(self.view(notice=t("FB_NOTICE_RESET"))))
            return
        if action == "status":
            try:
                self.ban = await self.guard.status(self.state.ssh, port=port)
            except RpcError as exc:
                await self.render(chat_id, msg_id, screens.ban_screen(self.view(error=exc.message)))
                return
            try:
                await self.xray.configure_fail2ban_logs(self.ban.active)
                if self.ban.active and any(inbound.enable for inbound in self.state.xray.inbounds):
                    await self.guard.install(
                        self.state.ssh,
                        port=port,
                        bantime=int(self.state.xray.fail2ban_bantime or DEFAULT_BANTIME),
                        ssh_bantime=self.state.xray.fail2ban_ssh_bantime,
                        ssh_maxretry=int(self.state.xray.fail2ban_ssh_maxretry),
                        ignoreip=self.state.xray.fail2ban_ignoreip,
                        logpath=self.xray.fail2ban_logpath(),
                    )
            except Exception as exc:
                log.warning("could not align Fail2Ban with the current Xray logging policy: %s", type(exc).__name__)
            self.state.xray.fail2ban_enabled = bool(self.ban.active)
            self.save()
            await self.render(chat_id, msg_id, screens.ban_screen(self.view(notice=t("FB_NOTICE_STATUS"))))
            return
        await self.render(chat_id, msg_id, screens.ban_screen(self.view()))

    async def sshd_action(self, chat_id: int, msg_id: int, action: str, value: str) -> None:
        t = self.tr()
        if action == "status":
            try:
                self.sshd = await self.guard.ssh_status(self.state.ssh)
            except RpcError as exc:
                await self.render(chat_id, msg_id, screens.sshd_screen(self.view(error=exc.message)))
                return
            await self.render(chat_id, msg_id, screens.sshd_screen(self.view(notice=t("SSHD_NOTICE_STATUS"))))
            return
        if action == "remove":
            try:
                self.sshd = await self.guard.ssh_remove(self.state.ssh)
            except RpcError as exc:
                await self.render(chat_id, msg_id, screens.sshd_screen(self.view(error=exc.message)))
                return
            await self.render(chat_id, msg_id, screens.sshd_screen(self.view(notice=t("SSHD_NOTICE_REMOVE"))))
            return
        if action == "auth":
            await self.harden(chat_id, msg_id=msg_id, password=value)
            return
        if action == "root":
            await self.harden(chat_id, msg_id=msg_id, root=value)
            return
        await self.render(chat_id, msg_id, screens.sshd_screen(self.view()))

    async def tools_action(self, chat_id: int, msg_id: int, data: str) -> None:
        parts = data.split(":")
        action = parts[1] if len(parts) > 1 else "home"
        sub = parts[2] if len(parts) > 2 else ""
        if action == "network":
            await self.debug.route(chat_id, msg_id, "dbg:network")
            return
        if action == "diagnostics":
            await self.debug.route(chat_id, msg_id, "dbg:diagnostics")
            return
        if action == "protect":
            await self.debug.route(chat_id, msg_id, "dbg:protect")
            return
        if action == "scan":
            await self.debug.route(chat_id, msg_id, "dbg:scan:go" if sub == "go" else "dbg:scan")
            return
        if action == "dpi":
            await self.debug.route(chat_id, msg_id, "dbg:dpi:scan" if sub == "scan" else "dbg:dpi")
            return
        if action == "ddos":
            await self.debug.route(chat_id, msg_id, "dbg:dd:probe" if sub == "probe" else "dbg:dd")
            return
        if action == "fw":
            await self.freeturn.route(chat_id, msg_id, "ft:fw")
            return
        await self.debug.route(chat_id, msg_id, "dbg:home")

    async def harden(self, chat_id: int, msg_id: int = 0, port: int = 0, password: str = "", root: str = "") -> None:
        actor = self.admin_id
        detail = "port=%d password=%s root=%s" % (int(port or 0), "set" if password else "-", "set" if root else "-")
        if password == "no":
            try:
                self.sshd = await self.guard.ssh_status(self.state.ssh)
            except RpcError as exc:
                self.audit.note(actor, "sshd:harden", "failed", detail)
                await self.reply(chat_id, msg_id, screens.sshd_screen(self.view(error=exc.message)))
                return
            keys = self.sshd.key_list
            if not keys and not self.sshd.keys:
                self.audit.note(actor, "sshd:harden", "blocked", "no public key in %s" % (self.sshd.key_path or "authorized_keys"))
                await self.reply(
                    chat_id,
                    msg_id,
                    screens.sshd_screen(
                        self.view(
                            error=self.tr()("SSHD_PW_BLOCKED", user=self.sshd.key_user or "root", path=self.sshd.key_path or "~/.ssh/authorized_keys"),
                            notice=self.tr()("SSHD_NOTICE_PW_BLOCKED"),
                        )
                    ),
                )
                return
        try:
            self.sshd = await self.guard.ssh_apply(self.state.ssh, port=port, password=password, root=root)
        except RpcError as exc:
            self.audit.note(actor, "sshd:harden", "failed", detail)
            await self.reply(chat_id, msg_id, screens.sshd_screen(self.view(error=exc.message)))
            return
        self.audit.note(actor, "sshd:harden", "ok", detail)
        if port:
            self.save()
        await self.reply(chat_id, msg_id, screens.sshd_screen(self.view(notice=self.tr()("SSHD_NOTICE_APPLIED"))))

    async def add_key(self, chat_id: int, public_key: str, msg_id: int = 0) -> None:
        actor = self.admin_id
        try:
            self.sshd = await self.guard.ssh_add_key(self.state.ssh, public_key)
        except RpcError as exc:
            self.audit.note(actor, "sshd:add-key", "failed")
            await self.reply(chat_id, msg_id, screens.sshd_screen(self.view(error=exc.message)))
            return
        self.audit.note(actor, "sshd:add-key", "ok")
        await self.reply(chat_id, msg_id, screens.sshd_screen(self.view(notice=self.tr()("SSHD_NOTICE_KEY"))))
