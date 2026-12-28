from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import time
from typing import Any

from . import network_input
from .egress_probe import EgressProbe
from .proxy_health import HealthMonitor, Mode, ProbeResult, RouteHealth, RouteTarget
from .socks5 import Socks5Config
from .xrayrpc import XrayControl

log = logging.getLogger("obhod.proxy_health.runtime")
FT_ROUTE = "ft:managed"


def _revision_payload(prefix: list[Any], config: Socks5Config) -> str:
    payload = config.to_dict()
    payload.pop("active_mode", None)
    return hashlib.sha256(json.dumps([prefix, payload], ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class ProxyHealthRuntime:
    def __init__(self, bot: Any, probe: EgressProbe | None = None, *, interval: float = 30.0) -> None:
        self.bot = bot
        self.probe = probe or EgressProbe()
        self.interval = interval
        self.stop_event = asyncio.Event()
        self.task: asyncio.Task[None] | None = None
        self.pending_sync = False
        self.ft_health: RouteHealth | None = None
        self._next_evidence = 0.0
        self.monitor = HealthMonitor(self._probe_proxy, self._probe_direct, self._apply, self._publish, interval=interval)

    def start(self) -> None:
        if self.task is None or self.task.done():
            self.stop_event.clear()
            self.task = asyncio.create_task(self.run())

    def stop(self) -> None:
        self.stop_event.set()

    def _xray_revision(self, inbound: Any) -> str:
        state = self.bot.xray.state
        revision = getattr(state, "subscription_route_revision", None)
        if callable(revision):
            return revision(inbound)
        first = inbound.clients[0].ident if inbound.clients else ""
        return _revision_payload(["xr", inbound.id, inbound.port, inbound.tag, inbound.enable, first], inbound.socks5)

    @staticmethod
    def _ft_revision(panel: Any) -> str:
        state = panel.state
        plan = state.config
        return _revision_payload([FT_ROUTE, plan.method, plan.backend, plan.wg_net, plan.wg_port, plan.listen_port, state.installed, state.running, sorted(state.links.items())], plan.socks5)

    def _xray_mode(self, inbound: Any) -> Mode | None:
        config = inbound.socks5
        panel = self.bot.xray
        if isinstance(getattr(panel, "control", None), XrayControl):
            daemons = panel.core.get("daemons", {})
            service = daemons.get(str(inbound.id)) if daemons else panel.core.get("service")
            if service in {"inactive", "failed", "absent", "stopped", "dead"}:
                return "off"
            if service != "active":
                return None
        if not config.enabled:
            return "direct"
        observed = panel.network_route_status.get(inbound.id)
        if observed == "verified" and config.effective_mode == "proxy":
            if isinstance(getattr(panel, "control", None), XrayControl) and not panel._proxy_evidence_current(inbound):
                return None
            return "proxy"
        if observed == "fallback" and config.effective_mode == "direct" and config.fallback_enabled is True:
            return "direct"
        if observed == "blocked":
            return "off"
        return None

    @staticmethod
    def _ft_mode(panel: Any) -> Mode | None:
        config = panel.state.config
        observed = panel.state.egress_status
        if observed.get("mode") == "blocked":
            return "off"
        if observed.get("ready") is not True:
            return None
        if config.egress == "direct":
            return "direct" if observed.get("mode") == "direct" else None
        if observed.get("mode") == "proxy" and observed.get("endpoint_verified") is True and config.effective_egress == "proxy":
            return "proxy"
        if observed.get("mode") == "direct" and config.effective_egress == "direct" and observed.get("ipv4_only") is True:
            return "direct"
        return None

    def ft_snapshot(self) -> RouteHealth | None:
        health = self.ft_health
        current = self._current(FT_ROUTE)
        if (health is None or current is None or health.revision != current.revision or health.mode != current.active_mode
                or health.valid_until is None or health.valid_until <= time.monotonic()):
            return None
        return health

    def _snapshot(self) -> list[RouteTarget]:
        targets = []
        xray = self.bot.xray
        for inbound in xray.state.inbounds:
            if not inbound.enable or inbound.id in xray.socks5_pending:
                continue
            config = inbound.socks5
            targets.append(RouteTarget(
                f"xr:{inbound.id}", copy.deepcopy(config) if config.enabled else None,
                config.enabled and config.fallback_enabled is True, self._xray_mode(inbound),
                config.enabled and config.udp_supported is not False, self._xray_revision(inbound),
            ))
        ft = self.bot.freeturn
        state = ft.state
        verified_listener = getattr(self.bot, "turn_listener_verified", lambda: False)
        if state.installed and state.running and state.listening and verified_listener() and not ft.network_pending and state.config.method == "systemd" and state.config.backend == "new":
            config = state.config.socks5
            targets.append(RouteTarget(
                FT_ROUTE, copy.deepcopy(config) if state.config.egress == "proxy" and config.enabled else None,
                config.enabled and config.fallback_enabled is True, self._ft_mode(ft),
                config.enabled and config.udp_supported is True, self._ft_revision(ft),
            ))
        return targets

    async def _list(self) -> list[RouteTarget]:
        async with self.bot.action_lock():
            now = time.monotonic()
            if now >= self._next_evidence:
                self._next_evidence = now + 120.0
                xray = self.bot.xray
                protected = [item for item in xray.state.inbounds if item.enable and item.socks5.enabled]
                if protected:
                    try:
                        await xray.reconcile_network_startup(scope=protected, persist=False)
                    except Exception as exc:
                        log.warning("route evidence refresh failed: %s", type(exc).__name__)
                        for item in protected:
                            xray.network_route_status[item.id] = "unverified"
                    xray.invalidate_stale_network_evidence(protected)
                ft = self.bot.freeturn
                if ft.state.installed and ft.state.config.egress == "proxy" and not ft.network_pending:
                    try:
                        await ft.network_config()
                    except Exception as exc:
                        log.warning("FreeTurn route evidence refresh failed: %s", type(exc).__name__)
            return self._snapshot()

    async def _probe_proxy(self, target: RouteTarget) -> ProbeResult | None:
        if not isinstance(target.proxy, Socks5Config) or not target.proxy.enabled:
            return None
        return await self.probe.probe(target.proxy, udp_associate=target.require_udp)

    async def _probe_direct(self) -> ProbeResult | None:
        return await self.probe.probe(None)

    def _current(self, route_id: str) -> RouteTarget | None:
        return next((target for target in self._snapshot() if target.route_id == route_id), None)

    async def _apply(self, target: RouteTarget, mode: Mode) -> bool:
        async with self.bot.action_lock():
            current = self._current(target.route_id)
            if current is None or current.revision != target.revision or current.proxy is None:
                return False
            if mode == "direct" and (not current.fallback_enabled or target.route_id.startswith("xr:") and current.active_mode is None):
                return False
            if target.route_id == FT_ROUTE:
                return await network_input.finish_transaction(self.bot.freeturn.apply_network_health_mode(mode))
            inbound = self.bot.xray.state.inbound(target.route_id.split(":", 1)[1])
            if inbound is None or inbound.dirty:
                return False
            self._invalidate_xray(inbound.id)
            return await network_input.finish_transaction(self.bot.xray.apply_network_health_mode(inbound, mode))

    def _invalidate_xray(self, inbound_id: int) -> None:
        state = self.bot.xray.state
        invalidate = getattr(state, "invalidate_subscription_route", None)
        if callable(invalidate):
            cached = str(inbound_id) in getattr(state, "subscription_routes", {})
            invalidate(inbound_id)
            self.pending_sync = self.pending_sync or cached

    async def _publish(self, route_id: str, health: RouteHealth | None) -> None:
        async with self.bot.action_lock():
            current = self._current(route_id)
            if route_id == FT_ROUTE:
                self.ft_health = health if health is not None and current is not None and current.revision == health.revision and current.active_mode == health.mode else None
                return
            if not route_id.startswith("xr:"):
                return
            inbound_id = int(route_id.split(":", 1)[1])
            state = self.bot.xray.state
            if health is None or current is None or current.revision != health.revision or current.active_mode != health.mode:
                inbound = state.inbound(inbound_id) if current is not None else None
                snapshot = state.subscription_route_health(inbound) if inbound is not None else None
                if (health is not None and snapshot is not None and current is not None and current.active_mode == "proxy"
                        and health.mode == snapshot.mode == "proxy" and health.status == snapshot.status == "up"
                        and health.egress is not None and health.egress == snapshot.egress):
                    return
                self._invalidate_xray(inbound_id)
                return
            update = getattr(state, "update_subscription_route", None)
            if callable(update):
                changed = update(inbound_id, health, expected_revision=current.revision)
                self.pending_sync = self.pending_sync or changed is True

    async def run_once(self) -> dict[str, RouteHealth]:
        targets = await self._list()
        result = await self.monitor.run_once(targets)
        async with self.bot.action_lock():
            if self.pending_sync:
                state = self.bot.xray.state
                if not state.tunnel_enabled or not state.tunnel_host:
                    self.pending_sync = False
                else:
                    try:
                        if await self.bot.subs_sync():
                            self.pending_sync = False
                    except Exception as exc:
                        log.warning("health subscription push failed: %s", type(exc).__name__)
        return result

    async def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("route health loop failed: %s", type(exc).__name__)
            try:
                async with asyncio.timeout(self.interval):
                    await self.stop_event.wait()
            except TimeoutError:
                continue
