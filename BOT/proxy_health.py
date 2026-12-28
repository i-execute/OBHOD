from __future__ import annotations

import asyncio
import ipaddress
import math
import logging
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Iterable, Literal

Mode = Literal["proxy", "direct", "off"]
Status = Literal["up", "down", "unknown"]
log = logging.getLogger("obhod.proxy_health")
MODES = frozenset(("proxy", "direct", "off"))
COUNTRIES = frozenset((
    "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ "
    "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR "
    "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP "
    "KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT "
    "MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW "
    "SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG "
    "UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW"
).split())


def public_ipv4(value: object) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 15:
        raise ValueError("invalid public IPv4")
    try:
        address = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        raise ValueError("invalid public IPv4") from None
    if not address.is_global or address.is_multicast or address.is_reserved or address.is_unspecified:
        raise ValueError("invalid public IPv4")
    return str(address)


def country_code(value: object) -> str | None:
    if not isinstance(value, str) or len(value) != 2 or not value.isascii():
        return None
    code = value.upper()
    return code if code in COUNTRIES else None


@dataclass(frozen=True, slots=True)
class EgressIdentity:
    ip: str
    country: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "ip", public_ipv4(self.ip))
        object.__setattr__(self, "country", country_code(self.country))


@dataclass(frozen=True, slots=True)
class ProbeResult:
    egress: EgressIdentity | None
    udp_ok: bool | None = None

    def __post_init__(self) -> None:
        if self.egress is not None and not isinstance(self.egress, EgressIdentity):
            raise ValueError("invalid egress identity")
        if self.udp_ok is not None and type(self.udp_ok) is not bool:
            raise ValueError("invalid UDP observation")


@dataclass(frozen=True, slots=True)
class RouteTarget:
    route_id: str
    proxy: object | None = field(default=None, repr=False)
    fallback_enabled: bool = False
    active_mode: Mode | None = None
    require_udp: bool = False
    revision: str = field(default="", repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.route_id, str) or not self.route_id or len(self.route_id) > 256:
            raise ValueError("invalid route ID")
        if type(self.fallback_enabled) is not bool or type(self.require_udp) is not bool:
            raise ValueError("invalid route policy")
        if self.active_mode is not None and self.active_mode not in MODES:
            raise ValueError("invalid route mode")
        if not isinstance(self.revision, str):
            raise ValueError("invalid route revision")


@dataclass(frozen=True, slots=True)
class RouteHealth:
    mode: Mode
    status: Status
    egress: EgressIdentity | None
    fallback_enabled: bool
    desired_mode: Mode
    transition_failed: bool = False
    revision: str = field(default="", repr=False)
    valid_until: float | None = field(default=None, compare=False, repr=False)
    udp_ok: bool | None = None

    @property
    def policy_violation(self) -> bool:
        return self.mode == "direct" and self.desired_mode != "direct" and not self.fallback_enabled


@dataclass(slots=True)
class _IdentityCache:
    identity: EgressIdentity | None = None
    observed_at: float = 0.0
    geo_at: float | None = None

    def record(self, identity: EgressIdentity, now: float) -> None:
        self.geo_at = now if identity.country is not None else None
        self.identity = identity
        self.observed_at = now

    def current(self, now: float, ip_ttl: float, geo_ttl: float) -> EgressIdentity | None:
        if self.identity is None or now - self.observed_at >= ip_ttl:
            return None
        if self.geo_at is None or now - self.geo_at >= geo_ttl:
            return EgressIdentity(self.identity.ip)
        return self.identity

    def clear(self) -> None:
        self.identity = None
        self.observed_at = 0.0
        self.geo_at = None


@dataclass(slots=True)
class _RouteState:
    target: RouteTarget
    mode: Mode
    verified: bool
    status: Status = "unknown"
    successes: int = 0
    failures: int = 0
    primary: _IdentityCache = field(default_factory=_IdentityCache)
    udp_ok: bool | None = None
    last_verified: bool = False


def _duration(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError("invalid monitor duration")
    return float(value)


def _positive_count(value: object) -> int:
    if type(value) is not int or not 1 <= value <= 128:
        raise ValueError("invalid monitor threshold")
    return value


ProbeProxy = Callable[[RouteTarget], Awaitable[ProbeResult | None]]
ProbeDirect = Callable[[], Awaitable[ProbeResult | None]]
ApplyMode = Callable[[RouteTarget, Mode], Awaitable[bool]]
Publish = Callable[[str, RouteHealth | None], Awaitable[None]]
ListTargets = Callable[[], Awaitable[Iterable[RouteTarget]]]


class HealthMonitor:
    def __init__(
        self,
        probe_proxy: ProbeProxy,
        probe_direct: ProbeDirect,
        apply_mode: ApplyMode,
        publish: Publish | None = None,
        *,
        interval: float = 30.0,
        probe_timeout: float = 18.0,
        failure_threshold: int = 2,
        recovery_threshold: int = 2,
        ip_ttl: float = 120.0,
        geo_ttl: float = 3600.0,
        max_parallel: int = 4,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self._probe_proxy = probe_proxy
        self._probe_direct = probe_direct
        self._apply_mode = apply_mode
        self._publish = publish
        self.interval = _duration(interval)
        self.probe_timeout = _duration(probe_timeout)
        self.ip_ttl = _duration(ip_ttl)
        self.geo_ttl = _duration(geo_ttl)
        self.failure_threshold = _positive_count(failure_threshold)
        self.recovery_threshold = _positive_count(recovery_threshold)
        self._max_parallel = _positive_count(max_parallel)
        self._clock = monotonic
        self._states: dict[str, _RouteState] = {}
        self._published: dict[str, RouteHealth] = {}
        self._direct = _IdentityCache()
        self._lock = asyncio.Lock()

    def _state(self, target: RouteTarget) -> _RouteState:
        state = self._states.get(target.route_id)
        changed = state is None or (state.target.revision != target.revision if state.target.revision or target.revision else state.target.proxy != target.proxy) or state.target.require_udp != target.require_udp
        if changed:
            mode = target.active_mode or ("off" if target.proxy is not None else "direct")
            state = _RouteState(target=target, mode=mode, verified=target.active_mode is not None)
            self._states[target.route_id] = state
        else:
            state.target = target
            state.verified = target.active_mode is not None
            if target.active_mode is not None:
                state.mode = target.active_mode
            elif target.proxy is not None:
                state.mode = "off"
        return state

    async def _probe(self, action: Callable[[], Awaitable[ProbeResult | None]]) -> ProbeResult | None:
        try:
            async with asyncio.timeout(self.probe_timeout):
                result = await action()
            return result if isinstance(result, ProbeResult) else None
        except asyncio.CancelledError:
            raise
        except Exception:
            return None

    async def _change(self, state: _RouteState, desired: Mode) -> bool:
        if state.mode == desired and state.verified:
            return True
        try:
            committed = await self._apply_mode(state.target, desired)
        except asyncio.CancelledError:
            raise
        except Exception:
            return False
        if committed is not True:
            return False
        state.mode = desired
        state.verified = True
        return True

    def _observe(self, state: _RouteState, result: ProbeResult | None) -> None:
        now = self._clock()
        state.udp_ok = result.udp_ok if result is not None and state.target.require_udp else None
        state.last_verified = result is not None and result.egress is not None
        if result is None:
            state.successes = 0
            state.failures = min(state.failures + 1, self.failure_threshold)
            if state.failures >= self.failure_threshold:
                state.status = "down"
                state.primary.clear()
            return
        if result.egress is None:
            state.primary.clear()
            state.failures = 0
            state.successes = 0
            state.status = "unknown"
            return
        state.primary.record(result.egress, now)
        state.failures = 0
        state.successes = min(state.successes + 1, self.recovery_threshold)
        if state.status == "unknown" and state.mode == "proxy" and state.verified or state.successes >= self.recovery_threshold:
            state.status = "up"

    def _desired(self, state: _RouteState) -> Mode:
        target = state.target
        if target.proxy is None:
            return "direct"
        if state.status == "up":
            if state.mode == "proxy" or state.last_verified and state.primary.current(self._clock(), self.ip_ttl, self.geo_ttl) is not None:
                return "proxy"
            return "direct" if state.mode == "direct" and target.fallback_enabled else "off"
        if state.status == "down":
            return "direct" if target.fallback_enabled else "off"
        if state.mode == "direct":
            return "direct" if target.fallback_enabled else "off"
        return state.mode

    async def _emit(self, route_id: str, health: RouteHealth | None) -> None:
        if health is None and route_id not in self._published:
            return
        if self._publish is not None:
            try:
                await self._publish(route_id, health)
            except asyncio.CancelledError:
                raise
            except Exception:
                return
        if health is None:
            self._published.pop(route_id, None)
        else:
            self._published[route_id] = health

    async def run_once(self, targets: Iterable[RouteTarget]) -> dict[str, RouteHealth]:
        async with self._lock:
            active: dict[str, RouteTarget] = {}
            for target in targets:
                if target.route_id in active:
                    raise ValueError("duplicate route ID")
                active[target.route_id] = target
            for route_id in set(self._states) - active.keys():
                self._states.pop(route_id)
            for route_id in set(self._published) - active.keys():
                await self._emit(route_id, None)
            for target in active.values():
                state = self._state(target)
                if target.proxy is not None and not target.fallback_enabled and state.mode == "direct":
                    await self._change(state, "off")
            semaphore = asyncio.Semaphore(self._max_parallel)

            async def check(state: _RouteState) -> tuple[str, ProbeResult | None]:
                async with semaphore:
                    return state.target.route_id, await self._probe(lambda: self._probe_proxy(state.target))

            results = await asyncio.gather(*(check(state) for state in self._states.values() if state.target.proxy is not None))
            for route_id, result in results:
                self._observe(self._states[route_id], result)
            transitions: dict[str, tuple[Mode, bool]] = {}
            for route_id, state in self._states.items():
                desired = self._desired(state)
                success = await self._change(state, desired)
                transitions[route_id] = desired, success
            direct_needed = any(
                state.mode == "direct" and (state.target.proxy is None or state.target.fallback_enabled)
                for state in self._states.values()
            )
            direct_ok = False
            direct_status: Status = "unknown"
            if direct_needed:
                direct_result = await self._probe(self._probe_direct)
                if direct_result is not None and direct_result.egress is not None:
                    self._direct.record(direct_result.egress, self._clock())
                    direct_ok = True
                    direct_status = "up"
                else:
                    self._direct.clear()
                    direct_status = "unknown" if direct_result is not None else "down"
            answer: dict[str, RouteHealth] = {}
            now = self._clock()
            for route_id, state in self._states.items():
                desired, success = transitions[route_id]
                primary = state.primary.current(now, self.ip_ttl, self.geo_ttl)
                status = state.status if state.target.proxy is not None else direct_status
                if state.target.proxy is not None and status == "up" and primary is None:
                    status = "unknown"
                egress = None
                if state.mode == "proxy" and status == "up":
                    egress = primary
                elif state.mode == "direct" and (state.target.proxy is None or state.target.fallback_enabled) and direct_ok:
                    egress = self._direct.current(now, self.ip_ttl, self.geo_ttl)
                valid_until = now + self.ip_ttl
                if egress is not None:
                    observed = state.primary if state.mode == "proxy" else self._direct
                    valid_until = observed.observed_at + self.ip_ttl
                health = RouteHealth(state.mode, status, egress, state.target.fallback_enabled, desired, not success, state.target.revision, valid_until, state.udp_ok)
                answer[route_id] = health
                await self._emit(route_id, health)
            return answer

    async def run_forever(self, list_targets: ListTargets, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                targets = await list_targets()
                if not stop.is_set():
                    await self.run_once(targets)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("route health tick failed: %s", type(exc).__name__)
            try:
                async with asyncio.timeout(self.interval):
                    await stop.wait()
            except TimeoutError:
                continue
