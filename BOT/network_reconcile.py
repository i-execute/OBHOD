from __future__ import annotations

from typing import Any

from .xray import inbound_routing_tag


INACTIVE = frozenset({"inactive", "failed", "absent", "stopped", "dead"})


def _service_inactive(service: dict[str, Any]) -> bool:
    status = service.get("status")
    if status == "absent" and service.get("config") == "missing" and service.get("autostart") is not True:
        return True
    return status in INACTIVE and service.get("autostart") is False


def _service_routes(service: dict[str, Any]) -> list[dict[str, Any]]:
    routes = service.get("routes")
    return [route for route in routes if isinstance(route, dict)] if isinstance(routes, list) else []


def _matches(route: dict[str, Any], inbound: Any) -> bool:
    return route.get("tag") == inbound_routing_tag(inbound) or route.get("port") == inbound.port


def _exact_proxy(route: dict[str, Any], inbound: Any, proof_fields: dict[int, tuple[Any, ...]] | None = None) -> bool:
    from .xray import socks5_endpoint_fingerprint
    from .xrayrpc import endpoint_proof_fields

    try:
        fingerprint = socks5_endpoint_fingerprint(inbound.socks5)
        if proof_fields is not None and proof_fields.get(inbound.id) != endpoint_proof_fields(inbound):
            return False
    except (ValueError, TypeError, UnicodeError, AttributeError):
        return False
    return (
        route.get("mode") == "proxy"
        and route.get("tag") == inbound_routing_tag(inbound)
        and route.get("port") == inbound.port
        and route.get("outbound_id") == inbound.id
        and route.get("endpoint_fingerprint") == fingerprint
        and route.get("endpoint_verified") is True
    )


def _exact_fallback(route: dict[str, Any], inbound: Any) -> bool:
    return (
        inbound.socks5.fallback_enabled is True
        and inbound.socks5.effective_mode == "direct"
        and route.get("mode") == "direct"
        and route.get("tag") == inbound_routing_tag(inbound)
        and route.get("port") == inbound.port
        and route.get("outbound_id") == inbound.id
        and route.get("guarded") is True
    )


def reconciliation(inbounds: list[Any], evidence: Any, core: dict[str, Any] | None = None, proof_fields: dict[int, tuple[Any, ...]] | None = None) -> tuple[dict[int, str], set[int], bool]:
    stop_daemons: set[int] = set()
    stop_legacy = False
    statuses: dict[int, str] = {}
    evidence = evidence if isinstance(evidence, dict) else {}
    core = core or {}
    raw_daemons = evidence.get("daemons")
    daemons = dict(raw_daemons) if isinstance(raw_daemons, dict) else {}
    known_daemons = core.get("daemons")
    if isinstance(known_daemons, dict):
        for ident, service in known_daemons.items():
            if not isinstance(daemons.get(str(ident)), dict):
                daemons[str(ident)] = {"config": "invalid", "status": service, "autostart": None}
    legacy = evidence.get("legacy")
    legacy = legacy if isinstance(legacy, dict) else None
    if legacy is None and not daemons and core.get("config_exists"):
        legacy = {"config": "invalid", "status": core.get("service"), "autostart": None}

    for inbound in inbounds:
        daemon = daemons.get(str(inbound.id))
        services = [(inbound.id, daemon)] if isinstance(daemon, dict) else []
        for ident, service in daemons.items():
            if not isinstance(service, dict) or not str(ident).isascii() or not str(ident).isdigit() or len(str(ident)) > 6 or not 1 <= int(ident) <= 100000 or int(ident) == inbound.id:
                continue
            if any(_matches(route, inbound) for route in _service_routes(service)):
                services.append((int(ident), service))
        if legacy is not None:
            routes = _service_routes(legacy)
            if any(_matches(route, inbound) for route in routes) or legacy.get("config") != "valid" and not _service_inactive(legacy):
                services.append((0, legacy))
        if not inbound.socks5.enabled:
            if any(any(route.get("mode") == "proxy" for route in _service_routes(service) if _matches(route, inbound)) for _, service in services):
                statuses[inbound.id] = "mismatch"
            continue
        actual = False
        blocked = False
        mismatch = False
        for ident, service in services:
            routes = _service_routes(service)
            matched = [route for route in routes if _matches(route, inbound)]
            good = service.get("config") == "valid" and len(matched) == 1 and (
                _exact_proxy(matched[0], inbound, proof_fields) if inbound.socks5.effective_mode == "proxy" else _exact_fallback(matched[0], inbound)
            )
            inactive = _service_inactive(service)
            blackholed = service.get("config") == "valid" and len(matched) == 1 and matched[0].get("mode") == "blocked" and matched[0].get("tag") == inbound_routing_tag(inbound) and matched[0].get("port") == inbound.port
            if blackholed:
                blocked = True
            elif good:
                if service.get("status") == "active":
                    actual = True
                elif inactive:
                    blocked = True
                else:
                    mismatch = True
                    if ident:
                        stop_daemons.add(ident)
                    else:
                        stop_legacy = True
            elif inactive:
                blocked = True
            else:
                mismatch = True
                if ident:
                    stop_daemons.add(ident)
                else:
                    stop_legacy = True
        if mismatch:
            statuses[inbound.id] = "mismatch"
        elif actual:
            statuses[inbound.id] = "fallback" if inbound.socks5.effective_mode == "direct" else "verified"
        elif blocked or not services:
            statuses[inbound.id] = "blocked" if blocked or isinstance(evidence.get("legacy"), dict) and isinstance(evidence.get("daemons"), dict) else "unverified"
    return statuses, stop_daemons, stop_legacy
