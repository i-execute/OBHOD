from __future__ import annotations

import ipaddress
import math
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import quote, unquote


COUNTRIES = frozenset("""
AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO
BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ
DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP
GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG
KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML
MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE
PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL
SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM
US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW
""".split())
PROXY_ON = "[PROXY ON]"
PROXY_OFF = "[PROXY OFF]"
OFF = "[OFF]"
MIXED = "[MIXED]"
MAX_TITLE = 64
MAX_MANUAL_NAME = 40
MAX_LINK_NAME = 256


@dataclass(frozen=True)
class RouteLabel:
    status: str
    country: str = ""

    @property
    def prefix(self) -> str:
        flag = country_flag(self.country) if self.status in {PROXY_ON, PROXY_OFF} else ""
        return " ".join(part for part in (self.status, flag) if part)


def manual_name(value: object) -> str:
    if not isinstance(value, str):
        return ""
    if any(char not in " ._-" and unicodedata.category(char)[0] not in "LNM" for char in value):
        return ""
    text = value.strip(" ")
    if not 1 <= len(text) <= MAX_MANUAL_NAME or unicodedata.category(text[0])[0] not in "LN":
        return ""
    return text


def clean_text(value: Any) -> str:
    text = str(value or "")
    text = "".join(char for char in text if unicodedata.category(char) not in {"Cc", "Cf", "Cs", "Zl", "Zp"})
    return text.strip()


def country_code(country: object) -> str:
    raw = str(country or "")
    if len(raw) != 2 or not raw.isascii() or not raw.isalpha():
        return ""
    code = raw.upper()
    return code if code in COUNTRIES else ""


def country_flag(country: object) -> str:
    code = country_code(country)
    if not code:
        return ""
    return "".join(chr(0x1F1E6 + ord(char) - ord("A")) for char in code)


def verified_ipv4(egress: Any) -> str:
    if egress is None:
        return ""
    try:
        addr = ipaddress.IPv4Address(str(getattr(egress, "ip", "")))
    except ValueError:
        return ""
    if not addr.is_global or addr.is_multicast or addr.is_reserved:
        return ""
    return str(addr)


def verified_country(egress: Any) -> str:
    if not verified_ipv4(egress):
        return ""
    return country_code(getattr(egress, "country", ""))


def route_is_fresh(route: Any, now: float) -> bool:
    if route is None:
        return False
    deadline = getattr(route, "valid_until", None)
    if deadline is None:
        return True
    if type(deadline) not in {int, float}:
        return False
    try:
        return math.isfinite(deadline) and now < deadline
    except OverflowError:
        return False


def route_label(route: Any = None, *, proxy_configured: bool | None = None) -> RouteLabel:
    if route is None:
        return RouteLabel(OFF if proxy_configured else PROXY_OFF)
    mode = getattr(route, "mode", "")
    if mode == "direct":
        if proxy_configured and getattr(route, "fallback_enabled", False) is not True:
            return RouteLabel(OFF)
        return RouteLabel(PROXY_OFF, verified_country(getattr(route, "egress", None)))
    if mode == "proxy" and proxy_configured is not False and getattr(route, "status", "") == "up":
        return RouteLabel(PROXY_ON, verified_country(getattr(route, "egress", None)))
    return RouteLabel(OFF)


def aggregate_label(routes: Iterable[RouteLabel]) -> RouteLabel:
    items = list(routes)
    if not items:
        return RouteLabel(OFF)
    statuses = {item.status for item in items}
    if len(statuses) != 1:
        return RouteLabel(MIXED)
    countries = {item.country for item in items}
    return RouteLabel(items[0].status, items[0].country if len(countries) == 1 else "")


def display_name(name: object, label: RouteLabel, limit: int = MAX_TITLE) -> str:
    base = clean_text(name)
    prefix = label.prefix
    if not base:
        return prefix[:limit]
    return (prefix + " " + base)[:limit]


def link_remark(link: str) -> str:
    return unquote(str(link).partition("#")[2])


def fit_encoded_remark(name: str, budget: int) -> str:
    kept: list[str] = []
    used = 0
    for char in name:
        cost = len(quote(char, safe=""))
        if used + cost > budget:
            break
        kept.append(char)
        used += cost
    return quote("".join(kept).rstrip(" "), safe="")


def decorated_link(link: str, label: RouteLabel, *, max_length: int | None = None) -> str:
    head, sep, fragment = str(link).partition("#")
    if not head:
        return link
    remark = unquote(fragment) if sep else ""
    name = display_name(remark, label, MAX_LINK_NAME)
    decorated = head + "#" + quote(name, safe="")
    if max_length is None or len(decorated) <= max_length or len(head) > max_length:
        return decorated
    budget = max_length - len(head) - 1
    if budget < len(quote(label.status, safe="")):
        if len(link) <= max_length:
            return link
        suffix = fit_encoded_remark(remark, budget) if budget > 0 else ""
        return head + "#" + suffix if suffix else head
    prefix = label.prefix
    if budget < len(quote(prefix, safe="")):
        name = display_name(remark, RouteLabel(label.status), MAX_LINK_NAME)
    return head + "#" + fit_encoded_remark(name, budget)
