from types import SimpleNamespace

import pytest

from BOT.app import _rkn_fallback_ready


@pytest.mark.parametrize("changed,expected", [
    ({}, True),
    ({"timer_absent": False}, False),
    ({"timer_absent": None}, False),
    ({"timer_configured": True, "timer_mode": "off"}, False),
    ({"timer_configured": True, "timer_mode": "hours"}, False),
    ({"timer_active": True}, False),
    ({"rkn_enabled": False}, False),
    ({"installed": False}, False),
    ({"table": False}, False),
    ({"enabled": False}, False),
])
def test_fallback_requires_confirmed_timer_absence(changed, expected):
    base = dict(installed=True, enabled=True, table=True, rkn_enabled=True, timer_absent=True,
                timer_configured=False, timer_active=False, timer_mode="unknown")
    base.update(changed)
    assert _rkn_fallback_ready(SimpleNamespace(**base)) is expected


def test_legacy_or_missing_timer_proof_never_triggers_fallback():
    status = SimpleNamespace(installed=True, enabled=True, table=True, rkn_enabled=True, timer_configured=False, timer_active=False)
    assert not _rkn_fallback_ready(status)
    assert not _rkn_fallback_ready(None)
