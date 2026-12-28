from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from BOT import antiddos, rkn_update
from BOT.store import Store, State


@pytest.mark.parametrize("kind", ["missing", "initialized-missing", "malformed", "duplicate", "symlink", "hardlink"])
def test_periodic_rkn_update_never_probes_or_fetches_with_invalid_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str):
    monkeypatch.setenv("OBHOD_STATE_DIR", str(tmp_path))
    state = tmp_path / "state.json"
    if kind == "initialized-missing":
        Store(state).save(State())
        state.unlink()
    elif kind == "malformed":
        state.write_text("{broken")
    elif kind == "duplicate":
        state.write_text('{"ddos":{"enabled":false},"ddos":{"enabled":true,"rkn_enabled":true}}')
    elif kind in {"symlink", "hardlink"}:
        target = tmp_path / "outside"
        target.write_text(json.dumps({"ddos": {"enabled": True, "rkn_enabled": True}}))
        if kind == "symlink":
            state.symlink_to(target)
        else:
            state.hardlink_to(target)
    monkeypatch.setattr(rkn_update.subprocess, "run", lambda *args, **kwargs: pytest.fail("unsafe state must not invoke agent"))
    monkeypatch.setattr(antiddos, "fetch_rkn_subnets", lambda **kwargs: pytest.fail("unsafe state must not fetch"))
    assert rkn_update.main() == 2


def test_periodic_rkn_update_revalidates_state_before_applying_and_keeps_raw_exemptions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("OBHOD_STATE_DIR", str(tmp_path))
    state = tmp_path / "state.json"
    policy = antiddos.Policy().normalise()
    assert policy.enabled and policy.rkn_enabled
    raw = {"ddos": policy.to_dict(), "ssh": {"host": "192.0.2.23"}}
    state.write_text(json.dumps(raw))
    calls = []

    def agent(args, **kwargs):
        calls.append(args)
        assert args[-1] == "status"
        data = {"installed": True, "enabled": True, "table": True, "table_inspection": "present", "rkn_enabled": True,
                "saved_policy_consistency": "matched", "live_rate_consistency": "matched", "live_rkn_consistency": "matched", "policy": policy.to_dict(), "policy_sha256": "a" * 64}
        return SimpleNamespace(returncode=0, stdout=json.dumps({"ok": True, "data": data}).encode())

    def fetched(**kwargs):
        assert "192.0.2.23" in kwargs["extra_protected"]
        state.unlink()
        target = tmp_path / "outside"
        target.write_text(json.dumps(raw))
        state.symlink_to(target)
        url = antiddos.RKN_SOURCES[0][1]
        monkeypatch.setattr(antiddos, "RKN_SOURCES", (("fixture", url),))
        cache = kwargs["cache_path"]
        cache.write_text(json.dumps({url: {"v4": ["5.143.224.0/24"], "v6": [], "error": "", "updated_at": 1}}))
        cache.chmod(0o600)
        return ["5.143.224.0/24"], [], 1, []

    monkeypatch.setattr(rkn_update.subprocess, "run", agent)
    monkeypatch.setattr(antiddos, "fetch_rkn_subnets", fetched)
    assert rkn_update.main() == 2
    assert len(calls) == 1
