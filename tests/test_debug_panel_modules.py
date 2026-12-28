from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from BOT import antiddos, dbg, i18n
from tests.fakes import make_bot


def test_ddos_dispatch_preserves_facade_cooldown(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    bot = make_bot(tmp_path)
    panel = bot.debug
    checks = []

    def reject(name: str, span: float) -> bool:
        checks.append((name, span))
        return False

    monkeypatch.setattr(dbg, "DDOS_COOLDOWN", 1.25)
    monkeypatch.setattr(panel, "cooled", reject)
    asyncio.run(panel.ddos_action(7, 71, "probe"))
    assert checks == [("dd:probe", 1.25)]
    assert i18n.t("DBG_LIMIT", bot.state.language) in bot.rendered[-1].to_html()
    assert not bot.control.calls


def test_rkn_cache_reads_only_bounded_regular_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot = make_bot(tmp_path)
    panel = bot.debug
    cache = bot.store.path.parent / "rkn_sources_cache.json"
    assert panel.rkn_source_cache() == {}
    cache.write_text(json.dumps({"source": {"networks": ["192.0.2.0/24"]}}), encoding="utf-8")
    cache.chmod(0o644)
    assert panel.rkn_source_cache() == {}
    cache.chmod(0o600)
    assert panel.rkn_source_cache()["source"]["networks"] == ["192.0.2.0/24"]
    cache.write_text("[]", encoding="utf-8")
    assert panel.rkn_source_cache() == {}
    monkeypatch.setattr(antiddos, "MAX_RKN_BYTES", 8)
    cache.write_text(json.dumps({"source": "x" * 256}), encoding="utf-8")
    assert panel.rkn_source_cache() == {}
    cache.unlink()
    other = tmp_path / "other.json"
    other.write_text('{"source": "linked"}', encoding="utf-8")
    cache.symlink_to(other)
    assert panel.rkn_source_cache() == {}
