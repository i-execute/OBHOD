from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from BOT import antiddos, dbg, dscreens, i18n, ui


def active_status(**overrides):
    fields = dict(installed=True, enabled=True, table=True, table_inspection="present",
                  policy_sha256="a" * 64, reconcile_fingerprint="b" * 64)
    fields.update(overrides)
    return antiddos.Status(**fields)


@pytest.mark.parametrize("language", i18n.LANGUAGES)
def test_maintenance_actions_are_not_conflated_with_repair(language):
    view = dscreens.DbgView(lang=language, ddos=active_status())
    page = dscreens.ddos_screen(view).to_html()
    assert "dbg:dd:remove" in page and "dbg:dd:reconcile" in page
    ui.validate_buttons(page)
    view.ddos_bot_mismatch = True
    page = dscreens.ddos_screen(view).to_html()
    assert "dbg:dd:adopt_policy" in page and "dbg:dd:remove" not in page
    ui.validate_buttons(page)
    for state, recover in (("manual", True), ("automatic", True), ("invalid", False), ("unknown", False)):
        view.ddos_bot_mismatch = False
        view.ddos = active_status(transaction_state=state, transaction_digest="c" * 64)
        page = dscreens.ddos_screen(view).to_html()
        for callback in ("dbg:dd:remove", "dbg:dd:install", "dbg:dd:reconcile", "dbg:dd:adopt_policy", "dbg:dd:rkn_sync", "dbg:dd:src"):
            assert callback not in page
        assert ("dbg:dd:wal_recover" in page) is recover
        ui.validate_buttons(page)
    view.ddos = active_status(table_inspection="unknown")
    page = dscreens.ddos_screen(view).to_html()
    assert "dbg:dd:remove" not in page and "dbg:dd:install" not in page and "dbg:dd:reconcile" not in page
    assert "dbg:dd:refresh" in page
    view.ddos = active_status(installed=False)
    page = dscreens.ddos_screen(view).to_html()
    assert "dbg:dd:remove" not in page and "dbg:dd:install" not in page
    view.ddos = None
    page = dscreens.ddos_screen(view).to_html()
    assert "dbg:dd:install" not in page and "dbg:dd:remove" not in page
    view.ddos = antiddos.Status(installed=False, enabled=False, table=False, table_inspection="absent")
    assert "dbg:dd:install" in dscreens.ddos_screen(view).to_html()
    token = "d" * 16
    confirmation = dscreens.ddos_remove_screen(view, token).to_html()
    assert view.tr()("DDOS_REMOVE_NOTE") in confirmation
    assert "dbg:dd:remove_do:" + token in confirmation
    ui.validate_buttons(confirmation)


def test_remove_confirmation_uses_existing_command_and_rechecks_state(monkeypatch):
    async def exercise():
        calls, rendered = [], []
        remove = ["remove", "--expected_policy_sha=" + "a" * 64]
        status = active_status()
        class Bot:
            state = SimpleNamespace(ddos=antiddos.Policy().to_dict(), language="en", ssh=None)
            control = object()
            emoji_enabled = False
            admin_id = 1
            def save(self):
                pass
            async def render(self, chat_id, msg_id, rich):
                rendered.append(rich.to_html())
        async def call(client, cfg, argv, timeout):
            calls.append(argv)
            if argv == remove:
                return antiddos.Status(installed=False, enabled=False, table=False, table_inspection="absent")
            assert argv == ["status"]
            return status
        monkeypatch.setattr(dbg.guard, "ddos_call", call)
        panel = dbg.DebugPanel(Bot())
        await panel.ddos_action(1, 10, "remove")
        token, digest, _ = panel.ddos_remove_confirm[(1, 10)]
        assert calls == [["status"]] and digest == "a" * 64
        assert "dbg:dd:remove_do:" + token in rendered[-1]
        await panel.ddos_action(1, 11, "remove_do:" + token)
        assert calls == [["status"]]
        await panel.ddos_action(1, 10, "remove_do:" + token)
        assert calls == [["status"], ["status"], remove]
        assert not panel.bot.state.ddos["enabled"]
        await panel.ddos_action(1, 10, "remove_do:" + token)
        assert calls.count(remove) == 1
    asyncio.run(exercise())


def test_remove_stale_confirmation_does_not_invoke_command(monkeypatch):
    async def exercise():
        calls = []
        status = active_status()
        class Bot:
            state = SimpleNamespace(ddos=antiddos.Policy().to_dict(), language="en", ssh=None)
            control = object()
            emoji_enabled = False
            admin_id = 1
            async def render(self, chat_id, msg_id, rich):
                pass
        async def call(client, cfg, argv, timeout):
            calls.append(argv)
            assert argv == ["status"]
            return status
        monkeypatch.setattr(dbg.guard, "ddos_call", call)
        panel = dbg.DebugPanel(Bot())
        await panel.ddos_action(1, 10, "remove")
        token, _, _ = panel.ddos_remove_confirm[(1, 10)]
        status.transaction_state = "manual"
        await panel.ddos_action(1, 10, "remove_do:" + token)
        assert calls == [["status"], ["status"]]
        assert panel.bot.state.ddos["enabled"]
    asyncio.run(exercise())


@pytest.mark.parametrize("failure", ["unit_disable_failed", "stale_policy", "unconfirmed_table"])
def test_remove_remote_failure_never_reports_success_or_persists_disabled(monkeypatch, failure):
    async def exercise():
        calls, rendered = [], []
        status = active_status()
        class Bot:
            state = SimpleNamespace(ddos=antiddos.Policy().to_dict(), language="en", ssh=None)
            control = object()
            emoji_enabled = False
            admin_id = 1
            def save(self):
                raise AssertionError("must not persist success")
            async def render(self, chat_id, msg_id, rich):
                rendered.append(rich.to_html())
        async def call(client, cfg, argv, timeout):
            calls.append(argv)
            if argv == ["status"]:
                return status
            assert argv == ["remove", "--expected_policy_sha=" + "a" * 64]
            if failure == "unconfirmed_table":
                return antiddos.Status(installed=False, enabled=False, table=False, table_inspection="unknown")
            raise RuntimeError(failure)
        monkeypatch.setattr(dbg.guard, "ddos_call", call)
        panel = dbg.DebugPanel(Bot())
        await panel.ddos_action(1, 10, "remove")
        token, _, _ = panel.ddos_remove_confirm[(1, 10)]
        await panel.ddos_action(1, 10, "remove_do:" + token)
        assert calls == [["status"], ["status"], ["remove", "--expected_policy_sha=" + "a" * 64]]
        assert panel.bot.state.ddos["enabled"]
        assert panel.tr()("DDOS_REMOVE_DONE") not in rendered[-1]
        assert panel.error
    asyncio.run(exercise())
