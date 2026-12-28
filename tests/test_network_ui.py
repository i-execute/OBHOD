from __future__ import annotations

import asyncio
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from telethon.tl import types

from BOT import ftscreens, i18n, inline, network_input, xscreens
from BOT.freeturn import FtConfig, FtState
from BOT.ftpanel import FtPanel
from BOT.socks5 import Socks5Config
from BOT.store import StoreError
from BOT.xray import new_inbound
from BOT.xrayrpc import CoreState, XrayControl, endpoint_proofs
from tests.fakes import FakeEvent, FakeFtControl, make_bot
from Storage.remote.xray_agent import classify_egress_config


SECRET = "sample-private-credential-not-for-output"
USER = "relay-user"


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def proxy(*, udp: bool | None = True) -> Socks5Config:
    return Socks5Config(True, "relay.example", 1080, USER, SECRET, udp)


def xray_bot(tmp_path: Path):
    bot = make_bot(tmp_path)
    rows = [new_inbound("vless", 23001 + n, "raw", "none") for n in range(2)]
    for item in rows:
        item.enable = True
        bot.state.xray.add(item)
    bot.save()
    return bot, rows


def open_xray(bot: Any, inbound: Any) -> str:
    run(bot.xray.route(7, 0, f"xr:net:{inbound.id}:socks5"))
    return bot.xray.socks5_context(inbound.id)


def network_save(bot: Any, inbound: Any) -> None:
    edit = bot.xray.socks5_edits[inbound.id]
    run(bot.xray.route(7, 0, f"xr:net:{inbound.id}:save:{edit}"))


def opaque_result(bot: Any, ident: str, ctx: str, value: str, *, peer: Any = True) -> tuple[FakeEvent, str]:
    query = inline.prefill(ident, ctx) + value
    event = FakeEvent(query=query, from_id=7, src="mt", chat_id=7)
    event.peer_type = types.InlineQueryPeerTypeSameBotPM() if peer is True else peer
    run(bot.handle_inline(event))
    return event, query


def chosen(result: dict[str, Any], query: str, who: int = 7) -> FakeEvent:
    return FakeEvent(update_type="chosen_inline_result", from_id=who, raw={"chosen_inline_result": {"result_id": result["id"], "from": {"id": who}, "query": query}})


@pytest.fixture(autouse=True)
def reset_inline() -> None:
    inline.configure("de" * 32)


@pytest.mark.parametrize("language", i18n.LANGUAGES)
def test_network_buttons_are_per_connection_with_optional_auth(tmp_path: Path, language: str) -> None:
    bot, (one, two) = xray_bot(tmp_path)
    bot.state.language = language
    one.socks5 = proxy()
    t = i18n.translator(language)
    one_html = xscreens.inbound_screen(bot.xray.view(), one).to_html()
    two_html = xscreens.inbound_screen(bot.xray.view(), two).to_html()
    assert f"xr:net:{one.id}" in one_html and f"xr:net:{two.id}" in two_html
    assert f"xr:net:{two.id}" not in one_html
    assert not any(token in xscreens.subs_screen(bot.xray.view(), []).to_html() for token in (f"xr:net:{one.id}", f"xr:net:{two.id}"))
    run(bot.xray.route(7, 0, f"xr:net:{one.id}"))
    page = bot.rendered[-1].to_html()
    assert t("XR_NETWORK_SOCKS5") + " (" + t("XR_NETWORK_ACTIVE") + ")" in page
    ctx = open_xray(bot, one)
    edit = bot.xray.socks5_edits[one.id]
    settings = bot.rendered[-1].to_html()
    assert f"xr:net:{one.id}:auth:{edit}" in settings
    assert t("XR_SOCKS5_HOST") in settings and t("XR_SOCKS5_PORT") in settings
    assert t("XR_SOCKS5_PASSWORD") not in settings
    run(bot.xray.route(7, 0, f"xr:net:{one.id}:auth:{edit}"))
    auth = bot.rendered[-1].to_html()
    assert t("XR_SOCKS5_USERNAME") in auth and t("XR_SOCKS5_PASSWORD") in auth
    assert t("XR_SOCKS5_CLEAR_AUTH") in auth
    assert SECRET not in auth and USER not in auth
    run(bot.xray.route(7, 0, f"xr:net:{one.id}:clear-auth:{edit}"))
    assert not bot.xray.socks5_drafts[one.id].password
    assert one.socks5.password == SECRET
    run(bot.xray.route(7, 0, f"xr:net:{one.id}:cancel:{edit}"))
    assert bot.xray.active_socks5_input(ctx) is None
    assert one.socks5.password == SECRET
    ft = FtPanel(bot, FakeFtControl())
    plan = ftscreens.plan_screen(ft.view()).to_html()
    assert 'data="ft:net"' in plan
    assert t("FT_SOCKS_PASSWORD_INPUT") not in plan
    run(ft.route(7, 0, "ft:net"))
    page = bot.rendered[-1].to_html()
    assert t("XR_NETWORK_DIRECT") + " (" + t("XR_NETWORK_ACTIVE") + ")" in page
    assert 'data="ft:net:direct"' in page and 'data="ft:net:socks5"' in page


def test_opaque_proxy_input_exact_secret_and_one_use(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, (one, two) = xray_bot(tmp_path)
    ctx = open_xray(bot, one)
    secret = "  " + SECRET + "  "
    event, query = opaque_result(bot, "xr_socks5_pass", ctx, secret, peer=types.InlineQueryPeerTypeSameBotPM())
    result = event.results[0]
    assert inline.PROXY_RESULT_RE.fullmatch(result["id"])
    assert SECRET not in repr(result)
    assert inline.parse_payload(result["send_message"]["message"]) == ("", "", -1, "")
    assert event.answers[0]["cache_time"] == 0 and event.answers[0]["is_personal"] is True
    run(bot.on_chosen(chosen(result, query, who=999)))
    assert not bot.xray.socks5_drafts[one.id].password
    run(bot.on_chosen(chosen(result, query)))
    assert bot.xray.socks5_drafts[one.id].password == secret
    assert not one.socks5.password and not two.socks5.password
    assert not any(SECRET in repr(key) for key in bot.inline_seen)
    sent_count = len(bot.sent)
    run(bot.on_chosen(chosen(result, query)))
    run(bot.on_message(FakeEvent(from_id=7, chat_id=7, msg_id=81, text=result["send_message"]["message"])))
    assert len(bot.sent) == sent_count
    assert (7, 81) in bot.app.deleted
    assert all(SECRET not in rich.to_html() for rich in bot.sent + bot.rendered)


def test_proxy_input_rejects_malformed_delimiter_nonprivate_and_stale_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, (one, _two) = xray_bot(tmp_path)
    ctx = open_xray(bot, one)
    token = inline.prefill("xr_socks5_pass", ctx).strip()
    event = FakeEvent(query=token + "\t" + SECRET, from_id=7, chat_id=7)
    event.peer_type = types.InlineQueryPeerTypeSameBotPM()
    run(bot.handle_inline(event))
    assert event.results and SECRET not in str(event.results)
    run(bot.on_chosen(chosen(event.results[0], event.query)))
    assert not bot.xray.socks5_drafts[one.id].password
    restricted, restricted_query = opaque_result(bot, "xr_socks5_pass", ctx, SECRET, peer=types.InlineQueryPeerTypeChat())
    assert i18n.t("XR_SOCKS5_PRIVATE", "en") in str(restricted.results)
    run(bot.on_chosen(chosen(restricted.results[0], restricted_query)))
    assert not bot.xray.socks5_drafts[one.id].password
    old, query = opaque_result(bot, "xr_socks5_pass", ctx, SECRET)
    old_edit = bot.xray.socks5_edits[one.id]
    run(bot.xray.route(7, 0, f"xr:net:{one.id}:cancel:{old_edit}"))
    new_ctx = open_xray(bot, one)
    assert ctx != new_ctx
    run(bot.on_chosen(chosen(old.results[0], query)))
    assert not bot.xray.socks5_drafts[one.id].password
    seen = []

    async def no_scan(*args: Any, **kwargs: Any) -> list[dict]:
        seen.append(args)
        return []

    monkeypatch.setattr("BOT.ipscan.inline_results", no_scan)
    stale = FakeEvent(query=token + " " + SECRET, from_id=7)
    run(bot.handle_inline(stale))
    stale_empty = FakeEvent(query=token, from_id=7)
    run(bot.handle_inline(stale_empty))
    assert not seen and stale_empty.results and SECRET not in str(stale.results)
    private = FakeEvent(from_id=7, chat_id=-100, msg_id=90, data=f"xr:net:{one.id}")
    run(bot.on_callback(private))
    assert private.answers and private.answers[0]["alert"] is True
    assert i18n.t("XR_SOCKS5_PRIVATE", "en") in private.answers[0]["text"]


def test_invalid_proxy_endpoint_and_auth_draft_do_not_leak_or_commit(tmp_path: Path) -> None:
    bot, (one, _two) = xray_bot(tmp_path)
    ctx = open_xray(bot, one)
    malicious = "socks5://u:" + SECRET + "@relay.example:1080"
    run(bot.xray.apply_input(7, "xr_socks5_host", ctx, malicious))
    assert bot.xray.socks5_drafts[one.id].host == ""
    assert SECRET not in bot.sent[-1].to_html()
    run(bot.xray.apply_input(7, "xr_socks5_host", ctx, "relay.example"))
    run(bot.xray.apply_input(7, "xr_socks5_port", ctx, "65536"))
    assert bot.xray.socks5_drafts[one.id].port == 1080
    run(bot.xray.apply_input(7, "xr_socks5_username", ctx, USER))
    network_save(bot, one)
    assert not one.socks5.enabled
    assert not any(call[0] == "inbound-apply" for call in bot.xray.control.calls)
    assert SECRET not in bot.rendered[-1].to_html()


def test_xray_direct_intent_persisted_before_remote_and_rollback_after_metadata_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, (one, two) = xray_bot(tmp_path)
    one.socks5 = proxy()
    bot.save()
    disk_modes = []
    original_apply = bot.xray.control.inbound_apply
    original_save = bot.save
    writes = 0

    def fail_second_save() -> None:
        nonlocal writes
        writes += 1
        original_save()
        if writes == 2:
            raise StoreError("injected metadata failure")

    async def check_intent(cfg: Any, iid: int, config: str, **kwargs: Any):
        disk_modes.append(bot.store.load().xray.inbound(one.id).socks5.enabled)
        return await original_apply(cfg, iid, config, **kwargs)

    monkeypatch.setattr(bot, "save", fail_second_save)
    monkeypatch.setattr(bot.xray.control, "inbound_apply", check_intent)
    run(bot.xray.route(7, 0, f"xr:net:{one.id}:direct"))
    assert disk_modes == [False, False]
    assert one.socks5.enabled and bot.store.load().xray.inbound(one.id).socks5.enabled
    assert not two.socks5.enabled and not bot.store.load().xray.inbound(two.id).socks5.enabled
    assert i18n.t("XR_SOCKS5_SAVE_FAILED", "en") in bot.rendered[-1].to_html()


def test_xray_failed_proxy_save_restores_durable_direct_before_live_direct(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, (one, _two) = xray_bot(tmp_path)
    open_xray(bot, one)
    bot.xray.socks5_drafts[one.id] = proxy()
    disk_modes = []
    original_apply = bot.xray.control.inbound_apply
    original_save = bot.save
    writes = 0

    async def good_probe(config: Any, **kwargs: Any):
        return True

    def fail_first_write() -> None:
        nonlocal writes
        writes += 1
        original_save()
        if writes == 1:
            raise StoreError("injected post-replace failure")

    async def capture(cfg: Any, iid: int, config: str, **kwargs: Any):
        disk_modes.append(bot.store.load().xray.inbound(one.id).socks5.enabled)
        return await original_apply(cfg, iid, config, **kwargs)

    monkeypatch.setattr("BOT.panel.probe_socks5", good_probe)
    monkeypatch.setattr(bot, "save", fail_first_write)
    monkeypatch.setattr(bot.xray.control, "inbound_apply", capture)
    network_save(bot, one)
    assert disk_modes == [False, False]
    assert not one.socks5.enabled and not bot.store.load().xray.inbound(one.id).socks5.enabled
    assert SECRET not in bot.rendered[-1].to_html()


class SharedControl(XrayControl):
    def __init__(self, state: Any) -> None:
        self.calls: list[tuple[str, Any]] = []
        config = state.to_config()
        self._data = CoreState(installed=True, config_exists=True, config_digest=hashlib.sha256(config.encode()).hexdigest(), ports=[state.api_port] + [item.port for item in state.inbounds if item.enable], service="active")
        self._evidence(config)

    def _evidence(self, config: str, proofs=None) -> None:
        self.config = config
        result, rows = classify_egress_config(json.loads(config), proofs=proofs)
        self._data.egress = {"legacy": {"status": "active", "autostart": True, "quarantined": False, "config": result, "routes": rows}, "daemons": {}}

    async def stop(self, *args: Any, **kwargs: Any):
        raise AssertionError("the verified shared core must not be stopped")

    async def probe(self, cfg: Any, expected=None) -> CoreState:
        proof, fields = endpoint_proofs(expected)
        self._evidence(self.config, json.loads(proof) if proof else None)
        state = copy.deepcopy(self._data)
        self.remember_proof_scope(state.egress, fields)
        return state

    async def apply(self, cfg: Any, config: str, **kwargs: Any) -> CoreState:
        self.calls.append(("apply", json.loads(config)))
        body = json.loads(config)
        self._data.ports = [row["port"] for row in body["inbounds"]]
        self._data.config_digest = hashlib.sha256(config.encode()).hexdigest()
        self._evidence(config)
        return copy.deepcopy(self._data)

    async def test_config(self, cfg: Any, config: str) -> tuple[bool, str]:
        return True, ""

    async def inbound_apply(self, *args: Any, **kwargs: Any):
        raise AssertionError("the shared core must not be migrated")

    async def inbound_remove(self, *args: Any, **kwargs: Any):
        raise AssertionError("shared core deletion must update the shared configuration")


def test_monolith_network_and_delete_preserve_other_route(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, (one, two) = xray_bot(tmp_path)
    ctrl = SharedControl(bot.state.xray)
    bot.xray.control = ctrl
    monkeypatch.setattr("BOT.network_panel.geteuid", lambda: 0)
    async def good_probe(config: Any, **kwargs: Any):
        return True
    async def noop(*args: Any, **kwargs: Any):
        return ""
    monkeypatch.setattr("BOT.panel.probe_socks5", good_probe)
    monkeypatch.setattr(bot.xray, "verify_subscriptions_after_inbound_change", noop)
    monkeypatch.setattr(bot.xray, "sync_fail2ban_logpath", noop)
    before = json.loads(bot.state.xray.to_config())
    open_xray(bot, one)
    bot.xray.socks5_drafts[one.id] = proxy()
    network_save(bot, one)
    assert one.socks5.enabled and not two.socks5.enabled
    config = ctrl.calls[-1][1]
    assert [row for row in before["inbounds"] if row["port"] == two.port] == [row for row in config["inbounds"] if row["port"] == two.port]
    assert any(row["protocol"] == "socks" for row in config["outbounds"])
    run(bot.xray.delete_inbound(7, 0, str(one.id)))
    config = ctrl.calls[-1][1]
    assert one.port not in [row["port"] for row in config["inbounds"]]
    assert two.port in [row["port"] for row in config["inbounds"]]
    assert not any(row["protocol"] == "socks" for row in config["outbounds"])
    assert bot.state.xray.inbound(one.id) is None


class PlanControl(FakeFtControl):
    def __init__(self, applied: FtConfig | None = None):
        super().__init__()
        self.applied = copy.deepcopy(applied or FtConfig())
        self.status = self.route_status(self.applied)
        self.route_calls: list[FtConfig] = []
        self.guard_calls = 0

    @staticmethod
    def route_status(plan):
        status = {"mode": plan.egress, "ready": True, "udp_supported": plan.socks5.udp_supported}
        if plan.egress == "proxy":
            status.update(host=plan.socks5.host, port=plan.socks5.port, auth=bool(plan.socks5.username and plan.socks5.password), endpoint_verified=True)
        return status

    async def probe(self) -> FtState:
        remote = copy.deepcopy(self.applied)
        remote.socks5.username = ""
        remote.socks5.password = ""
        return FtState(installed=True, running=True, listening=True, config=remote, egress_status=dict(self.status))

    async def set_egress(self, plan: FtConfig) -> dict[str, Any]:
        self.route_calls.append(copy.deepcopy(plan))
        self.applied.egress = plan.egress
        self.applied.socks5 = copy.deepcopy(plan.socks5)
        self.status = self.route_status(plan)
        return dict(self.status)

    async def block_egress(self) -> None:
        self.guard_calls += 1
        self.status = {"mode": "blocked", "ready": False}


def ft_bot(tmp_path: Path, *, initially_proxy: bool = False):
    bot = make_bot(tmp_path)
    cfg = FtConfig()
    if initially_proxy:
        cfg.egress = "proxy"
        cfg.socks5 = proxy()
    ctrl = PlanControl(cfg)
    bot.state.freeturn = FtState(installed=True, running=True, listening=True, config=copy.deepcopy(cfg), egress_status=dict(ctrl.status))
    panel = FtPanel(bot, ctrl)
    bot.freeturn = panel
    bot.save()
    return bot, panel, ctrl


def test_freeturn_network_updates_only_applied_plan_and_keeps_other_drafts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, panel, ctrl = ft_bot(tmp_path)
    panel.draft.method = "docker"
    panel.draft.wg_net = "10.66.0.0/24"
    panel.save()
    async def no_udp(config: Any, **kwargs: Any) -> bool:
        return False
    monkeypatch.setattr("BOT.ftpanel.probe_socks5", no_udp)
    run(panel.route(7, 0, "ft:net:socks5"))
    ctx = panel.network_context()
    for field, value in (("ft_socks5_host", "relay.example"), ("ft_socks5_port", "1080"), ("ft_socks5_username", USER), ("ft_socks5_pass", SECRET)):
        run(panel.apply_input(7, field, ctx, value))
    assert not panel.state.config.socks5.enabled and not bot.store.load().freeturn.config.socks5.enabled
    run(panel.route(7, 0, f"ft:net:save:{panel.network_edit}"))
    applied = ctrl.route_calls[-1]
    assert applied.method == "systemd" and applied.wg_net == "10.13.13.0/24"
    assert applied.egress == "proxy" and applied.socks5.udp_supported is False
    assert panel.draft.method == "docker" and panel.draft.wg_net == "10.66.0.0/24"
    assert panel.state.config.egress == "proxy"
    assert i18n.t("FT_SOCKS_UDP_BLOCKED", "en") in bot.rendered[-1].to_html()
    assert SECRET not in bot.rendered[-1].to_html()
    run(panel.route(7, 0, "ft:net:direct"))
    assert ctrl.route_calls[-1].egress == "direct" and bot.store.load().freeturn.config.egress == "direct"
    assert all(call[0] not in {"apply", "restart"} for call in ctrl.calls)


def test_freeturn_mismatch_startup_blocks_and_preserves_saved_proxy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, panel, ctrl = ft_bot(tmp_path, initially_proxy=True)
    ctrl.applied.egress = "direct"
    ctrl.applied.socks5 = Socks5Config()
    ctrl.status = {"mode": "direct", "ready": True}
    bot.cores_warmed = False
    bot.xray.core = {"installed": True}
    async def noop(*args: Any, **kwargs: Any):
        return None
    monkeypatch.setattr(bot, "ensure_subs_warm", noop)
    monkeypatch.setattr(bot, "sync_freeturn_ddos", noop)
    run(bot.ensure_cores_warm())
    assert ctrl.guard_calls == 1
    assert panel.state.config.egress == "proxy" and panel.state.config.socks5.password == SECRET
    assert panel.state.egress_status["mode"] == "blocked"
    assert bot.store.load().freeturn.config.egress == "proxy"


def test_freeturn_direct_persistence_failure_recovers_proxy_before_persisting(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, panel, ctrl = ft_bot(tmp_path, initially_proxy=True)
    saved_modes = []
    original_apply = ctrl.set_egress
    original_save = bot.save
    writes = 0

    async def capture(plan: FtConfig) -> dict[str, Any]:
        saved_modes.append(bot.store.load().freeturn.config.egress)
        return await original_apply(plan)

    def fail_second() -> None:
        nonlocal writes
        writes += 1
        original_save()
        if writes == 2:
            raise StoreError("injected write failure")

    monkeypatch.setattr(ctrl, "set_egress", capture)
    monkeypatch.setattr(bot, "save", fail_second)
    run(panel.route(7, 0, "ft:net:direct"))
    assert saved_modes == ["direct", "direct"]
    assert ctrl.applied.egress == panel.state.config.egress == bot.store.load().freeturn.config.egress == "proxy"
    assert SECRET not in bot.rendered[-1].to_html()


def test_freeturn_uninstalled_proxy_draft_cancel_and_uninstall_clear_credentials(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot = make_bot(tmp_path)
    panel = FtPanel(bot, FakeFtControl())
    bot.freeturn = panel
    run(panel.route(7, 0, "ft:net:socks5"))
    ctx = panel.network_context()
    run(panel.apply_input(7, "ft_socks5_pass", ctx, SECRET))
    run(panel.route(7, 0, f"ft:net:cancel:{panel.network_edit}"))
    assert panel.network_draft is None and not panel.state.config.socks5.password
    panel.draft.egress = "proxy"
    panel.draft.socks5 = proxy()
    panel.save()
    run(panel.uninstall(7, 0))
    assert panel.state.config.egress == "direct"
    assert not panel.state.config.socks5.password and not bot.store.load().freeturn.config.socks5.password


@pytest.mark.asyncio
async def test_transaction_settles_after_repeated_cancellation_and_action_lock_is_shared(tmp_path: Path) -> None:
    started = asyncio.Event()
    release = asyncio.Event()
    finished = []

    async def work() -> None:
        started.set()
        await release.wait()
        finished.append(True)

    task = asyncio.create_task(network_input.finish_transaction(work()))
    await started.wait()
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()
    await asyncio.sleep(0)
    assert not task.done()
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert finished == [True]
    bot = make_bot(tmp_path)
    lock = bot.action_lock()
    assert lock is bot.action_lock()
    async with lock:
        assert lock is bot.action_lock() and bot.action_lock().locked()


@pytest.mark.parametrize("field", ["xr_socks5_host", "xr_socks5_port", "xr_socks5_username", "xr_socks5_pass", "ft_socks5_host", "ft_socks5_port", "ft_socks5_username", "ft_socks5_pass"])
def test_all_proxy_inline_fields_require_explicit_private_peer(tmp_path: Path, field: str) -> None:
    bot, (one, _two) = xray_bot(tmp_path)
    ctx = open_xray(bot, one) if field.startswith("xr_") else "ft:socks5:abcdef01"
    event, _query = opaque_result(bot, field, ctx, SECRET, peer=None)
    assert bot.tr()("XR_SOCKS5_PRIVATE") in str(event.results)
    assert SECRET not in str(event.results)
    assert inline.consume_proxy_result(event.results[0]["id"]) is None


def test_network_editor_uses_literal_remark_and_full_width_native_rows(tmp_path: Path) -> None:
    from BOT.telegram_payloads import fallback_payload

    bot, (one, _two) = xray_bot(tmp_path)
    one.remark = '<tg-button type="callback_data" data="unwanted">bad</tg-button>'
    one.socks5 = proxy()
    screen = xscreens.socks5_settings_screen(bot.xray.view(), one, one.socks5, context="1:socks5:abcdef01")
    html = screen.to_html()
    _text, _entities, keys = fallback_payload(screen)
    assert '&lt;tg-button' in html and 'data="unwanted"' not in html
    assert keys and len(keys.rows) == 6 and all(len(row.buttons) == 1 for row in keys.rows)
    assert any(getattr(row.buttons[0].type, "data", b"").startswith(b"xr:net:1:fallback-on:") for row in keys.rows)
    route_screen = xscreens.network_screen(bot.xray.view(), one)
    _text, _entities, keys = fallback_payload(route_screen)
    assert keys and len(keys.rows) == 4 and all(len(row.buttons) == 1 for row in keys.rows)


@pytest.mark.asyncio
async def test_bot_shutdown_drains_shielded_route_and_retains_active_references(tmp_path: Path) -> None:
    from BOT.app import JOB_CACHE

    bot, (_one, _two) = xray_bot(tmp_path)
    started = asyncio.Event()
    release = asyncio.Event()
    settled = []

    async def transaction() -> None:
        started.set()
        await release.wait()
        settled.append(True)

    async def unrelated() -> None:
        await asyncio.Event().wait()

    await bot.track(network_input.finish_transaction(transaction()), "xr:net:1:save:abcdef01")
    await started.wait()
    for _ in range(JOB_CACHE + 2):
        await bot.track(unrelated(), "test")
    assert len(bot.jobs) == JOB_CACHE + 3
    shutdown = asyncio.create_task(bot.stop_background_tasks())
    await asyncio.sleep(0)
    assert not shutdown.done() and not settled
    shutdown.cancel()
    await asyncio.sleep(0)
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await shutdown
    await asyncio.sleep(0)
    assert settled == [True] and not bot.jobs and bot.closing
    later = unrelated()
    await bot.track(later, "test")
    assert not bot.jobs


def test_namespaced_proxy_token_only_is_stale_after_registry_reset(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bot, (one, _two) = xray_bot(tmp_path)
    ctx = open_xray(bot, one)
    token = inline.prefill("xr_socks5_host", ctx).strip()
    assert token.startswith(inline.PROXY_TOKEN_PREFIX)
    inline.configure("de" * 32)
    seen = []

    async def no_scan(*args: Any, **kwargs: Any) -> list[dict]:
        seen.append(args)
        return []

    monkeypatch.setattr("BOT.ipscan.inline_results", no_scan)
    event = FakeEvent(query=token, from_id=7)
    run(bot.handle_inline(event))
    assert event.results and event.results[0]["id"].startswith("s:") and not seen
