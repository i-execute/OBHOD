from __future__ import annotations

import asyncio
import copy
import importlib.util
import json
import os
from pathlib import Path

from BOT import i18n, xscreens
from BOT.scan import ScanResult
from BOT.ui import MAX_BUTTONS, count_buttons
from BOT.socks5 import Socks5Config
from BOT.xray import (
    XrayState,
    client_config,
    inbound_api_port,
    inbound_daemon_config,
    inbound_link,
    new_inbound,
)
from tests.fakes import make_bot


def load_agent_with_root(name: str, root: Path):
    prev = os.environ.get("XRAY_ROOT")
    os.environ["XRAY_ROOT"] = str(root)
    try:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / "Storage/remote/xray_agent.py")
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if prev is None:
            os.environ.pop("XRAY_ROOT", None)
        else:
            os.environ["XRAY_ROOT"] = prev


def applyable(inbound):
    inbound.enable = True
    if inbound.security == "reality":
        inbound.dest = "93.184.216.34:443"
        inbound.sni = "example.com"
    return inbound


def sample_target(host: str = "dl.google.com", chain_bytes: int = 4200) -> ScanResult:
    return ScanResult(
        target=f"{host}:443",
        host=host,
        ip="93.184.216.34",
        port=443,
        feasible=True,
        tls13=True,
        h2=True,
        x25519=True,
        pq_hybrid=True,
        pq_group="x25519mlkem768",
        cert_valid=True,
        days_left=60,
        latency_ms=11,
        server_names=[host],
        cert_chain_bytes=chain_bytes,
    )


def mock_public_subscription(monkeypatch):
    checks = []

    def validate(url, expected_links, title=""):
        assert url.startswith("https://subscription.test-tail.ts.net:8443/")
        assert expected_links
        checks.append((url, list(expected_links), title))
        return list(expected_links)

    monkeypatch.setattr("BOT.panel.subs.validate_public_subscription", validate)
    return checks


def test_subscription_menu_singular_no_apply_no_direct_vless_links_and_always_shows_url(tmp_path: Path) -> None:
    assert i18n.t("NAV_SUBS", "ru") == "\u041f\u043e\u0434\u043f\u0438\u0441\u043a\u0430"
    assert i18n.t("XR_SUBS_TITLE", "ru") == "\u041f\u043e\u0434\u043f\u0438\u0441\u043a\u0430"
    assert i18n.t("NAV_SUBS", "en") == "Subscription"
    assert i18n.t("XR_SUBS_TITLE", "en") == "Subscription"

    bot = make_bot(tmp_path)
    bot.state.language = "ru"
    state = XrayState()
    state.sub_address = "203.0.113.10"
    state.tunnel_host = "subscription.test-tail.ts.net:8443"
    state.tunnel_enabled = True
    state.sub_enabled = True
    for idx, port in enumerate((443, 8443, 2053, 2083), start=1):
        inb = applyable(new_inbound("vless", port, "xhttp" if idx % 2 == 0 else "raw", "reality"))
        inb.remark = f"node-{idx}"
        state.add(inb)
    bot.state.xray = state

    html = xscreens.subs_screen(bot.xray.view(), bot.xray.sub_rows()).build()
    assert "\u041f\u043e\u0434\u043f\u0438\u0441\u043a\u0430" in html
    assert "\u041f\u043e\u0434\u043f\u0438\u0441\u043a\u0438" not in html
    assert "xr:subs:apply" not in html
    assert "vless://" not in html
    assert "https://subscription.test-tail.ts.net:8443/" in html
    assert count_buttons(html) <= MAX_BUTTONS

    state_no_ip = XrayState()
    state_no_ip.tunnel_host = "subscription.test-tail.ts.net:8443"
    state_no_ip.tunnel_enabled = True
    state_no_ip.sub_enabled = True
    inb_single = applyable(new_inbound("vless", 443, "raw", "reality"))
    state_no_ip.add(inb_single)
    view_no_ip = xscreens.XrayView(state=state_no_ip, lang="ru", bundle=None, address="")
    html_no_ip = xscreens.subs_screen(view_no_ip, []).build()
    assert "https://subscription.test-tail.ts.net:8443/" in html_no_ip
    assert "xr:subs:apply" not in html_no_ip
    assert "vless://" not in html_no_ip


def test_xray_home_inbounds_list_and_wizard_single_start_button(tmp_path: Path, monkeypatch) -> None:
    checks = mock_public_subscription(monkeypatch)
    bot = make_bot(tmp_path)
    bot.state.language = "ru"
    bot.state.ssh.host = "203.0.113.50"
    bot.state.xray.sub_address = "203.0.113.50"
    bot.state.xray.tunnel_host = "subscription.test-tail.ts.net:8443"
    bot.state.xray.tunnel_enabled = True

    async def fake_scan(targets, sni="", xver=0, candidates=None, concurrency=16):
        return [sample_target("dl.google.com", 4500)]

    monkeypatch.setattr("BOT.panel.scan_targets", fake_scan)
    async def fake_probe(host, port, sni, **kwargs):
        result = sample_target(host, 4500)
        result.target = f"{host}:{port}"
        result.port = int(port)
        result.host = sni or host
        result.server_names = [sni or host]
        return result
    monkeypatch.setattr("BOT.panel.probe", fake_probe)
    bot.state.xray.scan_targets = ["dl.google.com:443"]

    asyncio.run(bot.xray.route(7, 10, "xr:home"))
    home_empty = bot.rendered[-1].build()
    assert "xr:new" in home_empty
    assert "xr:list" in home_empty
    assert "xr:subs" in home_empty

    asyncio.run(bot.xray.route(7, 10, "xr:new"))
    asyncio.run(bot.xray.route(7, 10, "xr:wiz:net:xhttp"))
    asyncio.run(bot.xray.route(7, 10, "xr:subscan:cand:wiz"))
    asyncio.run(bot.xray.route(7, 10, "xr:wiz:pick:0"))
    asyncio.run(bot.xray.route(7, 10, "xr:wiz:make:reality-x25519mlkem768"))

    assert len(bot.state.xray.inbounds) == 1
    inb = bot.state.xray.inbounds[0]
    assert inb.enable is False
    assert inb.dirty is False

    created_html = bot.rendered[-1].build()
    assert f"xr:instart:{inb.id}" in created_html
    assert f"xr:inapply:{inb.id}" not in created_html
    assert "xr:core:apply" not in created_html
    assert "xr:subs:apply" not in created_html
    assert "vless://" in created_html

    asyncio.run(bot.xray.route(7, 10, f"xr:instart:{inb.id}"))
    assert inb.enable is True
    assert inb.dirty is False
    assert any(call[0] == "inbound-apply" and call[1] == str(inb.id) for call in bot.xray.control.calls)
    assert any(call[0] in {"sub-install", "sub-sync"} for call in bot.xray.control.calls)
    assert checks

    started_html = bot.rendered[-1].build()
    assert f"xr:instop:{inb.id}" in started_html
    assert f"xr:instart:{inb.id}" not in started_html
    assert f"xr:inapply:{inb.id}" not in started_html

    asyncio.run(bot.xray.route(7, 10, "xr:home"))
    home_filled = bot.rendered[-1].build()
    assert str(inb.port) in home_filled
    assert "XHTTP" in home_filled
    assert "xr:list" in home_filled

    asyncio.run(bot.xray.route(7, 10, "xr:list"))
    list_html = bot.rendered[-1].build()
    table_html = list_html.split("</table>", 1)[0]
    assert f'data="xr:in:{inb.id}">{i18n.t("UI_OPEN", bot.language)}</tg-button>' in table_html
    assert inb.remark in table_html
    assert count_buttons(list_html) <= MAX_BUTTONS


def test_running_inbound_edit_shows_apply_changes_edits_busy_restarts_and_updates_sub(tmp_path: Path, monkeypatch) -> None:
    checks = mock_public_subscription(monkeypatch)
    bot = make_bot(tmp_path)
    bot.state.language = "ru"
    bot.state.ssh.host = "203.0.113.50"
    bot.state.xray.sub_address = "203.0.113.50"
    bot.state.xray.tunnel_host = "subscription.test-tail.ts.net:8443"
    bot.state.xray.tunnel_enabled = True
    bot.state.xray.sub_enabled = True

    inb = applyable(new_inbound("vless", 443, "raw", "reality"))
    inb.remark = "main-raw"
    inb.dirty = False
    bot.state.xray.add(inb)
    bot.state.xray.ensure_sub_all()
    async def fake_probe(host, port, sni, **kwargs):
        result = sample_target(host, 4200)
        result.target = f"{host}:{port}"
        result.port = int(port)
        result.host = sni or host
        result.server_names = [sni or host]
        return result
    monkeypatch.setattr("BOT.panel.probe", fake_probe)

    asyncio.run(bot.xray.route(7, 20, f"xr:in:{inb.id}"))
    clean_card = bot.rendered[-1].build()
    assert f"xr:inapply:{inb.id}" not in clean_card
    assert f"xr:instop:{inb.id}" in clean_card
    assert "switch_inline_query_current_chat" in clean_card

    asyncio.run(bot.xray.apply_input(7, "xr_port", str(inb.id), "24443"))
    assert inb.port == 24443
    assert inb.dirty is True

    asyncio.run(bot.xray.route(7, 20, f"xr:in:{inb.id}"))
    dirty_card = bot.rendered[-1].build()
    assert f"xr:inapply:{inb.id}" in dirty_card
    assert i18n.t("XR_BTN_APPLY_CHANGES", "ru") in dirty_card

    before_renders = len(bot.rendered)
    bot.xray.control.calls.clear()
    asyncio.run(bot.xray.route(7, 20, f"xr:inapply:{inb.id}"))
    new_renders = bot.rendered[before_renders:]
    assert len(new_renders) >= 2
    busy_html = new_renders[0].build()
    final_html = new_renders[-1].build()
    assert i18n.t("BUSY_INBOUND_RESTART", "ru") in busy_html
    assert inb.dirty is False
    assert f"xr:inapply:{inb.id}" not in final_html
    assert ":24443?" in final_html

    apply_calls = [c for c in bot.xray.control.calls if c[0] == "inbound-apply"]
    sub_calls = [c for c in bot.xray.control.calls if c[0] == "sub-sync"]
    assert len(apply_calls) == 1
    assert '"port": 24443' in apply_calls[0][2]
    assert len(sub_calls) >= 1
    live_reg = bot.state.xray.sub_registry("203.0.113.50", [])
    sub_entries = live_reg.get("entries") or {}
    sub_links = []
    for entry in sub_entries.values():
        sub_links.extend(entry.get("links") or [])
    assert any(":24443?" in link for link in sub_links)
    assert checks


def test_xhttp_and_grpc_disable_tcp_mux_and_daemon_configs_have_unique_api_ports() -> None:
    inb_xhttp = applyable(new_inbound("vless", 443, "xhttp", "reality"))
    inb_grpc = applyable(new_inbound("vless", 8443, "grpc", "reality"))
    inb_raw = applyable(new_inbound("vless", 2053, "raw", "reality"))
    inb_xhttp.id = 1
    inb_grpc.id = 2
    inb_raw.id = 3

    cc_xhttp = client_config(inb_xhttp, inb_xhttp.ensure_credential(), "203.0.113.10")
    cc_grpc = client_config(inb_grpc, inb_grpc.ensure_credential(), "203.0.113.10")
    cc_raw = client_config(inb_raw, inb_raw.ensure_credential(), "203.0.113.10")

    assert "mux" not in cc_xhttp["outbounds"][0]
    assert "mux" not in cc_grpc["outbounds"][0]
    assert "mux" not in cc_raw["outbounds"][0]

    cfg1 = json.loads(inbound_daemon_config(inb_xhttp))
    cfg2 = json.loads(inbound_daemon_config(inb_grpc))
    assert inbound_api_port(1) != inbound_api_port(2)
    assert cfg1["inbounds"][0]["port"] == inbound_api_port(1)
    assert cfg2["inbounds"][0]["port"] == inbound_api_port(2)
    assert cfg1["inbounds"][1]["port"] == 443
    assert cfg2["inbounds"][1]["port"] == 8443
    assert inbound_link(inb_xhttp, "203.0.113.10").startswith("vless://")


def test_agent_per_inbound_daemons_isolated_directories_and_independent_lifecycle(tmp_path: Path) -> None:
    root = tmp_path / "xroot"
    agent = load_agent_with_root("xray_agent_inbound_isolation", root)
    fake_core = Path(agent.CORE)
    fake_core.parent.mkdir(parents=True, exist_ok=True)
    fake_core.write_text("#!/bin/sh\nsleep 30\n", encoding="utf-8")
    fake_core.chmod(0o755)

    agent.has_systemd = lambda: False
    agent.test_config = lambda payload: (True, "Configuration OK")
    agent.open_ufw_ports = lambda ports: None
    agent.port_open = lambda port: True
    agent.core_version = lambda: "26.11.9"

    inb1 = applyable(new_inbound("vless", 31443, "raw", "reality"))
    inb1.id = 1
    inb2 = applyable(new_inbound("vless", 32443, "xhttp", "reality"))
    inb2.id = 2

    cfg1_b64 = agent.base64.b64encode(inbound_daemon_config(inb1).encode("utf-8")).decode("ascii")
    cfg2_b64 = agent.base64.b64encode(inbound_daemon_config(inb2).encode("utf-8")).decode("ascii")

    try:
        res1, _ = agent.cmd_inbound_apply({"id": "1", "remark": "raw-1", "config_b64": cfg1_b64}, [])
        res2, _ = agent.cmd_inbound_apply({"id": "2", "remark": "xhttp-2", "config_b64": cfg2_b64}, [])

        conf1 = Path(agent.inb_conf_path(1))
        conf2 = Path(agent.inb_conf_path(2))
        log1 = Path(agent.inb_log_dir(1))
        log2 = Path(agent.inb_log_dir(2))
        pid1 = int(Path(agent.inb_pid_path(1)).read_text(encoding="utf-8").strip())
        pid2 = int(Path(agent.inb_pid_path(2)).read_text(encoding="utf-8").strip())

        assert conf1.is_file() and conf2.is_file()
        assert conf1.parent != conf2.parent
        assert log1.is_dir() and log2.is_dir()
        assert log1 != log2
        assert pid1 != pid2
        assert res2["daemons"] == {"1": "active", "2": "active"}

        saved1 = json.loads(conf1.read_text(encoding="utf-8"))
        assert saved1["log"]["access"] == str(log1 / "access.log")
        assert saved1["log"]["error"] == str(log1 / "error.log")

        stopped1, _ = agent.cmd_inbound_stop({"id": "1"}, [])
        assert stopped1["daemons"]["1"] == "inactive"
        assert stopped1["daemons"]["2"] == "active"

        removed1, _ = agent.cmd_inbound_remove({"id": "1"}, [])
        assert not conf1.exists()
        assert "1" not in removed1["daemons"]
        assert removed1["daemons"]["2"] == "active"
    finally:
        for ident in (1, 2):
            try:
                agent.stop_inbound_daemon(ident)
            except Exception:
                pass


def test_agent_rejects_socks_config_without_writing_and_rolls_back_failed_restart(tmp_path: Path) -> None:
    root = tmp_path / "xroot-rollback"
    agent = load_agent_with_root("xray_agent_inbound_rollback", root)
    fake_core = Path(agent.CORE)
    fake_core.parent.mkdir(parents=True, exist_ok=True)
    fake_core.write_text("#!/bin/sh\nsleep 30\n", encoding="utf-8")
    fake_core.chmod(0o755)
    agent.has_systemd = lambda: False
    agent.test_config = lambda payload: (True, "Configuration OK")
    agent.open_ufw_ports = lambda ports: None
    agent.port_open = lambda port: True
    agent.core_version = lambda: "26.11.9"

    inbound = new_inbound("vless", 33443, "raw", "none")
    inbound.id = 1
    inbound.enable = True
    baseline = inbound_daemon_config(inbound)
    encoded_baseline = agent.base64.b64encode(baseline.encode("utf-8")).decode("ascii")
    config_path = Path(agent.inb_conf_path(1))
    secret = "unit-test-secret"
    candidate = copy.deepcopy(inbound)
    candidate.socks5 = Socks5Config(True, "proxy.example.net", 1080, "edge-user", secret)
    candidate_payload = inbound_daemon_config(candidate)
    encoded_candidate = agent.base64.b64encode(candidate_payload.encode("utf-8")).decode("ascii")

    try:
        agent.cmd_inbound_apply({"id": "1", "remark": "baseline", "config_b64": encoded_baseline}, [])
        previous = config_path.read_bytes()
        assert agent.inb_daemon_state(1) == "active"

        agent.test_config = lambda payload: (False, "Xray echoed " + secret)
        try:
            agent.cmd_inbound_apply({"id": "1", "remark": "new", "config_b64": encoded_candidate}, [])
            raise AssertionError("config-test failure should reject the apply")
        except agent.ScriptError as exc:
            assert secret not in str(exc)
        assert config_path.read_bytes() == previous
        assert agent.inb_daemon_state(1) == "active"

        agent.test_config = lambda payload: (True, "Configuration OK")
        start = agent.start_inbound_daemon
        calls = 0

        def fail_once(ident: int, remark: str = "") -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise agent.ScriptError("start_failed", "synthetic restart failure", "start")
            start(ident, remark)

        agent.start_inbound_daemon = fail_once
        try:
            agent.cmd_inbound_apply({"id": "1", "remark": "new", "config_b64": encoded_candidate}, [])
            raise AssertionError("a failed daemon start should reject the apply")
        except agent.ScriptError as exc:
            assert secret not in str(exc)
        assert config_path.read_bytes() == previous
        assert agent.inb_daemon_state(1) == "active"
    finally:
        try:
            agent.stop_inbound_daemon(1)
        except Exception:
            pass


def test_legacy_multi_inbound_runtime_requires_deliberate_migration(tmp_path):
    import pytest

    from BOT.xray import config_text

    agent = load_agent_with_root("xray_guard_legacy_multi", tmp_path / "agent")
    core = Path(agent.CORE)
    core.parent.mkdir(parents=True)
    core.touch()
    agent.has_systemd = lambda: False
    agent.test_config = lambda payload: (True, "Configuration OK")
    agent.unit_state = lambda: "active"
    agent.stop_legacy_monolith = lambda: pytest.fail("must not stop another inbound")
    agent.prepare_log_files = lambda _config: pytest.fail("must reject before runtime preparation")
    one = applyable(new_inbound("vless", 34117, "raw", "none"))
    two = applyable(new_inbound("vless", 34118, "xhttp", "none"))
    one.id, two.id = 31, 32
    legacy = Path(agent.CONF)
    legacy.parent.mkdir(parents=True)
    previous = config_text([one, two]).encode()
    legacy.write_bytes(previous)
    one.socks5 = Socks5Config(True, "127.0.0.1", 1080)
    candidate = inbound_daemon_config(one)
    with pytest.raises(agent.ScriptError) as error:
        agent.cmd_inbound_apply({"id": str(one.id), "config_b64": agent.base64.b64encode(candidate.encode()).decode()}, [])
    assert error.value.code == "legacy_migration_required"
    assert legacy.read_bytes() == previous
    assert not Path(agent.inb_conf_path(one.id)).exists()
    agent.require_safe_legacy_migration(json.loads(candidate), "active", False, explicit=True)
    legacy.write_text(config_text([one]))
    agent.require_safe_legacy_migration(json.loads(candidate), "active", False)
    legacy.write_text(config_text([two]))
    with pytest.raises(agent.ScriptError) as wrong:
        agent.require_safe_legacy_migration(json.loads(candidate), "inactive", True)
    assert wrong.value.code == "legacy_migration_required"
    legacy.write_text("missing or corrupt")
    with pytest.raises(agent.ScriptError):
        agent.require_safe_legacy_migration(json.loads(candidate), "active", False)
    with pytest.raises(agent.ScriptError):
        agent.require_safe_legacy_migration(json.loads(candidate), "activating", True, explicit=True)


def test_systemd_proxy_transaction_restores_unit_enablement_and_previous_files(tmp_path):
    import pytest

    agent = load_agent_with_root("xray_proxy_systemd_rollback", tmp_path / "agent")
    core = Path(agent.CORE)
    core.parent.mkdir(parents=True)
    core.touch()
    agent.has_systemd = lambda: True
    agent.test_config = lambda payload: (True, "Configuration OK")
    agent.port_open = lambda _port: True
    agent.open_ufw_ports = lambda _ports: None
    agent.core_version = lambda: "26.11.9"
    statuses, enabled, commands = {}, {}, []
    failures = {}

    def systemctl(argv, timeout=60, check=False):
        assert argv[0] == "systemctl"
        action = argv[1]
        if action == "show":
            assert argv[:4] == ["systemctl", "show", "--property=MainPID", "--value"]
            assert len(argv) == 5 and timeout == 15
            unit = argv[4]
            assert unit.startswith("obhod-xray-") and unit.endswith(".service")
            commands.append((action, unit))
            return 0, "0"
        unit = argv[2] if len(argv) > 2 else ""
        commands.append((action, unit))
        if action == "daemon-reload":
            return 0, ""
        if action == "is-active":
            value = statuses.get(unit, "inactive")
            return (0 if value == "active" else 3), value
        if action == "is-enabled":
            return (0, "enabled") if enabled.get(unit, False) else (1, "disabled")
        if action == "enable":
            enabled[unit] = True
        elif action == "disable":
            enabled[unit] = False
        elif action == "stop":
            statuses[unit] = "inactive"
        elif action == "restart":
            if failures.get(unit, 0):
                failures[unit] -= 1
                statuses[unit] = "failed"
                return 1, "fixture-secret should not appear"
            statuses[unit] = "active"
        else:
            pytest.fail("unexpected action: " + action)
        return 0, ""

    agent.run = systemctl
    one = applyable(new_inbound("vless", 34121, "raw", "none"))
    two = applyable(new_inbound("vless", 34122, "xhttp", "none"))
    three = applyable(new_inbound("vless", 34123, "raw", "none"))
    one.id, two.id, three.id = 41, 42, 43

    def apply(inbound):
        body = inbound_daemon_config(inbound)
        return agent.cmd_inbound_apply({"id": str(inbound.id), "config_b64": agent.base64.b64encode(body.encode()).decode()}, [])

    def snapshot(inbound):
        paths = (Path(agent.inb_conf_path(inbound.id)), Path(agent.inb_conf_path(inbound.id) + ".bak"), Path(agent.inb_unit_path(inbound.id)))
        return tuple(path.read_bytes() if path.exists() else None for path in paths)

    apply(one)
    apply(two)
    backup = Path(agent.inb_conf_path(one.id) + ".bak")
    backup.write_bytes(b"previous backup fixture")
    backup.chmod(0o600)
    before_one, before_two = snapshot(one), snapshot(two)
    first_unit, second_unit = agent.inb_unit_name(one.id), agent.inb_unit_name(two.id)
    assert ("show", first_unit) in commands and ("show", second_unit) in commands
    one.socks5 = Socks5Config(True, "127.0.0.1", 1080, "fixture-user", "fixture-secret")
    failures[first_unit] = 1
    commands.clear()
    with pytest.raises(agent.ScriptError, match="previous configuration is restored") as rejected:
        apply(one)
    assert "fixture-secret" not in str(rejected.value)
    assert snapshot(one) == before_one and snapshot(two) == before_two
    assert statuses[first_unit] == statuses[second_unit] == "active"
    assert enabled[first_unit] and enabled[second_unit]
    assert not any(unit == second_unit and action not in {"is-active", "is-enabled", "show"} for action, unit in commands)
    statuses[first_unit] = "inactive"
    failures[first_unit] = 1
    with pytest.raises(agent.ScriptError, match="previous configuration is restored"):
        apply(one)
    assert statuses[first_unit] == "inactive" and enabled[first_unit]
    assert snapshot(one) == before_one
    third_unit = agent.inb_unit_name(three.id)
    three.socks5 = Socks5Config(True, "127.0.0.1", 1080)
    failures[third_unit] = 1
    with pytest.raises(agent.ScriptError, match="previous configuration is restored"):
        apply(three)
    assert snapshot(three) == (None, None, None)
    assert not enabled[third_unit] and statuses[third_unit] == "inactive"
    assert snapshot(two) == before_two
    statuses[first_unit] = "active"
    failures[first_unit] = 2
    with pytest.raises(agent.ScriptError, match="rollback did not fully restore"):
        apply(one)
    assert snapshot(one) == before_one and snapshot(two) == before_two
    assert statuses[first_unit] == "failed" and statuses[second_unit] == "active"


def test_legacy_emergency_stop_is_verified_and_persistent(tmp_path):
    import pytest

    agent = load_agent_with_root("xray_legacy_emergency_stop", tmp_path / "agent")
    unit = Path(agent.UNIT)
    unit.parent.mkdir(parents=True)
    unit.write_text("[Unit]\nDescription=legacy\n")
    agent.has_systemd = lambda: True
    agent.state_report = lambda: {"service": state["status"]}
    state = {"status": "active", "enabled": True, "disable_effective": True, "stop_effective": True}
    calls = []

    def systemctl(argv, timeout=60, check=False):
        assert argv[0] == "systemctl" and argv[2] == "xray.service"
        action = argv[1]
        calls.append(action)
        if action == "stop":
            if state["stop_effective"]:
                state["status"] = "inactive"
        elif action == "disable":
            if state["disable_effective"]:
                state["enabled"] = False
        elif action == "is-active":
            return 0 if state["status"] == "active" else 3, state["status"]
        elif action == "is-enabled":
            return (0, "enabled") if state["enabled"] else (1, "disabled")
        else:
            pytest.fail("unexpected action: " + action)
        return 0, ""

    agent.run = systemctl
    normal, _ = agent.cmd_stop({}, [])
    assert normal["service"] == "inactive" and state["enabled"]
    assert not Path(agent.legacy_quarantine_path()).exists()
    assert "disable" not in calls
    state["status"] = "active"
    calls.clear()
    emergency, _ = agent.cmd_stop({"disable": True}, [])
    assert emergency == {"service": "inactive", "legacy_stopped": True, "legacy_disabled": True}
    assert not state["enabled"]
    assert calls == ["stop", "disable", "is-active", "is-enabled"]
    assert Path(agent.legacy_quarantine_path()).stat().st_mode & 0o777 == 0o600
    for command in (agent.cmd_start, agent.cmd_restart):
        with pytest.raises(agent.ScriptError) as quarantined:
            command({}, [])
        assert quarantined.value.code == "legacy_quarantined"
    state.update(status="active", enabled=True, disable_effective=False)
    with pytest.raises(agent.ScriptError, match="could still start after reboot"):
        agent.cmd_stop({"disable": True}, [])
    state.update(status="active", enabled=True, disable_effective=True, stop_effective=False)
    with pytest.raises(agent.ScriptError, match="did not stop"):
        agent.cmd_stop({"disable": True}, [])


def test_ufw_only_opens_new_nonlocal_listener_ports(tmp_path):
    agent = load_agent_with_root("xray_exposed_ports", tmp_path / "agent")
    old = {"inbounds": [{"port": 62789, "listen": "127.0.0.1"}, {"port": 443, "listen": ""}, {"port": 8443, "listen": "192.0.2.10"}]}
    new = {"inbounds": [*old["inbounds"], {"port": 62790, "listen": "::1"}, {"port": 62791, "listen": "127.0.0.2"}, {"port": 62792, "listen": "::ffff:127.0.0.1"}, {"port": 62793, "listen": "LOCALHOST."}, {"port": 62794, "listen": "/tmp/internal.sock"}, {"port": 9443, "listen": "0.0.0.0"}, {"port": 10543, "listen": "::"}, {"port": 11443, "listen": "192.168.10.1"}]}
    assert agent.exposed_listener_ports(old) == [443, 8443]
    assert agent.added_listener_ports(new, old) == [9443, 10543, 11443]
    assert agent.added_listener_ports(new, new) == []
    moved = {"inbounds": [{"port": 62789, "listen": "0.0.0.0"}]}
    assert agent.added_listener_ports(moved, old) == [62789]
