from __future__ import annotations

import base64
import os
from pathlib import Path

import pytest

from BOT.socks5 import Socks5Config
from BOT.xray import fallback_outbound_tag, inbound_daemon_config, inbound_link, new_inbound
from tests.test_xray_egress_runtime import free_port, make_proxy, make_target, request, running_client, running_server, wait_route_log
from tests.test_xray_inbound_and_subscription_lifecycle import load_agent_with_root


def test_pinned_xray_fallback_direct_off_and_recovery_keep_other_daemon(tmp_path):
    raw_binary = os.environ.get("OBHOD_REAL_XRAY")
    if not raw_binary:
        pytest.skip("set OBHOD_REAL_XRAY to a verified local Xray executable")
    binary = Path(raw_binary).resolve()
    agent = load_agent_with_root("xray_health_modes", tmp_path / "agent")
    agent.CORE, agent.SHARE = str(binary), str(binary.parent)
    agent.has_systemd = lambda: False
    agent.open_ufw_ports = lambda ports: None
    one = new_inbound("vless", free_port(), "raw", "none")
    two = new_inbound("vless", free_port(), "raw", "none")
    for ident, inbound in enumerate((one, two), start=1):
        inbound.id, inbound.listen, inbound.enable = ident, "127.0.0.1", True
    api = {inbound.id: free_port() for inbound in (one, two)}

    def apply(inbound):
        config = inbound_daemon_config(inbound, api_port=api[inbound.id])
        data, _ = agent.cmd_inbound_apply({"id": str(inbound.id), "config_b64": base64.b64encode(config.encode()).decode()}, [])
        assert data["daemons"][str(inbound.id)] == "active"
        evidence = data["egress"]["daemons"][str(inbound.id)]
        assert evidence["config"] == "valid"
        route = evidence["routes"][0]
        expected = "blocked" if inbound.socks5.effective_mode == "off" else inbound.socks5.effective_mode
        assert route["mode"] == expected
        if inbound.socks5.enabled and expected == "direct":
            assert route["guarded"] is True and route["outbound_id"] == inbound.id

    target_hits, proxy_hits = [], []
    try:
        apply(two)
        other_config = Path(agent.inb_conf_path(2)).read_bytes()
        other_pid = Path(agent.inb_pid_path(2)).read_bytes()
        old_link = inbound_link(one, "127.0.0.1")
        with running_server(make_target(target_hits)) as target:
            port = target.server_address[1]
            auth = ("fallback-test", "synthetic-password")
            with running_server(make_proxy(proxy_hits, auth, port)) as proxy:
                one.socks5 = Socks5Config(True, "127.0.0.1", proxy.server_address[1], *auth, True, True)
                apply(one)
                with running_client(binary, binary.parent, one, tmp_path) as c1:
                    assert request(c1, port).endswith(b"127.0.0.2")
                    assert target_hits == ["127.0.0.2"]
                    one.socks5.active_mode = "direct"
                    apply(one)
                    access = Path(agent.inb_log_dir(1)) / "access.log"
                    previous = access.read_text()
                    assert not request(c1, port)
                    wait_route_log(access, len(previous), one.tag, fallback_outbound_tag(one.id))
                    assert target_hits == ["127.0.0.2"] and len(proxy_hits) == 1
                    previous = access.read_text()
                    assert not request(c1, port, "2001:db8::1")
                    wait_route_log(access, len(previous), one.tag, "blocked", destination="2001:db8")
                    one.socks5.active_mode = "off"
                    one.socks5.fallback_enabled = False
                    apply(one)
                    previous = access.read_text()
                    assert not request(c1, port)
                    wait_route_log(access, len(previous), one.tag, "blocked")
                    assert target_hits == ["127.0.0.2"] and len(proxy_hits) == 1
                    one.socks5.active_mode = "proxy"
                    apply(one)
                    assert request(c1, port).endswith(b"127.0.0.2")
                    assert target_hits == ["127.0.0.2", "127.0.0.2"] and len(proxy_hits) == 2
                    assert inbound_link(one, "127.0.0.1") == old_link
                    assert Path(agent.inb_conf_path(2)).read_bytes() == other_config
                    assert Path(agent.inb_pid_path(2)).read_bytes() == other_pid
    finally:
        for inbound in (one, two):
            agent.stop_inbound_daemon(inbound.id)
