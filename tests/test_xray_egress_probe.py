from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from BOT.socks5 import Socks5Config
from BOT.xray import XrayError, config_json, inbound_daemon_config, new_inbound, socks5_endpoint_fingerprint
from tests.test_xray_inbound_and_subscription_lifecycle import load_agent_with_root


def profiles():
    proxied = new_inbound("vless", 24442, network="raw", security="none")
    proxied.enable = True
    proxied.id = 42
    proxied.socks5 = Socks5Config(enabled=True, host="127.0.0.1", port=1080, username="private-user", password="private-password")
    direct = new_inbound("vless", 24443, network="raw", security="none")
    direct.enable = True
    direct.id = 43
    return proxied, direct


def test_generated_configs_report_scoped_egress_without_credentials(tmp_path):
    agent = load_agent_with_root("probe_generated", tmp_path)
    proxied, direct = profiles()
    config = config_json([proxied, direct])
    state, routes = agent.classify_egress_config(config)
    assert state == "valid"
    assert routes[0] == {"tag": proxied.tag, "port": proxied.port, "mode": "proxy", "outbound_id": proxied.id, "endpoint_fingerprint": socks5_endpoint_fingerprint(proxied.socks5)}
    assert routes[1]["mode"] == "direct"
    assert routes[1]["endpoint_fingerprint"] == ""
    assert "private-user" not in json.dumps(routes)
    assert "private-password" not in json.dumps(routes)
    assert agent.classify_egress_config(json.loads(inbound_daemon_config(proxied)), single=True)[0] == "valid"
    assert agent.classify_egress_config(json.loads(inbound_daemon_config(direct)), single=True)[1][0]["mode"] == "direct"


def test_short_valid_credentials_do_not_invalidate_generated_tag(tmp_path):
    agent = load_agent_with_root("probe_short_credentials", tmp_path)
    proxied, _ = profiles()
    proxied.socks5.username = "v"
    proxied.socks5.password = "1"
    status, routes = agent.classify_egress_config(config_json([proxied]))
    assert status == "valid"
    assert routes[0]["mode"] == "proxy"
    assert routes[0]["endpoint_fingerprint"] == socks5_endpoint_fingerprint(proxied.socks5)


@pytest.mark.parametrize("defect", ["default-direct", "earlier-direct", "missing-ipv6", "missing-private", "auth-half", "duplicate-outbound", "duplicate-inbound", "unsafe-tag", "proxy-chain", "balancer", "local-domain-lookup"])
def test_probe_refuses_unsafe_or_ambiguous_routes(tmp_path, defect):
    agent = load_agent_with_root("probe_defect", tmp_path)
    proxied, direct = profiles()
    config = config_json([proxied, direct])
    rules = config["routing"]["rules"]
    outbounds = config["outbounds"]
    socks = next(item for item in outbounds if item["protocol"] == "socks")
    if defect == "default-direct":
        outbounds[0], outbounds[1] = outbounds[1], outbounds[0]
    elif defect == "earlier-direct":
        rules.insert(0, {"type": "field", "network": "tcp", "outboundTag": "direct"})
    elif defect == "missing-ipv6":
        rules[:] = [item for item in rules if item.get("ip") != ["::/0"]]
    elif defect == "missing-private":
        rules[:] = [item for item in rules if item.get("ip") != ["geoip:private"]]
    elif defect == "auth-half":
        socks["settings"].pop("pass")
    elif defect == "duplicate-outbound":
        outbounds.append(copy.deepcopy(socks))
    elif defect == "duplicate-inbound":
        config["inbounds"].append(copy.deepcopy(config["inbounds"][-1]))
    elif defect == "unsafe-tag":
        config["inbounds"][-1]["tag"] = proxied.socks5.password
    elif defect == "proxy-chain":
        socks["proxySettings"] = {"tag": "direct"}
    elif defect == "balancer":
        rules.insert(0, {"type": "field", "network": "tcp", "balancerTag": "any"})
    elif defect == "local-domain-lookup":
        config["routing"]["domainStrategy"] = "IPOnDemand"
    state, routes = agent.classify_egress_config(config)
    assert state in ("invalid", "ambiguous")
    assert not any(route["mode"] == "proxy" for route in routes)
    assert proxied.socks5.password not in json.dumps(routes)


def test_separate_legacy_and_daemon_probe_reports_and_corrupt_files(tmp_path, monkeypatch):
    agent = load_agent_with_root("probe_files", tmp_path)
    proxied, direct = profiles()
    monkeypatch.setattr(agent, "has_systemd", lambda: False)
    paths = [(Path(agent.CONF), config_json([direct])), (Path(agent.inb_conf_path(proxied.id)), json.loads(inbound_daemon_config(proxied)))]
    for path, config in paths:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(config))
    report = agent.egress_report([proxied.id])
    assert report["legacy"]["routes"][0]["mode"] == "direct"
    assert report["daemons"][str(proxied.id)]["routes"][0]["mode"] == "proxy"
    paths[1][0].write_text('{"outbounds":[],"outbounds":[]}')
    assert agent.egress_report([proxied.id])["daemons"][str(proxied.id)]["config"] == "invalid"
    paths[1][0].unlink()
    assert agent.egress_report([proxied.id])["daemons"][str(proxied.id)]["config"] == "missing"
    paths[1][0].symlink_to(paths[0][0])
    assert agent.egress_report([proxied.id])["daemons"][str(proxied.id)]["config"] == "invalid"


def test_active_service_with_unverified_running_config_is_ambiguous(tmp_path, monkeypatch):
    agent = load_agent_with_root("probe_process", tmp_path)
    proxied, _ = profiles()
    path = Path(agent.inb_conf_path(proxied.id))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(json.loads(inbound_daemon_config(proxied))))
    monkeypatch.setattr(agent, "has_systemd", lambda: False)
    monkeypatch.setattr(agent, "inb_daemon_state", lambda ident: "active")
    report = agent.egress_report([proxied.id])["daemons"][str(proxied.id)]
    assert report["status"] == "active"
    assert report["config"] == "ambiguous"

@pytest.mark.parametrize("tag", ["with spaces", "\u0442\u0435\u0433", "a" * 129, "api", "dns", "metrics_out", "private-password"])
def test_proxy_config_rejects_unrepresentable_active_tags(tag):
    proxied, direct = profiles()
    direct.tag = tag
    with pytest.raises(XrayError):
        config_json([proxied, direct])


def test_legacy_direct_config_preserves_existing_custom_tag():
    _, direct = profiles()
    direct.tag = "legacy custom tag"
    config = config_json([direct])
    assert config["inbounds"][-1]["tag"] == direct.tag

def test_empty_saved_tag_uses_existing_generated_route_tag():
    proxied, direct = profiles()
    direct.tag = ""
    assert config_json([proxied, direct])


def test_direct_fallback_requires_explicit_outbound_ipv6_and_private_guard(tmp_path):
    agent = load_agent_with_root("probe_fallback_guard", tmp_path)
    proxied, _ = profiles()
    proxied.socks5.fallback_enabled = True
    proxied.socks5.active_mode = "direct"
    config = config_json([proxied])
    state, routes = agent.classify_egress_config(config)
    assert state == "valid" and routes[0]["guarded"] is True
    fallback = next(item for item in config["outbounds"] if item["tag"].startswith("obhod-fallback-"))
    assert fallback["settings"]["finalRules"][0]["ip"] == ["geoip:private", "::/0"]
    for ip in ("::/0", "geoip:private"):
        mutated = copy.deepcopy(config)
        next(item for item in mutated["outbounds"] if item["tag"].startswith("obhod-fallback-"))["settings"]["finalRules"][0]["ip"].remove(ip)
        state, routes = agent.classify_egress_config(mutated)
        assert not any(route.get("guarded") for route in routes)
        assert state != "valid"


@pytest.mark.parametrize("extra", ({"targetStrategy": "UseIPv6"}, {"sendThrough": "127.0.0.1"}, {"proxySettings": {"tag": "other"}}))
def test_guarded_fallback_rejects_noncanonical_top_level_options(tmp_path, extra):
    agent = load_agent_with_root("probe_fallback_options", tmp_path)
    proxied, _ = profiles()
    proxied.socks5.fallback_enabled = True
    proxied.socks5.active_mode = "direct"
    config = config_json([proxied])
    next(item for item in config["outbounds"] if item["tag"].startswith("obhod-fallback-")).update(extra)
    state, routes = agent.classify_egress_config(config)
    assert state != "valid" and not any(route.get("guarded") for route in routes)


@pytest.mark.parametrize("mode", ("proxy", "direct", "off"))
@pytest.mark.parametrize("script", ("local fixture: nonempty routing override", " ", True, {}, []))
def test_probe_rejects_routing_script_override(tmp_path, mode, script):
    agent = load_agent_with_root("probe_script_override", tmp_path)
    proxied, _ = profiles()
    proxied.socks5.fallback_enabled = True
    proxied.socks5.active_mode = mode
    for single, config in ((False, config_json([proxied])), (True, json.loads(inbound_daemon_config(proxied)))):
        assert agent.classify_egress_config(config, single=single)[0] == "valid"
        config["routing"]["script"] = ""
        assert agent.classify_egress_config(config, single=single)[0] == "valid"
        config["routing"]["script"] = script
        assert agent.classify_egress_config(config, single=single) == ("ambiguous", [])
