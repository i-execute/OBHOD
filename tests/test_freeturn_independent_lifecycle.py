import importlib.util
import json
from pathlib import Path
from unittest.mock import Mock

import pytest


@pytest.fixture
def agent():
    path = Path(__file__).resolve().parents[1] / "Storage" / "remote" / "freeturn_agent.py"
    spec = importlib.util.spec_from_file_location("freeturn_independent_agent", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def settings():
    return {
        "mode": "proxy", "wg_net": "10.13.13.0/24", "host": "relay.invalid",
        "port": 1080, "username": "fixture-user", "password": "fixture-password",
        "udp_supported": True,
    }


@pytest.mark.parametrize("chain,signature", [
    ("ft_lock_forward", ("chain ft_lock_forward", "chain ft_lock_input")),
    ("ft_lock_input", ("chain ft_lock_forward", "chain ft_lock_input")),
    ("ft_forward", ("chain ft_forward", "chain ft_input")),
])
def test_early_accept_preceding_required_drop_cannot_be_trusted(agent, settings, chain, signature):
    source = agent.failclosed_nft_text() if chain.startswith("ft_lock") else agent.proxy_nft_text(settings)
    assert agent.nft_signature_matches(source, signature)
    start = source.index(" chain " + chain + " {")
    drop = source.index('  iifname "ft-wg0" drop', start)
    poisoned = source[:drop] + '  iifname "ft-wg0" accept\n' + source[drop:]
    assert not agent.nft_signature_matches(poisoned, signature)


@pytest.fixture
def generation(agent, settings, tmp_path, monkeypatch):
    paths = {}
    for key, name in (("ROOT", ""), ("CONFIG_PATH", "config.json"), ("RULES_PATH", "rules.nft"),
                      ("STATUS_PATH", "status.json"), ("BLOCK_PATH", "blocked"),
                      ("TRANSITION_PATH", "transition")):
        path = tmp_path / name
        paths[key] = path
        monkeypatch.setattr(agent, "FT_PROXY_" + key, str(path))
    monkeypatch.setattr(agent, "proxy_private_file", lambda path: Path(path).is_file() and Path(path).stat().st_mode & 0o777 == 0o600)
    paths["CONFIG_PATH"].write_bytes(agent.proxy_config_bytes(settings))
    paths["RULES_PATH"].write_text(agent.proxy_nft_text(settings))
    for key in ("CONFIG_PATH", "RULES_PATH"):
        paths[key].chmod(0o600)
    agent.write_proxy_status(settings)
    return paths


@pytest.mark.parametrize("changed", ["CONFIG_PATH", "RULES_PATH"])
def test_mixed_files_from_different_transactions_fail_generation_verification(agent, generation, changed):
    status = agent.read_proxy_status()
    assert agent.validate_proxy_generation(status)
    generation[changed].write_bytes(generation[changed].read_bytes() + b"\n")
    with pytest.raises(agent.AgentError):
        agent.validate_proxy_generation(status)


@pytest.mark.parametrize("marker", ["BLOCK_PATH", "TRANSITION_PATH"])
def test_generated_activation_cannot_release_guard_during_interruption(agent, generation, marker):
    namespace = {}
    exec(compile(agent.proxy_activate_script_text(), "activate.py", "exec"), namespace)
    namespace["private_file"] = lambda path: Path(path).is_file()
    namespace["run"] = Mock(return_value=(json.dumps({"nftables": []}), 0))
    for name in ("ensure_guard", "ensure_policy", "ensure_proxy_rules", "wait_for_listeners", "remove_guard"):
        namespace[name] = Mock()
    generation[marker].touch()
    namespace["activate"]("ready")
    namespace["ensure_guard"].assert_called_once()
    namespace["wait_for_listeners"].assert_called_once_with(True)
    namespace["remove_guard"].assert_not_called()
    generation[marker].unlink()
    namespace["activate"]("ready")
    namespace["remove_guard"].assert_called_once()


def test_transition_marker_alone_disables_ready_status(agent, generation, monkeypatch):
    status = agent.read_proxy_status()
    generation["TRANSITION_PATH"].touch()
    monkeypatch.setattr(agent.shutil, "which", lambda name: "/fixture/" + name)
    monkeypatch.setattr(agent, "nft_table_exists", lambda table: table == agent.FT_PROXY_NFT_TABLE)
    monkeypatch.setattr(agent, "nft_table_text", lambda table: agent.proxy_nft_text(status))
    monkeypatch.setattr(agent, "inspect_proxy_policy", lambda: (True, True))
    monkeypatch.setattr(agent, "proxy_block_rule_present", lambda family: True)
    monkeypatch.setattr(agent, "proxy_unit_owned", lambda: True)
    monkeypatch.setattr(agent, "proxy_service_active", lambda: True)
    monkeypatch.setattr(agent, "proxy_listener_owned", lambda protocol: True)
    data = {}
    agent.proxy_egress_snapshot(data)
    assert not data["egress_status"]["ready"]
    assert data["egress_status"]["mode"] in ("blocked", "mismatch")


def test_exact_legacy_policy_pair_without_files_is_not_mistaken_for_direct(agent, monkeypatch):
    legacy = f"{agent.FT_PROXY_LEGACY_RULE_PRIORITY}: from all fwmark {agent.FT_PROXY_MARK} lookup {agent.FT_PROXY_ROUTE_TABLE}"
    monkeypatch.setattr(agent.os.path, "lexists", lambda path: False)
    monkeypatch.setattr(agent.shutil, "which", lambda name: "/fixture/" + name)
    monkeypatch.setattr(agent, "nft_table_exists", lambda table: False)
    monkeypatch.setattr(agent, "proxy_block_rule_present", lambda family, *args: False)
    monkeypatch.setattr(agent, "ip_rule_lines", lambda: [legacy])
    monkeypatch.setattr(agent, "proxy_route_lines", lambda: ["local default dev lo scope host"])
    assert agent.proxy_resources_present()
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent, "read_install_conf", lambda: {"BACKEND": "new", "INSTALL_METHOD": "systemd"})
    monkeypatch.setattr(agent, "read_proxy_status", lambda: {})
    monkeypatch.setattr(agent, "begin_proxy_transition", Mock())
    cleanup = Mock()
    monkeypatch.setattr(agent, "disable_proxy_egress", cleanup)
    monkeypatch.setattr(agent, "proxy_egress_snapshot", lambda data: data.update(egress_status={"mode": "direct", "ready": True, "udp_supported": None}))
    assert agent.change_proxy_egress({"mode": "direct"})["egress_status"]["ready"]
    cleanup.assert_called_once()
