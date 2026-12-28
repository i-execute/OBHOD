from __future__ import annotations

import json
import re
import zlib
from pathlib import Path

import pytest

from Storage.remote import ddos_agent as agent


def test_source_bundle_is_bounded_canonical_and_idempotent():
    v4, v6 = agent.decode_rkn_zhex(agent.RKN_SEED_ZHEX)
    assert (len(v4), len(v6)) == (2594, 40)
    assert agent.sanitize_rkn_networks([*v4, *v6]) == (v4, v6)
    assert agent.sanitize_rkn_networks(["5.10.0.0/16", "5.11.0.0/16", "2a00:1000::/29", "2a00:1800::/29"]) == (
        ["5.10.0.0/16", "5.11.0.0/16"], ["2a00:1000::/29", "2a00:1800::/29"])
    for values in (
        {"v4": ["5.10.0.1/16"], "v6": []},
        {"v4": ["8.0.0.0/8"], "v6": []},
        {"v4": ["2a00:1000::/29"], "v6": []},
        {"v4": ["10.0.0.0/24"], "v6": []},
        {"v4": ["176.1.0.0/16"], "v6": ["::ffff:5.10.1.2/128"]},
        {"v4": ["176.1.0.0/16", 1], "v6": []},
    ):
        assert agent.decode_rkn_zhex(zlib.compress(json.dumps(values).encode()).hex()) == ([], [])
    assert agent.decode_rkn_zhex(agent.RKN_SEED_ZHEX + "00") == ([], [])
    assert agent.sanitize_rkn_networks([f"45.{n}.0.0/16" for n in range(17)]) == ([], [])
    assert agent.clean_ban_entry("5.10.1.1/24") == ""
    assert agent.clean_ban_entry("::ffff:5.10.1.2/128") == ""
    assert agent.clean_ban_entry("203.0.113.8") == "203.0.113.8"


def test_invalid_cache_never_substitutes_bundled_feed(tmp_path):
    flags = {"dir": str(tmp_path)}
    Path(agent.rkn_path(flags)).write_text("{broken}")
    with pytest.raises(agent.DDosError, match="cache is invalid"):
        agent.load_rkn_subnets(flags)


def test_scoped_dataplane_uses_separate_rate_and_ban_sets(tmp_path):
    flags = {"dir": str(tmp_path)}
    policy = agent.policy_from({"ports": [22, 443, 56000], "freeturn_ports": [56000],
                                "turn_allow": ["8.8.8.8", "17.0.0.0/8"],
                                "manual_bans": ["85.217.140.2", "8.8.8.8"],
                                "rkn_allow": ["1.1.1.1"],
                                "rkn_exceptions": ["37.9.13.54 tcp 443"]}, {})
    body = agent.rules_text(policy, flags, [("37.9.13.54", 22)])
    order = [
        'iifname "lo" accept', "ip saddr @rkn_allow_v4 accept", "ip saddr . tcp dport @safe_ssh4 accept",
        "ct state invalid counter drop", "ip saddr @manual_ban_v4 counter drop",
        "ip saddr @turn_allow_v4 udp dport @freeturn_ports accept", "ct state established,related accept",
        "ip saddr 37.9.13.54 tcp dport 443 accept", "ip saddr @rkn_v4 counter drop",
        "ip saddr . tcp dport @syn_flood counter drop", "update @syn_meter",
    ]
    assert [body.index(item) for item in order] == sorted(body.index(item) for item in order)
    assert policy["turn_allow"] == ["8.8.8.8"]
    assert "85.217.140.2/32" in body
    assert "set freeturn_ports { type inet_service; elements = { 56000 };" in body
    assert "set udp_detector_ports { type inet_service; elements = { 22, 443 };" in body
    for ban, meter in zip(agent.SETS, agent.METER_SETS):
        assert f"set {ban}" in body and f"set {meter}" in body
        assert f"update @{ban} " not in body
        threshold = next(line for line in body.splitlines() if f"update @{meter} " in line)
        assert f"add @{ban} " in threshold and "limit rate over" in threshold and "counter drop" in threshold
    assert "udp dport @udp_detector_ports ip saddr . udp dport @udp_flood counter drop" in body
    assert "icmp type echo-request ip saddr @icmp_flood counter drop" in body
    assert "ct state new tcp dport != { 22, 443, 56000 } tcp flags & (fin|syn|rst|ack) == syn ip saddr @port_scan counter drop" in body
    assert "ip saddr @syn_flood counter drop" not in body
    assert agent.live_rate_consistency(body, policy) == "matched"
    assert agent.rule_label("update @syn_meter { ip saddr . tcp dport limit rate over 60/second } add @syn_flood { ip saddr . tcp dport } counter packets 3 bytes 4 drop") == "syn_new"
    assert agent.rule_label("ip saddr . tcp dport @syn_flood counter packets 3 bytes 4 drop") == "syn_drop"


class StubNFT:
    def __init__(self, flags, policy):
        self.flags = flags
        self.sets = agent.scoped_turn_sets(policy)
        self.transactions = []
        self.failure = ""
        self.other = {"syn_flood": ["203.0.113.10 . 22"], "manual_ban_v4": ["203.0.113.4"], "rkn_v4": ["5.10.0.0/16"]}

    def run(self, argv, timeout=30):
        if argv[1:4] == ["-j", "-n", "list"]:
            name = argv[-1]
            return 0, json.dumps({"nftables": [{"set": {"family": "inet", "table": agent.TABLE,
                                                         "name": name, "type": agent.TURN_SET_TYPES[name], "elem": self.sets[name]}}]}), ""
        if argv[1:3] == ["-c", "-f"]:
            return (1, "", "rejected") if self.failure == "check" else (0, "", "")
        if argv[1] == "-f":
            commands = Path(argv[-1]).read_text().splitlines()
            self.transactions.append(list(commands))
            for line in commands:
                parts = line.split()
                name = parts[4]
                assert name in agent.TURN_SET_TYPES
                if parts[0] == "flush":
                    self.sets[name] = []
                else:
                    values = re.search(r"\{ (.*?) \}", line).group(1).split(", ")
                    self.sets[name] = [int(value) for value in values] if agent.TURN_SET_TYPES[name] == "inet_service" else values
            if self.failure == "ambiguous-once":
                self.failure = ""
                return 124, "", "timeout"
            if self.failure == "always-ambiguous":
                return 124, "", "timeout"
            return 0, "", ""
        raise AssertionError(argv)


def turn_fixture(tmp_path, monkeypatch):
    flags = {"dir": str(tmp_path), "nft": "/bin/true"}
    policy = agent.policy_from({"ports": [22, 443, 56000], "manual_bans": ["203.0.113.4"], "rkn_exceptions": ["37.9.13.54 tcp 443"]}, {})
    Path(agent.conf_path(flags)).write_text(json.dumps(policy))
    Path(agent.rules_path(flags)).write_text(agent.rules_text(policy, flags))
    stub = StubNFT(flags, policy)
    monkeypatch.setattr(agent, "active_managed_turn_port", lambda flags, port: port == 56000)
    monkeypatch.setattr(agent, "nft_checkpoint", lambda *args: agent.rules_text(policy, flags))
    monkeypatch.setattr(agent, "persist_firewall_backup", lambda *args: "backup")
    monkeypatch.setattr(agent, "status", lambda flags: {"policy": agent.policy_from(agent.read_json(agent.conf_path(flags)), {})})
    monkeypatch.setattr(agent, "run", stub.run)
    flags.update(expected_policy_sha=agent.policy_digest(policy), freeturn_ports="56000", turn_allow="8.8.8.8")
    return flags, policy, stub


def test_turn_sync_only_updates_scoped_sets_and_keeps_unrelated_state(tmp_path, monkeypatch):
    flags, policy, stub = turn_fixture(tmp_path, monkeypatch)
    before_other = dict(stub.other)
    result = agent.turn_sync(flags)
    assert result["policy"]["turn_allow"] == ["8.8.8.8"]
    assert stub.sets["freeturn_ports"] == [56000] and stub.sets["udp_detector_ports"] == [22, 443]
    assert stub.other == before_other and len(stub.transactions) == 1
    assert not Path(agent.wal_path(flags)).exists()
    flags.update(expected_policy_sha=agent.policy_digest(result["policy"]), freeturn_ports="", turn_allow="")
    cleared = agent.turn_sync(flags)
    assert not cleared["policy"]["turn_allow"] and not stub.sets["freeturn_ports"]
    assert stub.sets["udp_detector_ports"] == [22, 443, 56000] and stub.other == before_other


@pytest.mark.parametrize("kind", ["stale", "broad", "inactive", "old-schema", "check"])
def test_turn_sync_refuses_unverified_input_or_old_schema_without_mutation(tmp_path, monkeypatch, kind):
    flags, policy, stub = turn_fixture(tmp_path, monkeypatch)
    if kind == "stale":
        flags["expected_policy_sha"] = "0" * 64
    elif kind == "broad":
        flags["turn_allow"] = "8.0.0.0/8"
    elif kind == "inactive":
        flags["freeturn_ports"] = "12345"
    elif kind == "old-schema":
        monkeypatch.setattr(agent, "nft_checkpoint", lambda *args: "table inet obhod_ddos { }")
    else:
        stub.failure = "check"
    before = Path(agent.conf_path(flags)).read_bytes(), Path(agent.rules_path(flags)).read_bytes()
    with pytest.raises(agent.DDosError):
        agent.turn_sync(flags)
    assert before == (Path(agent.conf_path(flags)).read_bytes(), Path(agent.rules_path(flags)).read_bytes())
    assert not stub.transactions and not Path(agent.wal_path(flags)).exists()


@pytest.mark.parametrize("uncertain", [False, True])
def test_turn_sync_rolls_back_only_four_sets_on_ambiguous_apply(tmp_path, monkeypatch, uncertain):
    flags, policy, stub = turn_fixture(tmp_path, monkeypatch)
    before = dict(stub.sets), dict(stub.other), Path(agent.conf_path(flags)).read_bytes(), Path(agent.rules_path(flags)).read_bytes()
    stub.failure = "always-ambiguous" if uncertain else "ambiguous-once"
    with pytest.raises(agent.DDosError) as error:
        agent.turn_sync(flags)
    assert stub.other == before[1] and len(stub.transactions) == 2
    if uncertain:
        assert error.value.code == "rollback_failed" and agent.wal_read(flags)[2] == "manual"
    else:
        assert error.value.code == "apply" and stub.sets == before[0]
        assert before[2:] == (Path(agent.conf_path(flags)).read_bytes(), Path(agent.rules_path(flags)).read_bytes())
        assert not Path(agent.wal_path(flags)).exists()


def test_restore_of_unsafe_legacy_rules_is_rejected_before_nft(tmp_path, monkeypatch):
    flags = {"dir": str(tmp_path), "nft": "/bin/true"}
    Path(agent.conf_path(flags)).write_text(json.dumps(agent.policy_from({}, {})))
    Path(agent.rules_path(flags)).write_text("table inet obhod_ddos {\n chain input { type filter hook input priority -10; policy accept; }\n}\n")
    monkeypatch.setattr(agent, "run", lambda *args, **kwargs: pytest.fail("stale rules cannot touch nft"))
    with pytest.raises(agent.DDosError, match="saved rules differ"):
        agent.restore_rules(flags)


def test_turn_sync_actual_agent_command_dispatch(tmp_path, monkeypatch, capsys):
    flags, policy, stub = turn_fixture(tmp_path, monkeypatch)
    args = ["turn-sync", *[f"--{key.replace('_', '-')}={value}" for key, value in flags.items()]]
    assert agent.main(args) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True and payload["data"]["policy"]["turn_allow"] == ["8.8.8.8"]
    assert len(stub.transactions) == 1


def test_source_membership_readback_compares_actual_coverage(tmp_path, monkeypatch):
    flags = {"dir": str(tmp_path)}
    body = "table inet obhod_ddos { set rkn_v4 { } set rkn_v6 { } }"
    monkeypatch.setattr(agent, "nft_checkpoint", lambda *args: body)
    observed = {"rkn_v4": [{"range": ["5.10.0.0", "5.11.255.255"]}], "rkn_v6": [{"prefix": {"addr": "2a00:1000::", "len": 29}}]}
    def run(argv, timeout):
        name = argv[-1]
        item = {"family": "inet", "table": "obhod_ddos", "name": name, "type": "ipv4_addr" if name.endswith("v4") else "ipv6_addr", "elem": observed[name]}
        return 0, json.dumps({"nftables": [{"set": item}]}), ""
    monkeypatch.setattr(agent, "run", run)
    expected = (["5.10.0.0/16", "5.11.0.0/16"], ["2a00:1000::/29"])
    assert agent.live_rkn_sets(flags, "nft", expected)
    observed["rkn_v4"].append("5.12.0.1")
    assert not agent.live_rkn_sets(flags, "nft", expected)
    observed["rkn_v4"] = [{"range": ["5.10.0.0", "5.10.255.255"]}]
    assert not agent.live_rkn_sets(flags, "nft", expected)


def test_source_update_bad_readback_restores_previous_owned_sets_rules_and_cache(tmp_path, monkeypatch):
    flags = {"dir": str(tmp_path), "nft": "/bin/true"}
    policy = agent.policy_from({}, {})
    Path(agent.conf_path(flags)).write_text(json.dumps(policy))
    old_cache = '{"v4":["5.10.0.0/16"],"v6":[],"updated_at":"old"}'
    Path(agent.rkn_path(flags)).write_text(old_cache)
    old_rules = agent.rules_text(policy, flags)
    Path(agent.rules_path(flags)).write_text(old_rules)
    live = old_rules
    monkeypatch.setattr(agent, "nft_checkpoint", lambda *args: live)
    monkeypatch.setattr(agent, "persist_firewall_backup", lambda *args: "backup")
    verification = iter([True, True, False, False, True])
    monkeypatch.setattr(agent, "live_rkn_sets", lambda *args: next(verification))
    restored = []
    monkeypatch.setattr(agent, "restore_nft_checkpoint", lambda *args: pytest.fail("must not restore whole table"))
    def run(argv, **kwargs):
        if argv[1] == "-f":
            restored.append(Path(argv[-1]).read_text())
        return 0, "", ""
    monkeypatch.setattr(agent, "run", run)
    flags["rkn_zhex"] = zlib.compress(json.dumps({"v4": ["5.11.0.0/16"], "v6": []}).encode()).hex()
    with pytest.raises(agent.DDosError, match="live RKN source sets could not be verified"):
        agent.rkn_sync(flags)
    assert len(restored) == 2
    assert "5.11.0.0/16" in restored[0] and "5.10.0.0/16" in restored[1]
    assert all("delete table" not in body and "flush set inet obhod_ddos rkn_v4" in body for body in restored)
    assert Path(agent.rkn_path(flags)).read_text() == old_cache
    assert Path(agent.rules_path(flags)).read_text() == old_rules


def test_stale_schedule_refuses_source_mutation(tmp_path, monkeypatch):
    flags = {"dir": str(tmp_path), "expected_schedule": "a" * 64}
    monkeypatch.setattr(agent, "schedule_status", lambda flags: {"token": "b" * 64})
    monkeypatch.setattr(agent, "run", lambda *args, **kwargs: pytest.fail("stale schedule cannot touch nft"))
    with pytest.raises(agent.DDosError) as error:
        agent.rkn_sync(flags)
    assert error.value.code == "stale_schedule" and not Path(agent.rkn_path(flags)).exists()


def test_foreign_table_with_same_name_is_never_deleted(tmp_path, monkeypatch):
    flags = {"dir": str(tmp_path), "nft": "/bin/true"}
    commands = []
    def run(argv, timeout=30):
        commands.append(argv)
        if argv[1:3] == ["list", "tables"]:
            return 0, "table inet obhod_ddos\n", ""
        if argv[1:3] == ["list", "table"]:
            return 0, "table inet obhod_ddos { chain custom { type filter hook input priority 0; policy accept; } }", ""
        pytest.fail("unowned table must not be changed")
    monkeypatch.setattr(agent, "run", run)
    with pytest.raises(agent.DDosError) as error:
        agent.disable(flags)
    assert error.value.code == "foreign_table"
    assert len(commands) == 2


def test_status_only_reads_ban_elements_not_subsequent_meter_or_rules():
    body = """table inet obhod_ddos {
	set syn_flood {
		type ipv4_addr . inet_service
		elements = { 203.0.113.1 . 443 timeout 10m, 203.0.113.1 . 22 timeout 1m }
	}
	set conn_flood {
		type ipv4_addr . inet_service
	}
	set syn_meter {
		elements = { 203.0.113.99 . 443 timeout 10s }
	}
	chain input {
		ip saddr 203.0.113.10 accept
	}
}"""
    assert agent.set_elements(body, "syn_flood") == ["203.0.113.1"]
    assert agent.set_elements(body, "conn_flood") == []
    assert agent.set_elements(body, "udp_flood") == []
    assert agent.set_elements(body, "syn_meter") == ["203.0.113.99"]


@pytest.mark.parametrize("reason", ["missing", "legacy", "unknown", "topology", "drift", "noncanonical"])
def test_scheduled_source_sync_refuses_unverified_or_changed_live_scope_before_cache_write(tmp_path, monkeypatch, reason):
    flags = {"dir": str(tmp_path), "nft": "/bin/true", "expected_schedule": "a" * 64}
    policy = agent.policy_from({}, {})
    Path(agent.conf_path(flags)).write_text(json.dumps(policy))
    old_cache = '{"v4":["5.10.0.0/16"],"v6":[],"updated_at":"old"}'
    Path(agent.rkn_path(flags)).write_text(old_cache)
    old_rules = agent.rules_text(policy, flags)
    if reason != "missing":
        Path(agent.rules_path(flags)).write_text(old_rules)
    live = "table inet obhod_ddos { set rkn_v4 { } }" if reason == "legacy" else old_rules
    if reason == "unknown":
        live = ""
    if reason == "noncanonical":
        Path(agent.conf_path(flags)).write_text('{"enabled":true}')
    monkeypatch.setattr(agent, "nft_checkpoint", lambda *args: live)
    monkeypatch.setattr(agent, "live_rkn_sets", lambda *args: reason != "drift")
    monkeypatch.setattr(agent, "schedule_status", lambda flags: {"token": "a" * 64})
    monkeypatch.setattr(agent, "update_rkn_sets", lambda *args, **kwargs: pytest.fail("unverified rules must not mutate sets"))
    monkeypatch.setattr(agent, "apply_rules", lambda *args, **kwargs: pytest.fail("source update may not rebuild firewall"))
    target = {"v4": ["5.11.0.0/16"], "v6": ["2a00:1000::/29"] if reason == "topology" else []}
    flags["rkn_zhex"] = zlib.compress(json.dumps(target).encode()).hex()
    with pytest.raises(agent.DDosError) as error:
        agent.rkn_sync(flags)
    assert error.value.code == "reapply_required"
    assert Path(agent.rkn_path(flags)).read_text() == old_cache


def test_source_live_shape_changes_after_preflight_never_rebuild(tmp_path, monkeypatch):
    flags = {"dir": str(tmp_path), "nft": "/bin/true"}
    policy = agent.policy_from({}, {})
    Path(agent.conf_path(flags)).write_text(json.dumps(policy))
    old_cache = '{"v4":["5.10.0.0/16"],"v6":[],"updated_at":"old"}'
    Path(agent.rkn_path(flags)).write_text(old_cache)
    old_rules = agent.rules_text(policy, flags)
    Path(agent.rules_path(flags)).write_text(old_rules)
    monkeypatch.setattr(agent, "nft_checkpoint", lambda *args: old_rules)
    monkeypatch.setattr(agent, "live_rkn_sets", lambda *args: True)
    monkeypatch.setattr(agent, "update_rkn_sets", lambda *args, **kwargs: False)
    monkeypatch.setattr(agent, "apply_rules", lambda *args, **kwargs: pytest.fail("source update may not rebuild firewall"))
    flags["rkn_zhex"] = zlib.compress(json.dumps({"v4": ["5.11.0.0/16"], "v6": []}).encode()).hex()
    with pytest.raises(agent.DDosError) as error:
        agent.rkn_sync(flags)
    assert error.value.code == "reapply_required"
    assert Path(agent.rkn_path(flags)).read_text() == old_cache
    assert Path(agent.rules_path(flags)).read_text() == old_rules


def test_managed_turn_identity_checks_service_mainpid_starttime_and_inode(monkeypatch):
    import io
    import stat
    from types import SimpleNamespace
    main = 1234
    expected = "/opt/free-turn-proxy/server"
    info = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0, st_dev=11, st_ino=22)
    wrong = SimpleNamespace(st_mode=info.st_mode, st_uid=0, st_dev=11, st_ino=23)
    generation = 123456
    fields = ["S"] + ["0"] * 18 + [str(generation)]
    def read(path, mode="r", encoding=None):
        assert path == f"/proc/{main}/stat"
        return io.StringIO(f"{main} (server name) " + " ".join(fields))
    monkeypatch.setattr(agent, "run", lambda argv, timeout: (0, str(main)+"\n", ""))
    monkeypatch.setattr(agent.os, "readlink", lambda path: expected)
    monkeypatch.setattr(agent.os, "stat", lambda path, **kwargs: info)
    monkeypatch.setattr("builtins.open", read)
    assert agent.managed_turn_identity("systemctl") == (main, generation, 11, 22)
    monkeypatch.setattr(agent.os, "stat", lambda path, **kwargs: wrong if path.startswith("/proc/") else info)
    assert agent.managed_turn_identity("systemctl") is None


def test_turn_sync_rejects_replaced_listener_before_mutation(tmp_path, monkeypatch):
    flags, policy, stub = turn_fixture(tmp_path, monkeypatch)
    identities = iter([(1, 2, 3, 4), (1, 9, 3, 4)])
    monkeypatch.setattr(agent, "active_managed_turn_port", lambda *args: next(identities))
    with pytest.raises(agent.DDosError) as error:
        agent.turn_sync(flags)
    assert error.value.code == "stale_turn" and not stub.transactions
    assert agent.policy_from(agent.read_json(agent.conf_path(flags)), {}) == policy


def test_turn_sync_revokes_verified_grant_when_listener_changes_after_apply(tmp_path, monkeypatch):
    flags, policy, stub = turn_fixture(tmp_path, monkeypatch)
    identities = iter([(1, 2, 3, 4), (1, 2, 3, 4), (1, 9, 3, 4)])
    monkeypatch.setattr(agent, "active_managed_turn_port", lambda *args: next(identities))
    other = dict(stub.other)
    with pytest.raises(agent.DDosError) as error:
        agent.turn_sync(flags)
    assert error.value.code == "stale_turn"
    assert len(stub.transactions) == 2 and stub.other == other
    assert stub.sets["freeturn_ports"] == [] and stub.sets["turn_allow_v4"] == []
    persisted = agent.policy_from(agent.read_json(agent.conf_path(flags)), {})
    assert persisted["freeturn_ports"] == "" and persisted["turn_allow"] == []
    assert not Path(agent.wal_path(flags)).exists()


def test_remove_stale_policy_never_calls_firewall_or_systemctl(tmp_path, monkeypatch):
    flags = {"dir": str(tmp_path), "expected_policy_sha": "0"*64}
    monkeypatch.setattr(agent, "disable", lambda flags: pytest.fail("stale remove cannot change firewall"))
    with pytest.raises(agent.DDosError) as error:
        agent.remove(flags)
    assert error.value.code == "stale_policy"


def test_remove_unconfirmed_unit_stop_retains_managed_files(tmp_path, monkeypatch):
    flags = {"dir": str(tmp_path), "systemctl": "/bin/true"}
    policy = agent.policy_from({}, {})
    Path(agent.conf_path(flags)).write_text(json.dumps(policy))
    Path(agent.unit_path(flags)).write_text("managed unit")
    Path(agent.rules_path(flags)).write_text("managed rules")
    flags["expected_policy_sha"] = agent.policy_digest(policy)
    monkeypatch.setattr(agent, "disable", lambda flags: {"disabled": True})
    monkeypatch.setattr(agent, "run", lambda *args, **kwargs: (1, "", "failure"))
    with pytest.raises(agent.DDosError) as error:
        agent.remove(flags)
    assert error.value.code == "unit_failed"
    assert Path(agent.unit_path(flags)).exists() and Path(agent.rules_path(flags)).exists()
    assert agent.read_json(agent.conf_path(flags))["enabled"] is False


@pytest.mark.parametrize("foreign", [
    'UNCONN 0 0 0.0.0.0:56000 0.0.0.0:* users:(("foreign",pid=4321,fd=8))',
    'UNCONN 0 0 0.0.0.0:56000 0.0.0.0:* users:(("server",pid=1234,fd=7),("foreign",pid=4321,fd=8))',
    'UNCONN 0 0 0.0.0.0:56000 0.0.0.0:*',
    'ESTAB 0 0 0.0.0.0:56000 1.2.3.4:53 users:(("foreign",pid=4321,fd=7))',
    'malformed output',
    '',
])
def test_active_managed_turn_port_rejects_any_foreign_owner(monkeypatch, tmp_path, foreign):
    import os
    import stat
    from types import SimpleNamespace
    config=tmp_path/"install.conf"
    config.write_text("INSTALL_METHOD=systemd\nBACKEND=new\nLISTEN_PORT=56000\n")
    original_open=os.open; original_fstat=os.fstat; fds=set()
    def opened(path,*args,**kwargs):
        if str(path)=="/opt/free-turn-proxy/install.conf":
            fd=original_open(config,*args,**kwargs);fds.add(fd);return fd
        return original_open(path,*args,**kwargs)
    def fstat(fd):
        info=original_fstat(fd)
        if fd in fds:
            return SimpleNamespace(st_mode=stat.S_IFREG|0o600,st_uid=0,st_size=info.st_size)
        return info
    monkeypatch.setattr(agent.os,"open",opened)
    monkeypatch.setattr(agent.os,"fstat",fstat)
    monkeypatch.setattr(agent,"binary",lambda _flags,_name,default:default)
    identity=(1234,4567,11,22)
    monkeypatch.setattr(agent,"managed_turn_identity",lambda _systemctl:identity)
    own='UNCONN 0 0 0.0.0.0:56000 0.0.0.0:* users:(("server",pid=1234,fd=7))'
    unrelated='UNCONN 0 0 0.0.0.0:56001 0.0.0.0:* users:(("foreign",pid=4321,fd=8))'
    monkeypatch.setattr(agent,"run",lambda argv,timeout:(0,"\n".join([own,unrelated,foreign]),"") if argv[0]=="ss" else (0,"",""))
    assert agent.active_managed_turn_port({},56000) == (False if foreign else identity)


@pytest.mark.parametrize('fault,expected_code,applies', [
    ('timeout','apply',2), ('wrong_readback','apply',2), ('unchanged','apply',1),
    ('schema','rollback_failed',1), ('topology','rollback_failed',1),
    ('rollback_check','rollback_failed',1), ('rollback_apply','rollback_failed',2),
    ('rollback_timeout','apply',2), ('normal',None,1),
])
def test_rkn_ambiguous_update_rollback_is_scoped(tmp_path, monkeypatch, fault, expected_code, applies):
    flags = {'dir': str(tmp_path), 'nft': '/bin/true'}
    old = (['5.10.0.0/16'], ['2a00:1000::/29'])
    candidate = (['5.11.0.0/16'], ['2a00:1800::/29'])
    state = {'rkn': old, 'dynamic': ['existing'], 'manual': ['manual'], 'transactions': [], 'checks': 0}
    target = Path(agent.rules_path(flags))
    target.write_text('old saved')
    def checkpoint(*args):
        if state['transactions'] and fault == 'schema':
            return 'table inet obhod_ddos { chain old {} }'
        if state['transactions'] and fault == 'topology':
            return 'table inet obhod_ddos { chain obhod_ddos_v2 {} set rkn_v4 {} }'
        return 'table inet obhod_ddos { chain obhod_ddos_v2 {} set rkn_v4 {} set rkn_v6 {} }'
    def run(argv, timeout=30):
        if argv[1] == '-c':
            state['checks'] += 1
            return (1, '', 'rejected') if state['checks'] > 1 and fault == 'rollback_check' else (0, '', '')
        assert argv[1] == '-f'
        body = Path(argv[-1]).read_text()
        assert all(line.split()[4] in ('rkn_v4', 'rkn_v6') for line in body.splitlines())
        state['transactions'].append(body)
        state['dynamic'].append('entry-' + str(len(state['transactions'])))
        if len(state['transactions']) == 1:
            assert all(value in body for entries in candidate for value in entries)
            if fault == 'unchanged':
                return 124, '', 'timeout'
            state['rkn'] = candidate
            if fault == 'normal':
                return 0, '', ''
            if fault == 'wrong_readback':
                state['rkn'] = (['5.12.0.0/16'], candidate[1])
                return 0, '', ''
            return 124, '', 'timeout'
        assert all(value in body for entries in old for value in entries)
        if fault == 'rollback_apply':
            return 124, '', 'timeout'
        state['rkn'] = old
        return (124, '', 'timeout') if fault == 'rollback_timeout' else (0, '', '')
    monkeypatch.setattr(agent, 'nft_checkpoint', checkpoint)
    monkeypatch.setattr(agent, 'live_rkn_sets', lambda _f, _t, expected: state['rkn'] == expected)
    monkeypatch.setattr(agent, 'persist_firewall_backup', lambda *args: None)
    monkeypatch.setattr(agent, 'restore_nft_checkpoint', lambda *args: pytest.fail('must never replace the whole table'))
    monkeypatch.setattr(agent, 'rules_text', lambda *args: 'new saved')
    monkeypatch.setattr(agent, 'run', run)
    if expected_code:
        with pytest.raises(agent.DDosError) as exc:
            agent.update_rkn_sets(flags, {'rkn_enabled': True}, *candidate, before_rkn=old)
        assert exc.value.code == expected_code
        assert target.read_text() == 'old saved'
        if expected_code == 'apply':
            assert state['rkn'] == old
    else:
        assert agent.update_rkn_sets(flags, {'rkn_enabled': True}, *candidate, before_rkn=old)
        assert target.read_text() == 'new saved'
        assert state['rkn'] == candidate
    assert len(state['transactions']) == applies
    assert state['dynamic'] == ['existing', *['entry-' + str(i) for i in range(1, applies + 1)]]
    assert state['manual'] == ['manual']


def test_live_source_status_distinguishes_drift_and_unverified(tmp_path, monkeypatch):
    flags = {'dir': str(tmp_path), 'nft': '/bin/true'}
    expected = (['5.10.0.0/16'], ['2a00:1000::/29'])
    body = ('table inet obhod_ddos { chain obhod_ddos_v2 {} set rkn_v4 {} set rkn_v6 {} '
            'chain input { type filter hook input priority -10; policy accept;\n'
            'ip saddr @rkn_v4 counter packets 0 bytes 0 drop\n'
            'ip6 saddr @rkn_v6 counter drop\n }}')
    observed = {'rkn_v4': [{'range': ['5.10.0.0', '5.10.255.255']}],
                'rkn_v6': [{'prefix': {'addr': '2a00:1000::', 'len': 29}}]}
    def run(argv, timeout=15):
        name = argv[-1]
        if observed[name] is None:
            return 124, '', 'timeout'
        if observed[name] == 'broken':
            return 0, '{', ''
        item = {'family': 'inet', 'table': agent.TABLE, 'name': name,
                'type': 'ipv4_addr' if name.endswith('4') else 'ipv6_addr', 'elem': observed[name]}
        return 0, json.dumps({'nftables': [{'set': item}]}), ''
    monkeypatch.setattr(agent, 'run', run)
    def check(p=None, b=body, i='present', cache=expected):
        return agent.rkn_status_consistency(flags, p or {}, b, i, cache)
    assert check() == 'matched'
    observed['rkn_v4'] = []
    assert check() == 'mismatch'
    observed['rkn_v4'] = ['5.10.0.0/16', '5.11.0.0/16']
    assert check() == 'mismatch'
    observed['rkn_v4'] = None
    assert check() == 'unknown'
    observed['rkn_v4'] = 'broken'
    assert check() == 'unknown'
    observed['rkn_v4'] = ['5.10.0.0/16']
    assert check(b=body.replace('counter packets 0 bytes 0 drop','counter accept')) == 'mismatch'
    assert check(b=body.replace('chain input { type filter hook input priority -10; policy accept;', 'chain detached {')) == 'mismatch'
    assert check(b=body.replace('ip saddr @rkn_v4', 'counter accept\nip saddr @rkn_v4')) == 'mismatch'
    assert check(b=body.replace('set rkn_v4 {}','')) == 'mismatch'
    assert check(cache=None) == 'unknown'
    assert check(b=body.replace('obhod_ddos_v2','old')) == 'unknown'
    assert check(b='',i='absent') == 'not_checked'
    assert check(b='',i='unknown') == 'unknown'
    assert check(p={'rkn_enabled': False}) == 'mismatch'
    disabled = 'table inet obhod_ddos { chain obhod_ddos_v2 {} chain input { type filter hook input priority -10; policy accept; } }'
    assert check(p={'rkn_enabled': False},b=disabled) == 'matched'
    assert check(p={'rkn_enabled': False},b=disabled.replace('chain input','set rkn_v4 {} chain input')) == 'mismatch'
