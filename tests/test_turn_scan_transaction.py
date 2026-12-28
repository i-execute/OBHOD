from __future__ import annotations

import asyncio
import copy
import time

import pytest

from BOT import antiddos, turnscan
from tests.fakes import FakeFtControl, make_bot


def ready_bot(tmp_path):
    bot=make_bot(tmp_path)
    ft=FakeFtControl()
    bot.freeturn.control=ft
    bot.freeturn.state=bot.state.freeturn=asyncio.run(ft.probe())
    assert bot.turn_ports() == [56123]
    bot.state.turn_scan.record(["8.8.8.8"], ports=[56123], now=10)
    policy=antiddos.Policy.from_dict(bot.state.ddos)
    policy.freeturn_ports=[56123]
    policy.turn_allow=["8.8.8.8"]
    policy.manual_bans=["87.1.2.3"]
    bot.state.ddos=policy.to_dict()
    bot.save()
    return bot,ft


def confirmed(policy, sha="a"*64):
    return antiddos.Status(installed=True, enabled=True, table=True, table_inspection="present", saved_policy_consistency="matched", live_rate_consistency="matched", policy_sha256=sha, policy=policy)


@pytest.mark.parametrize("addresses", [[], ["10.0.0.1"], ["87.0.0.0/8"], ["::ffff:87.0.0.1"]])
def test_empty_or_invalid_observation_preserves_existing_live_policy(tmp_path, monkeypatch, addresses):
    bot,ft=ready_bot(tmp_path)
    ft.relay_addresses=addresses
    ft.relay_hosts=["untrusted.example"]
    old=copy.deepcopy(bot.state.ddos)
    monkeypatch.setattr("BOT.app.ddos_call", lambda *_args: pytest.fail("must not mutate on failed observation"))
    assert not asyncio.run(bot.turn_scan_once())
    restored=bot.store.load()
    assert restored.turn_scan.cidrs==["8.8.8.8"] and restored.turn_scan.scanned_at==10
    assert restored.ddos==old
    assert restored.turn_scan.error == "no_verified_relays"
    assert time.time()+turnscan.RETRY_MIN-2 <= restored.turn_scan.next_scan_at <= time.time()+turnscan.RETRY_MAX+2


@pytest.mark.parametrize("outcome", ["error", "wrong_allow", "changed_bans", "uncertain", "wrong_port"])
def test_failed_or_unconfirmed_turn_sync_keeps_state(tmp_path, monkeypatch, outcome):
    bot,ft=ready_bot(tmp_path)
    ft.relay_addresses=["87.1.2.4"]
    old=copy.deepcopy(bot.state.ddos)
    calls=[]
    async def call(_guard,_ssh,argv,_timeout):
        calls.append(argv)
        policy=antiddos.Policy.from_dict(old)
        if argv[0]=="status":
            status=confirmed(policy)
            if outcome=="uncertain": status.saved_policy_consistency="unknown"
            return status
        assert argv==["turn-sync", "--expected-policy-sha="+"a"*64, "--freeturn-ports=56123", "--turn-allow=87.1.2.4"]
        if outcome=="error": raise RuntimeError("rejected")
        if outcome!="wrong_allow": policy.turn_allow=["87.1.2.4"]
        if outcome=="changed_bans": policy.manual_bans=[]
        if outcome=="wrong_port": policy.freeturn_ports=[56124]
        return confirmed(policy,"b"*64)
    monkeypatch.setattr("BOT.app.ddos_call",call)
    assert not asyncio.run(bot.turn_scan_once())
    restored=bot.store.load()
    assert restored.ddos==old
    assert restored.turn_scan.cidrs==["8.8.8.8"] and restored.turn_scan.scanned_at==10
    assert restored.turn_scan.error=="policy_unconfirmed"
    assert all(c[0] in {"status","turn-sync"} for c in calls)


def test_success_commits_only_after_verified_selective_apply(tmp_path, monkeypatch):
    bot,ft=ready_bot(tmp_path)
    ft.relay_addresses=["87.1.2.4"]
    old=copy.deepcopy(bot.state.ddos)
    async def call(_guard,_ssh,argv,_timeout):
        assert bot.store.load().ddos==old
        assert bot.store.load().turn_scan.cidrs==["8.8.8.8"]
        policy=antiddos.Policy.from_dict(old)
        if argv[0]=="turn-sync": policy.turn_allow=["87.1.2.4"]
        return confirmed(policy, "b"*64 if argv[0]=="turn-sync" else "a"*64)
    monkeypatch.setattr("BOT.app.ddos_call",call)
    assert asyncio.run(bot.turn_scan_once())
    restored=bot.store.load()
    assert restored.turn_scan.cidrs==["87.1.2.4"] and restored.turn_scan.ports==[56123]
    assert restored.turn_scan.error==""
    assert restored.ddos["manual_bans"]==old["manual_bans"]
    assert restored.ddos["turn_allow"]==["87.1.2.4"]


def test_old_unbound_scan_never_copies_exemptions_to_new_port(tmp_path):
    bot,_ft=ready_bot(tmp_path)
    bot.state.turn_scan.ports=[]
    assert bot.turn_policy().turn_allow==[]
    bot.state.turn_scan.ports=[56123]
    bot.state.freeturn.config.listen_port=56124
    bot.state.freeturn.listen_ports=[56124]
    assert bot.turn_policy().turn_allow==[]


def test_background_scheduler_uses_existing_action_lock(tmp_path, monkeypatch):
    bot,_ft=ready_bot(tmp_path)
    async def go():
        bot.state.turn_scan.next_scan_at=0
        async def scan():
            assert bot.action_lock().locked()
            bot.closing=True
            return True
        monkeypatch.setattr(bot,"turn_scan_once",scan)
        async def sleep(_delay): return None
        monkeypatch.setattr("BOT.app.asyncio.sleep",sleep)
        await bot.turn_scan_loop()
    asyncio.run(go())


def test_local_save_failure_compensates_only_with_confirmed_cas(tmp_path, monkeypatch):
    bot,ft=ready_bot(tmp_path)
    ft.relay_addresses=["87.1.2.4"]
    old=copy.deepcopy(bot.state.ddos)
    commands=[]
    real_save=bot.save
    failed=False
    def save_once():
        nonlocal failed
        if not failed:
            failed=True
            raise OSError("disk")
        real_save()
    monkeypatch.setattr(bot,"save",save_once)
    async def call(_guard,_ssh,argv,_timeout):
        commands.append(argv)
        policy=antiddos.Policy.from_dict(old)
        if len(commands)==2:
            policy.turn_allow=["87.1.2.4"]
            return confirmed(policy,"b"*64)
        return confirmed(policy, "c"*64 if len(commands)==3 else "a"*64)
    monkeypatch.setattr("BOT.app.ddos_call",call)
    assert not asyncio.run(bot.turn_scan_once())
    assert commands[-1]==["turn-sync","--expected-policy-sha="+"b"*64,"--freeturn-ports=56123","--turn-allow=8.8.8.8"]
    restored=bot.store.load()
    assert restored.ddos==old and restored.turn_scan.cidrs==["8.8.8.8"]
    assert restored.turn_scan.error=="policy_unconfirmed"


def test_port_changes_during_sync_revokes_stale_grant_by_cas(tmp_path,monkeypatch):
    bot,ft=ready_bot(tmp_path)
    ft.relay_addresses=["87.1.2.4"]
    old=copy.deepcopy(bot.state.ddos)
    commands=[]
    async def call(_guard,_ssh,argv,_timeout):
        commands.append(argv)
        policy=antiddos.Policy.from_dict(old)
        if len(commands)==2:
            policy.turn_allow=["87.1.2.4"]
            bot.state.freeturn.config.listen_port=56124
            bot.state.freeturn.listen_ports=[56124]
            return confirmed(policy,"b"*64)
        if len(commands)==3:
            policy.freeturn_ports=[]
            policy.turn_allow=[]
            return confirmed(policy,"c"*64)
        return confirmed(policy)
    monkeypatch.setattr("BOT.app.ddos_call",call)
    assert not asyncio.run(bot.turn_scan_once())
    assert commands[-1]==["turn-sync","--expected-policy-sha="+"b"*64,"--freeturn-ports=","--turn-allow="]
    assert bot.store.load().turn_scan.cidrs==["8.8.8.8"]
    assert bot.state.turn_scan.error=="policy_unconfirmed"


def test_restart_with_no_local_scope_still_revokes_confirmed_live_stale_scope(tmp_path, monkeypatch):
    bot=make_bot(tmp_path)
    bot.freeturn.control=FakeFtControl()
    commands=[]
    async def call(_guard,_ssh,argv,_timeout):
        commands.append(argv)
        policy=antiddos.Policy()
        if argv[0]=="status":
            policy.freeturn_ports=[56123]
            policy.turn_allow=["87.1.2.4"]
        return confirmed(policy,"a"*64 if argv[0]=="status" else "b"*64)
    monkeypatch.setattr("BOT.app.ddos_call",call)
    assert asyncio.run(bot.sync_freeturn_ddos())
    assert commands==[["status"],["turn-sync","--expected-policy-sha="+"a"*64,"--freeturn-ports=","--turn-allow="]]


def test_inactive_unknown_scope_does_not_claim_success(tmp_path, monkeypatch):
    bot=make_bot(tmp_path)
    bot.freeturn.control=FakeFtControl()
    async def call(_guard,_ssh,argv,_timeout):
        assert argv==["status"]
        return antiddos.Status(table_inspection="unknown")
    monkeypatch.setattr("BOT.app.ddos_call",call)
    assert not asyncio.run(bot.sync_freeturn_ddos())
    assert bot.store.load().turn_scan.error=="policy_unconfirmed"


def test_confirmed_absent_guard_is_no_scope(tmp_path, monkeypatch):
    bot=make_bot(tmp_path)
    bot.freeturn.control=FakeFtControl()
    async def call(_guard,_ssh,argv,_timeout):
        assert argv==["status"]
        return antiddos.Status(installed=False, table=False, table_inspection="absent")
    monkeypatch.setattr("BOT.app.ddos_call",call)
    assert asyncio.run(bot.sync_freeturn_ddos())


def test_fresh_inactive_listener_revokes_stale_scope(tmp_path, monkeypatch):
    scope=("inactive",0)
    bot,ft=ready_bot(tmp_path)
    ft.listener_scope=scope
    old=copy.deepcopy(bot.state.ddos)
    commands=[]
    async def call(_guard,_ssh,argv,_timeout):
        commands.append(argv)
        policy=antiddos.Policy.from_dict(old)
        if argv[0]=="turn-sync":
            assert argv[2:]==["--freeturn-ports=","--turn-allow="]
            policy.freeturn_ports=[]
            policy.turn_allow=[]
        return confirmed(policy,"a"*64 if argv[0]=="status" else "b"*64)
    monkeypatch.setattr("BOT.app.ddos_call",call)
    assert not asyncio.run(bot.turn_scan_once())
    assert len(commands)==2 and commands[-1][0]=="turn-sync"
    assert not bot.state.freeturn.listening and not bot.state.freeturn.listen_ports
    restored=bot.store.load()
    assert restored.ddos["freeturn_ports"]==[] and restored.ddos["turn_allow"]==[]
    assert restored.ddos["manual_bans"]==old["manual_bans"]
    assert restored.turn_scan.cidrs==["8.8.8.8"]
    assert not any(c[0]=="relay-peers" for c in ft.calls)


def test_unknown_listener_retains_last_good_without_positive_grant(tmp_path,monkeypatch):
    bot,ft=ready_bot(tmp_path)
    ft.listener_scope=("unknown",0)
    old=copy.deepcopy(bot.state.ddos)
    monkeypatch.setattr("BOT.app.ddos_call",lambda *_a:pytest.fail("unknown listener must not mutate"))
    assert not asyncio.run(bot.turn_scan_once())
    assert not bot.turn_listener_verified()
    assert bot.turn_policy().freeturn_ports==[]
    restored=bot.store.load()
    assert restored.ddos==old and restored.turn_scan.cidrs==["8.8.8.8"]
    assert restored.turn_scan.error=="listener_unconfirmed"


def test_listener_proof_loss_after_peer_sample_revokes_not_grants(tmp_path,monkeypatch):
    bot,ft=ready_bot(tmp_path)
    old=copy.deepcopy(bot.state.ddos)
    async def sample():
        ft.listener_scope=("inactive",0)
        return ["87.1.2.4"],[]
    monkeypatch.setattr(ft,"relay_peers",sample)
    async def call(_guard,_ssh,argv,_timeout):
        policy=antiddos.Policy.from_dict(old)
        if argv[0]=="turn-sync":
            assert argv[2:]==["--freeturn-ports=","--turn-allow="]
            policy.freeturn_ports=[];policy.turn_allow=[]
        return confirmed(policy,"a"*64 if argv[0]=="status" else "b"*64)
    monkeypatch.setattr("BOT.app.ddos_call",call)
    assert not asyncio.run(bot.turn_scan_once())
    assert bot.store.load().ddos["turn_allow"]==[]
    assert bot.store.load().turn_scan.cidrs==["8.8.8.8"]


def test_direct_health_target_needs_current_listener_proof(tmp_path):
    from BOT.proxy_health_runtime import FT_ROUTE
    from BOT.socks5 import Socks5Config
    bot,ft=ready_bot(tmp_path)
    bot.state.freeturn.config.socks5=Socks5Config()
    bot.state.freeturn.config.egress="direct"
    bot.state.freeturn.egress_status={"mode":"direct","ready":True}
    runtime=bot.proxy_health_runtime
    assert FT_ROUTE not in [item.route_id for item in runtime._snapshot()]
    assert asyncio.run(bot.refresh_turn_listener_scope())=="active"
    assert FT_ROUTE in [item.route_id for item in runtime._snapshot()]
    ft.listener_scope=("unknown",0)
    assert asyncio.run(bot.refresh_turn_listener_scope())=="unknown"
    assert FT_ROUTE not in [item.route_id for item in runtime._snapshot()]


@pytest.mark.parametrize("scope",[("active",56124),("active",56123,"systemd","external","tcp"),("active",56123,"systemd","new","tcp")])
def test_config_mismatch_is_unknown_not_inactive(tmp_path,monkeypatch,scope):
    bot,ft=ready_bot(tmp_path)
    ft.listener_scope=scope
    old=copy.deepcopy(bot.state.ddos)
    monkeypatch.setattr("BOT.app.ddos_call",lambda *_a:pytest.fail("mismatch must not mutate"))
    assert not asyncio.run(bot.turn_scan_once())
    assert bot.state.freeturn.listening and bot.state.freeturn.listen_ports==[56123]
    assert bot.store.load().ddos==old and bot.store.load().turn_scan.error=="listener_unconfirmed"


def test_scope_does_not_copy_old_listener_onto_concurrently_changed_plan(tmp_path,monkeypatch):
    bot,ft=ready_bot(tmp_path)
    async def observe():
        bot.state.freeturn.config.listen_port=56124
        bot.state.freeturn.listen_ports=[]
        bot.state.freeturn.listening=False
        return ("active",56123,"systemd","new","udp")
    monkeypatch.setattr(ft,"turn_listener_scope",observe)
    assert asyncio.run(bot.refresh_turn_listener_scope())=="unknown"
    assert not bot.state.freeturn.listening and bot.state.freeturn.listen_ports==[]


def test_tcp_backend_mode_proof_observes_external_udp_listener(tmp_path):
    bot,ft=ready_bot(tmp_path)
    bot.state.freeturn.config.mode="tcp"
    ft.listener_scope=("active",56123,"systemd","new","tcp")
    assert asyncio.run(bot.refresh_turn_listener_scope())=="active"
    assert bot.turn_listener_verified()
