from __future__ import annotations

import json
from pathlib import Path

import pytest

from Storage.remote import freeturn_agent as agent

CID="0123456789abcdef0123456789abcdef"
OTHER="fedcba9876543210fedcba9876543210"
PUB="A"*43+"="


def fixture(tmp_path):
    root=tmp_path/"ft"; owner=root/"clients"/"owner";owner.mkdir(parents=True)
    (root/"auth").mkdir()
    (root/"clients.list").write_text(f"owner|{CID}|10.13.13.2|{PUB}\nphone|{OTHER}|10.13.13.3\n")
    (root/"auth"/"clients.json").write_text(json.dumps({"clients":{CID:{"comment":"owner"},OTHER:{"comment":"phone"}}}))
    (owner/"publickey").write_text(PUB)
    wg=tmp_path/"ft-wg0.conf"
    wg.write_text(f"# managed-by: free-turn-proxy\n[Interface]\nPrivateKey = secret\n[Peer]\n# ft-client: owner\nPublicKey = {PUB}\nAllowedIPs = 10.13.13.2/32\n[Peer]\n# ft-client: phone\nPublicKey = {'B'*43+'='}\nAllowedIPs = 10.13.13.3/32\n")
    return root,owner,wg


def test_failed_auth_write_preserves_recovery_metadata_and_never_claims_removed(tmp_path,monkeypatch):
    root,owner,wg=fixture(tmp_path)
    old=(root/"clients.list").read_bytes()
    monkeypatch.setattr(agent.os,"replace",lambda *_: (_ for _ in ()).throw(OSError("fixture disk failure")))
    with pytest.raises(agent.AgentError) as err:
        agent.revoke_owner_client(str(root),str(wg))
    assert err.value.code=="owner_revoke_unconfirmed"
    assert owner.is_dir() and (root/"clients.list").read_bytes()==old and CID in (root/"auth"/"clients.json").read_text()


def test_auth_removal_exact_and_wg_owner_marker_only(tmp_path):
    root,owner,wg=fixture(tmp_path)
    assert agent.revoke_owner_client(str(root),str(wg))=={"removed":True,"name":"owner"}
    assert not owner.exists()
    assert json.loads((root/"auth"/"clients.json").read_text())=={"clients":{OTHER:{"comment":"phone"}}}
    assert PUB not in wg.read_text() and "# ft-client: phone" in wg.read_text()
    assert CID not in (root/"clients.list").read_text() and OTHER in (root/"clients.list").read_text()


def test_partial_disk_transaction_preserves_owner_identity_for_retry(tmp_path,monkeypatch):
    root,owner,wg=fixture(tmp_path)
    original=agent.atomic_private_write
    def write(path,*args,**kw):
        if Path(path)==wg: raise agent.AgentError("internal","fixture")
        return original(path,*args,**kw)
    monkeypatch.setattr(agent,"atomic_private_write",write)
    with pytest.raises(agent.AgentError):agent.revoke_owner_client(str(root),str(wg))
    assert CID not in (root/"auth"/"clients.json").read_text()
    assert owner.exists() and CID in (root/"clients.list").read_text() and PUB in wg.read_text()
    monkeypatch.setattr(agent,"atomic_private_write",original)
    assert agent.revoke_owner_client(str(root),str(wg))["removed"]


def test_live_restart_requires_new_verified_process_identity(monkeypatch):
    old=(42,"123",7,8)
    calls=[]
    identities=iter([old,old])
    monkeypatch.setattr(agent,"owner_systemd_identity",lambda:next(identities))
    monkeypatch.setattr(agent,"run_tool",lambda argv,timeout:(calls.append(argv) or 0,""))
    with pytest.raises(agent.AgentError,match="termination unconfirmed"):
        agent.owner_enforce_live(("systemd",old,False),{PUB})
    assert calls==[["systemctl","restart","free-turn-proxy.service"]]


def test_live_wg_failure_prevents_restart(monkeypatch):
    calls=[]
    def run(argv,timeout):
        calls.append(argv)
        if argv[:2]==["wg","show"]:return 0,PUB
        return 1,""
    monkeypatch.setattr(agent,"run_tool",run)
    monkeypatch.setattr(agent,"owner_systemd_identity",lambda:pytest.fail("restart must not run after WG failure"))
    with pytest.raises(agent.AgentError,match="peer removal failed"):
        agent.owner_enforce_live(("systemd",(42,"123",7,8),True),{PUB})
    assert calls==[["wg","show","ft-wg0","peers"],["wg","set","ft-wg0","peer",PUB,"remove"]]


def test_automatic_owner_strip_does_not_hide_unconfirmed_revocation(monkeypatch):
    monkeypatch.setattr(agent,"revoke_owner_client",lambda **_kw: (_ for _ in ()).throw(agent.owner_revoke_error("fixture restart failed")))
    data={"links":{"owner":"private-fixture"}}
    with pytest.raises(agent.AgentError):agent.strip_auto_owner(data)
    assert data["links"]=={"owner":"private-fixture"}


@pytest.mark.parametrize("command", ["apply", "uninstall", "restart", "stop"])
@pytest.mark.parametrize("foreign", ["systemd", "docker"])
def test_foreign_named_resources_block_lifecycle_before_mutation(monkeypatch, command, foreign):
    events = []
    monkeypatch.setattr(agent.os, "geteuid", lambda: 0)
    monkeypatch.setattr(agent.shutil, "which", lambda name: name)
    monkeypatch.setattr(agent, "owner_systemd_identity", lambda: (_ for _ in ()).throw(agent.owner_revoke_error("foreign")) if foreign == "systemd" else None)
    monkeypatch.setattr(agent, "owner_container_identity", lambda: (_ for _ in ()).throw(agent.owner_revoke_error("foreign")) if foreign == "docker" else None)
    monkeypatch.setattr(agent, "script_source", lambda *_: pytest.fail("must not read or execute upstream script"))
    monkeypatch.setattr(agent, "guard_cleanup_owned", lambda **_: pytest.fail("must not mutate guard"))
    monkeypatch.setattr(agent, "read_proxy_request", lambda: pytest.fail("must not mutate proxy"))
    monkeypatch.setattr(agent, "emit", lambda *args, **kw: events.append(args))
    assert agent._main([command]) == 1
    assert events[0][0] == "err"
    assert events[0][2] == "policy_conflict"


def test_owned_or_absent_resources_pass_lifecycle_preflight(monkeypatch):
    monkeypatch.setattr(agent.shutil, "which", lambda name: name)
    monkeypatch.setattr(agent, "owner_systemd_identity", lambda: (1, "generation", 2, 3))
    monkeypatch.setattr(agent, "owner_container_identity", lambda: None)
    agent.lifecycle_ownership_preflight()


def test_legacy_client_ids_exact_owner_revocation(tmp_path):
    root, owner, wg = fixture(tmp_path)
    auth = root / "auth" / "clients.json"
    auth.write_text(json.dumps({"client_ids": [CID, OTHER]}))
    assert agent.revoke_owner_client(str(root), str(wg))["removed"]
    assert json.loads(auth.read_text()) == {"client_ids": [OTHER]}


@pytest.mark.parametrize("ambiguous", [
    {"client_ids": [CID], "clients": {CID: {"comment": "owner"}}},
    {"client_ids": {CID: True}},
    {"client_ids": [CID, "malformed"]},
])
def test_legacy_ambiguous_authorization_retains_metadata(tmp_path, ambiguous):
    root, owner, wg = fixture(tmp_path)
    auth = root / "auth" / "clients.json"
    auth.write_text(json.dumps(ambiguous))
    before = auth.read_bytes()
    with pytest.raises(agent.AgentError, match="legacy authorization identities"):
        agent.revoke_owner_client(str(root), str(wg))
    assert auth.read_bytes() == before and owner.is_dir()
    assert CID in (root / "clients.list").read_text()
