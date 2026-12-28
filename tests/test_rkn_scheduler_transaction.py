from pathlib import Path
import json

import pytest

from BOT import antiddos
from BOT.rkn_transaction import CACHE_NAME, PENDING_NAME, PENDING_PREFIX, SourceUpdate, read_committed_cache


@pytest.fixture
def feed(monkeypatch):
    monkeypatch.setattr(antiddos, "RKN_SOURCES", (("one", "https://example.com/a"), ("two", "https://example.com/b")))
    monkeypatch.setattr(antiddos, "_download_source_lines", lambda url, timeout: ["5.143.224.0/24" if url.endswith("a") else "37.9.13.0/24"])
    return antiddos.Policy()


def test_transaction_commit_rollback_and_read_lock(tmp_path: Path, feed, monkeypatch):
    with SourceUpdate(tmp_path) as tx:
        tx.validate(feed, [], *tx.fetch(feed, []))
        tx.prepare()
        assert read_committed_cache(tmp_path) == {}
        with pytest.raises(antiddos.DDoSerror):
            with SourceUpdate(tmp_path):
                pass
        tx.commit()
    old = (tmp_path / CACHE_NAME).read_bytes()
    assert len(read_committed_cache(tmp_path)) == 2
    monkeypatch.setattr(antiddos, "_download_source_lines", lambda url, timeout: ["5.143.225.0/24" if url.endswith("a") else "37.9.14.0/24"])
    with SourceUpdate(tmp_path) as tx:
        tx.validate(feed, [], *tx.fetch(feed, []))
        tx.prepare()
        assert (tmp_path / CACHE_NAME).read_bytes() != old
    assert (tmp_path / CACHE_NAME).read_bytes() == old
    assert not (tmp_path / PENDING_NAME).exists()


def test_partial_fetch_preserves_cache(tmp_path: Path, feed, monkeypatch):
    with SourceUpdate(tmp_path) as tx:
        tx.validate(feed, [], *tx.fetch(feed, []))
        tx.prepare()
        tx.commit()
    old = (tmp_path / CACHE_NAME).read_bytes()
    def partial(url, timeout):
        if url.endswith("b"):
            raise TimeoutError()
        return ["5.143.225.0/24"]
    monkeypatch.setattr(antiddos, "_download_source_lines", partial)
    with pytest.raises(antiddos.DDoSerror):
        with SourceUpdate(tmp_path) as tx:
            tx.fetch(feed, [])
    assert (tmp_path / CACHE_NAME).read_bytes() == old
    assert not (tmp_path / PENDING_NAME).exists()


@pytest.mark.parametrize("existing", [False, True])
def test_pending_recovery_preserves_previous_cache(tmp_path: Path, existing):
    old = json.dumps({"old": {}}).encode() if existing else None
    cache = tmp_path / CACHE_NAME
    cache.write_bytes(b'{"new": {}}')
    cache.chmod(0o600)
    pending = tmp_path / PENDING_NAME
    pending.write_bytes(PENDING_PREFIX + (b"previous\n" + old if old is not None else b"absent\n"))
    pending.chmod(0o600)
    assert read_committed_cache(tmp_path) == {}
    with SourceUpdate(tmp_path) as tx:
        assert tx.previous == old
    assert not pending.exists()
    assert cache.read_bytes() == old if existing else not cache.exists()


def test_cache_persist_error_never_commits_candidate(tmp_path: Path, feed, monkeypatch):
    import os
    real = os.replace
    def fail(source, dest, *args, **kwargs):
        if str(dest) == str(tmp_path / CACHE_NAME):
            raise OSError("disk failure")
        return real(source, dest, *args, **kwargs)
    with pytest.raises(OSError):
        with SourceUpdate(tmp_path) as tx:
            tx.validate(feed, [], *tx.fetch(feed, []))
            monkeypatch.setattr(os, "replace", fail)
            tx.prepare()
    assert not (tmp_path / CACHE_NAME).exists()
    assert not (tmp_path / PENDING_NAME).exists()


@pytest.mark.parametrize('live', [None, 'mismatch', 'unknown', 'not_checked', 'matched'])
def test_source_update_requires_explicit_live_membership_proof(live):
    from BOT.rkn_transaction import verify_status
    policy = antiddos.Policy()
    raw = {'installed': True, 'enabled': True, 'table': True, 'table_inspection': 'present',
           'rkn_enabled': True, 'saved_policy_consistency': 'matched', 'live_rate_consistency': 'matched',
           'policy': policy.to_dict(), 'policy_sha256': 'a' * 64}
    if live is not None:
        raw['live_rkn_consistency'] = live
    status = antiddos.Status.from_dict(raw)
    if live == 'matched':
        assert verify_status(status, policy) == 'a' * 64
    else:
        with pytest.raises(antiddos.DDoSerror):
            verify_status(status, policy)
