from __future__ import annotations

import ipaddress
import json
import socket
import zlib

import pytest

from BOT import antiddos as a, rkn_live
from Storage.remote import rkn_upstream_agent as upstream


def test_source_limits_reject_non_global_transition_and_aggregate_coverage():
    unsafe = ("0.0.0.0/0", "5.0.0.0/12", "192.0.2.0/24", "198.18.0.0/15", "203.0.113.1",
              "2001:db8::/32", "::ffff:8.8.8.8/128", "2002::/32", "64:ff9b::808:808/128",
              "2a00:1fa0::/28", "5.143.0.1/16", "fe80::1%eth0")
    for item in unsafe:
        with pytest.raises(ValueError):
            a.validated_source(["5.143.224.0/24", item])
    adjacent = ["5.142.0.0/16", "5.143.0.0/16", "2a00:1fa0::/29", "2a00:1fa8::/29"]
    v4, v6 = a.validated_source(adjacent)
    assert v4 == adjacent[:2] and v6 == adjacent[2:]
    assert a.sanitize_rkn_networks(v4 + v6) == (v4, v6)
    assert a.decode_rkn_zhex(a.encode_rkn_zhex(v4, v6)) == (v4, v6)
    too_many = [f"20.{i}.0.0/16" for i in range(17)]
    assert a.sanitize_rkn_networks(too_many) == ([], [])
    with pytest.raises(ValueError):
        a.validated_source(too_many)
    assert a.sanitize_rkn_networks(["5.143.224.0/24"], extra_protected=["::ffff:5.143.224.7"]) == ([], [])


def test_partial_fetch_never_changes_previous_cache_or_falls_back_to_seed(tmp_path, monkeypatch):
    sources = (("first", "https://example.org/a"), ("second", "https://example.org/b"))
    monkeypatch.setattr(a, "RKN_SOURCES", sources)
    cache = tmp_path / "cache.json"
    monkeypatch.setattr(a, "_download_source_lines", lambda url, timeout: ["5.143.224.0/24"] if url.endswith("/a") else ["37.9.13.0/24"])
    a.fetch_rkn_subnets(cache_path=cache)
    old = cache.read_bytes()
    downloads = []
    def partial(url, timeout):
        downloads.append(url)
        if url.endswith("/a"):
            return ["5.143.225.0/24"]
        return ["37.9.13.0/24", "truncated bad line"]
    monkeypatch.setattr(a, "_download_source_lines", partial)
    with pytest.raises(a.DDoSerror):
        a.fetch_rkn_subnets(cache_path=cache)
    assert downloads == [sources[0][1], sources[1][1]]
    assert cache.read_bytes() == old
    monkeypatch.setattr(a, "_download_source_lines", lambda url, timeout: [])
    with pytest.raises(a.DDoSerror):
        a.fetch_rkn_subnets(cache_path=cache, disabled_sources=[sources[0][1]])
    assert cache.read_bytes() == old


def test_suspicious_large_source_change_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(a, "RKN_SOURCES", (("first", "https://example.org/a"),))
    cache = tmp_path / "cache.json"
    monkeypatch.setattr(a, "_download_source_lines", lambda *_args, **_kwargs: ["5.143.224.0/24"])
    a.fetch_rkn_subnets(cache_path=cache)
    old = cache.read_bytes()
    monkeypatch.setattr(a, "_download_source_lines", lambda *_args, **_kwargs: ["20.0.0.0/16", "20.1.0.0/16"])
    with pytest.raises(a.DDoSerror):
        a.fetch_rkn_subnets(cache_path=cache)
    assert cache.read_bytes() == old
    cache.unlink()
    original = [f"20.{i}.0.0/24" for i in range(24)]
    monkeypatch.setattr(a, "_download_source_lines", lambda *_args, **_kwargs: original)
    a.fetch_rkn_subnets(cache_path=cache)
    old = cache.read_bytes()
    monkeypatch.setattr(a, "_download_source_lines", lambda *_args, **_kwargs: original[:1])
    with pytest.raises(a.DDoSerror):
        a.fetch_rkn_subnets(cache_path=cache)
    assert cache.read_bytes() == old


def test_unsafe_cache_path_never_overwrites_foreign_file(tmp_path, monkeypatch):
    monkeypatch.setattr(a, "RKN_SOURCES", (("first", "https://example.org/a"),))
    foreign = tmp_path / "foreign"
    foreign.write_text("{}")
    foreign.chmod(0o600)
    cache = tmp_path / "cache.json"
    cache.symlink_to(foreign)
    monkeypatch.setattr(a, "_download_source_lines", lambda *_args, **_kwargs: pytest.fail("unsafe cache must not download"))
    with pytest.raises(a.DDoSerror):
        a.fetch_rkn_subnets(cache_path=cache)
    assert cache.is_symlink() and foreign.read_text() == "{}"


def test_source_dns_mixed_public_private_rejected_before_connection(monkeypatch):
    monkeypatch.setattr(a.socket, "getaddrinfo", lambda *_args, **_kwargs: [
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("8.8.8.8", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 443)),
    ])
    monkeypatch.setattr(a, "_SourceHTTPSConnection", lambda *_args, **_kwargs: pytest.fail("private resolution must not connect"))
    with pytest.raises(ValueError):
        a._download_source_lines("https://example.org/a", 2)


class FakeResponse:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body
    def getheader(self, name, default=None):
        return self.headers.get(name, default)
    def read(self, size):
        block, self.body = self.body[:size], self.body[size:]
        return block


@pytest.mark.parametrize("response", (
    FakeResponse(206, {"Content-Length": "14"}, b"5.143.224.0/24"),
    FakeResponse(200, {"Content-Length": "999"}, b"5.143.224.0/24"),
    FakeResponse(200, {}, b"5.143.224.0/24"),
    FakeResponse(200, {"Content-Length": "14", "Transfer-Encoding": "chunked"}, b"5.143.224.0/24"),
    FakeResponse(200, {"Content-Length": "1"}, b"\xff"),
))
def test_source_response_must_be_complete_and_strict_utf8(response, monkeypatch):
    class Connection:
        def request(self, *args, **kwargs):
            pass
        def getresponse(self):
            return response
        def close(self):
            pass
    monkeypatch.setattr(a, "_source_addresses", lambda *_args: ["8.8.8.8"])
    monkeypatch.setattr(a, "_SourceHTTPSConnection", lambda *_args: Connection())
    with pytest.raises((ValueError, UnicodeError)):
        a._download_source_lines("https://example.org/a", 2)


def test_source_redirect_rechecks_dns_and_never_uses_private_address(monkeypatch):
    seen = []
    def resolve(host, port, **kwargs):
        seen.append(host)
        address = "8.8.8.8" if host == "example.org" else "10.1.2.3"
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (address, port))]
    class Connection:
        def request(self, *args, **kwargs):
            pass
        def getresponse(self):
            return FakeResponse(302, {"Location": "https://internal.example.org/file"}, b"")
        def close(self):
            pass
    monkeypatch.setattr(a.socket, "getaddrinfo", resolve)
    monkeypatch.setattr(a, "_SourceHTTPSConnection", lambda *_args: Connection())
    with pytest.raises(ValueError):
        a._download_source_lines("https://example.org/a", 2)
    assert seen == ["example.org", "internal.example.org"]


def test_source_https_connect_uses_pinned_numeric_ip_and_original_tls_name(monkeypatch):
    seen = []
    class RawSocket:
        def settimeout(self, timeout):
            assert timeout > 0
        def connect(self, address):
            seen.append(address)
        def close(self):
            pass
    class Context:
        def wrap_socket(self, raw, server_hostname):
            seen.append(server_hostname)
            return raw
    conn = a._SourceHTTPSConnection("example.org", 443, ["8.8.8.8"], 2)
    conn._context = Context()
    monkeypatch.setattr(a.socket, "socket", lambda *_args: RawSocket())
    conn.connect()
    assert seen == [("8.8.8.8", 443), "example.org"]


def test_source_decode_rejects_trailing_or_truncated_zlib():
    blob = bytes.fromhex(a.encode_rkn_zhex(["5.143.224.0/24"], []))
    assert a.decode_rkn_zhex((blob + b"trailing").hex()) == ([], [])
    assert a.decode_rkn_zhex(blob[:-1].hex()) == ([], [])
    wrong = zlib.compress(json.dumps({"v4": ["2a00:1fa0::/29"], "v6": []}).encode()).hex()
    assert a.decode_rkn_zhex(wrong) == ([], [])


def test_live_journal_only_accepts_kernel_prefix_and_valid_source_family():
    valid = {"_TRANSPORT": "kernel", "MESSAGE": "OBHOD-RKN-v4: SRC=5.143.224.2 DPT=443"}
    assert rkn_live.event_line(valid, "v4")
    for event in (
        dict(valid, _TRANSPORT="stdout"),
        dict(valid, MESSAGE="spoof OBHOD-RKN-v4: SRC=5.143.224.2"),
        dict(valid, MESSAGE="OBHOD-RKN-v4: SRC=5.143.224.2 SRC=5.143.224.3"),
        dict(valid, MESSAGE="OBHOD-RKN-v4: SRC=2a00:1fa0::1"),
        dict(valid, MESSAGE="OBHOD-RKN-v4: SRC=invalid"),
    ):
        assert not rkn_live.event_line(event, "v4")


def test_upstream_binary_hardlink_and_symlinked_parent_are_rejected(tmp_path):
    original = tmp_path / "original"
    original.write_bytes(b"fixture")
    original.chmod(0o700)
    alias = tmp_path / "alias"
    alias.hardlink_to(original)
    with pytest.raises(upstream.UpstreamError):
        upstream.file_digest(alias)
    parent = tmp_path / "link"
    parent.symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(upstream.UpstreamError):
        upstream.root_path({"dir": str(parent)})
    assert original.read_bytes() == b"fixture"


def test_timer_status_does_not_infer_active_or_confirmed_from_legacy_values():
    status = a.Status.from_dict({"timer_active": True, "timer_confirmed": True, "timer_configured": "false", "timer_token": "unknown", "timer_mode": "hours"})
    assert not status.timer_active and not status.timer_active_known and not status.timer_confirmed
    assert not status.timer_configured and not status.timer_absent and status.timer_token == ""
    status = a.Status.from_dict({"timer_active": False, "timer_active_known": True, "timer_configured": False, "timer_absent": True, "timer_token": "absent", "timer_mode": "off"})
    assert status.timer_active_known and status.timer_absent and status.timer_token == "absent"
    assert a.Status.from_dict(status.to_dict()).timer_absent
    token = "a" * 64
    status = a.Status.from_dict({"timer_active": True, "timer_active_known": True, "timer_configured": True, "timer_confirmed": True, "timer_token": token, "timer_mode": "calendar"})
    assert status.timer_active and status.timer_confirmed and status.timer_token == token
    assert a.Status.from_dict(status.to_dict()).timer_token == token


def test_invalid_or_unknown_source_configuration_never_fetches(monkeypatch):
    monkeypatch.setattr(a, "_download_source_lines", lambda *_args, **_kwargs: pytest.fail("invalid source configuration must not fetch"))
    for kwargs in ({"custom_sources": ["https://good.example.org/list", "http://127.0.0.1/list"]},
                   {"disabled_sources": ["https://unknown.example.org/list"]}):
        with pytest.raises(a.DDoSerror):
            a.fetch_rkn_subnets(**kwargs)


def test_source_valid_complete_response_preserves_utf8_and_rejects_bad_dns_host(monkeypatch):
    body = "# list\n5.143.224.0/24\n".encode()
    class Connection:
        def request(self, *args, **kwargs):
            pass
        def getresponse(self):
            return FakeResponse(200, {"Content-Length": str(len(body))}, body)
        def close(self):
            pass
    monkeypatch.setattr(a, "_source_addresses", lambda *_args: ["8.8.8.8"])
    monkeypatch.setattr(a, "_SourceHTTPSConnection", lambda *_args: Connection())
    assert a._download_source_lines("https://example.org/a", 2) == ["# list", "5.143.224.0/24"]
    for url in ("https://bad-.example.org/list", "https://a..example.org/list", "https://node.home.arpa/list"):
        assert not a.normalize_source_url(url)


def test_source_cache_fsync_outcome_is_truthful_and_atomic(tmp_path, monkeypatch):
    monkeypatch.setattr(a, "RKN_SOURCES", (("fixture", "https://example.org/a"),))
    cache = tmp_path / "source.json"
    monkeypatch.setattr(a, "_download_source_lines", lambda *_args, **_kwargs: ["5.143.224.0/24"])
    a.fetch_rkn_subnets(cache_path=cache)
    old = cache.read_bytes()
    monkeypatch.setattr(a, "_download_source_lines", lambda *_args, **_kwargs: ["5.143.225.0/24"])
    def fail(*_args, **_kwargs):
        raise OSError("fixture failure")
    for fault in ("fsync", "replace"):
        with monkeypatch.context() as patch:
            patch.setattr(a.os, fault, fail)
            with pytest.raises(a.DDoSerror, match="existing protection retained"):
                a.fetch_rkn_subnets(cache_path=cache)
        assert cache.read_bytes() == old
        assert not list(tmp_path.glob(".rkn-cache-*"))
    original_fsync = a.os.fsync
    def fail_directory(fd):
        if a.stat.S_ISDIR(a.os.fstat(fd).st_mode):
            raise OSError("fixture failure")
        return original_fsync(fd)
    with monkeypatch.context() as patch:
        patch.setattr(a.os, "fsync", fail_directory)
        with pytest.raises(a.DDoSerror, match="cache replaced but durability unconfirmed; firewall unchanged"):
            a.fetch_rkn_subnets(cache_path=cache)
    assert cache.read_bytes() != old
    assert json.loads(cache.read_bytes())["https://example.org/a"]["v4"] == ["5.143.225.0/24"]
    assert not list(tmp_path.glob(".rkn-cache-*"))


def test_remote_saved_cache_rejects_mixed_invalid_and_hardlinked_data(tmp_path, monkeypatch):
    from Storage.remote import ddos_agent as remote
    cache = tmp_path / "rkn_subnets.json"
    monkeypatch.setattr(remote, "rkn_path", lambda _flags: str(cache))
    for payload in (
        {"v4": ["5.143.224.0/24", "bad"], "v6": []},
        {"v4": ["5.143.224.0/24", "2a00:1fa0::/29"], "v6": []},
        {"v4": ["5.143.224.0/24", "192.168.0.0/16"], "v6": []},
        {"v4": ["5.143.224.0/24", None], "v6": []},
        {"v4": ["5.143.224.0/24"], "v6": ["2002::/32"]},
    ):
        cache.write_text(json.dumps(payload))
        cache.chmod(0o600)
        with pytest.raises(remote.DDosError, match="cache is invalid"):
            remote.load_rkn_subnets({})
    cache.write_text(json.dumps({"v4": ["5.143.224.0/24"], "v6": [], "updated_at": "fixture"}))
    assert remote.load_rkn_subnets({}) == (["5.143.224.0/24"], [], "fixture")
    alias = tmp_path / "alias"
    alias.hardlink_to(cache)
    with pytest.raises(remote.DDosError, match="cache is invalid"):
        remote.load_rkn_subnets({})
    assert alias.read_bytes() == cache.read_bytes()


def test_bounded_decoder_rejects_expansion_and_preserves_exact_seed_parity():
    from Storage.remote import ddos_agent as remote
    valid = b'{"v4":["5.143.224.0/24"],"v6":[]}'
    for module in (a, remote):
        oversized = zlib.compress(valid + b" " * module.MAX_RKN_BYTES).hex()
        assert module.decode_rkn_zhex(oversized) == ([], [])
        assert module.decode_rkn_zhex(zlib.compress(valid).hex()) == (["5.143.224.0/24"], [])
        seed = module.decode_rkn_zhex(module.RKN_SEED_ZHEX)
        assert tuple(map(len, seed)) == (2594, 40)
        assert seed == a.seed_rkn_subnets()
        assert sum(ipaddress.ip_network(n).num_addresses for n in seed[0]) <= 1 << 20
        assert sum(ipaddress.ip_network(n).num_addresses for n in seed[1]) <= 1 << 102


def test_explicit_invalid_port_is_not_rewritten_to_https_default():
    for url in ("https://example.org:0/list", "https://example.org:/list", "https://example.org:65536/list",
                "https://[2606:4700:4700::1111]:0/list"):
        assert not a.normalize_source_url(url)
    assert a.normalize_source_url("https://example.org:443/list") == "https://example.org/list"
    assert a.normalize_source_url("https://example.org:8443/list") == "https://example.org:8443/list"


def test_source_response_checks_deadline_after_each_available_block(monkeypatch):
    class Response(FakeResponse):
        def read(self, size):
            pytest.fail("production HTTPResponse should use read1 for available blocks")
        def read1(self, size):
            return b"x"
    class Connection:
        def request(self, *args, **kwargs):
            pass
        def getresponse(self):
            return Response(200, {"Transfer-Encoding": "chunked"}, b"")
        def close(self):
            pass
    clock = iter((0.0, 0.1, 0.2, 0.3, 0.4, 2.1))
    monkeypatch.setattr(a.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(a, "_source_addresses", lambda *_args: ["8.8.8.8"])
    monkeypatch.setattr(a, "_SourceHTTPSConnection", lambda *_args: Connection())
    with pytest.raises(TimeoutError, match="source_timeout"):
        a._download_source_lines("https://example.org/list", 2)
