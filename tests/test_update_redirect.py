from __future__ import annotations

import gzip
import io
import urllib.request
from email.message import Message
from urllib.response import addinfourl

import pytest

from BOT import update


class OfflineHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, replies, calls):
        super().__init__()
        self.replies = list(replies)
        self.calls = calls

    def https_open(self, request):
        self.calls.append(request.full_url)
        if not self.replies:
            raise AssertionError("an unexpected request was attempted")
        code, location, body, encoding = self.replies.pop(0)
        headers = Message()
        if location:
            headers["Location"] = location
        if encoding:
            headers["Content-Encoding"] = encoding
        response = addinfourl(io.BytesIO(body), headers, request.full_url, code)
        response.msg = "fixture"
        return response


class DenyOfflineHTTP(urllib.request.HTTPHandler):
    def http_open(self, request):
        raise AssertionError("an unapproved HTTP URL was attempted")


class DenyOfflineFile(urllib.request.FileHandler):
    def file_open(self, request):
        raise AssertionError("an unapproved file URL was attempted")


def fixture_opener(monkeypatch, replies):
    calls = []

    def opener():
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}), update.GetRedirectHandler(), OfflineHTTPS(replies, calls),
            DenyOfflineHTTP(), DenyOfflineFile(),
        )

    monkeypatch.setattr(update, "get_download_opener", opener)
    return calls


@pytest.mark.parametrize("url", [
    "https://raw.githubusercontent.com/i-execute/OBHOD/main/get.sh",
    "https://raw.githubusercontent.com/i-execute/OBHOD/refs/heads/main/get.sh",
    "https://github.com/i-execute/OBHOD/raw/main/get.sh",
    "https://github.com/i-execute/OBHOD/raw/refs/heads/main/get.sh",
    "https://raw.githubusercontent.com:443/i-execute/OBHOD/main/get.sh",
])
def test_exact_official_script_addresses_are_allowed(url):
    assert update.allowed_get(url)


@pytest.mark.parametrize("url", [
    "http://raw.githubusercontent.com/i-execute/OBHOD/main/get.sh",
    "https://raw.githubusercontent.com.evil.example/i-execute/OBHOD/main/get.sh",
    "https://sub.raw.githubusercontent.com/i-execute/OBHOD/main/get.sh",
    "https://raw.githubusercontent.com/other/OBHOD/main/get.sh",
    "https://raw.githubusercontent.com/i-execute/OBHOD/other/get.sh",
    "https://raw.githubusercontent.com/i-execute/OBHOD/main/other.sh",
    "https://raw.githubusercontent.com/i-execute/OBHOD/main/%67et.sh",
    "https://raw.githubusercontent.com/i-execute/OBHOD/main/get.sh?token=fixture",
    "https://raw.githubusercontent.com/i-execute/OBHOD/main/get.sh#fragment",
    "https://fixture:password@raw.githubusercontent.com/i-execute/OBHOD/main/get.sh",
    "https://raw.githubusercontent.com:444/i-execute/OBHOD/main/get.sh",
    "https://objects.githubusercontent.com/get.sh",
    "https://codeload.github.com/i-execute/OBHOD/main/get.sh",
    " https://raw.githubusercontent.com/i-execute/OBHOD/main/get.sh",
    "file:///fixture/get.sh",
])
def test_other_scheme_host_path_port_or_credentials_are_rejected(url):
    assert not update.allowed_get(url)


@pytest.mark.parametrize("location", [
    "https://evil.example.invalid/get.sh",
    "http://127.0.0.1:8000/get.sh",
    "https://raw.githubusercontent.com/other/repo/main/get.sh",
    "file:///fixture/get.sh",
    "//evil.example.invalid/get.sh",
    "/other/repo/main/get.sh",
    "https://raw.githubusercontent.com:444/i-execute/OBHOD/main/get.sh",
])
def test_unapproved_redirect_rejected_before_following(monkeypatch, location):
    calls = fixture_opener(monkeypatch, [(302, location, b"", "")])
    with pytest.raises(update.UpdateError, match="redirect"):
        update.fetch_get_body(update.GET_URL)
    assert calls == [update.GET_URL]


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_legitimate_official_redirect_is_followed(monkeypatch, code):
    target = "https://raw.githubusercontent.com/i-execute/OBHOD/refs/heads/main/get.sh"
    script = b"bash Storage/obhod_install.sh"
    calls = fixture_opener(monkeypatch, [(code, target, b"", ""), (200, "", script, "")])
    assert update.fetch_get_body(update.GET_FALLBACK_URL) == script.decode()
    assert calls == [update.GET_FALLBACK_URL, target]


def test_redirect_loop_hits_explicit_hop_limit(monkeypatch):
    redirects = []
    for index in range(update.GET_REDIRECT_LIMIT + 1):
        target = update.GET_FALLBACK_URL if index % 2 == 0 else update.GET_URL
        redirects.append((302, target, b"", ""))
    calls = fixture_opener(monkeypatch, redirects)
    with pytest.raises(update.UpdateError, match="redirect"):
        update.fetch_get_body(update.GET_URL)
    assert len(calls) == update.GET_REDIRECT_LIMIT + 1


@pytest.mark.parametrize("body,encoding", [
    (gzip.compress(b"a" * (update.GET_MAX + 100)), "gzip"),
    (b"\x1f\x8b\x00", "gzip"),
    (b"bad\xffutf8", ""),
    (b"binary\x00content", ""),
])
def test_download_body_has_bounded_decompression_and_strict_text(monkeypatch, body, encoding):
    calls = fixture_opener(monkeypatch, [(200, "", body, encoding)])
    with pytest.raises(update.UpdateError):
        update.fetch_get_body(update.GET_URL)
    assert calls == [update.GET_URL]


def test_cached_helper_is_regular_owned_and_bounded(tmp_path):
    cached = tmp_path / "obhod-get"
    cached.write_text("bash Storage/obhod_install.sh")
    assert update.read_cached_get(cached) == "bash Storage/obhod_install.sh"
    cached.chmod(0o666)
    with pytest.raises(OSError):
        update.read_cached_get(cached)


def test_cached_helper_rejects_symlink_hardlink_and_oversized_script(tmp_path):
    target = tmp_path / "original"
    target.write_text("bash Storage/obhod_install.sh")
    cached = tmp_path / "obhod-get"
    cached.symlink_to(target)
    with pytest.raises(OSError):
        update.read_cached_get(cached)
    cached.unlink()
    cached.hardlink_to(target)
    with pytest.raises(OSError):
        update.read_cached_get(cached)
    cached.unlink()
    cached.write_bytes(b"a" * (update.GET_MAX + 1))
    with pytest.raises(OSError):
        update.read_cached_get(cached)
    assert target.read_text() == "bash Storage/obhod_install.sh"


def test_online_failure_uses_only_trusted_cached_helper(tmp_path, monkeypatch):
    import asyncio

    cached = tmp_path / "obhod-get"
    target = tmp_path / "untrusted"
    target.write_text("bash Storage/obhod_install.sh")
    cached.symlink_to(target)

    def fail(*args):
        raise update.UpdateError("fixture offline")

    monkeypatch.setattr(update, "fetch_get_body", fail)
    updater = update.Updater(root=tmp_path)
    monkeypatch.setattr(updater, "get_script", lambda: cached)
    with pytest.raises(update.UpdateError):
        asyncio.run(updater.fetch_get())
    cached.unlink()
    cached.write_text("bash Storage/obhod_install.sh")
    assert asyncio.run(updater.fetch_get()) == target.read_text()
