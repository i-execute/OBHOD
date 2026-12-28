from __future__ import annotations

import base64
import concurrent.futures
import http.client
import importlib.util
import json
import os
import threading
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import unquote, urlsplit

import pytest

from BOT import xray
from BOT.socks5 import Socks5Config
from BOT.subs import SubError, validate_public_subscription

SERVER = Path(xray.__file__).resolve().parents[1] / "Storage" / "remote" / "sub_server.py"
HOST = "qa-gateway.example.invalid"
PUBLIC_BASE = "https://sub-qa.test-tail.ts.net:10000"
MANUAL = "OBHOD \u0420\u0443\u0447\u043d\u043e\u0435"
AUTH_USER = "synthetic_proxy_login_canary"
AUTH_PASS = "synthetic_proxy_password_canary"


def route(mode, status="up", country="DE", ip="8.8.8.8", fallback=False, revision=""):
    return SimpleNamespace(
        mode=mode,
        status=status,
        egress=SimpleNamespace(ip=ip, country=country) if ip else None,
        fallback_enabled=fallback,
        revision=revision,
    )


def add(state, port, proxy, name):
    item = xray.new_inbound("vless", port, "raw", "none")
    item.enable = True
    item.remark = name
    item.make_client(f"client{port}")
    if proxy:
        item.socks5 = Socks5Config(enabled=True, host="198.51.100.40", port=1080, username=AUTH_USER, password=AUTH_PASS)
    return state.add(item)


def decode_title(headers):
    return base64.b64decode(headers["Profile-Title"].split(":", 1)[1], validate=True).decode("utf-8")


class Harness:
    def __init__(self, path, port):
        self.path = path
        self.port = port
        self.state = xray.XrayState(sub_port=port, sub_address=HOST, tunnel_host="sub-qa.test-tail.ts.net:10000", tunnel_enabled=True)

    def publish(self):
        data = self.state.sub_registry(HOST, title=MANUAL)
        data["public_base"] = PUBLIC_BASE
        assert len(data["entries"]) == 1
        key, entry = next(iter(data["entries"].items()))
        raw = json.dumps(data, ensure_ascii=False)
        assert AUTH_USER not in raw and AUTH_PASS not in raw
        assert data["port"] == self.port
        assert len(key) == 64 and len(entry["key"]) == 64
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(raw, encoding="utf-8")
        os.chmod(temporary, 0o600)
        temporary.replace(self.path)
        return entry

    def fetch(self, path, suffix="", method="GET", extra=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        headers = {"Host": "sub-qa.test-tail.ts.net:10000", "X-Forwarded-Proto": "https"}
        headers.update(extra or {})
        try:
            conn.request(method, path + suffix, headers=headers)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def verify(self, entry, expected_title, expected_prefixes, first=None):
        assert entry["title"] == expected_title
        assert entry["enabled"] is True
        assert len(entry["links"]) == len(entry["configs"]) == len(expected_prefixes)
        if first:
            assert entry["path"] == first["path"]
            assert entry["key"] == first["key"]
            assert [x.split("#")[0] for x in entry["links"]] == [x.split("#")[0] for x in first["links"]]
            assert [x["outbounds"] for x in entry["configs"]] == [x["outbounds"] for x in first["configs"]]
        names = [unquote(urlsplit(link).fragment) for link in entry["links"]]
        assert all(name.startswith(prefix + " ") for name, prefix in zip(names, expected_prefixes))
        assert [x["remarks"] for x in entry["configs"]] == names
        local = f"http://127.0.0.1:{self.port}" + entry["path"]
        assert validate_public_subscription(local, entry["links"], title=entry["title"]) == entry["links"]
        with pytest.raises(SubError):
            validate_public_subscription(local, entry["links"], title=MANUAL)
        for suffix, method in (("", "GET"), ("", "HEAD"), ("/json", "GET"), ("/info", "GET")):
            status, headers, body = self.fetch(entry["path"], suffix, method)
            assert status == 200 and decode_title(headers) == expected_title
            assert headers["Cache-Control"] == "no-store"
            if method == "HEAD":
                assert body == b""
            elif not suffix:
                assert base64.b64decode(body, validate=True).decode().splitlines() == entry["links"]
            elif suffix == "/json":
                assert [x["remarks"] for x in json.loads(body)] == names
            else:
                assert json.loads(body)["subTitle"] == expected_title
                assert json.loads(body)["subUrl"] == PUBLIC_BASE + entry["path"]


@pytest.fixture
def subscription_http(tmp_path, monkeypatch):
    registry = tmp_path / "registry.json"
    monkeypatch.setenv("OBHOD_SUB_REGISTRY", str(registry))
    monkeypatch.setenv("OBHOD_SUB_BIND", "127.0.0.1")
    monkeypatch.setenv("OBHOD_SUB_ACCESS_LOG", str(tmp_path / "sub.log"))
    monkeypatch.setenv("OBHOD_SECURITY_LOG", str(tmp_path / "security.log"))
    monkeypatch.setenv("OBHOD_SECLOG", "0")
    monkeypatch.setenv("OBHOD_SUB_BLOCK", "0")
    monkeypatch.setenv("OBHOD_SUB_RATE", "6000")
    spec = importlib.util.spec_from_file_location("sub_server_lifecycle_fixture", SERVER)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    server = module.Server(("127.0.0.1", 0), module.Handler)
    thread = threading.Thread(target=server.serve_forever, args=(.01,), daemon=True)
    thread.start()
    try:
        yield Harness(registry, server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(3)


def test_real_generated_subscription_keeps_same_url_on_proxy_recovery(subscription_http):
    h = subscription_http
    one = add(h.state, 443, True, "\u6771\u4eac #?+& \u0420\u0430\u0431\u043e\u0442\u0430")
    first = h.publish()
    h.verify(first, "[OFF] " + MANUAL, ["[OFF]"])
    revision = h.state.subscription_route_revision(one)
    for event, prefix in (
        (route("proxy", country="DE", revision=revision), "[PROXY ON] \U0001f1e9\U0001f1ea"),
        (route("off", status="down", country="DE", revision=revision), "[OFF]"),
        (route("direct", status="down", country="NL", fallback=True, revision=revision), "[PROXY OFF] \U0001f1f3\U0001f1f1"),
        (route("proxy", country="DE", revision=revision), "[PROXY ON] \U0001f1e9\U0001f1ea"),
    ):
        assert h.state.update_subscription_route(one.id, event)
        h.verify(h.publish(), prefix + " " + MANUAL, [prefix], first)
        assert not h.state.update_subscription_route(one.id, event)
    assert one.remark == "\u6771\u4eac #?+& \u0420\u0430\u0431\u043e\u0442\u0430"
    h.state = xray.XrayState.from_dict(h.state.to_dict())
    h.verify(h.publish(), "[OFF] " + MANUAL, ["[OFF]"], first)


def test_real_generated_mixed_subscription_and_stale_observation(subscription_http):
    h = subscription_http
    one = add(h.state, 443, True, "Proxy")
    two = add(h.state, 8443, False, "Direct")
    stale = h.state.subscription_route_revision(one)
    assert h.state.update_subscription_route(one.id, route("proxy", country="DE", revision=stale))
    assert h.state.update_subscription_route(two.id, route("direct", country="NL"))
    first = h.publish()
    h.verify(first, "[MIXED] " + MANUAL, ["[PROXY ON] \U0001f1e9\U0001f1ea", "[PROXY OFF] \U0001f1f3\U0001f1f1"])
    one.socks5.host = "198.51.100.41"
    assert not h.state.update_subscription_route(one.id, route("proxy", country="DE", revision=stale))
    h.verify(h.publish(), "[MIXED] " + MANUAL, ["[OFF]", "[PROXY OFF] \U0001f1f3\U0001f1f1"], first)
    assert h.state.update_subscription_route(one.id, route("direct", status="down", country="NL", fallback=True))
    h.verify(h.publish(), "[PROXY OFF] \U0001f1f3\U0001f1f1 " + MANUAL, ["[PROXY OFF] \U0001f1f3\U0001f1f1", "[PROXY OFF] \U0001f1f3\U0001f1f1"], first)


def test_atomic_dynamic_subscription_refreshes_never_tear_title_and_body(subscription_http):
    h = subscription_http
    inbound = add(h.state, 443, True, "Proxy")
    path = h.publish()["path"]
    matrix = (
        (route("proxy", country="DE"), "[PROXY ON] \U0001f1e9\U0001f1ea"),
        (route("off", status="down"), "[OFF]"),
        (route("direct", status="down", country="NL", fallback=True), "[PROXY OFF] \U0001f1f3\U0001f1f1"),
    )
    valid = {prefix + " " + MANUAL: prefix for _, prefix in matrix}

    def writer():
        for idx in range(60):
            event, _prefix = matrix[idx % len(matrix)]
            h.state.update_subscription_route(inbound.id, event)
            assert h.publish()["path"] == path

    def reader():
        for _ in range(40):
            status, headers, raw = h.fetch(path)
            assert status == 200
            prefix = valid[decode_title(headers)]
            links = base64.b64decode(raw, validate=True).decode().splitlines()
            assert len(links) == 1
            assert unquote(urlsplit(links[0]).fragment).startswith(prefix + " ")

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        futures = [pool.submit(writer)] + [pool.submit(reader) for _ in range(4)]
        for future in futures:
            future.result(timeout=30)


def test_validator_rejects_redirect_before_secret_path_reaches_other_server():
    import http.server

    received = []
    code = 301
    path = "/" + "a" * 64 + "/" + "b" * 64
    link = "vless://11111111-2222-4333-8444-555555555555@qa-gateway.example.invalid:443?security=tls#QA"

    class Quiet(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

    class Receiver(Quiet):
        def do_GET(self):
            received.append(self.path)
            payload = base64.b64encode((link + "\n").encode())
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver)
    target_thread = threading.Thread(target=target.serve_forever, args=(.01,), daemon=True)
    target_thread.start()

    class Redirector(Quiet):
        def do_GET(self):
            self.send_response(code)
            self.send_header("Location", f"http://127.0.0.1:{target.server_address[1]}" + path)
            self.send_header("Content-Length", "0")
            self.end_headers()

    source = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirector)
    source_thread = threading.Thread(target=source.serve_forever, args=(.01,), daemon=True)
    source_thread.start()
    try:
        for code in (301, 302, 303, 307, 308):
            with pytest.raises(SubError):
                validate_public_subscription(f"http://127.0.0.1:{source.server_address[1]}" + path, [link])
        assert received == []
    finally:
        source.shutdown()
        target.shutdown()
        source.server_close()
        target.server_close()
        source_thread.join(3)
        target_thread.join(3)


@pytest.mark.parametrize("kind", ("fifo", "symlink", "hardlink", "public-mode"))
def test_unsafe_registry_read_returns_without_blocking(tmp_path, kind):
    import subprocess
    import sys

    registry = tmp_path / "registry.json"
    content = json.dumps({"entries": {"a" * 64: {"key": "b" * 64, "links": ["vless://synthetic"]}}})
    if kind == "fifo":
        os.mkfifo(registry, 0o600)
    elif kind in {"symlink", "hardlink"}:
        real = tmp_path / "real.json"
        real.write_text(content, encoding="utf-8")
        real.chmod(0o600)
        if kind == "symlink":
            registry.symlink_to(real)
        else:
            os.link(real, registry)
    else:
        registry.write_text(content, encoding="utf-8")
        registry.chmod(0o644)
    script = (
        'import importlib.util,json,sys; '
        'spec=importlib.util.spec_from_file_location("sub_fixture",sys.argv[1]); '
        'mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); '
        'print(json.dumps(mod.read_registry()))'
    )
    result = subprocess.run(
        [sys.executable, "-c", script, str(SERVER)],
        env=dict(os.environ, OBHOD_SUB_REGISTRY=str(registry), PYTHONDONTWRITEBYTECODE="1"),
        capture_output=True,
        timeout=3,
        check=True,
    )
    assert json.loads(result.stdout)["entries"] == {}



def test_atomic_replace_between_registry_open_and_fstat_never_drops_entries(tmp_path, monkeypatch):
    registry = tmp_path / "registry.json"
    replacement = tmp_path / "replacement.json"
    old = {"entries": {"a" * 64: {"key": "b" * 64, "title": "Old route"}}}
    new = {"entries": {"a" * 64: {"key": "b" * 64, "title": "New route"}}}
    for path, body in ((registry, old), (replacement, new)):
        path.write_text(json.dumps(body), encoding="utf-8")
        path.chmod(0o600)
    monkeypatch.setenv("OBHOD_SUB_REGISTRY", str(registry))
    spec = importlib.util.spec_from_file_location("sub_server_unlinked_fixture", SERVER)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    original_fstat = os.fstat
    replaced = []

    def fstat(descriptor):
        if not replaced:
            replacement.replace(registry)
            result = original_fstat(descriptor)
            assert result.st_nlink == 0
            replaced.append(True)
            return result
        return original_fstat(descriptor)

    with monkeypatch.context() as patch:
        patch.setattr(module.os, "fstat", fstat)
        assert module.read_registry() in (old, new)
    assert replaced == [True]
    assert module.read_registry() == new
