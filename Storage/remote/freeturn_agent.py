from __future__ import annotations

import base64
import fcntl
import gzip
import hashlib
import hmac
import ipaddress
import json
import os
import re
import shutil
import shlex
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

SBIN_DIRS = ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin")
BUNDLED_INSTALL_B64 = ""
BUNDLED_INSTALL_SHA256 = "c9e3b4acf25a718502025d5403d08bf8a01b36e9f342eed11625b551a6f88b02"
MODAT_NETWORKS = (
    ipaddress.ip_network("85.217.140.0/24"),
    ipaddress.ip_network("85.217.149.0/24"),
)
AUTOMATIC_PORT_OPEN_MARKERS = (
    "ufw allow ",
    "ufw insert ",
    "--add-port=",
    "--add-rich-rule=",
    "iptables -I INPUT ",
    "iptables -A INPUT ",
    "nft add rule",
    "nft insert rule",
)
AUTOMATIC_PORT_CLOSE_MARKERS = (
    "ufw delete allow ",
    "ufw --force delete ",
    "--remove-port=",
    "--remove-rich-rule=",
    "iptables -D INPUT ",
    "nft delete rule",
)


def ensure_sbin_path():
    if os.geteuid() != 0:
        return
    parts = [item for item in (os.environ.get("PATH") or "").split(":") if item]
    changed = False
    for folder in SBIN_DIRS:
        if folder not in parts:
            parts.append(folder)
            changed = True
    if changed:
        os.environ["PATH"] = ":".join(parts)


ensure_sbin_path()

PROTO = 3
SCRIPT_REPO = "hackdiaz-dev/free-turn-proxy"
SCRIPT_URL = "https://github.com/hackdiaz-dev/free-turn-proxy/releases/download/%s/install.sh"
def _central_release_config():
    config = globals().get("_OBHOD_RELEASE_CONFIG")
    if isinstance(config, dict):
        return config
    try:
        from BOT import release_versions
    except ImportError:
        import importlib.util

        root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        path = os.path.join(root, "BOT", "release_versions.py")
        spec = importlib.util.spec_from_file_location("obh_release_versions", path)
        if spec is None or spec.loader is None:
            raise RuntimeError("the central release registry is not available")
        release_versions = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(release_versions)
    return release_versions.agent_config("freeturn")


_RELEASE_CONFIG = _central_release_config()
MIN_VERSION = _RELEASE_CONFIG["min_version"]
FALLBACK_VERSION = _RELEASE_CONFIG["fallback_version"]
SCRIPT_SHA256 = dict(_RELEASE_CONFIG["script_sha256"])
RECOMMENDED_VERSION = FALLBACK_VERSION
API_URL = "https://api.github.com/repos/%s/releases/latest"
API_TIMEOUT = 8
API_TTL = 600
API_FAIL_TTL = 300
PIN_RE = re.compile(r"^v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$")
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
CHECKSUMS_ASSET = "checksums.txt"
CHECKSUMS_URL = "https://github.com/hackdiaz-dev/free-turn-proxy/releases/download/%s/" + CHECKSUMS_ASSET
CHECKSUMS_MAX = 512 * 1024
CHECKSUMS_TTL = 3600
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
CHECKSUMS_CACHE = {}
API_CACHE = {}
DEFAULT_URL = SCRIPT_URL % FALLBACK_VERSION
DEFAULT_SHA256 = SCRIPT_SHA256[FALLBACK_VERSION]
CACHE_DIR = os.path.join(os.environ.get("OBHOD_STATE_DIR") or "/var/lib/obhod", "freeturn")
MAX_SCRIPT_BYTES = 512 * 1024
MAX_SCRIPTS = 64
PROBE_TIMEOUT = 30.0
FETCH_TIMEOUT = 120
ALLOWED_HOSTS = ("github.com", "objects.githubusercontent.com", "raw.githubusercontent.com", "release-assets.githubusercontent.com")
COMMANDS = (
    "fw-guard",
    "wg-peers",
    "relay-peers",
    "turn-listener",
    "scripts-list",
    "scripts-probe",
    "scripts-fetch",
    "net-scan",
    "net-trace",
    "net-ports",
    "probe",
    "egress-status",
    "apply",
    "egress",
    "egress-block",
    "stop",
    "restart",
    "logs",
    "client-list",
    "client-add",
    "client-conf",
    "client-remove",
    "uninstall",
)
FLAGS = frozenset({"purge", "update", "yes", "reconfigure", "uninstall"})
GUARD_MODES = ("status", "open", "vk", "closed")
GUARD_PROTOS = ("udp", "tcp", "both")
WG_MAX_PEERS = 8192
WG_IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
WG_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")
WG_FIELDS = 9
WG_CMD_TIMEOUT = 20
GUARD_MAX_CIDRS = 512
GUARD_MIN_PREFIX = 8
GUARD_TIMEOUT = 30
GUARD_NONPUBLIC = tuple(ipaddress.ip_network(item) for item in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
))
CIDR_RE = re.compile(r"^[0-9]{1,3}(?:\.[0-9]{1,3}){3}/[0-9]{1,2}$")
PORT_RE = re.compile(r"^[0-9]{1,5}$")
TIMEOUTS = {
    "fw-guard": 300,
    "wg-peers": 60,
    "relay-peers": 60,
    "turn-listener": 60,
    "scripts-list": 60,
    "scripts-probe": 120,
    "scripts-fetch": 180,
    "net-scan": 240,
    "net-trace": 180,
    "net-ports": 60,
    "probe": 120,
    "apply": 900,
    "stop": 180,
    "restart": 240,
    "logs": 120,
    "client-list": 120,
    "client-add": 180,
    "client-conf": 120,
    "client-remove": 180,
    "uninstall": 300,
}


class AgentError(Exception):
    def __init__(self, code, message, stage="", logs=None):
        Exception.__init__(self, message)
        self.code = code
        self.message = message
        self.stage = stage
        self.logs = list(logs or [])


def emit(result, data=None, code="", msg="", stage="", logs=None):
    body = {"proto": PROTO, "result": result, "data": data or {}, "logs": list(logs or [])}
    if result != "ok":
        body["code"] = code or "internal"
        body["msg"] = msg or "internal error"
        body["stage"] = stage or ""
    sys.stdout.write(json.dumps(body, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def parse_argv(argv):
    if not argv:
        raise AgentError("bad_arg", "the command is required", "init")
    command = str(argv[0]).strip()
    if command not in COMMANDS:
        raise AgentError("bad_arg", "unknown command %s" % command[:32], "init")
    flags = {}
    for raw in argv[1:]:
        token = str(raw)
        if not token.startswith("--"):
            raise AgentError("bad_arg", "flags must start with two dashes", "init")
        token = token[2:]
        if "=" in token:
            key, value = token.split("=", 1)
        else:
            key, value = token, "1"
        key = key.strip().lower().replace("-", "_")
        if not key:
            raise AgentError("bad_arg", "empty flag name", "init")
        flags[key] = value
    return command, flags


def sha256_of(data):
    return hashlib.sha256(data).hexdigest()


def digest_of_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(131072), b""):
            digest.update(chunk)
    return digest.hexdigest()


def script_url(version):
    return SCRIPT_URL % version


def allowed_api_url(url):
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except (TypeError, ValueError):
        return False
    if (
        parts.scheme != "https"
        or (parts.hostname or "").lower() != "api.github.com"
        or parts.username is not None
        or parts.password is not None
        or port not in (None, 443)
        or parts.query
        or parts.fragment
    ):
        return False
    match = re.fullmatch(r"/repos/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})/releases/latest", parts.path)
    return bool(match and REPO_RE.fullmatch(match.group(1) + "/" + match.group(2)))


class GuardedRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = 3

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if allowed_api_url(req.full_url):
            if not allowed_api_url(newurl):
                raise ValueError("the metadata redirect is not allowed")
        elif not allowed_url(newurl):
            raise ValueError("the asset redirect is not allowed")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_url(request, timeout):
    opener = urllib.request.build_opener(GuardedRedirect)
    return opener.open(request, timeout=timeout)


def api_tag(repo=SCRIPT_REPO, timeout=API_TIMEOUT):
    repo = str(repo or "").strip()
    if not REPO_RE.fullmatch(repo):
        return "", "unreachable"
    url = API_URL % repo
    if not allowed_api_url(url):
        return "", "unreachable"
    cached = API_CACHE.get(repo)
    now = time.monotonic()
    if cached and cached[0] > now:
        return cached[1], cached[2]
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "obhod-freeturn/3", "Accept": "application/vnd.github+json"},
    )
    tag = ""
    reason = "unreachable"
    try:
        with open_url(request, timeout=timeout) as response:
            final_url = getattr(response, "geturl", lambda: url)()
            if not allowed_api_url(final_url):
                raise ValueError("the metadata URL is not allowed")
            payload = json.loads(response.read(1024 * 1024).decode("utf-8"))
        candidate = str(payload.get("tag_name", "") or "").strip() if isinstance(payload, dict) else ""
        if candidate and PIN_RE.fullmatch(candidate):
            tag = candidate
            reason = ""
        else:
            reason = "no_tag"
    except urllib.error.HTTPError as exc:
        reason = "rate_limited" if rate_limited(exc) else "http_%d" % int(getattr(exc, "code", 0) or 0)
    except (OSError, ValueError, TypeError):
        reason = "unreachable"
    API_CACHE[repo] = (now + (API_TTL if tag else API_FAIL_TTL), tag, reason)
    return tag, reason


def rate_limited(exc):
    code = int(getattr(exc, "code", 0) or 0)
    headers = getattr(exc, "headers", None)
    if code == 429:
        return True
    if headers is None:
        return False
    retry = str(headers.get("Retry-After", "") or "").strip()
    if retry.isdigit():
        return True
    return code == 403 and str(headers.get("X-RateLimit-Remaining", "") or "").strip() == "0"


def digest_of_checksums(body):
    try:
        text = body.decode("utf-8", "replace")
    except (UnicodeDecodeError, AttributeError):
        return ""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 2 or parts[1] != "install.sh":
            continue
        value = parts[0].strip().lower()
        if DIGEST_RE.match(value):
            return value
    return ""


def fetch_release_digest(tag):
    url = CHECKSUMS_URL % tag
    if not allowed_url(url):
        return ""
    request = urllib.request.Request(url, headers={"User-Agent": "obhod-freeturn/3"})
    try:
        with open_url(request, timeout=API_TIMEOUT) as response:
            final_url = getattr(response, "geturl", lambda: url)()
            if not allowed_url(final_url):
                return ""
            body = response.read(CHECKSUMS_MAX + 1)
    except (OSError, ValueError):
        return ""
    if len(body) > CHECKSUMS_MAX:
        return ""
    return digest_of_checksums(body)


def release_digest(tag):
    if tag in SCRIPT_SHA256:
        return SCRIPT_SHA256[tag]
    hit = CHECKSUMS_CACHE.get(tag)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    digest = fetch_release_digest(tag)
    CHECKSUMS_CACHE[tag] = (time.monotonic() + CHECKSUMS_TTL, digest)
    return digest


def require_supported_version(tag):
    if not PIN_RE.fullmatch(tag):
        raise AgentError("bad_arg", "the version must be latest or vX.Y.Z", "init")
    if tuple(map(int, tag[1:].split("."))) < tuple(map(int, MIN_VERSION[1:].split("."))):
        raise AgentError("bad_arg", "freeturn %s is below the minimum %s" % (tag, MIN_VERSION), "init")


def resolve_version(requested, lookup=None, digest_lookup=None):
    text = str(requested or "").strip().lower()
    if text == "local":
        return FALLBACK_VERSION, "local"
    if text not in {"", "default", "latest", "auto"}:
        tag = text if text.startswith("v") else "v" + text
        require_supported_version(tag)
        if tag not in SCRIPT_SHA256:
            raise AgentError("not_pinned", "the install script of %s is not pinned yet" % tag, "fetch")
        return tag, "pinned"
    found, reason = (lookup or api_tag)(SCRIPT_REPO)
    if not found:
        return FALLBACK_VERSION, "fallback"
    require_supported_version(found)
    if found in SCRIPT_SHA256 or (digest_lookup or release_digest)(found):
        return found, "api"
    raise AgentError("not_pinned", "the install script of %s has no published digest" % found, "fetch")


def allowed_url(url):
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except (TypeError, ValueError):
        return False
    return (
        parts.scheme == "https"
        and (parts.hostname or "").lower() in ALLOWED_HOSTS
        and parts.username is None
        and parts.password is None
        and port in (None, 443)
        and not parts.fragment
    )


def cache_path(digest):
    return os.path.join(CACHE_DIR, "install-%s.sh" % digest[:16])


def bundled_script_bytes():
    raw = str(BUNDLED_INSTALL_B64 or "").strip()
    if not raw:
        candidates = []
        if "__file__" in globals():
            candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "freeturn_install.b64"))
        candidates.append("/opt/obhod/Storage/remote/freeturn_install.b64")
        for candidate in candidates:
            if os.path.isfile(candidate) and not os.path.islink(candidate):
                try:
                    with open(candidate, "r", encoding="ascii") as handle:
                        raw = handle.read(MAX_SCRIPT_BYTES).strip()
                    if raw:
                        break
                except OSError:
                    continue
    if not raw:
        return b""
    try:
        body = gzip.decompress(base64.b64decode(raw))
    except (OSError, ValueError):
        return b""
    if len(body) > MAX_SCRIPT_BYTES or b"RPC_COMMANDS" not in body:
        return b""
    if not DIGEST_RE.fullmatch(BUNDLED_INSTALL_SHA256) or sha256_of(body) != BUNDLED_INSTALL_SHA256:
        return b""
    if harden_install_source(body.decode("utf-8", "replace")).encode("utf-8") != body:
        return b""
    return body


def seed_bundled_cache(digest):
    if digest != DEFAULT_SHA256:
        return ""
    body = bundled_script_bytes()
    if not body:
        return ""
    try:
        return write_cache(BUNDLED_INSTALL_SHA256, body)
    except AgentError:
        return ""


def read_cache(digest):
    path = cache_path(digest)
    if not os.path.isfile(path):
        return seed_bundled_cache(digest)
    try:
        if digest_of_file(path) != digest:
            os.unlink(path)
            return ""
    except OSError:
        return ""
    return path


def write_cache(digest, body):
    try:
        os.makedirs(CACHE_DIR, mode=0o700, exist_ok=True)
        os.chmod(CACHE_DIR, 0o700)
    except OSError as exc:
        raise AgentError("internal", "the script cache directory is not usable: %s" % exc, "fetch")
    handle, temp = tempfile.mkstemp(dir=CACHE_DIR, prefix=".install-", suffix=".sh")
    try:
        with os.fdopen(handle, "wb") as fh:
            fh.write(body)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(temp, 0o600)
        os.replace(temp, cache_path(digest))
    except OSError as exc:
        if os.path.exists(temp):
            os.unlink(temp)
        raise AgentError("internal", "the script cache file could not be written: %s" % exc, "fetch")
    return cache_path(digest)


def download(url, expected):
    if not allowed_url(url):
        raise AgentError("bad_arg", "the script address must be https on github", "fetch")
    request = urllib.request.Request(url, headers={"User-Agent": "obhod-freeturn/3"})
    try:
        with open_url(request, timeout=FETCH_TIMEOUT) as response:
            final = getattr(response, "geturl", lambda: url)()
            if not allowed_url(final):
                raise AgentError("bad_arg", "the download ended outside github", "fetch")
            body = response.read(MAX_SCRIPT_BYTES + 1)
    except urllib.error.HTTPError as exc:
        seeded = seed_bundled_cache(expected)
        if seeded:
            return seeded
        raise AgentError("download_failed", "the install script answered %s" % exc.code, "fetch")
    except urllib.error.URLError as exc:
        seeded = seed_bundled_cache(expected)
        if seeded:
            return seeded
        raise AgentError("download_failed", "the install script is not reachable: %s" % exc.reason, "fetch")
    except (OSError, ValueError) as exc:
        seeded = seed_bundled_cache(expected)
        if seeded:
            return seeded
        raise AgentError("download_failed", "the install script download failed: %s" % exc, "fetch")
    if len(body) > MAX_SCRIPT_BYTES:
        raise AgentError("download_failed", "the install script is larger than allowed", "fetch")
    if not body:
        raise AgentError("download_failed", "the install script is empty", "fetch")
    if b"RPC_COMMANDS" not in body:
        raise AgentError("download_failed", "the file is not the install script", "fetch")
    got = sha256_of(body)
    if expected and got != expected:
        raise AgentError("digest_mismatch", "the install script digest is %s instead of %s" % (got, expected), "fetch")
    return write_cache(got, body)


def _verified_tag(flags):
    explicit = str(flags.get("script_sha256", "") or "").strip().lower()
    raw = str(flags.get("version", "") or "").strip().lower()
    if len(explicit) == 64 and all(ch in "0123456789abcdef" for ch in explicit) and raw not in {"", "default", "latest", "auto", "local"}:
        tag = raw if raw.startswith("v") else "v" + raw
        require_supported_version(tag)
        return tag
    return ""


def script_source(flags, lookup=None, digest_lookup=None):
    tag = _verified_tag(flags)
    if not tag:
        tag, _source = resolve_version(flags.get("version", ""), lookup, digest_lookup)
    url = str(flags.get("script_url", "") or script_url(tag))
    expected = str(flags.get("script_sha256", "") or release_digest(tag)).strip().lower()
    if not expected:
        raise AgentError("not_pinned", "the install script of %s has no published digest" % tag, "fetch")
    if expected and not all(ch in "0123456789abcdef" for ch in expected):
        raise AgentError("bad_arg", "the script digest is not hexadecimal", "fetch")
    if len(expected) not in (0, 64):
        raise AgentError("bad_arg", "the script digest has a wrong length", "fetch")
    cached = read_cache(expected) if expected else ""
    if cached:
        return cached
    return download(url, expected)


def command_argv(command, flags, lookup=None):
    out = [command]
    skip = {"script_url", "script_sha256", "tail", "timeout"}
    order = (
        "method",
        "backend",
        "connect",
        "host",
        "listen_port",
        "wg_port",
        "wg_net",
        "mode",
        "obf_profile",
        "obf_key",
        "version",
        "name",
        "target",
        "web_port",
        "web_ttl",
        "kcp_nodelay",
        "kcp_interval",
        "kcp_resend",
        "kcp_nc",
        "kcp_sndwnd",
        "kcp_rcvwnd",
        "kcp_mtu",
        "kcp_acknodelay",
    )
    tag = ""
    if "version" in flags:
        tag = _verified_tag(flags)
        if not tag:
            tag, _source = resolve_version(flags["version"], lookup)
    for key in order:
        if key in flags:
            value = str(flags[key])
            if key == "version" and str(value).strip().lower() in {"latest", "auto"}:
                value = tag
            if not value or "\n" in value or "\x00" in value:
                raise AgentError("bad_arg", "flag %s has an unusable value" % key, "init")
            out.append("--%s=%s" % (key.replace("_", "-"), value))
    if command == "logs":
        tail = str(flags.get("tail", "200"))
        if not tail.isdigit() or not 1 <= int(tail) <= 99999:
            raise AgentError("bad_arg", "the tail size must be a number", "init")
        out.append("--tail=%s" % tail)
    for key in sorted(FLAGS):
        if str(flags.get(key, "")) in {"1", "true", "yes", "on"}:
            out.append("--%s" % key.replace("_", "-"))
    unknown = [key for key in flags if key not in skip and key not in order and key not in FLAGS]
    if unknown:
        raise AgentError("bad_arg", "unsupported flag %s" % unknown[0], "init")
    return out


MUTATING_RPC = frozenset({"apply", "uninstall", "restart", "stop", "client-add", "client-remove"})
INSTALL_ROOT = "/opt/free-turn-proxy"


def sandboxed_host():
    if os.geteuid() != 0:
        return False
    if not os.path.isdir("/run/systemd/system") or not shutil.which("systemd-run"):
        return False
    for probe in ("/proc/sys/net/ipv4", "/usr", "/etc"):
        if os.path.exists(probe) and not os.access(probe, os.W_OK):
            return True
    return False


def _replace_shell_function(source, name, replacement):
    pattern = re.compile(r"(?ms)^" + re.escape(name) + r"\s*\(\)\s*\{.*?^\}[ \t]*(?:\n|$)")
    return pattern.sub(replacement.rstrip("\n") + "\n", source)


def harden_install_source(source):
    text = str(source or "")
    replacements = {
        "firewall_open_port": """firewall_open_port() {
    printf '%s\\n' 'Inbound access is configured only by the authoritative firewall policy.' >&2
    return 0
}
""",
        "firewall_close_port": """firewall_close_port() {
    return 0
}
""",
        "_web_close_cmd": """_web_close_cmd() {
    printf 'exit 0'
}
""",
    }
    for name, replacement in replacements.items():
        text = _replace_shell_function(text, name, replacement)
    return text


def hardened_script_path(path):
    if not os.path.isfile(path):
        return path, ""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_SCRIPT_BYTES + 1)
    except OSError as exc:
        raise AgentError("internal", "the install script cannot be read: %s" % exc, "init") from None
    if len(raw) > MAX_SCRIPT_BYTES:
        raise AgentError("internal", "the install script is larger than allowed", "init")
    source = raw.decode("utf-8", "replace")
    hardened = harden_install_source(source)
    markers = AUTOMATIC_PORT_OPEN_MARKERS + AUTOMATIC_PORT_CLOSE_MARKERS
    if any(marker in hardened for marker in markers):
        raise AgentError("unsafe_firewall", "the installer contains an unrecognised global firewall accept rule", "init")
    if hardened == source:
        return path, ""
    folder = os.path.dirname(os.path.abspath(path)) or "."
    try:
        handle, temp = tempfile.mkstemp(dir=folder, prefix=".hardened-", suffix=".sh")
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(hardened)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temp, 0o700)
    except OSError as exc:
        try:
            os.unlink(temp)
        except (OSError, UnboundLocalError):
            pass
        raise AgentError("internal", "the hardened install script cannot be written: %s" % exc, "init") from None
    return temp, temp


def transient_name():
    return "obhod-ft-tool-" + os.urandom(8).hex() + ".service"


def stop_transient(unit):
    try:
        subprocess.run(["systemctl", "stop", unit], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        pass


def transient_not_started(text):
    return any(marker in text for marker in ("Failed to start transient service unit", "Failed to connect to bus", "Failed to find executable"))


def run_script(path, argv, timeout):
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TERM": "dumb",
        "DEBIAN_FRONTEND": "noninteractive",
    }
    command = argv[0] if argv else ""
    run_path, temporary = hardened_script_path(path)
    try:
        if command and sandboxed_host():
            unit = transient_name()
            systemd_cmd = [
                "systemd-run",
                "--pipe",
                "--wait",
                "--quiet",
                "--collect",
                "--unit=" + unit,
                "-p",
                "RuntimeMaxSec=%ds" % max(1, int(timeout)),
                "-p",
                "TimeoutStopSec=5s",
                "-p",
                "WorkingDirectory=/",
                "-E",
                "PATH=" + env["PATH"],
                "-E",
                "HOME=/root",
                "-E",
                "LANG=C.UTF-8",
                "-E",
                "LC_ALL=C.UTF-8",
                "-E",
                "TERM=dumb",
                "-E",
                "DEBIAN_FRONTEND=noninteractive",
                "bash",
                run_path,
            ] + argv
            try:
                escaped = subprocess.run(
                    systemd_cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    timeout=timeout,
                    env=env,
                    cwd="/",
                    check=False,
                )
                out_text = (escaped.stdout or b"").decode("utf-8", "replace")
                if last_json(out_text) or int(escaped.returncode or 0) == 0 or not transient_not_started(out_text):
                    return out_text, int(escaped.returncode or 0)
            except AgentError:
                stop_transient(unit)
                raise
            except subprocess.TimeoutExpired:
                stop_transient(unit)
                raise AgentError("start_failed", "the install script did not finish within %d seconds" % timeout, command)
            except OSError:
                pass
        try:
            finished = subprocess.run(
                ["bash", run_path] + argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                env=env,
                cwd="/",
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise AgentError("start_failed", "the install script did not finish within %d seconds" % timeout, argv[0] if argv else "")
        except OSError as exc:
            raise AgentError("internal", "the install script could not start: %s" % exc, "init")
        return (finished.stdout or b"").decode("utf-8", "replace"), int(finished.returncode or 0)
    finally:
        if temporary:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def last_json(text):
    found = ""
    for line in (text or "").splitlines():
        token = line.strip()
        if token.startswith("{") and token.endswith("}"):
            found = token
    if not found:
        return {}
    try:
        payload = json.loads(found)
    except ValueError:
        return {}
    return payload if isinstance(payload, dict) else {}


def sanitize(payload):
    if not isinstance(payload, dict):
        return {}
    body = {
        "proto": int(payload.get("proto", 0) or 0),
        "result": str(payload.get("result", "err") or "err"),
        "data": payload.get("data") if isinstance(payload.get("data"), dict) else {},
        "logs": [str(item)[:400] for item in payload.get("logs") or []][-200:],
    }
    if body["result"] != "ok":
        body["code"] = str(payload.get("code", "") or "internal")[:48]
        body["msg"] = str(payload.get("msg", "") or "")[:400]
        body["stage"] = str(payload.get("stage", "") or "")[:48]
    if body["proto"] != PROTO:
        raise AgentError("proto_mismatch", "the install script speaks protocol %s" % body["proto"], "init", body["logs"])
    return body


def run_tool(argv, timeout=GUARD_TIMEOUT):
    ensure_sbin_path()
    items = [str(item) for item in (argv or [])]
    if not items:
        return 1, ""
    exe = shutil.which(items[0]) or items[0]
    resolved = [exe] + items[1:]
    tool_env = dict(os.environ)
    tool_env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    tool_env["HOME"] = "/root"
    tool_env["LANG"] = "C.UTF-8"
    tool_env["LC_ALL"] = "C.UTF-8"
    tool_env["TERM"] = "dumb"
    if sandboxed_host():
        systemd_bin = shutil.which("systemd-run") or "systemd-run"
        unit = transient_name()
        systemd_cmd = [
            systemd_bin,
            "--pipe",
            "--wait",
            "--quiet",
            "--collect",
            "--unit=" + unit,
            "-p",
            "RuntimeMaxSec=%ds" % max(1, int(timeout)),
            "-p",
            "TimeoutStopSec=5s",
            "-p",
            "WorkingDirectory=/",
            "-E",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "-E",
            "HOME=/root",
            "-E",
            "LANG=C.UTF-8",
            "-E",
            "LC_ALL=C.UTF-8",
            "--",
        ] + resolved
        try:
            escaped = subprocess.run(systemd_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, env=tool_env, check=False)
            out_text = (escaped.stdout or b"").decode("utf-8", "replace").strip()
            code = int(escaped.returncode or 0)
            if code == 0 or not transient_not_started(out_text):
                return code, out_text
        except AgentError:
            stop_transient(unit)
            raise
        except subprocess.TimeoutExpired:
            stop_transient(unit)
            return 1, ""
        except OSError:
            pass
        except subprocess.SubprocessError:
            stop_transient(unit)
            return 1, ""
    try:
        done = subprocess.run(resolved, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, env=tool_env, check=False)
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return int(done.returncode or 0), (done.stdout or b"").decode("utf-8", "replace").strip()


def tool_text(argv, timeout=GUARD_TIMEOUT):
    code, text = run_tool(argv, timeout)
    return text if code == 0 else ""


def wg_command(argv, timeout=WG_CMD_TIMEOUT):
    if argv and sandboxed_host():
        code, text = run_tool(argv, timeout)
        return text.splitlines() if code == 0 else []
    try:
        done = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    if int(done.returncode or 0) != 0:
        return []
    return (done.stdout or b"").decode("utf-8", "replace").splitlines()


def wg_iface(flags):
    raw = str(flags.get("iface", "all")).strip()
    if raw.lower() in {"", "all"}:
        return "all"
    if not WG_IFACE_RE.match(raw):
        raise AgentError("bad_arg", "the interface name is not usable", "wg_peers")
    return raw


def wg_number(text):
    raw = str(text or "").strip()
    if not raw.isdigit():
        return 0
    return int(raw)


def wg_peers(flags):
    if not shutil.which("wg"):
        raise AgentError("wg_missing", "wireguard tools are not installed on this host", "wg_peers")
    iface = wg_iface(flags)
    lines = wg_command(["wg", "show", iface, "dump"])
    peers = []
    interfaces = []
    for line in lines:
        parts = line.split("\t")
        if iface == "all":
            if len(parts) != WG_FIELDS:
                if len(parts) == 5:
                    interfaces.append(parts[0][:15])
                continue
            name, pub, psk, endpoint, allowed, hs, rx, tx, keepalive = parts
        else:
            if len(parts) != WG_FIELDS - 1:
                continue
            name = iface
            pub, psk, endpoint, allowed, hs, rx, tx, keepalive = parts
            interfaces.append(iface)
        key = str(pub or "").strip()
        if not WG_KEY_RE.match(key):
            continue
        peers.append(
            {
                "iface": str(name)[:15],
                "pub": key,
                "endpoint": str(endpoint or "").strip()[:64],
                "allowed": str(allowed or "").strip()[:64],
                "hs": max(wg_number(hs), 0),
                "rx": max(wg_number(rx), 0),
                "tx": max(wg_number(tx), 0),
                "keepalive": max(wg_number(keepalive), 0),
                "psk": 1 if str(psk or "") not in {"", "(none)"} else 0,
            }
        )
        if len(peers) >= WG_MAX_PEERS:
            break
    seen = []
    for name in interfaces:
        if name not in seen:
            seen.append(name)
    return peers, seen


def wg_main(flags):
    unknown = sorted(key for key in flags if key not in {"iface"})
    if unknown:
        raise AgentError("bad_arg", "unsupported flag %s" % unknown[0][:24], "wg_peers")
    peers, interfaces = wg_peers(flags)
    rx = sum(item["rx"] for item in peers)
    tx = sum(item["tx"] for item in peers)
    emit(
        "ok",
        {
            "interfaces": interfaces,
            "peers": peers,
            "count": len(peers),
            "rx": rx,
            "tx": tx,
            "up": sum(1 for item in peers if item["hs"] > 0),
        },
        stage="wg_peers",
        logs=["%d peers" % len(peers)],
    )
    return 0


def scripts_list(flags):
    unknown = sorted(key for key in flags if key not in set())
    if unknown:
        raise AgentError("bad_arg", "unsupported flag %s" % unknown[0][:24], "scripts_list")
    found = []
    try:
        names = sorted(os.listdir(CACHE_DIR))[:MAX_SCRIPTS]
    except OSError:
        names = []
    for name in names:
        if not name.endswith(".sh") or name.startswith("."):
            continue
        path = os.path.join(CACHE_DIR, name)
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        try:
            digest = digest_of_file(path)
            stat = os.stat(path)
        except OSError:
            continue
        found.append(
            {
                "key": "freeturn",
                "name": "install.sh",
                "file": name[:64],
                "digest": digest,
                "size": int(stat.st_size),
                "at": int(stat.st_mtime),
            }
        )
    found.sort(key=lambda item: item["at"], reverse=True)
    return {
        "cache": CACHE_DIR,
        "files": found[:MAX_SCRIPTS],
        "count": len(found),
    }


def scripts_probe(flags):
    unknown = sorted(key for key in flags if key not in {"url", "sha256"})
    if unknown:
        raise AgentError("bad_arg", "unsupported flag %s" % unknown[0][:24], "scripts_probe")
    url = str(flags.get("url", "")).strip()
    if not url:
        raise AgentError("bad_arg", "the script address is required", "scripts_probe")
    if not allowed_url(url):
        raise AgentError("bad_arg", "the script address must be https on github", "scripts_probe")
    request = urllib.request.Request(url, headers={"User-Agent": "obhod-freeturn/3"})
    try:
        with open_url(request, timeout=PROBE_TIMEOUT) as response:
            final = getattr(response, "geturl", lambda: url)()
            if not allowed_url(final):
                raise AgentError("bad_arg", "the download ended outside github", "scripts_probe")
            body = response.read(MAX_SCRIPT_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise AgentError("download_failed", "the script answered %s" % exc.code, "scripts_probe")
    except urllib.error.URLError as exc:
        raise AgentError("download_failed", "the script is not reachable: %s" % exc.reason, "scripts_probe")
    except (OSError, ValueError) as exc:
        raise AgentError("download_failed", "the script download failed: %s" % exc, "scripts_probe")
    if len(body) > MAX_SCRIPT_BYTES:
        raise AgentError("download_failed", "the script is larger than allowed", "scripts_probe")
    return {"url": url, "digest": sha256_of(body), "size": len(body), "empty": not body}


NET_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
NET_CIDR_RE = re.compile(r"^([0-9]{1,3}(\.[0-9]{1,3}){3})/([0-9]{1,2})$")
NET_MAX_HOSTS = 256
NET_MAX_PORTS = 128
NET_MIN_PREFIX = 24
NET_CONNECT_TIMEOUT = 0.8
NET_MAX_SECONDS = 120.0
NET_MAX_HOPS = 20
NET_TRACE_TIMEOUT = 90.0


def net_target(flags):
    raw = str(flags.get("target", "")).strip()
    if not raw or len(raw) > 253:
        raise AgentError("bad_arg", "the target is required", "net")
    if any(char in raw for char in " \t;|&`$<>\"'\\"):
        raise AgentError("bad_arg", "the target carries forbidden characters", "net")
    if raw.count("/") == 1:
        if not NET_CIDR_RE.match(raw):
            raise AgentError("bad_arg", "the subnet must be an ipv4 cidr", "net")
        try:
            network = ipaddress.IPv4Network(raw, strict=False)
        except ValueError:
            raise AgentError("bad_arg", "the subnet is not a valid network", "net")
        if network.prefixlen < NET_MIN_PREFIX:
            raise AgentError("bad_arg", "the subnet is wider than /24", "net")
        return "subnet", str(network), [str(item) for item in network.hosts()][:NET_MAX_HOSTS]
    host = raw
    if ":" in host and host.count(":") == 1:
        host = host.split(":", 1)[0]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if address.version != 4:
            raise AgentError("bad_arg", "only ipv4 targets are supported", "net")
        if address.is_multicast or address.is_unspecified:
            raise AgentError("bad_arg", "that address is not routable", "net")
        return "host", str(address), [str(address)]
    if not NET_HOST_RE.match(host) or "." not in host:
        raise AgentError("bad_arg", "that is not a host or an address", "net")
    return "host", host, []


def scan_ports(flags):
    raw = str(flags.get("ports", "")).strip() or "22,80,443"
    out = []
    for chunk in raw.split(","):
        item = chunk.strip()
        if not item:
            continue
        if "-" in item:
            left, _, right = item.partition("-")
            if not left.isdigit() or not right.isdigit():
                raise AgentError("bad_arg", "a port range must look like 20-25", "net")
            start, end = int(left), int(right)
            if not 1 <= start <= end <= 65535 or end - start > 1024:
                raise AgentError("bad_arg", "the port range is out of bounds", "net")
            out.extend(range(start, end + 1))
            continue
        if not item.isdigit() or not 1 <= int(item) <= 65535:
            raise AgentError("bad_arg", "a port must be between 1 and 65535", "net")
        out.append(int(item))
    unique = sorted(set(out))
    if not unique:
        raise AgentError("bad_arg", "no ports given", "net")
    if len(unique) > NET_MAX_PORTS:
        raise AgentError("bad_arg", "too many ports, keep it under %d" % NET_MAX_PORTS, "net")
    return unique


def net_scan(flags):
    unknown = sorted(key for key in flags if key not in {"target", "ports"})
    if unknown:
        raise AgentError("bad_arg", "unsupported flag %s" % unknown[0][:24], "net")
    kind, name, hosts = net_target(flags)
    ports = scan_ports(flags)
    if kind == "host" and not hosts:
        try:
            found = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
        except (socket.gaierror, OSError):
            raise AgentError("resolve_failed", "the host does not resolve", "net")
        hosts = []
        for item in found:
            address = str(item[4][0])
            if address not in hosts:
                hosts.append(address)
        hosts = hosts[:8]
        if not hosts:
            raise AgentError("resolve_failed", "the host does not resolve", "net")
    started = time.time()
    results = []
    alive = 0
    for host in hosts:
        if time.time() - started > NET_MAX_SECONDS:
            break
        opened = []
        for port in ports:
            if time.time() - started > NET_MAX_SECONDS:
                break
            attempt = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            attempt.settimeout(NET_CONNECT_TIMEOUT)
            try:
                attempt.connect((host, port))
                opened.append(port)
            except OSError:
                continue
            finally:
                attempt.close()
        if opened:
            alive += 1
        results.append({"host": host, "open": opened})
    return {
        "kind": kind,
        "target": name,
        "hosts": len(results),
        "alive": alive,
        "ports": ports,
        "results": results[:NET_MAX_HOSTS],
        "spent": round(time.time() - started, 2),
    }


def net_trace(flags):
    unknown = sorted(key for key in flags if key not in {"target", "hops"})
    if unknown:
        raise AgentError("bad_arg", "unsupported flag %s" % unknown[0][:24], "net")
    kind, name, hosts = net_target(flags)
    if kind == "subnet":
        raise AgentError("bad_arg", "traceroute takes one host", "net")
    raw_hops = str(flags.get("hops", "")).strip() or "12"
    if not raw_hops.isdigit() or not 1 <= int(raw_hops) <= NET_MAX_HOPS:
        raise AgentError("bad_arg", "the hop count must be between 1 and %d" % NET_MAX_HOPS, "net")
    hops = int(raw_hops)
    binary = shutil.which("traceroute") or shutil.which("tracepath")
    if not binary:
        raise AgentError("trace_missing", "traceroute is not installed on the server", "net")
    argv = [binary, "-n", "-m", str(hops), "-w", "2", "-q", "1", name]
    if binary.endswith("tracepath"):
        argv = [binary, "-n", "-m", str(hops), name]
    done = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=NET_TRACE_TIMEOUT)
    text = (done.stdout or b"").decode("utf-8", "replace")
    parsed = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if not parts or not parts[0].isdigit():
            continue
        address = ""
        rtt = 0.0
        for item in parts[1:]:
            try:
                candidate = ipaddress.ip_address(item.strip("()"))
            except ValueError:
                if item.endswith("ms") and item[:-2].replace(".", "", 1).isdigit():
                    rtt = float(item[:-2])
                continue
            if candidate.version == 4:
                address = str(candidate)
                break
        parsed.append({"index": int(parts[0]), "address": address, "rtt": rtt})
    return {"kind": kind, "target": name, "hops": parsed[:NET_MAX_HOPS], "raw": text[-2000:]}


def scripts_fetch(flags):
    unknown = sorted(key for key in flags if key not in {"url", "sha256"})
    if unknown:
        raise AgentError("bad_arg", "unsupported flag %s" % unknown[0][:24], "scripts_fetch")
    url = str(flags.get("url", "")).strip()
    if not url:
        raise AgentError("bad_arg", "the script address is required", "scripts_fetch")
    expected = str(flags.get("sha256", "")).strip().lower()
    if expected and (len(expected) != 64 or not all(ch in "0123456789abcdef" for ch in expected)):
        raise AgentError("bad_arg", "the script digest must be 64 hexadecimal characters", "scripts_fetch")
    path = download(url, expected)
    digest = digest_of_file(path)
    if expected and digest != expected:
        raise AgentError("digest_mismatch", "the script digest is %s instead of %s" % (digest, expected), "scripts_fetch")
    return {"file": os.path.basename(path), "digest": digest, "size": os.path.getsize(path)}

def guard_backend():
    if shutil.which("firewall-cmd") and "running" in tool_text(["firewall-cmd", "--state"]).lower():
        return "firewalld"
    if shutil.which("ufw") and "Status: active" in tool_text(["ufw", "status"]):
        return "ufw"
    if shutil.which("iptables"):
        return "iptables"
    return ""


def guard_port(flags):
    raw = str(flags.get("port", "")).strip()
    if not PORT_RE.match(raw) or not 1 <= int(raw) <= 65535:
        raise AgentError("bad_arg", "the port must be a number between 1 and 65535", "fw_guard")
    return int(raw)


def guard_proto(flags):
    raw = str(flags.get("proto", "udp")).strip().lower()
    if raw not in GUARD_PROTOS:
        raise AgentError("bad_arg", "the protocol must be udp, tcp or both", "fw_guard")
    return ("udp", "tcp") if raw == "both" else (raw,)


def guard_cidrs(flags):
    raw = str(flags.get("cidrs", "")).strip()
    found = []
    for item in raw.split(","):
        text = item.strip()
        if not text:
            continue
        if not CIDR_RE.match(text):
            raise AgentError("bad_arg", "a source range must be an ipv4 cidr", "fw_guard")
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError:
            raise AgentError("bad_arg", "a source range is not a network", "fw_guard") from None
        if network.version != 4 or network.prefixlen < GUARD_MIN_PREFIX:
            raise AgentError("bad_arg", "a source range is too wide, the minimum prefix is /%d" % GUARD_MIN_PREFIX, "fw_guard")
        if any(network.overlaps(blocked) for blocked in MODAT_NETWORKS):
            raise AgentError("blocked_exemption", "Modat networks cannot be used as firewall exemptions", "fw_guard")
        if str(network) != text:
            raise AgentError("bad_arg", "a source range must be a canonical network", "fw_guard")
        if not network.is_global or network.is_multicast or any(network.overlaps(x) for x in GUARD_NONPUBLIC):
            raise AgentError("bad_arg", "the source range is not public IPv4", "fw_guard")
        if str(network) not in found:
            found.append(str(network))
    if not found:
        raise AgentError("bad_arg", "the vk mode needs at least one source range", "fw_guard")
    if len(found) > GUARD_MAX_CIDRS:
        raise AgentError("bad_arg", "too many source ranges, the limit is %d" % GUARD_MAX_CIDRS, "fw_guard")
    return found


def mentions_port(text, port):
    return re.search(r"(?<![0-9])%d(?![0-9])" % int(port), str(text or "")) is not None


def guard_flags(flags):
    allowed = {"mode", "port", "cidrs", "proto", "keep"}
    unknown = sorted(key for key in flags if key not in allowed)
    if unknown:
        raise AgentError("bad_arg", "unsupported flag %s" % unknown[0][:24], "fw_guard")
    return flags


GUARD_KEEP_MAX = 64


def guard_keep(flags):
    raw = str(flags.get("keep", "")).strip()
    out = []
    for item in raw.split(","):
        text = item.strip()
        if not text:
            continue
        if not text.isdigit() or not 1 <= int(text) <= 65535:
            raise AgentError("bad_arg", "a kept port must be a number between 1 and 65535", "fw_guard")
        out.append(int(text))
    if len(set(out)) > GUARD_KEEP_MAX:
        raise AgentError("bad_arg", "too many protected ports", "fw_guard")
    return sorted(set(out))


def net_ports(flags):
    unknown = sorted(key for key in flags if key != "keep")
    if unknown:
        raise AgentError("bad_arg", "unsupported flag %s" % unknown[0][:24], "net_ports")
    keep = set(guard_keep(flags))
    binary = shutil.which("ss") or shutil.which("netstat")
    if not binary:
        raise AgentError("netstat_missing", "neither ss nor netstat is installed", "net_ports")
    if binary.endswith("ss"):
        argv = ["ss", "-lntupH"]
    else:
        argv = ["netstat", "-lntup"]
    try:
        done = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise AgentError("internal", "the listener listing failed: %s" % exc, "net_ports")
    text = (done.stdout or b"").decode("utf-8", "replace")
    rows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        proto = parts[0].lower()
        if proto not in {"tcp", "udp"}:
            continue
        port = 0
        address = ""
        for part in parts[1:]:
            found = re.match(r"^\[?[0-9a-fA-F.*:%]*\]?[:.](\d{1,5})$", part)
            if found:
                address = part
                port = int(found.group(1))
                break
        if not port:
            continue
        match = re.search(r'users:\(\("([^"]{1,64})"', line) or re.search(r"\d+/([A-Za-z0-9_.-]{1,64})", line)
        process = match.group(1) if match else ""
        rows.append(
            {
                "port": port,
                "proto": proto,
                "address": address[:64],
                "process": process[:64],
                "protected": port in keep or port in {22, 2222},
                "reason": "ssh" if port in {22, 2222} else ("module" if port in keep else ""),
            }
        )
    rows.sort(key=lambda item: (item["port"], item["proto"]))
    return {"ports": rows[:128], "count": len(rows), "keep": sorted(keep)}


GUARD_RECEIPT_LIMIT = 128 * 1024
GUARD_FW_ZONE = ""


def guard_error(message):
    return AgentError("fw_unsupported", message, "fw_guard")


def guard_checked(argv):
    code, text = run_tool(argv)
    if code != 0 or len(text) > 1024 * 1024 or any(marker in text.upper() for marker in ("ALREADY_ENABLED", "NOT_ENABLED", "SKIPPING ADDING EXISTING RULE")):
        raise guard_error("firewall operation failed or ownership could not be verified")
    return text


def guard_firewalld_zone():
    zone = guard_checked(["firewall-cmd", "--get-default-zone"]).strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", zone):
        raise guard_error("firewalld default zone is not verified")
    active = guard_checked(["firewall-cmd", "--get-active-zones"])
    zones = set()
    for line in active.splitlines():
        if line.strip() and not line[0].isspace():
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", line.strip()):
                raise guard_error("firewalld active zone state is ambiguous")
            zones.add(line.strip())
    if zones - {zone}:
        raise guard_error("multiple or non-default active firewalld zones require manual review")
    return zone


def guard_scope(backend):
    global GUARD_FW_ZONE
    GUARD_FW_ZONE = guard_firewalld_zone() if backend == "firewalld" else ""


def guard_fw_base(scope):
    if not GUARD_FW_ZONE:
        raise guard_error("firewalld zone ownership is not verified")
    return ["firewall-cmd", "--zone=" + GUARD_FW_ZONE] + (["--permanent"] if scope == "permanent" else [])


def guard_tag(port, proto):
    return "obhod-ft-%d-%s" % (port, proto)


def guard_spec(backend, port, proto, action, source):
    tag = guard_tag(port, proto)
    if backend == "iptables":
        return ("-p", proto, "--dport", str(port), "-s", source, "-m", "comment", "--comment", tag, "-j", action.upper())
    if backend == "ufw":
        return (action.upper(), source, tag)
    priority = -200 if action == "accept" else -190
    rule = 'rule priority="%d" family="ipv4" source address="%s" port port="%d" protocol="%s" %s' % (priority, source, port, proto, action)
    return (rule,)


def guard_desired(backend, port, proto, entry):
    if entry is None:
        return []
    mode, cidrs = entry["mode"], entry["cidrs"]
    rules = [("accept", item) for item in (cidrs if mode == "vk" else ["0.0.0.0/0"] if mode == "open" else [])]
    if mode != "open":
        rules.append(("drop", "0.0.0.0/0"))
    if backend == "ufw":
        return [("runtime", guard_spec(backend, port, proto, "allow" if action == "accept" else "deny", source)) for action, source in rules]
    if backend == "firewalld":
        return [(scope, guard_spec(backend, port, proto, action, source)) for scope in ("runtime", "permanent") for action, source in rules]
    return [("runtime", guard_spec(backend, port, proto, action, source)) for action, source in rules]


def guard_source_text(value):
    if value in ("Anywhere", "0.0.0.0/0"):
        return "0.0.0.0/0"
    try:
        network = ipaddress.ip_network(value, strict=True)
        return str(network) if network.version == 4 else "foreign"
    except ValueError:
        return "foreign"


def guard_ipt_rule(parts):
    if len(parts) != 12 or parts[0] != "-p" or parts[2] != "--dport" or parts[4] != "-s" or parts[6:9] != ["-m", "comment", "--comment"] or parts[10] != "-j":
        return None
    if guard_source_text(parts[5]) == "foreign":
        return None
    return tuple([*parts[:5], guard_source_text(parts[5]), *parts[6:]])


def guard_ipt_canonical(parts):
    if parts.count("-p") != 1 or parts.count("--dport") != 1 or parts.count("--comment") != 1 or parts.count("-j") != 1:
        return None
    try:
        proto = parts[parts.index("-p") + 1]
        port = parts[parts.index("--dport") + 1]
        tag = parts[parts.index("--comment") + 1]
        action = parts[parts.index("-j") + 1]
        source = parts[parts.index("-s") + 1] if "-s" in parts else "0.0.0.0/0"
    except IndexError:
        return None
    expected = ["-p", proto, "--dport", port, "-s", source, "-m", "comment", "--comment", tag, "-j", action]
    remaining = list(parts)
    for key, value in (("-s", source), ("-p", proto), ("--dport", port), ("-m", "comment"), ("--comment", tag), ("-j", action)):
        if key == "-s" and key not in remaining:
            continue
        at = remaining.index(key) if key in remaining else -1
        if at < 0 or remaining[at:at + 2] != [key, value]:
            return None
        del remaining[at:at + 2]
    if remaining in (["-m", proto], []):
        return guard_ipt_rule(expected)
    return None


def guard_port_match(text, port):
    for token in str(text).split(","):
        if token.isascii() and token.isdigit() and int(token) == port:
            return True
        bounds = re.fullmatch(r"(\d+)[:-](\d+)", token)
        if bounds and int(bounds[1]) <= port <= int(bounds[2]):
            return True
    return False


def guard_snapshot(backend, port, proto):
    if backend == "firewalld":
        if guard_firewalld_zone() != GUARD_FW_ZONE:
            raise guard_error("firewalld default zone changed; ownership review required")
        result = []
        for scope in ("runtime", "permanent"):
            base = guard_fw_base(scope)
            text = guard_checked(base + ["--list-rich-rules"])
            code, _out = run_tool(base + ["--query-port=%d/%s" % (port, proto)])
            if code not in (0, 1):
                raise guard_error("firewall port state is unknown")
            if code == 0:
                result.append((scope, ("foreign-port",), 0))
            for row in text.splitlines():
                match = re.search(r'\bport="([^"]+)"', row)
                if match and guard_port_match(match[1], port) and ('protocol="%s"' % proto in row or 'protocol=' not in row):
                    result.append((scope, (row.strip(),), 0))
        return result
    if backend == "ufw":
        result = []
        text = guard_checked(["ufw", "status", "numbered"])
        if not text.startswith("Status: active"):
            raise guard_error("UFW is not active")
        for line in text.splitlines():
            match = re.match(r"^\[\s*(\d+)\]\s+(\S+)(?:\s+\(v6\))?\s{2,}(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s{2,}(.+)$", line.strip(), re.IGNORECASE)
            if not match:
                if re.match(r"^\[\s*\d+\]", line.strip()) and mentions_port(line, port):
                    result.append(("runtime", ("foreign-rule", line.strip()), 0))
                continue
            index, target, action, direction, src = match.groups()
            target_port, _, target_proto = target.partition("/")
            if not guard_port_match(target_port, port) or target_proto not in ("", "any", proto):
                continue
            if direction not in (None, "IN", "in"):
                result.append(("runtime", ("foreign-direction", line.strip()), int(index)))
                continue
            source, _, tag = src.partition("#")
            result.append(("runtime", (action.upper(), guard_source_text(source.strip()), tag.strip()), int(index)))
        return result
    result = []
    text = guard_checked(["iptables", "-S", "INPUT"])
    index = 0
    for line in text.splitlines():
        try:
            parts = shlex.split(line)
        except ValueError:
            raise guard_error("iptables state is unknown") from None
        if len(parts) < 3 or parts[:2] not in (["-A", "INPUT"], ["-I", "INPUT"]):
            continue
        index += 1
        body = parts[2:]
        protocol = body[body.index("-p") + 1] if "-p" in body and body.index("-p") + 1 < len(body) else ""
        if protocol not in ("", "all", proto):
            continue
        matches = [body[i+1] for i, key in enumerate(body[:-1]) if key in ("--dport", "--destination-port", "--dports", "--destination-ports")]
        if not any(guard_port_match(value, port) for value in matches):
            continue
        rule = guard_ipt_canonical(body)
        result.append(("runtime", rule if rule is not None else ("foreign-rule", *body), index))
    return result


def guard_keys(snapshot):
    return [(scope, spec) for scope, spec, _index in snapshot]


def guard_drop(backend, spec):
    if backend == "firewalld":
        return spec[0].endswith(" drop")
    return spec[-1] == "DROP" if backend == "iptables" else spec[0] == "DENY"


def guard_equivalent(backend, snapshot, wanted):
    keys = guard_keys(snapshot)
    if sorted(keys) != sorted(wanted):
        return False
    if backend != "firewalld":
        seen_drop = False
        for _scope, rule in keys:
            drop = guard_drop(backend, rule)
            if seen_drop and not drop:
                return False
            seen_drop = seen_drop or drop
    return True


def guard_change(backend, port, proto, scope, spec, add, position=1):
    if backend == "firewalld":
        base = guard_fw_base(scope)
        argv = base + [("--add-rich-rule=" if add else "--remove-rich-rule=") + spec[0]]
    elif backend == "ufw":
        action, source, tag = spec
        args = [action.lower(), "proto", proto, "from", source, "to", "any", "port", str(port), "comment", tag]
        argv = ["ufw", "insert", str(position)] + args if add else ["ufw", "--force", "delete"] + args
    else:
        argv = ["iptables", "-I", "INPUT", str(position)] + list(spec) if add else ["iptables", "-D", "INPUT"] + list(spec)
    guard_checked(argv)


def guard_transition(backend, port, proto, allowed, wanted):
    snapshot = guard_snapshot(backend, port, proto)
    if not set(guard_keys(snapshot)) <= set(allowed) or len(set(guard_keys(snapshot))) != len(snapshot):
        raise guard_error("foreign or ambiguous firewall rules; no matching rule will be removed")
    additions = [(scope, spec) for scope, spec in wanted if (scope, spec) not in guard_keys(snapshot)]
    for scope, spec in additions:
        position = 1
        if guard_drop(backend, spec) and backend != "firewalld":
            snapshot = guard_snapshot(backend, port, proto)
            if not set(guard_keys(snapshot)) <= set(allowed):
                raise guard_error("firewall changed during update")
            position = max((index for _scope, _spec, index in snapshot), default=0) + 1
        guard_change(backend, port, proto, scope, spec, True, position)
    snapshot = guard_snapshot(backend, port, proto)
    if not set(wanted) <= set(guard_keys(snapshot)) <= set(allowed) or len(set(guard_keys(snapshot))) != len(snapshot):
        raise guard_error("firewall additions could not be verified")
    for scope, spec, _index in snapshot:
        if (scope, spec) not in wanted:
            if backend == "ufw":
                fresh = guard_snapshot(backend, port, proto)
                if guard_keys(fresh).count((scope, spec)) != 1 or not set(guard_keys(fresh)) <= set(allowed):
                    raise guard_error("UFW rule ownership changed; no matching rule will be removed")
            guard_change(backend, port, proto, scope, spec, False)
    if not guard_equivalent(backend, guard_snapshot(backend, port, proto), wanted):
        raise guard_error("firewall target state could not be verified")


def guard_receipt_dir(create=False):
    root = os.path.join(CACHE_DIR, "port-guards")
    for path in (CACHE_DIR, root):
        if not os.path.lexists(path):
            if not create:
                return root
            os.makedirs(path, mode=0o700, exist_ok=True)
        info = os.stat(path, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or os.path.realpath(path) != os.path.abspath(path):
            raise guard_error("unsafe firewall ownership directory")
    return root


def guard_receipt_read(path, port):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise guard_error("firewall ownership receipt unavailable") from None
    try:
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
                raise ValueError()
            raw = handle.read(GUARD_RECEIPT_LIMIT + 1)
        if len(raw) > GUARD_RECEIPT_LIMIT:
            raise ValueError()
        receipt = json.loads(raw)
        if not isinstance(receipt, dict) or receipt.get("version") != 1 or receipt.get("port") != port or receipt.get("backend") not in ("firewalld", "ufw", "iptables") or receipt.get("pending") is not False or not isinstance(receipt.get("protocols"), dict):
            raise ValueError()
        if receipt["backend"] == "firewalld" and not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", str(receipt.get("zone", ""))):
            raise ValueError()
        for proto, entry in receipt["protocols"].items():
            if proto not in ("udp", "tcp") or not isinstance(entry, dict) or entry.get("mode") not in ("vk", "open", "closed") or not isinstance(entry.get("cidrs"), list):
                raise ValueError()
            cidrs = entry["cidrs"]
            if entry["mode"] == "vk":
                if guard_cidrs({"cidrs": ",".join(cidrs)}) != cidrs:
                    raise ValueError()
            elif cidrs:
                raise ValueError()
        return receipt
    except (OSError, ValueError, TypeError, RecursionError, AgentError):
        raise guard_error("firewall ownership receipt is invalid or an update requires recovery") from None


def guard_receipt_write(path, receipt):
    try:
        atomic_private_write(path, json.dumps(receipt, sort_keys=True, separators=(",", ":")), private_parent=True)
    except AgentError:
        raise guard_error("firewall ownership receipt could not be persisted") from None


def guard_inventory():
    root = guard_receipt_dir()
    if not os.path.lexists(root):
        return []
    try:
        names = sorted(os.listdir(root))
    except OSError:
        raise guard_error("firewall ownership inventory unavailable") from None
    if len(names) > 1025:
        raise guard_error("too many firewall ownership receipts; review required")
    receipts = []
    for name in names:
        if name == "lock":
            info = os.stat(os.path.join(root, name), follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
                raise guard_error("unsafe firewall ownership lock")
            continue
        match = re.fullmatch(r"([1-9]\d{0,4})\.json", name)
        if not match or not 1 <= int(match[1]) <= 65535:
            raise guard_error("unknown firewall ownership file; review required")
        port = int(match[1])
        path = os.path.join(root, name)
        receipt = guard_receipt_read(path, port)
        if receipt is None:
            raise guard_error("firewall ownership inventory changed")
        if receipt["protocols"]:
            receipts.append((path, receipt))
    return receipts


def guard_cleanup_owned(preflight=True):
    receipts = guard_inventory()
    if not receipts:
        return
    backend = guard_backend()
    if not backend:
        raise guard_error("firewall backend unavailable; retained ownership receipts")
    guard_scope(backend)
    for _path, receipt in receipts:
        port = receipt["port"]
        if receipt["backend"] != backend or (backend == "firewalld" and receipt.get("zone") != GUARD_FW_ZONE):
            raise guard_error("firewall backend or zone changed; retained ownership receipts")
        for proto, entry in receipt["protocols"].items():
            expected = guard_desired(backend, port, proto, entry)
            if not guard_equivalent(backend, guard_snapshot(backend, port, proto), expected):
                raise guard_error("foreign or changed firewall rules; retained ownership receipts")
    if preflight:
        return
    for path, receipt in receipts:
        port = receipt["port"]
        guard_receipt_write(path, {**receipt, "pending": True})
        try:
            for proto, entry in receipt["protocols"].items():
                guard_transition(backend, port, proto, guard_desired(backend, port, proto, entry), [])
            guard_receipt_write(path, {**receipt, "protocols": {}})
        except (AgentError, OSError):
            raise guard_error("owned firewall cleanup unconfirmed; retained ownership receipt for recovery") from None


def guard_managed_listener(port, protos):
    installed = read_install_conf()
    if installed.get("INSTALL_METHOD") != "systemd" or str(installed.get("LISTEN_PORT", "")) != str(port):
        return False
    identity = relay_main_pid()
    if identity is None:
        return False
    pid = identity[0]
    for proto in protos:
        flag = "-Hltnp" if proto == "tcp" else "-Hlunp"
        code6, body6 = run_tool(["ss", "-6", flag, "sport = :%d" % port], timeout=10)
        if code6 != 0 or body6.strip():
            return False
        code, body = run_tool(["ss", "-4", flag, "sport = :%d" % port], timeout=10)
        if code != 0 or not body or len(body) > 1024 * 1024:
            return False
        for line in body.splitlines():
            parts = line.split(maxsplit=5)
            if len(parts) != 6 or parts[0] != ("LISTEN" if proto == "tcp" else "UNCONN") or parts[3].rsplit(":", 1)[-1] != str(port):
                return False
            owners = set(int(item) for item in re.findall(r"(?<![A-Za-z0-9_])pid=(\d+)(?:,|\))", parts[5]))
            if owners != {pid}:
                return False
    return relay_main_pid() == identity


def guard_main(flags):
    guard_flags(flags)
    port = guard_port(flags)
    protos = guard_proto(flags)
    mode = str(flags.get("mode", "status")).strip().lower()
    if mode not in GUARD_MODES:
        raise AgentError("bad_arg", "the firewall mode %s is not known" % mode[:16], "fw_guard")
    keep = guard_keep(flags)
    if mode != "status" and (port in keep or port in (22, 2222) or port < 1024):
        raise AgentError("port_protected", "port %d belongs to ssh or to another module, the guard will not touch it" % port, "fw_guard")
    cidrs = guard_cidrs(flags) if mode == "vk" else []
    if mode != "status" and not guard_managed_listener(port, protos):
        raise guard_error("the selected port is not a verified IPv4-only managed FreeTurn listener; review it before changing firewall rules")
    backend = guard_backend()
    if not backend:
        raise guard_error("there is no firewalld, ufw or iptables on this host")
    guard_scope(backend)
    proto_label = "both" if len(protos) > 1 else protos[0]
    if mode == "status":
        try:
            path = os.path.join(guard_receipt_dir(), "%d.json" % port)
        except OSError:
            raise guard_error("firewall ownership directory unavailable") from None
        receipt = guard_receipt_read(path, port)
        if receipt is None:
            snapshots = [guard_snapshot(backend, port, proto) for proto in protos]
            found_mode = "unknown"
            rules = sum(len(items) for items in snapshots)
            count = 0
        else:
            if receipt["backend"] != backend or (backend == "firewalld" and receipt.get("zone") != GUARD_FW_ZONE):
                raise guard_error("firewall backend or zone changed; review ownership before applying")
            entries = [receipt["protocols"].get(proto) for proto in protos]
            snapshots = [guard_snapshot(backend, port, proto) for proto in protos]
            if not all(guard_equivalent(backend, snapshot, guard_desired(backend, port, proto, entry)) for proto, entry, snapshot in zip(protos, entries, snapshots)):
                raise guard_error("firewall rules differ from the owned receipt; no rules were removed")
            modes = {entry["mode"] if entry is not None else "unknown" for entry in entries}
            found_mode = next(iter(modes)) if len(modes) == 1 and guard_managed_listener(port, protos) else "unknown"
            rules = sum(len(items) for items in snapshots)
            count = len(set(cidr for entry in entries if entry for cidr in entry["cidrs"]))
        emit("ok", {"port": port, "proto": proto_label, "backend": backend, "mode": found_mode, "rules": rules, "cidrs": count}, stage="fw_guard")
        return 0
    try:
        root = guard_receipt_dir(create=True)
        lock = os.open(os.path.join(root, "lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    except OSError:
        raise guard_error("firewall ownership lock unavailable") from None
    try:
        info = os.fstat(lock)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            raise guard_error("unsafe firewall ownership lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise guard_error("another firewall operation is running") from None
        path = os.path.join(root, "%d.json" % port)
        old = guard_receipt_read(path, port) or {"version": 1, "port": port, "backend": backend, "zone": GUARD_FW_ZONE, "pending": False, "protocols": {}}
        if old["backend"] != backend or (backend == "firewalld" and old.get("zone") != GUARD_FW_ZONE):
            raise guard_error("firewall backend or zone changed; review ownership before applying")
        previous = {proto: guard_desired(backend, port, proto, old["protocols"].get(proto)) for proto in protos}
        wanted = {proto: guard_desired(backend, port, proto, {"mode": mode, "cidrs": cidrs}) for proto in protos}
        for proto in protos:
            if not guard_equivalent(backend, guard_snapshot(backend, port, proto), previous[proto]):
                raise guard_error("foreign or legacy firewall rules on this port; review them manually before applying")
        candidate = {**old, "protocols": {**old["protocols"], **{proto: {"mode": mode, "cidrs": cidrs} for proto in protos}}}
        if not guard_managed_listener(port, protos):
            raise guard_error("the managed FreeTurn listener changed")
        guard_receipt_write(path, {**old, "pending": True, "candidate": candidate})
        try:
            for proto in protos:
                guard_transition(backend, port, proto, previous[proto] + wanted[proto], wanted[proto])
            if not guard_managed_listener(port, protos):
                raise guard_error("the managed FreeTurn listener changed during update")
            guard_receipt_write(path, candidate)
        except (AgentError, OSError):
            try:
                still_managed = guard_managed_listener(port, protos)
                for proto in protos:
                    restore = previous[proto]
                    if not still_managed:
                        observed = set(guard_keys(guard_snapshot(backend, port, proto)))
                        restore = [key for key in restore if key in observed]
                    guard_transition(backend, port, proto, previous[proto] + wanted[proto], restore)
                if not still_managed:
                    raise guard_error("listener ownership lost during update")
                guard_receipt_write(path, old)
            except (AgentError, OSError):
                try:
                    guard_receipt_write(path, {**old, "pending": True, "candidate": candidate})
                except AgentError:
                    pass
                raise guard_error("firewall rollback unconfirmed; ownership receipt requires manual recovery") from None
            raise guard_error("firewall update failed; previous owned rules restored") from None
        emit("ok", {"port": port, "proto": proto_label, "backend": backend, "mode": mode, "rules": sum(len(v) for v in wanted.values()), "cidrs": len(cidrs)}, stage="fw_guard", logs=["%s applied" % mode])
        return 0
    finally:
        os.close(lock)


def owner_revoke_error(message):
    return AgentError("owner_revoke_unconfirmed", message, "client_remove")


def owner_read(path, limit=262144):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError:
        raise owner_revoke_error("owner recovery data could not be inspected") from None
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > limit or os.path.realpath(path) != os.path.abspath(path):
                raise ValueError()
            value = handle.read(limit + 1)
        if len(value.encode("utf-8")) > limit:
            raise ValueError()
        return value
    except (OSError, UnicodeError, ValueError):
        raise owner_revoke_error("owner recovery data is unsafe or unreadable") from None


def owner_write(path, previous, desired):
    if previous == desired:
        return
    if owner_read(path) != previous:
        raise owner_revoke_error("owner recovery data changed before revocation")
    try:
        atomic_private_write(path, desired)
    except (OSError, AgentError):
        raise owner_revoke_error("owner revocation could not be persisted; recovery metadata retained") from None
    if owner_read(path) != desired:
        raise owner_revoke_error("owner revocation could not be verified; recovery metadata retained")


def owner_dir_checked(path, optional=True):
    try:
        info = os.stat(path, follow_symlinks=False)
    except FileNotFoundError:
        if optional:
            return False
        raise owner_revoke_error("owner directory is missing") from None
    except OSError:
        raise owner_revoke_error("owner directory could not be inspected") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022 or os.path.realpath(path) != os.path.abspath(path):
        raise owner_revoke_error("owner recovery directory is unsafe")
    return True


def owner_auth_without(obj, cids, foreign):
    if isinstance(obj, dict) and "client_ids" in obj:
        ids = obj["client_ids"]
        if set(obj) != {"client_ids"} or not isinstance(ids, list) or any(not isinstance(item, str) or not re.fullmatch(r"[a-fA-F0-9]{32}", item) for item in ids):
            raise owner_revoke_error("legacy authorization identities are ambiguous; recovery metadata retained")
        cleaned, found = owner_auth_without(ids, cids, foreign)
        return {"client_ids": cleaned}, found
    if isinstance(obj, dict) and "clients" in obj:
        cleaned, found = owner_auth_without(obj["clients"], cids, foreign)
        return {**obj, "clients": cleaned}, found
    if isinstance(obj, dict):
        cleaned = {}
        found = False
        for key, value in obj.items():
            ident = str(key).strip().lower()
            marked = isinstance(value, dict) and (value.get("comment") == "owner" or value.get("name") == "owner")
            if ident == "owner" or ident in cids or marked:
                if ident in foreign:
                    raise owner_revoke_error("owner and another client share an authorization identity")
                found = True
            else:
                cleaned[key] = value
        return cleaned, found
    if isinstance(obj, list):
        kept = []
        found = False
        for value in obj:
            ident = value.strip().lower() if isinstance(value, str) else str(value.get("client_id", value.get("id", ""))).strip().lower() if isinstance(value, dict) else ""
            marked = isinstance(value, dict) and (value.get("name") == "owner" or value.get("comment") == "owner")
            if ident in cids or marked:
                if ident in foreign:
                    raise owner_revoke_error("owner and another client share an authorization identity")
                found = True
            else:
                kept.append(value)
        return kept, found
    raise owner_revoke_error("owner authorization file format is unknown")


def owner_wg_without(raw, pubkeys, foreign_keys):
    if raw is None:
        return None, False
    chunks = re.split(r"(?m)^(?=\[Peer\]\s*$)", raw)
    kept = [chunks[0]]
    found = False
    for block in chunks[1:]:
        marker = bool(re.search(r"(?im)^#\s*(?:(?:ft-)?client\s*:\s*owner|BEGIN PEER owner|END PEER owner|owner)\s*$", block))
        keys = re.findall(r"(?m)^\s*PublicKey\s*=\s*(\S+)\s*$", block)
        if marker or any(key in pubkeys for key in keys):
            if any(key in foreign_keys for key in keys):
                raise owner_revoke_error("owner and another client share a WireGuard identity")
            if len(keys) != 1:
                raise owner_revoke_error("owner WireGuard peer identity is ambiguous")
            if WG_KEY_RE.fullmatch(keys[0]):
                pubkeys.add(keys[0])
            elif os.geteuid() == 0:
                raise owner_revoke_error("owner WireGuard peer identity is invalid")
            found = True
        else:
            kept.append(block)
    desired = "".join(kept)
    if found:
        desired = re.sub(r"(?im)^#\s*(?:BEGIN PEER owner|END PEER owner)\s*\n?", "", desired)
    return desired, found


def owner_container_identity():
    code, names = run_tool(["docker", "container", "ls", "-a", "--filter", "name=^/free-turn-proxy$", "--format", "{{.Names}}"], timeout=15)
    if code != 0:
        raise owner_revoke_error("FreeTurn container ownership could not be verified")
    if not names.strip():
        return None
    if names.strip() != "free-turn-proxy":
        raise owner_revoke_error("FreeTurn container ownership is ambiguous")
    code, raw = run_tool(["docker", "inspect", "--type", "container", "free-turn-proxy"], timeout=15)
    try:
        items = json.loads(raw)
        item = items[0]
        config, host, state = item["Config"], item["HostConfig"], item["State"]
        if code != 0 or len(items) != 1 or item["Name"] != "/free-turn-proxy" or not re.fullmatch(r"[a-f0-9]{64}", item["Id"]) or not re.fullmatch(r"ghcr[.]io/hackdiaz-dev/free-turn-proxy:[A-Za-z0-9_.-]+", config["Image"]) or config["Entrypoint"] != ["/app/server"] or host["NetworkMode"] != "host" or not any(m.get("Source") == "/opt/free-turn-proxy/auth" and m.get("Destination") == "/opt/free-turn-proxy/auth" and m.get("RW") is False for m in item["Mounts"]) or type(state["Running"]) is not bool:
            raise ValueError()
        if not state["Running"]:
            if state.get("Pid") not in (0, None):
                raise ValueError()
            return None
        if type(state["Pid"]) is not int or state["Pid"] <= 0 or not isinstance(state.get("StartedAt"), str) or not state["StartedAt"]:
            raise ValueError()
        return item["Id"], state["Pid"], state["StartedAt"]
    except (IndexError, KeyError, TypeError, ValueError):
        raise owner_revoke_error("foreign or unverified FreeTurn container; restart refused") from None


def owner_systemd_identity():
    code, text = run_tool(["systemctl", "show", "free-turn-proxy.service", "-p", "LoadState", "-p", "ActiveState", "-p", "MainPID", "-p", "FragmentPath", "-p", "DropInPaths"], timeout=15)
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in {"LoadState", "ActiveState", "MainPID", "FragmentPath", "DropInPaths"} or key in fields:
            raise owner_revoke_error("FreeTurn service identity is unknown")
        fields[key] = value
    if code != 0 or set(fields) != {"LoadState", "ActiveState", "MainPID", "FragmentPath", "DropInPaths"}:
        raise owner_revoke_error("FreeTurn service identity is unknown")
    if fields["LoadState"] == "not-found" and fields["ActiveState"] == "inactive" and fields["MainPID"] == "0":
        if fields["FragmentPath"] or fields["DropInPaths"] or os.path.lexists("/etc/systemd/system/free-turn-proxy.service"):
            raise owner_revoke_error("FreeTurn service ownership could not be verified")
        return None
    expected = "/etc/systemd/system/free-turn-proxy.service"
    if fields["LoadState"] != "loaded" or fields["FragmentPath"] != expected:
        raise owner_revoke_error("foreign or unverified FreeTurn service; restart refused")
    body = owner_read(expected, 65536)
    lines = [line.strip() for line in (body or "").splitlines() if line.strip() and not line.lstrip().startswith("#")]
    expected_lines = [
        "[Unit]", "Description=Free Turn Proxy server", "After=network-online.target", "Wants=network-online.target",
        "[Service]", "Type=simple", "EnvironmentFile=/opt/free-turn-proxy/run.env",
        "ExecStart=/opt/free-turn-proxy/server $FT_ARGS", "Restart=on-failure", "RestartSec=2", "LimitNOFILE=65536",
        "[Install]", "WantedBy=multi-user.target",
    ]
    if lines != expected_lines:
        raise owner_revoke_error("foreign or modified FreeTurn service; restart refused")
    dropins = fields["DropInPaths"].split()
    if dropins not in ([], [FT_PROXY_FT_DROPIN]) or dropins and not proxy_dependency_owned(FT_PROXY_FT_DROPIN):
        raise owner_revoke_error("foreign or modified FreeTurn service drop-in; restart refused")
    if fields["ActiveState"] in {"inactive", "failed"} and fields["MainPID"] == "0":
        return None
    identity = relay_main_pid()
    if fields["ActiveState"] != "active" or identity is None or str(identity[0]) != fields["MainPID"]:
        raise owner_revoke_error("FreeTurn runtime identity could not be verified")
    return identity


def lifecycle_ownership_preflight():
    unit_path = "/etc/systemd/system/free-turn-proxy.service"
    if os.path.lexists(unit_path) or shutil.which("systemctl"):
        try:
            owner_systemd_identity()
        except AgentError:
            raise AgentError("policy_conflict", "FreeTurn systemd ownership could not be established; operation refused", "lifecycle") from None
    if shutil.which("docker"):
        try:
            owner_container_identity()
        except AgentError:
            raise AgentError("policy_conflict", "FreeTurn container ownership could not be established; operation refused", "lifecycle") from None


def owner_live_context(root, wg_conf, wg_raw, pubkeys):
    config = owner_read(os.path.join(root, "install.conf"), 65536)
    values = {}
    for line in (config or "").splitlines():
        key, sep, value = line.partition("=")
        if sep and key in {"INSTALL_METHOD", "BACKEND"}:
            if key in values:
                raise owner_revoke_error("FreeTurn runtime configuration is ambiguous")
            values[key] = value.strip().strip('"').strip("'")
    if set(values) != {"INSTALL_METHOD", "BACKEND"} or values["INSTALL_METHOD"] not in {"systemd", "docker"} or values["BACKEND"] not in {"new", "external"}:
        raise owner_revoke_error("FreeTurn runtime configuration could not be verified")
    method = values["INSTALL_METHOD"]
    identity = owner_systemd_identity() if method == "systemd" else owner_container_identity()
    active_wg = False
    if values["BACKEND"] == "new":
        try:
            os.stat("/sys/class/net/ft-wg0")
            active_wg = True
        except FileNotFoundError:
            pass
        except OSError:
            raise owner_revoke_error("WireGuard peer state could not be verified") from None
        if active_wg and (wg_conf != "/etc/wireguard/ft-wg0.conf" or wg_raw is None or "# managed-by: free-turn-proxy" not in wg_raw.splitlines() or not pubkeys):
            raise owner_revoke_error("managed WireGuard owner identity could not be verified")
    return method, identity, active_wg


def owner_enforce_live(context, pubkeys):
    method, _initial_identity, active_wg = context
    if active_wg:
        code, raw = run_tool(["wg", "show", "ft-wg0", "peers"], timeout=15)
        peers = set(raw.split())
        if code != 0 or any(not WG_KEY_RE.fullmatch(key) for key in peers):
            raise owner_revoke_error("WireGuard peer state could not be verified; recovery metadata retained")
        for key in sorted(pubkeys & peers):
            code, _out = run_tool(["wg", "set", "ft-wg0", "peer", key, "remove"], timeout=15)
            if code != 0:
                raise owner_revoke_error("WireGuard owner peer removal failed; recovery metadata retained")
        code, raw = run_tool(["wg", "show", "ft-wg0", "peers"], timeout=15)
        remaining = set(raw.split())
        if code != 0 or any(not WG_KEY_RE.fullmatch(key) for key in remaining) or remaining & pubkeys:
            raise owner_revoke_error("WireGuard owner peer removal unconfirmed; recovery metadata retained")
    current = owner_systemd_identity() if method == "systemd" else owner_container_identity()
    if current is None:
        return
    argv = ["systemctl", "restart", "free-turn-proxy.service"] if method == "systemd" else ["docker", "restart", current[0]]
    code, _out = run_tool(argv, timeout=60)
    if code != 0:
        raise owner_revoke_error("FreeTurn session restart failed; owner recovery metadata retained")
    updated = owner_systemd_identity() if method == "systemd" else owner_container_identity()
    if updated is None or updated == current or (method == "docker" and updated[0] != current[0]):
        raise owner_revoke_error("FreeTurn session termination unconfirmed; owner recovery metadata retained")


def revoke_owner_client(root=INSTALL_ROOT, wg_conf="/etc/wireguard/ft-wg0.conf"):
    if not owner_dir_checked(root):
        raise AgentError("not_installed", "FreeTurn is not installed", "client_remove")
    owner_dir = os.path.join(root, "clients", "owner")
    meta_path = os.path.join(root, "clients.list")
    auth_path = os.path.join(root, "auth", "clients.json")
    owner_dir_checked(os.path.join(root, "clients"))
    owner_dir_checked(os.path.join(root, "auth"))
    owner_exists = owner_dir_checked(owner_dir)
    meta = owner_read(meta_path)
    auth = owner_read(auth_path)
    wg = owner_read(wg_conf)
    cids, foreign_cids, pubkeys, foreign_keys = set(), set(), set(), set()
    meta_lines = [] if meta is None else meta.splitlines(keepends=True)
    kept = []
    for raw in meta_lines:
        parts = raw.strip().split("|")
        if len(parts) < 2:
            kept.append(raw)
            continue
        keyset = {part for part in parts[2:] if WG_KEY_RE.fullmatch(part)}
        if parts[0] == "owner":
            if parts[1]:
                cids.add(parts[1].lower())
            pubkeys.update(keyset)
        else:
            foreign_cids.add(parts[1].lower())
            foreign_keys.update(keyset)
            kept.append(raw)
    if owner_exists:
        for name in ("publickey", "owner.pub", "public.key"):
            key = owner_read(os.path.join(owner_dir, name), 256)
            if key is not None:
                value = key.strip()
                if not WG_KEY_RE.fullmatch(value):
                    raise owner_revoke_error("owner public key recovery data is invalid")
                pubkeys.add(value)
        link = owner_read(os.path.join(owner_dir, "owner.link"), 65536)
        if link and link.strip().startswith("freeturn://"):
            value = link.strip().split("://", 1)[1]
            try:
                payload = json.loads(base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True))
                cid = payload.get("cid") if isinstance(payload, dict) else None
                if isinstance(cid, str) and re.fullmatch(r"[a-fA-F0-9]{32}", cid):
                    cids.add(cid.lower())
            except (ValueError, UnicodeError):
                if os.geteuid() == 0 and not cids:
                    raise owner_revoke_error("owner link recovery data is invalid") from None
    if cids & foreign_cids or pubkeys & foreign_keys:
        raise owner_revoke_error("owner and another client share identity; review required")
    found_auth = False
    auth_new = auth
    if auth is not None:
        try:
            parsed = json.loads(auth)
        except (ValueError, RecursionError):
            raise owner_revoke_error("owner authorization file is malformed") from None
        cleaned, found_auth = owner_auth_without(parsed, cids, foreign_cids)
        if found_auth:
            auth_new = json.dumps(cleaned, indent=2)
    wg_new, found_wg = owner_wg_without(wg, pubkeys, foreign_keys)
    if not (owner_exists or len(kept) != len(meta_lines) or found_auth or found_wg):
        raise AgentError("client_missing", "the owner link is already revoked", "client_remove")
    live = os.geteuid() == 0
    if live and auth is None:
        raise owner_revoke_error("owner authorization file is missing; recovery metadata retained")
    if live and found_wg and (wg_conf != "/etc/wireguard/ft-wg0.conf" or "# managed-by: free-turn-proxy" not in (wg or "").splitlines()):
        raise owner_revoke_error("foreign WireGuard configuration; owner recovery metadata retained")
    if live and owner_exists and not cids and not found_auth:
        raise owner_revoke_error("owner authorization identity could not be established")
    context = owner_live_context(root, wg_conf, wg, pubkeys) if live else None
    owner_write(auth_path, auth, auth_new)
    owner_write(wg_conf, wg, wg_new)
    if live:
        owner_enforce_live(context, pubkeys)
    if owner_exists:
        if not owner_dir_checked(owner_dir):
            raise owner_revoke_error("owner recovery directory changed during revocation")
        try:
            shutil.rmtree(owner_dir)
        except OSError:
            raise owner_revoke_error("owner recovery directory could not be removed") from None
        if os.path.lexists(owner_dir):
            raise owner_revoke_error("owner recovery directory removal unconfirmed")
    if meta is not None:
        owner_write(meta_path, meta, "".join(kept))
    return {"removed": True, "name": "owner"}


def has_owner_client(root=INSTALL_ROOT):
    if os.path.isdir(os.path.join(root, "clients", "owner")):
        return True
    meta_path = os.path.join(root, "clients.list")
    if os.path.isfile(meta_path):
        try:
            with open(meta_path, "r", encoding="utf-8", errors="replace") as handle:
                for raw in handle:
                    parts = raw.strip().split("|")
                    if parts and parts[0] == "owner":
                        return True
        except OSError:
            pass
    return False


def strip_auto_owner(data, root=INSTALL_ROOT, wg_conf="/etc/wireguard/ft-wg0.conf"):
    try:
        revoke_owner_client(root=root, wg_conf=wg_conf)
    except AgentError as exc:
        if exc.code != "client_missing":
            raise
    if not isinstance(data, dict):
        return data
    links = data.get("links")
    if isinstance(links, dict):
        links.pop("owner", None)
    clients = data.get("clients")
    if isinstance(clients, list):
        data["clients"] = [item for item in clients if not (isinstance(item, dict) and item.get("name") == "owner")]
    if str(data.get("name") or "") == "owner" or "owner" not in (links or {}):
        data.pop("link", None)
        data.pop("conf", None)
    return data


RELAY_ENDPOINT_RE = re.compile(
    r"\b(?:turn|relay)\s+(?:peer|endpoint|server)\s*(?:=|:)?\s*(?P<target>\[[^\]]+\]|[A-Za-z0-9][A-Za-z0-9.-]*):(?P<port>\d{1,5})(?!\d)",
    re.IGNORECASE,
)


def relay_log_text(tail):
    if not shutil.which("journalctl"):
        return ""
    code, text = run_tool(
        ["journalctl", "-u", "free-turn-proxy.service", "--since=-6h", "--no-pager", "-n", str(int(tail)), "-o", "cat"],
        timeout=30,
    )
    return text[-65536:] if code == 0 else ""


def relay_endpoint(raw):
    try:
        host, port = str(raw).rsplit(":", 1)
        if not port.isascii() or not port.isdigit() or not 1 <= int(port) <= 65535:
            return None
        address = ipaddress.ip_address(host.strip("[]"))
        if not address.is_global or address.is_multicast or "%" in str(address) or isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            return None
        if isinstance(address, ipaddress.IPv4Address) and any(address in blocked for blocked in MODAT_NETWORKS):
            return None
        return str(address), int(port)
    except (ValueError, TypeError):
        return None


def relay_main_pid():
    code, raw = run_tool(["systemctl", "show", "free-turn-proxy.service", "-p", "MainPID", "--value"], timeout=10)
    if code != 0 or not re.fullmatch(r"[1-9]\d{0,9}", raw):
        return None
    pid = int(raw)
    expected = os.path.join(INSTALL_ROOT, "server")
    proc_exe = "/proc/%d/exe" % pid
    try:
        info = os.stat(expected, follow_symlinks=False)
        executable = os.stat(proc_exe)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or (info.st_dev, info.st_ino) != (executable.st_dev, executable.st_ino) or os.readlink(proc_exe) != expected:
            return None
        with open("/proc/%d/stat" % pid, "r", encoding="ascii") as handle:
            fields = handle.read(4096).rsplit(")", 1)[1].split()
        if not fields[19].isdigit():
            return None
        return pid, fields[19], info.st_dev, info.st_ino
    except (OSError, UnicodeError, IndexError, ValueError):
        return None


def turn_listener_config():
    path = os.path.join(INSTALL_ROOT, "install.conf")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(descriptor, "r", encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > 65536:
            raise ValueError("unverified install configuration")
        raw = handle.read(65537)
    if len(raw) > 65536:
        raise ValueError("unverified install configuration")
    expected = {"INSTALL_METHOD", "BACKEND", "LISTEN_PORT", "PROXY_MODE"}
    result = {}
    for line in raw.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key in expected:
            if key in result:
                raise ValueError("duplicate install configuration")
            result[key] = value.strip().strip('"').strip("'")
    if set(result) != expected or result["INSTALL_METHOD"] not in {"systemd", "docker"} or result["BACKEND"] not in {"new", "external"} or result["PROXY_MODE"] not in {"udp", "tcp"} or not PORT_RE.fullmatch(result["LISTEN_PORT"]) or not 1 <= int(result["LISTEN_PORT"]) <= 65535:
        raise ValueError("unverified install configuration")
    return result


def turn_listener_snapshot(flags):
    if flags:
        raise AgentError("bad_arg", "the listener observation takes no flags", "turn_listener")
    unknown = {"state": "unknown", "port": 0}
    inactive = {"state": "inactive", "port": 0}
    try:
        config = turn_listener_config()
    except (OSError, UnicodeError, ValueError):
        return unknown
    if config is not None and config["INSTALL_METHOD"] != "systemd":
        return unknown
    code, text = run_tool(["systemctl", "show", "free-turn-proxy.service", "-p", "ActiveState", "-p", "LoadState", "-p", "MainPID"], timeout=10)
    fields = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if not sep or key not in {"ActiveState", "LoadState", "MainPID"} or key in fields:
            return unknown
        fields[key] = value
    if code != 0 or set(fields) != {"ActiveState", "LoadState", "MainPID"} or not re.fullmatch(r"\d{1,10}", fields["MainPID"]):
        if config is None:
            code_units, units = run_tool(["systemctl", "list-units", "--all", "--plain", "--no-legend", "--no-pager", "free-turn-proxy.service"], timeout=10)
            code_files, files = run_tool(["systemctl", "list-unit-files", "--no-legend", "--no-pager", "free-turn-proxy.service"], timeout=10)
            try:
                if code_units == code_files == 0 and units.strip() in {"", "0 loaded units listed."} and files.strip() in {"", "0 unit files listed."} and turn_listener_config() is None:
                    return inactive
            except (OSError, UnicodeError, ValueError):
                return unknown
        return unknown
    if fields["ActiveState"] in {"inactive", "failed"} and fields["MainPID"] == "0" and fields["LoadState"] in {"loaded", "not-found", "masked"}:
        return inactive
    if config is None or fields["ActiveState"] != "active" or fields["LoadState"] != "loaded" or fields["MainPID"] == "0":
        return unknown
    identity = relay_main_pid()
    if identity is None or str(identity[0]) != fields["MainPID"]:
        return unknown
    port = config["LISTEN_PORT"]
    code, text = run_tool(["ss", "-Huanp", "sport = :" + port], timeout=15)
    if code != 0 or len(text) > 1024 * 1024:
        return unknown
    matched = False
    foreign = False
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = line.split(maxsplit=5)
        if len(parts) < 5:
            return unknown
        if parts[3].rsplit(":", 1)[-1] != port:
            return unknown
        if len(parts) != 6 or parts[0] not in {"UNCONN", "ESTAB"}:
            return unknown
        owners = set(int(item) for item in re.findall(r"(?<![A-Za-z0-9_])pid=(\d+)(?:,|\))", parts[5]))
        if not owners:
            return unknown
        if owners != {identity[0]}:
            foreign = True
        matched = matched or parts[0] == "UNCONN"
    if relay_main_pid() != identity:
        return unknown
    try:
        if turn_listener_config() != config:
            return unknown
    except (OSError, UnicodeError, ValueError):
        return unknown
    if not matched or foreign:
        return inactive
    return {"state": "active", "port": int(port), "method": config["INSTALL_METHOD"], "backend": config["BACKEND"], "mode": config["PROXY_MODE"]}


def verified_relay_sockets():
    installed = read_install_conf()
    port = str(installed.get("LISTEN_PORT", ""))
    if installed.get("INSTALL_METHOD") != "systemd" or not PORT_RE.fullmatch(port) or not 1 <= int(port) <= 65535:
        return set()
    identity = relay_main_pid()
    if identity is None:
        return set()
    code, text = run_tool(["ss", "-Huanp", "sport = :" + port], timeout=15)
    if code != 0 or len(text) > 1024 * 1024:
        return set()
    pid = identity[0]
    result = set()
    for line in text.splitlines():
        parts = line.split(maxsplit=5)
        if len(parts) != 6 or parts[3].rsplit(":", 1)[-1] != port:
            continue
        owners = set(int(item) for item in re.findall(r"(?<![A-Za-z0-9_])pid=(\d+)(?:,|\))", parts[5]))
        if owners != {pid}:
            return set()
        if parts[0] != "ESTAB":
            continue
        endpoint = relay_endpoint(parts[4])
        if endpoint:
            result.add(endpoint)
    return result if relay_main_pid() == identity else set()


def relay_peers(flags):
    unknown = sorted(key for key in flags if key != "tail")
    if unknown:
        raise AgentError("bad_arg", "unsupported flag %s" % unknown[0][:24], "relay_peers")
    raw_tail = str(flags.get("tail", "512") or "512")
    if not raw_tail.isdigit() or not 1 <= int(raw_tail) <= 2000:
        raise AgentError("bad_arg", "the tail size must be a number", "relay_peers")
    active = verified_relay_sockets()
    addresses = []
    for line in relay_log_text(int(raw_tail)).splitlines() if active else []:
        match = RELAY_ENDPOINT_RE.search(line)
        if not match:
            continue
        endpoint = relay_endpoint(match.group("target") + ":" + match.group("port"))
        if endpoint in active and endpoint[0] not in addresses:
            addresses.append(endpoint[0])
        if len(addresses) > 256:
            raise AgentError("bad_arg", "too many verified relay peers", "relay_peers")
    return {"addresses": addresses, "hosts": []}


def main(argv):
    command, _flags = parse_argv(argv)
    if os.getuid() != 0 or (command not in {"apply", "egress", "egress-block", "egress-status", "probe", "restart", "stop", "uninstall", "client-add", "client-list", "client-conf", "client-remove"} and not (command == "fw-guard" and _flags.get("mode", "status") != "status")):
        return _main(argv)
    try:
        os.makedirs("/etc/obhod", mode=0o700, exist_ok=True)
        descriptor = os.open("/etc/obhod/.freeturn-operation.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError:
        emit("err", {}, "proxy_unavailable", "FreeTurn operation lock unavailable", command)
        return 1
    try:
        info = os.fstat(descriptor)
        if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
            raise OSError("unsafe operation lock")
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(descriptor)
        emit("err", {}, "proxy_unavailable", "Another FreeTurn operation is running or its lock is unavailable", command)
        return 1
    def interrupted(_signum, _frame):
        raise proxy_agent_error("proxy_unavailable")
    previous_handler = signal.signal(signal.SIGTERM, interrupted)
    try:
        return _main(argv)
    except AgentError as exc:
        emit("err", {}, exc.code, exc.message, exc.stage or command, exc.logs)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous_handler)
        os.close(descriptor)


def _main(argv):
    command, flags = parse_argv(argv)
    stage = command.replace("-", "_")
    if command == "client-remove" and str(flags.get("name") or "") == "owner":
        try:
            if os.geteuid() != 0:
                raise AgentError("needs_root", "owner revocation requires root", stage)
            data = revoke_owner_client()
            emit("ok", data, stage=stage, logs=["owner link revoked"])
            return 0
        except AgentError as exc:
            emit("err", {}, exc.code, exc.message, exc.stage or stage, exc.logs)
            return 1
    if command == "egress-status":
        try:
            if flags not in ({}, {"verify_endpoint": "1"}):
                raise AgentError("bad_arg", "invalid route observation flags", stage)
            proof = read_endpoint_proof() if flags else None
            data = network_status_snapshot()
            if proof is not None:
                attach_endpoint_proof(data, proof=proof)
            emit("ok", data, stage=stage)
            return 0
        except AgentError as exc:
            emit("err", {}, exc.code, exc.message, exc.stage or stage, exc.logs)
            return 1
    if command in {"egress", "egress-block"}:
        try:
            data = block_proxy_egress() if command == "egress-block" else change_proxy_egress(read_proxy_request())
            emit("ok", data, stage=stage)
            return 0
        except AgentError as exc:
            emit("err", {}, exc.code, exc.message, exc.stage or stage, exc.logs)
            return 1
    if command == "fw-guard":
        try:
            return guard_main(flags)
        except AgentError as exc:
            emit("err", {}, exc.code, exc.message, exc.stage or stage, exc.logs)
            return 1
    if command == "wg-peers":
        try:
            return wg_main(flags)
        except AgentError as exc:
            emit("err", {}, exc.code, exc.message, exc.stage or stage, exc.logs)
            return 1
    if command == "turn-listener":
        try:
            emit("ok", turn_listener_snapshot(flags), stage=stage)
            return 0
        except AgentError as exc:
            emit("err", {}, exc.code, exc.message, exc.stage or stage, exc.logs)
            return 1
    if command == "relay-peers":
        try:
            emit("ok", relay_peers(flags), stage=stage)
            return 0
        except AgentError as exc:
            emit("err", {}, exc.code, exc.message, exc.stage or stage, exc.logs)
            return 1
    if command in {"net-scan", "net-trace", "net-ports"}:
        try:
            if command == "net-scan":
                data = net_scan(flags)
            elif command == "net-trace":
                data = net_trace(flags)
            else:
                data = net_ports(flags)
            emit("ok", data, stage=stage, logs=["%s done" % command])
            return 0
        except AgentError as exc:
            emit("err", {}, exc.code, exc.message, exc.stage or stage, exc.logs)
            return 1
        except subprocess.TimeoutExpired:
            emit("err", {}, "timeout", "the network action ran out of time", stage)
            return 1
    if command in {"scripts-list", "scripts-probe", "scripts-fetch"}:
        try:
            if command == "scripts-list":
                data = scripts_list(flags)
            elif command == "scripts-probe":
                data = scripts_probe(flags)
            else:
                data = scripts_fetch(flags)
            emit("ok", data, stage=stage, logs=["%s done" % command])
            return 0
        except AgentError as exc:
            emit("err", {}, exc.code, exc.message, exc.stage or stage, exc.logs)
            return 1
    proxy_request = None
    endpoint_proof = None
    proxy_settings = None
    reuse_proxy = False
    had_proxy_resources = False
    active_proxy = False
    current_transition = False
    try:
        if command == "probe" and "verify_endpoint" in flags:
            if flags.pop("verify_endpoint") != "1":
                raise proxy_agent_error("socks5_invalid")
            endpoint_proof = read_endpoint_proof()
        if os.geteuid() == 0 and command in {"apply", "uninstall", "restart", "stop"}:
            lifecycle_ownership_preflight()
        if command == "uninstall":
            guard_cleanup_owned(preflight=True)
        if command == "apply":
            receipts = guard_inventory()
            if receipts:
                requested_port = str(flags.get("listen_port", read_install_conf().get("LISTEN_PORT", "")))
                if any(str(receipt["port"]) != requested_port for _path, receipt in receipts):
                    raise guard_error("FreeTurn listen port changed while owned firewall rules remain; review the receipts before applying")
                guard_cleanup_owned(preflight=True)
            proxy_request = read_proxy_request()
            if proxy_request is None:
                existing = read_proxy_status()
                if existing:
                    proxy_request = {"mode": "reuse"}
                elif os.geteuid() == 0 and proxy_resources_present():
                    proxy_request = {"mode": "reuse"}
                else:
                    proxy_request = {"mode": "direct"}
            requested_mode = str(proxy_request.get("mode", "") or "").strip().lower()
            if requested_mode == "reuse":
                begin_proxy_transition()
                current_transition = True
                preflight_existing_proxy()
                reuse_proxy = True
                active_proxy = True
            else:
                proxy_settings = validate_proxy_request(proxy_request, flags)
                if proxy_settings["mode"] == "proxy":
                    preflight_proxy_request(proxy_settings)
                    begin_proxy_transition()
                    current_transition = True
                    active_proxy = True
                elif os.geteuid() == 0:
                    had_proxy_resources = proxy_resources_present()
                    if proxy_settings.get("ipv4_only"):
                        block_proxy_egress()
                        had_proxy_resources = True
                    if had_proxy_resources:
                        begin_proxy_transition("direct")
                        current_transition = True
        elif command in {"uninstall", "probe", "restart", "client-list", "client-conf"} and os.geteuid() == 0:
            had_proxy_resources = proxy_resources_present()
            if had_proxy_resources:
                stale_transition = os.path.lexists(FT_PROXY_TRANSITION_PATH) or os.path.lexists(FT_PROXY_BLOCK_PATH)
                healthy_read = False
                if command in {"probe", "client-list", "client-conf"} and not stale_transition:
                    checked = {}
                    proxy_egress_snapshot(checked)
                    installed = read_install_conf()
                    healthy_read = checked.get("egress_status", {}).get("mode") == "proxy" and checked["egress_status"].get("ready") is True and not (installed and runtime_drift(installed))
                if not healthy_read:
                    if stale_transition and command != "uninstall":
                        ensure_failclosed_guard()
                    else:
                        begin_proxy_transition("direct" if command == "uninstall" else "repair")
                        current_transition = True
            try:
                active_proxy = bool(read_proxy_status())
            except AgentError:
                if command not in {"probe", "client-list", "client-conf"}:
                    raise
                active_proxy = False
        had_owner = has_owner_client(INSTALL_ROOT) if command == "apply" else True
        script = script_source(flags)
        plan = command_argv(command, flags)
        timeout = TIMEOUTS.get(command, 300)
        text, code = run_script(script, plan, timeout)
        payload = last_json(text)
        if not payload:
            tail = (text or "").strip().splitlines()[-3:]
            raise AgentError("internal", "the install script returned no answer: %s" % " | ".join(item[:160] for item in tail), stage)
        body = sanitize(payload)
        if body["result"] == "ok" and os.geteuid() == 0:
            heal_runtime(script, command, flags, body)
            if command == "apply":
                if reuse_proxy:
                    settings = load_proxy_settings_for_plan(flags.get("wg_net", "10.13.13.0/24"))
                    apply_proxy_request(settings, force_restart=True)
                    finish_proxy_transition()
                elif proxy_settings and proxy_settings["mode"] == "proxy":
                    apply_proxy_request(proxy_settings, force_restart=True)
                    finish_proxy_transition()
                elif proxy_settings and proxy_settings.get("ipv4_only"):
                    try:
                        require_ipv4_only_plan(flags.get("wg_net", "10.13.13.0/24"))
                    except AgentError:
                        block_proxy_egress()
                        raise
                    if had_proxy_resources:
                        disable_proxy_egress()
                elif had_proxy_resources:
                    disable_proxy_egress()
            elif command == "uninstall":
                if had_proxy_resources:
                    disable_proxy_egress()
                guard_cleanup_owned(preflight=False)
            elif command in {"probe", "restart", "client-list", "client-conf"} and active_proxy:
                try:
                    restored = ensure_proxy_runtime(force_restart=command == "restart", current_transition=current_transition)
                    if restored and current_transition:
                        finish_proxy_transition()
                except AgentError:
                    if command == "restart":
                        raise
                    ensure_failclosed_guard()
        if command == "apply" and body["result"] == "ok" and not had_owner:
            strip_auto_owner(body["data"], INSTALL_ROOT)
        if body["result"] == "ok" and isinstance(body.get("data"), dict):
            listener_snapshot(body["data"], command, read_install_conf())
            proxy_egress_snapshot(body["data"])
            if endpoint_proof is not None:
                attach_endpoint_proof(body["data"], proof=endpoint_proof)
            elif command == "apply" and proxy_settings and proxy_settings["mode"] == "proxy":
                attach_endpoint_proof(body["data"], expected=proxy_settings)
                if body["data"].get("egress_status", {}).get("endpoint_verified") is not True:
                    block_proxy_egress()
                    raise proxy_agent_error("proxy_unavailable")
        emit(body["result"], body["data"], body.get("code", ""), body.get("msg", ""), body.get("stage", stage), body["logs"])
        return 0 if body["result"] == "ok" else 1
    except AgentError as exc:
        emit("err", {}, exc.code, exc.message, exc.stage or stage, exc.logs)
        return 1


def read_install_conf(root=INSTALL_ROOT):
    conf = os.path.join(root, "install.conf")
    out = {}
    if not os.path.isfile(conf):
        return out
    try:
        with open(conf, "r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                line = raw.strip()
                if not line or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                out[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        return {}
    return out


def read_client_links(root=INSTALL_ROOT):
    base = os.path.join(root, "clients")
    out = {}
    if not os.path.isdir(base):
        return out
    try:
        names = sorted(os.listdir(base))[:128]
    except OSError:
        return out
    for name in names:
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$", name):
            continue
        link_file = os.path.join(base, name, "%s.link" % name)
        if not os.path.isfile(link_file) or os.path.islink(link_file):
            continue
        try:
            with open(link_file, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read(4096).strip()
        except OSError:
            continue
        if text.startswith("freeturn://"):
            out[name] = text
    return out


def port_listening(port, proto="udp"):
    if not shutil.which("ss") or not 1 <= int(port or 0) <= 65535:
        return False
    flag = "-Hltn" if proto == "tcp" else "-Hlun"
    code, text = run_tool(["ss", flag, "sport = :%d" % int(port)], timeout=10)
    return code == 0 and bool(text.strip())



WG_IFACE_PATH = "/sys/class/net/ft-wg0"
WG_CONF_PATH = "/etc/wireguard/ft-wg0.conf"
FT_PROXY_ROOT = "/etc/obhod/freeturn-socks"
FT_PROXY_CONFIG_PATH = os.path.join(FT_PROXY_ROOT, "config.json")
FT_PROXY_STATUS_PATH = os.path.join(FT_PROXY_ROOT, "status.json")
FT_PROXY_BLOCK_PATH = os.path.join(FT_PROXY_ROOT, "blocked")
FT_PROXY_TRANSITION_PATH = os.path.join(FT_PROXY_ROOT, "transition")
FT_PROXY_RULES_PATH = os.path.join(FT_PROXY_ROOT, "rules.nft")
FT_PROXY_GUARD_PATH = os.path.join(FT_PROXY_ROOT, "guard.nft")
FT_PROXY_ACTIVATE_PATH = os.path.join(FT_PROXY_ROOT, "activate.py")
FT_PROXY_UNIT_PATH = "/etc/systemd/system/obhod-freeturn-socks.service"
FT_PROXY_UNIT_NAME = "obhod-freeturn-socks.service"
FT_PROXY_GUARD_UNIT_NAME = "obhod-freeturn-socks-guard.service"
FT_PROXY_GUARD_UNIT_PATH = "/etc/systemd/system/" + FT_PROXY_GUARD_UNIT_NAME
FT_PROXY_FT_DROPIN = "/etc/systemd/system/free-turn-proxy.service.d/obhod-egress.conf"
FT_PROXY_WG_DROPIN = "/etc/systemd/system/wg-quick@ft-wg0.service.d/obhod-egress.conf"
FT_PROXY_XRAY = "/usr/local/bin/xray"
FT_PROXY_LISTEN_PORT = 45321
FT_PROXY_NFT_TABLE = "obhod_ftproxy"
FT_PROXY_LOCK_TABLE = "obhod_ftlock"
FT_PROXY_MARK = "0x4f4248"
FT_PROXY_MARK_MASK = "0xffffffff"
FT_PROXY_ROUTE_TABLE = 55249
FT_PROXY_RULE_PRIORITY = 1
FT_PROXY_BLOCK_PRIORITY = 2
FT_PROXY_LEGACY_RULE_PRIORITY = 10549
FT_PROXY_LEGACY_BLOCK_PRIORITY = 10550
FT_PROXY_HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$")


def proxy_agent_error(code="proxy_unavailable", stage="freeturn_proxy"):
    messages = {
        "socks5_invalid": "the FreeTurn SOCKS5 settings are invalid",
        "socks5_unreachable": "the SOCKS5 endpoint could not be verified",
        "proxy_unavailable": "the transparent proxy could not be started safely",
        "policy_conflict": "the FreeTurn policy-routing resources conflict with existing system rules",
        "conntrack_unavailable": "the selected FreeTurn connection state could not be safely cleared; install or check conntrack",
    }
    return AgentError(code, messages.get(code, messages["proxy_unavailable"]), stage)


def validate_proxy_subnet(raw):
    try:
        network = ipaddress.ip_network(str(raw or ""), strict=True)
    except ValueError:
        raise proxy_agent_error("socks5_invalid") from None
    if network.version != 4 or not 16 <= network.prefixlen <= 29:
        raise proxy_agent_error("socks5_invalid")
    return network


def validate_proxy_host(raw):
    if not isinstance(raw, str):
        raise proxy_agent_error("socks5_invalid")
    text = raw.strip()
    bracketed = text.startswith("[") and text.endswith("]")
    if bracketed:
        text = text[1:-1]
    if "%" in text or not text or len(text) > 253 or any(ord(char) <= 32 or ord(char) == 127 for char in text) or any(char in text for char in "/?#@"):
        raise proxy_agent_error("socks5_invalid")
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        if bracketed or re.fullmatch(r"(?:[0-9]+|0[xX][0-9a-fA-F]+)(?:\.(?:[0-9]+|0[xX][0-9a-fA-F]+))*\.?", text):
            raise proxy_agent_error("socks5_invalid") from None
        try:
            host = text.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            raise proxy_agent_error("socks5_invalid") from None
        if not host or ".." in host or not FT_PROXY_HOST_RE.fullmatch(host) or re.fullmatch(r"(?:[0-9]+|0[xX][0-9a-fA-F]+)(?:\.(?:[0-9]+|0[xX][0-9a-fA-F]+))*\.?", host):
            raise proxy_agent_error("socks5_invalid")
        return host
    mapped = address.ipv4_mapped if address.version == 6 else None
    if address.is_unspecified or address.is_multicast or (bracketed and address.version != 6) or str(address) == "255.255.255.255" or (mapped is not None and (mapped.is_unspecified or mapped.is_multicast or str(mapped) == "255.255.255.255")):
        raise proxy_agent_error("socks5_invalid")
    return address.compressed


def validate_proxy_request(request, flags):
    if not isinstance(request, dict):
        raise proxy_agent_error("socks5_invalid")
    mode = str(request.get("mode", "") or "").strip().lower()
    if mode == "direct":
        ipv4_only = request.get("ipv4_only", False)
        if type(ipv4_only) is not bool:
            raise proxy_agent_error("socks5_invalid")
        if ipv4_only:
            if str(flags.get("backend", "new") or "new").strip().lower() != "new" or str(flags.get("method", "systemd") or "systemd").strip().lower() != "systemd":
                raise proxy_agent_error("socks5_invalid")
            return {"mode": "direct", "ipv4_only": True}
        return {"mode": "direct"}
    if (
        mode != "proxy"
        or str(flags.get("backend", "new") or "new").strip().lower() != "new"
        or str(flags.get("method", "systemd") or "systemd").strip().lower() != "systemd"
    ):
        raise proxy_agent_error("socks5_invalid")
    raw_net = request.get("wg_net", flags.get("wg_net", ""))
    network = validate_proxy_subnet(raw_net)
    if flags.get("wg_net") and validate_proxy_subnet(flags["wg_net"]) != network:
        raise proxy_agent_error("socks5_invalid")
    socks = request.get("socks5") if isinstance(request.get("socks5"), dict) else {}
    host = validate_proxy_host(socks.get("host", ""))
    raw_port = socks.get("port", 0)
    if isinstance(raw_port, bool) or not isinstance(raw_port, (str, int)) or not re.fullmatch(r"[0-9]{1,5}", str(raw_port)):
        raise proxy_agent_error("socks5_invalid")
    try:
        port = int(raw_port)
    except (TypeError, ValueError):
        raise proxy_agent_error("socks5_invalid") from None
    if not 1 <= port <= 65535:
        raise proxy_agent_error("socks5_invalid")
    username = socks.get("username", "")
    password = socks.get("password", "")
    if not isinstance(username, str) or not isinstance(password, str):
        raise proxy_agent_error("socks5_invalid")
    try:
        user_size = len(username.encode("utf-8"))
        pass_size = len(password.encode("utf-8"))
    except UnicodeError:
        raise proxy_agent_error("socks5_invalid") from None
    if bool(username) != bool(password) or (username and not 1 <= user_size <= 255) or pass_size > 255:
        raise proxy_agent_error("socks5_invalid")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in username + password):
        raise proxy_agent_error("socks5_invalid")
    udp_supported = socks.get("udp_supported")
    if not isinstance(udp_supported, bool):
        raise proxy_agent_error("socks5_invalid")
    return {
        "mode": "proxy",
        "wg_net": str(network),
        "host": host,
        "port": port,
        "username": username,
        "password": password,
        "udp_supported": udp_supported,
    }


def proxy_xray_config(settings):
    server = {"address": str(settings["host"]), "port": int(settings["port"])}
    if settings.get("username"):
        server.update({"user": str(settings["username"]), "pass": str(settings["password"])})
    network = "tcp,udp" if settings.get("udp_supported") is True else "tcp"
    return {
        "log": {"loglevel": "none"},
        "inbounds": [
            {
                "tag": "obhod-freeturn-tproxy-in",
                "listen": "127.0.0.1",
                "port": FT_PROXY_LISTEN_PORT,
                "protocol": "dokodemo-door",
                "settings": {"allowedNetwork": network, "followRedirect": True},
                "streamSettings": {"sockopt": {"tproxy": "tproxy"}},
            }
        ],
        "outbounds": [
            {
                "tag": "obhod-freeturn-socks-out",
                "protocol": "socks",
                "settings": server,
            }
        ],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [
                {
                    "type": "field",
                    "inboundTag": ["obhod-freeturn-tproxy-in"],
                    "outboundTag": "obhod-freeturn-socks-out",
                }
            ],
        },
    }


def proxy_config_bytes(settings):
    return (json.dumps(proxy_xray_config(settings), ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def proxy_xray_test(config_bytes):
    if not os.path.isfile(FT_PROXY_XRAY) or not os.access(FT_PROXY_XRAY, os.X_OK):
        raise proxy_agent_error("proxy_unavailable")
    os.makedirs(FT_PROXY_ROOT, mode=0o700, exist_ok=True)
    try:
        os.chmod(FT_PROXY_ROOT, 0o700)
    except OSError:
        raise proxy_agent_error("proxy_unavailable") from None
    handle, path = tempfile.mkstemp(dir=FT_PROXY_ROOT, prefix=".candidate-", suffix=".json")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(config_bytes)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(path, 0o600)
        code, _output = run_tool([FT_PROXY_XRAY, "run", "-test", "-config", path], timeout=60)
        if code != 0:
            raise proxy_agent_error("proxy_unavailable")
    except AgentError:
        raise
    except OSError:
        raise proxy_agent_error("proxy_unavailable") from None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def atomic_private_write(path, data, mode=0o600, private_parent=False):
    parent = os.path.dirname(path)
    try:
        os.makedirs(parent, mode=0o700 if private_parent else 0o755, exist_ok=True)
        if os.path.islink(parent):
            raise OSError("unsafe parent")
        if private_parent:
            os.chmod(parent, 0o700)
        handle, temporary = tempfile.mkstemp(dir=parent, prefix=".obhod-", suffix=".tmp")
        try:
            with os.fdopen(handle, "wb") as stream:
                stream.write(data if isinstance(data, bytes) else str(data).encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, mode)
            os.replace(temporary, path)
            descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        finally:
            try:
                os.unlink(temporary)
            except OSError:
                pass
    except OSError:
        raise proxy_agent_error("proxy_unavailable") from None


def proxy_unit_text():
    python = "/usr/bin/python3"
    return (
        "[Unit]\n"
        "Description=OBHOD FreeTurn SOCKS5 egress\n"
        "After=network-online.target nftables.service %s\n"
        "Wants=network-online.target\n"
        "Requires=%s\n\n"
        "[Service]\n"
        "Type=simple\n"
        "ExecStartPre=%s %s prepare\n"
        "ExecStart=%s run -config %s\n"
        "ExecStartPost=%s %s ready\n"
        "Restart=on-failure\n"
        "RestartSec=2\n"
        "UMask=0077\n"
        "LimitNOFILE=65536\n"
        "NoNewPrivileges=true\n"
        "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW\n"
        "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    ) % (FT_PROXY_GUARD_UNIT_NAME, FT_PROXY_GUARD_UNIT_NAME, python, FT_PROXY_ACTIVATE_PATH, FT_PROXY_XRAY, FT_PROXY_CONFIG_PATH, python, FT_PROXY_ACTIVATE_PATH)


def proxy_guard_unit_text():
    return (
        "[Unit]\n"
        "Description=OBHOD FreeTurn SOCKS5 fail-closed guard\n"
        "After=nftables.service\n"
        "Before=wg-quick@ft-wg0.service free-turn-proxy.service %s\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=%s %s guard\n"
        "RemainAfterExit=true\n"
        "UMask=0077\n"
        "NoNewPrivileges=true\n"
        "CapabilityBoundingSet=CAP_NET_ADMIN\n"
        "AmbientCapabilities=CAP_NET_ADMIN\n"
    ) % (FT_PROXY_UNIT_NAME, "/usr/bin/python3", FT_PROXY_ACTIVATE_PATH)


def read_owned_unit_text(path):
    if not os.path.lexists(path):
        return None
    if os.path.realpath(path) != os.path.abspath(path):
        raise proxy_agent_error("policy_conflict")
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(handle, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size > 8192:
                raise proxy_agent_error("policy_conflict")
            text = stream.read(8193).decode("utf-8")
    except (OSError, UnicodeError):
        raise proxy_agent_error("proxy_unavailable") from None
    return text


def require_no_proxy_unit_dropins(path):
    name = os.path.basename(path)
    folders = [path + ".d"]
    if os.path.dirname(path) == "/etc/systemd/system":
        folders += [os.path.join(base, name + ".d") for base in ("/run/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")]
    for folder in folders:
        if not os.path.lexists(folder):
            continue
        if os.path.islink(folder) or not os.path.isdir(folder):
            raise proxy_agent_error("policy_conflict")
        try:
            if any(name.endswith(".conf") for name in os.listdir(folder)):
                raise proxy_agent_error("policy_conflict")
        except OSError:
            raise proxy_agent_error("proxy_unavailable") from None


def proxy_guard_unit_owned():
    require_no_proxy_unit_dropins(FT_PROXY_GUARD_UNIT_PATH)
    text = read_owned_unit_text(FT_PROXY_GUARD_UNIT_PATH)
    if text is None:
        return False
    if text != proxy_guard_unit_text():
        raise proxy_agent_error("policy_conflict")
    return True


def write_proxy_guard_unit():
    if proxy_guard_unit_owned():
        return False
    atomic_private_write(FT_PROXY_GUARD_UNIT_PATH, proxy_guard_unit_text().encode("utf-8"), 0o644)
    return True


def proxy_systemd_available():
    return bool(shutil.which("systemctl") and os.path.isdir("/run/systemd/system"))


def require_proxy_dependencies():
    if os.geteuid() != 0:
        raise AgentError("needs_root", "the transparent proxy needs root", "freeturn_proxy")
    if not proxy_systemd_available() or not all(shutil.which(name) for name in ("nft", "ip", "ss")):
        raise proxy_agent_error("proxy_unavailable")
    if not os.path.isfile(FT_PROXY_XRAY) or not os.access(FT_PROXY_XRAY, os.X_OK):
        raise proxy_agent_error("proxy_unavailable")
    if not shutil.which("conntrack"):
        raise proxy_agent_error("conntrack_unavailable")


def read_proxy_request():
    stream = getattr(sys.stdin, "buffer", sys.stdin)
    try:
        raw = stream.read(8193)
    except (AttributeError, OSError, ValueError):
        return None
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    if not raw:
        return None
    if len(raw) > 8192:
        raise proxy_agent_error("socks5_invalid")
    try:
        request = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError):
        raise proxy_agent_error("socks5_invalid") from None
    if not isinstance(request, dict):
        raise proxy_agent_error("socks5_invalid")
    return request


def read_endpoint_proof():
    proof = read_proxy_request()
    if (not isinstance(proof, dict) or set(proof) != {"nonce", "digest"}
            or not isinstance(proof["nonce"], str) or not re.fullmatch(r"[0-9a-f]{32}", proof["nonce"])
            or not isinstance(proof["digest"], str) or not re.fullmatch(r"[0-9a-f]{64}", proof["digest"])):
        raise proxy_agent_error("socks5_invalid")
    return proof


def attach_endpoint_proof(data, *, proof=None, expected=None):
    status = data.get("egress_status", {})
    if status.get("mode") != "proxy" or status.get("ready") is not True:
        return
    verified = False
    try:
        saved = read_proxy_status()
        if saved.get("schema") != 2:
            raise proxy_agent_error("proxy_unavailable")
        actual = load_proxy_settings_for_plan(saved["wg_net"])
        fields = ("host", "port", "username", "password")
        if proof is not None:
            content = json.dumps([proof["nonce"], *[actual[key] for key in fields]], ensure_ascii=True, separators=(",", ":")).encode("ascii")
            verified = hmac.compare_digest(hashlib.sha256(content).hexdigest(), proof["digest"])
        elif expected is not None:
            verified = all(actual[key] == expected[key] for key in fields) and actual["udp_supported"] is expected["udp_supported"]
    except (AgentError, OSError, ValueError, TypeError, KeyError, AttributeError):
        pass
    status["endpoint_verified"] = verified
    if not verified:
        status["ready"] = False


def nft_table_exists(table):
    if not shutil.which("nft"):
        raise proxy_agent_error("proxy_unavailable")
    code, text = run_tool(["nft", "list", "tables"], timeout=15)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")
    wanted = "table inet %s" % table
    return any(line.strip() == wanted for line in text.splitlines())


def nft_table_text(table):
    code, text = run_tool(["nft", "list", "table", "inet", table], timeout=15)
    return text if code == 0 else ""


def nft_chain_parts(text, name):
    found = re.search(r"\bchain\s+" + name + r"\s*\{([^}]*)\}", text, re.S)
    if not found:
        return "", []
    def canonical(line):
        value = re.sub(r"0x0+([1-9a-f])", r"0x\1", " ".join(line.split()).lower())
        return re.sub(r"\bmeta (l4proto|nfproto) (6|17|10|2)\b", lambda match: "meta " + match.group(1) + " " + {("l4proto", "6"): "tcp", ("l4proto", "17"): "udp", ("nfproto", "10"): "ipv6", ("nfproto", "2"): "ipv4"}.get((match.group(1), match.group(2)), match.group(2)), value)
    lines = [canonical(line) for line in found.group(1).splitlines() if line.strip()]
    if not lines or not lines[0].startswith("type filter hook "):
        return "", []
    return lines[0], lines[1:]


def nft_chain_exact(text, expected, name):
    header, rules = nft_chain_parts(text, name)
    wanted_header, wanted_rules = nft_chain_parts(expected, name)
    if not header or not wanted_header or rules != wanted_rules:
        return False
    normalize = lambda value: value.replace("priority filter - 10", "priority -10").replace("priority filter;", "priority 0;").replace("priority mangle;", "priority -150;")
    return normalize(header) == normalize(wanted_header)


def nft_signature_matches(text, signature):
    wanted = signature if isinstance(signature, (list, tuple)) else (signature,)
    def canonical(value):
        value = re.sub(r"0x0+([1-9a-f])", r"0x\1", " ".join(value.split()).lower())
        return re.sub(r"\bmeta (l4proto|nfproto) (6|17|10|2)\b", lambda match: "meta " + match.group(1) + " " + {("l4proto", "6"): "tcp", ("l4proto", "17"): "udp", ("nfproto", "10"): "ipv6", ("nfproto", "2"): "ipv4"}.get((match.group(1), match.group(2)), match.group(2)), value)
    if not all(canonical(item) in canonical(text) for item in wanted):
        return False
    def chain(name, hook, rules):
        match = re.search(r"\bchain\s+" + name + r"\s*\{([^}]*)\}", text, re.S)
        if not match:
            return False
        body = canonical(match.group(1))
        return "hook " + hook + " " in body and all(canonical(rule) in body for rule in rules)
    if "chain ft_lock_forward" in wanted:
        expected = failclosed_nft_text()
        return nft_chain_exact(text, expected, "ft_lock_forward") and nft_chain_exact(text, expected, "ft_lock_input")
    if "chain ft_forward" in wanted:
        return (nft_chain_parts(text, "ft_forward")[1] == ['iifname "ft-wg0" drop']
                and chain("ft_forward", "forward", ('iifname "ft-wg0" drop',))
                and chain("ft_prerouting", "prerouting", ('iifname "ft-wg0" meta nfproto ipv6 drop', 'iifname "ft-wg0" drop'))
                and chain("ft_input", "input", ('iifname != "ft-wg0" tcp dport %d drop' % FT_PROXY_LISTEN_PORT, 'iifname != "ft-wg0" udp dport %d drop' % FT_PROXY_LISTEN_PORT)))
    return True


def apply_nft_text(table, text, owner_chain, signature, replace=False):
    exists = nft_table_exists(table)
    if exists:
        current = nft_table_text(table)
        if owner_chain not in current or not nft_signature_matches(current, signature):
            raise proxy_agent_error("policy_conflict")
        if not replace:
            return
        text = "delete table inet %s\n" % table + text
    os.makedirs(FT_PROXY_ROOT, mode=0o700, exist_ok=True)
    handle, path = tempfile.mkstemp(dir=FT_PROXY_ROOT, prefix=".rules-", suffix=".nft")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(path, 0o600)
        code, _output = run_tool(["nft", "-f", path], timeout=30)
        if code != 0:
            raise proxy_agent_error("proxy_unavailable")
    except AgentError:
        raise
    except OSError:
        raise proxy_agent_error("proxy_unavailable") from None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def failclosed_nft_text():
    return (
        "table inet %s {\n"
        " chain ft_lock_owner { }\n"
        " chain ft_lock_forward {\n"
        "  type filter hook forward priority -10; policy accept;\n"
        "  iifname \"ft-wg0\" drop\n"
        " }\n"
        " chain ft_lock_input {\n"
        "  type filter hook input priority -10; policy accept;\n"
        "  iifname \"ft-wg0\" drop\n"
        " }\n"
        "}\n"
    ) % FT_PROXY_LOCK_TABLE


def ensure_failclosed_guard():
    signature = ("chain ft_lock_forward", "chain ft_lock_input", 'iifname "ft-wg0" drop')
    apply_nft_text(FT_PROXY_LOCK_TABLE, failclosed_nft_text(), "ft_lock_owner", signature)


def remove_failclosed_guard():
    if not nft_table_exists(FT_PROXY_LOCK_TABLE):
        return
    current = nft_table_text(FT_PROXY_LOCK_TABLE)
    signature = ("chain ft_lock_forward", "chain ft_lock_input", 'iifname "ft-wg0" drop')
    if "ft_lock_owner" not in current or not nft_signature_matches(current, signature):
        raise proxy_agent_error("policy_conflict")
    code, _output = run_tool(["nft", "delete", "table", "inet", FT_PROXY_LOCK_TABLE], timeout=15)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")


def proxy_nft_text(settings):
    network = str(validate_proxy_subnet(settings["wg_net"]))
    port = FT_PROXY_LISTEN_PORT
    tcp_rule = '  iifname "ft-wg0" ip saddr %s meta l4proto tcp tproxy ip to 127.0.0.1:%d meta mark set %s accept\n' % (network, port, FT_PROXY_MARK)
    if settings.get("udp_supported") is True:
        udp_rule = '  iifname "ft-wg0" ip saddr %s meta l4proto udp tproxy ip to 127.0.0.1:%d meta mark set %s accept\n' % (network, port, FT_PROXY_MARK)
    else:
        udp_rule = '  iifname "ft-wg0" ip saddr %s meta l4proto udp drop\n' % network
    return (
        "table inet %s {\n"
        " chain ft_proxy_owner { }\n"
        " chain ft_prerouting {\n"
        "  type filter hook prerouting priority mangle; policy accept;\n"
        "  iifname \"ft-wg0\" meta nfproto ipv6 drop\n"
        "%s"
        "%s"
        "  iifname \"ft-wg0\" drop\n"
        " }\n"
        " chain ft_forward {\n"
        "  type filter hook forward priority filter; policy accept;\n"
        "  iifname \"ft-wg0\" drop\n"
        " }\n"
        " chain ft_input {\n"
        "  type filter hook input priority filter; policy accept;\n"
        "  iifname \"ft-wg0\" meta mark %s socket transparent 1 accept\n"
        "  iifname \"ft-wg0\" drop\n"
        "  iifname != \"ft-wg0\" tcp dport %d drop\n"
        "  iifname != \"ft-wg0\" udp dport %d drop\n"
        " }\n"
        "}\n"
    ) % (FT_PROXY_NFT_TABLE, tcp_rule, udp_rule, FT_PROXY_MARK, port, port)


def proxy_activate_script_text():
    values = (
        FT_PROXY_ROOT,
        FT_PROXY_CONFIG_PATH,
        FT_PROXY_STATUS_PATH,
        FT_PROXY_BLOCK_PATH,
        FT_PROXY_TRANSITION_PATH,
        FT_PROXY_RULES_PATH,
        FT_PROXY_GUARD_PATH,
        FT_PROXY_NFT_TABLE,
        FT_PROXY_LOCK_TABLE,
        FT_PROXY_MARK,
        FT_PROXY_MARK_MASK,
        FT_PROXY_ROUTE_TABLE,
        FT_PROXY_RULE_PRIORITY,
        FT_PROXY_BLOCK_PRIORITY,
        FT_PROXY_LEGACY_RULE_PRIORITY,
        FT_PROXY_LEGACY_BLOCK_PRIORITY,
        FT_PROXY_LISTEN_PORT,
    )
    return '''import hashlib
import hmac
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time

ROOT, CONFIG_PATH, STATUS_PATH, BLOCK_PATH, TRANSITION_PATH, RULES_PATH, GUARD_PATH, NFT_TABLE, LOCK_TABLE, MARK, MASK, ROUTE_TABLE, RULE_PRIORITY, BLOCK_PRIORITY, LEGACY_RULE_PRIORITY, LEGACY_BLOCK_PRIORITY, PORT = %r


def run(argv, check=True):
    try:
        result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=30, env=dict(os.environ, LC_ALL="C", LANG="C"))
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("runtime command failed") from None
    if check and result.returncode:
        raise RuntimeError("runtime command failed")
    return (result.stdout if result.returncode == 0 else result.stdout + result.stderr).strip(), result.returncode


def table_exists(name):
    text, _ = run(["nft", "list", "tables"])
    return any(line.strip() == "table inet " + name for line in text.splitlines())


def table_text(name):
    text, code = run(["nft", "list", "table", "inet", name], check=False)
    return text if code == 0 else ""


def private_file(path):
    if os.path.islink(path) or not os.path.isfile(path):
        return False
    try:
        info = os.stat(path)
    except OSError:
        return False
    return info.st_uid == 0 and info.st_nlink == 1 and info.st_mode & 0o777 == 0o600


def normalized(text):
    value = re.sub(r"0x0+([1-9a-f])", r"0x\\1", " ".join(text.split()).lower())
    return re.sub(r"\\bmeta (l4proto|nfproto) (6|17|10|2)\\b", lambda match: "meta " + match.group(1) + " " + {("l4proto", "6"): "tcp", ("l4proto", "17"): "udp", ("nfproto", "10"): "ipv6", ("nfproto", "2"): "ipv4"}.get((match.group(1), match.group(2)), match.group(2)), value)


def chain_parts(text, name):
    match = re.search(r"\\bchain\\s+" + name + r"\\s*\\{([^}]*)\\}", text, re.S)
    if not match:
        return "", []
    lines = [normalized(line) for line in match.group(1).splitlines() if line.strip()]
    if not lines or not lines[0].startswith("type filter hook "):
        return "", []
    return lines[0], lines[1:]


def chain_exact(text, expected, name):
    header, rules = chain_parts(text, name)
    wanted_header, wanted_rules = chain_parts(expected, name)
    def canonical(value):
        return value.replace("priority filter - 10", "priority -10").replace("priority filter;", "priority 0;").replace("priority mangle;", "priority -150;")
    return bool(header and wanted_header and rules == wanted_rules and canonical(header) == canonical(wanted_header))


def guard_matches(text):
    with open(GUARD_PATH, "r", encoding="utf-8") as source:
        expected = source.read()
    return "ft_lock_owner" in text and all(chain_exact(text, expected, chain) for chain in ("ft_lock_forward", "ft_lock_input"))


def proxy_matches(text):
    with open(RULES_PATH, "r", encoding="utf-8") as source:
        expected = source.read()
    return "ft_proxy_owner" in text and all(chain_exact(text, expected, chain) for chain in ("ft_prerouting", "ft_forward", "ft_input"))


def ensure_guard():
    if not private_file(GUARD_PATH):
        raise RuntimeError("runtime policy conflict")
    if not table_exists(LOCK_TABLE):
        run(["nft", "-f", GUARD_PATH])
    text = table_text(LOCK_TABLE)
    if not guard_matches(text):
        raise RuntimeError("runtime policy conflict")


def block_rule_present(family, priority=BLOCK_PRIORITY):
    rules, _ = run(["ip", family, "rule", "show"])
    found = False
    exact = str(priority) + r":\\s+from all iif ft-wg0(?: \\[detached\\])? prohibit"
    for line in rules.splitlines():
        line = line.strip()
        if line.startswith(str(priority) + ":"):
            if re.fullmatch(exact, line):
                if found:
                    raise RuntimeError("runtime policy conflict")
                found = True
            elif priority == BLOCK_PRIORITY:
                raise RuntimeError("runtime policy conflict")
    return found


def ensure_block_rules():
    for family in ("-4", "-6"):
        if not block_rule_present(family):
            run(["ip", family, "rule", "add", "priority", str(BLOCK_PRIORITY), "iif", "ft-wg0", "prohibit"])
        if block_rule_present(family, LEGACY_BLOCK_PRIORITY):
            run(["ip", family, "rule", "del", "priority", str(LEGACY_BLOCK_PRIORITY), "iif", "ft-wg0", "prohibit"])


def ensure_policy():
    ensure_block_rules()
    rules, _ = run(["ip", "-4", "rule", "show"])
    routes, code = run(["ip", "-4", "route", "show", "table", str(ROUTE_TABLE)], check=False)
    if code:
        if "fib table does not exist" not in routes.lower():
            raise RuntimeError("runtime policy conflict")
        routes = ""
    expected_rule = legacy = False
    exact = str(RULE_PRIORITY) + r":\\s+from all fwmark 0x0*" + format(int(MARK,16), "x") + r"(?:/0x[fF]{8})? iif ft-wg0(?: \\[detached\\])? lookup " + str(ROUTE_TABLE)
    old = str(LEGACY_RULE_PRIORITY) + r":\\s+from all fwmark 0x0*" + format(int(MARK,16), "x") + r"(?:/0x[fF]{8})? lookup " + str(ROUTE_TABLE)
    for line in rules.splitlines():
        line = line.strip().lower()
        mark = re.search(r"\\bfwmark\\s+(0x[0-9a-f]+)(?:/(0x[0-9a-f]+))?\\b", line)
        has_mark = bool(mark and int(mark.group(1), 16) == int(MARK, 16))
        has_priority = line.startswith(str(RULE_PRIORITY) + ":")
        has_table = bool(re.search(r"\\blookup\\s+" + str(ROUTE_TABLE) + r"\\b", line))
        if re.fullmatch(old, line):
            if legacy:
                raise RuntimeError("runtime policy conflict")
            legacy = True
        elif has_mark or has_priority or has_table:
            if expected_rule or not re.fullmatch(exact, line):
                raise RuntimeError("runtime policy conflict")
            expected_rule = True
    route_lines = [line.strip() for line in routes.splitlines() if line.strip()]
    local_routes = [line for line in route_lines if re.search(r"\\blocal\\s+(?:default|0\\.0\\.0\\.0/0)\\s+dev lo\\b", line)]
    if route_lines and (len(route_lines) != 1 or len(local_routes) != 1):
        raise RuntimeError("runtime policy conflict")
    if not local_routes:
        run(["ip", "-4", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", str(ROUTE_TABLE)])
    if not expected_rule:
        run(["ip", "-4", "rule", "add", "priority", str(RULE_PRIORITY), "fwmark", MARK + "/" + MASK, "iif", "ft-wg0", "lookup", str(ROUTE_TABLE)])
    if legacy:
        run(["ip", "-4", "rule", "del", "priority", str(LEGACY_RULE_PRIORITY), "fwmark", MARK + "/" + MASK, "lookup", str(ROUTE_TABLE)])


def ensure_proxy_rules():
    if table_exists(NFT_TABLE):
        text = table_text(NFT_TABLE)
        if "ft_proxy_owner" not in text or "chain ft_forward" not in text or "chain ft_input" not in text:
            raise RuntimeError("runtime policy conflict")
        with open(RULES_PATH, "r", encoding="utf-8") as rules:
            with tempfile.NamedTemporaryFile(mode="w", dir=ROOT, encoding="utf-8") as batch:
                batch.write("delete table inet " + NFT_TABLE + "\\n" + rules.read())
                batch.flush()
                run(["nft", "-f", batch.name])
    else:
        run(["nft", "-f", RULES_PATH])
    text = table_text(NFT_TABLE)
    if not proxy_matches(text):
        raise RuntimeError("runtime policy conflict")


def remove_guard():
    if not table_exists(LOCK_TABLE):
        return
    text = table_text(LOCK_TABLE)
    if not guard_matches(text):
        raise RuntimeError("runtime policy conflict")
    run(["nft", "delete", "table", "inet", LOCK_TABLE])


def wait_for_listeners(udp):
    pid, code = run(["systemctl", "show", "-p", "MainPID", "--value", "obhod-freeturn-socks.service"], check=False)
    if code or not pid.isdigit() or int(pid) <= 0:
        raise RuntimeError("proxy listener unavailable")
    def owned(flag):
        result, code = run(["ss", flag, "sport = :" + str(PORT)], check=False)
        return not code and bool(result.strip()) and all(re.search(r"\\bpid=" + pid + ",", line) for line in result.splitlines() if line.strip())
    for _ in range(60):
        if owned("-Hltpn") and (not udp or owned("-Hlupn")):
            return
        time.sleep(0.25)
    raise RuntimeError("proxy listener unavailable")


def flush_conntrack(raw):
    expected = ipaddress.ip_network(raw, strict=True)
    if expected.version != 4 or not 16 <= expected.prefixlen <= 29:
        raise RuntimeError("runtime policy conflict")
    addresses, _ = run(["ip", "-j", "-4", "address", "show"])
    routes, _ = run(["ip", "-j", "-4", "route", "show", "table", "all"])
    address_rows = json.loads(addresses)
    route_rows = json.loads(routes)
    if not isinstance(address_rows, list) or not isinstance(route_rows, list):
        raise RuntimeError("runtime policy conflict")
    for row in address_rows:
        if row.get("ifname") == "ft-wg0":
            current = {ipaddress.ip_interface(str(info["local"]) + "/" + str(info["prefixlen"])).network for info in row.get("addr_info", []) if info.get("family") == "inet"}
            if current and current != {expected}:
                raise RuntimeError("runtime policy conflict")
            continue
        for info in row.get("addr_info", []):
            if info.get("family") == "inet" and expected.overlaps(ipaddress.ip_interface(str(info["local"]) + "/" + str(info["prefixlen"])).network):
                raise RuntimeError("runtime policy conflict")
    for row in route_rows:
        destination = row.get("dst", "default")
        if destination == "default":
            continue
        devices = {row.get("dev")} | {item.get("dev") for item in row.get("nexthops", [])}
        if any(device and device != "ft-wg0" for device in devices) and expected.overlaps(ipaddress.ip_network(destination, strict=False)):
            raise RuntimeError("runtime policy conflict")
    output, code = run(["conntrack", "-D", "-f", "ipv4", "-s", str(expected)], check=False)
    if code and not (code == 1 and re.fullmatch(r"conntrack v[^\\n]+: 0 flow entries have been deleted\\.?", output.strip())):
        raise RuntimeError("scoped connection-state cleanup failed")


def activate(mode):
    ensure_guard()
    if mode == "guard":
        ensure_block_rules()
        return
    if not private_file(STATUS_PATH) or not private_file(CONFIG_PATH) or not private_file(RULES_PATH):
        raise RuntimeError("proxy config unavailable")
    with open(STATUS_PATH, "r", encoding="utf-8") as stream:
        status = json.load(stream)
    if not isinstance(status, dict) or status.get("schema") != 2 or status.get("mode") != "proxy" or not isinstance(status.get("udp_supported"), bool):
        raise RuntimeError("proxy status unavailable")
    for path, key in ((CONFIG_PATH, "config_sha256"), (RULES_PATH, "rules_sha256")):
        with open(path, "rb") as stream:
            data = stream.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024 or hashlib.sha256(data).hexdigest() != status.get(key):
            raise RuntimeError("proxy generation mismatch")
    ruleset, _ = run(["nft", "-j", "list", "ruleset"])
    for item in json.loads(ruleset)["nftables"]:
        flowtable = item.get("flowtable") if isinstance(item, dict) else None
        if isinstance(flowtable, dict):
            devices = flowtable.get("dev", flowtable.get("devices", []))
            if devices == "ft-wg0" or (isinstance(devices, list) and "ft-wg0" in devices):
                raise RuntimeError("runtime policy conflict")
    ensure_policy()
    ensure_proxy_rules()
    if mode == "prepare":
        flush_conntrack(status["wg_net"])
        return
    wait_for_listeners(status["udp_supported"])
    if not os.path.lexists(BLOCK_PATH) and not os.path.lexists(TRANSITION_PATH):
        remove_guard()


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2 or sys.argv[1] not in {"guard", "prepare", "ready"}:
            raise RuntimeError("invalid activation mode")
        activate(sys.argv[1])
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
        sys.exit(1)
''' % (values,)


def proxy_input_gate_matches(text):
    found = re.search(r"\bchain\s+ft_input\s*\{([^}]*)\}", text, re.S)
    if not found:
        return False
    body = " ".join(found.group(1).split()).lower()
    body = re.sub(r"0x0+([1-9a-f])", r"0x\1", body)
    allow = 'iifname "ft-wg0" meta mark %s socket transparent 1 accept' % FT_PROXY_MARK
    deny = 'iifname "ft-wg0" drop'
    return allow in body and deny in body and body.index(allow) < body.index(deny)


def reject_proxy_flowtables():
    code, text = run_tool(["nft", "-j", "list", "ruleset"], timeout=15)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")
    try:
        items = json.loads(text)["nftables"]
        if not isinstance(items, list):
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise proxy_agent_error("proxy_unavailable") from None
    for item in items:
        flowtable = item.get("flowtable") if isinstance(item, dict) else None
        if isinstance(flowtable, dict):
            devices = flowtable.get("dev", flowtable.get("devices", []))
            if devices == "ft-wg0" or (isinstance(devices, list) and "ft-wg0" in devices):
                raise proxy_agent_error("policy_conflict")


def replace_proxy_nft(settings):
    text = proxy_nft_text(settings)
    signature = (
        "chain ft_forward",
        "chain ft_input",
        'iifname != "ft-wg0" tcp dport %d drop' % FT_PROXY_LISTEN_PORT,
        'iifname != "ft-wg0" udp dport %d drop' % FT_PROXY_LISTEN_PORT,
    )
    apply_nft_text(FT_PROXY_NFT_TABLE, text, "ft_proxy_owner", signature, replace=True)


def ip_rule_lines():
    if not shutil.which("ip"):
        raise proxy_agent_error("proxy_unavailable")
    code, text = run_tool(["ip", "-4", "rule", "show"], timeout=15)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")
    return [line.strip() for line in text.splitlines() if line.strip()]


def proxy_route_lines():
    code, text = run_tool(["ip", "-4", "route", "show", "table", str(FT_PROXY_ROUTE_TABLE)], timeout=15)
    if code != 0:
        if "fib table does not exist" in text.lower():
            return []
        raise proxy_agent_error("proxy_unavailable")
    return [line.strip() for line in text.splitlines() if line.strip()]


def proxy_mark_rules(lines):
    found = legacy = False
    exact = r"%d:\s+from all fwmark 0x0*%x(?:/0x[fF]{8})? iif ft-wg0(?: \[detached\])? lookup %d" % (FT_PROXY_RULE_PRIORITY, int(FT_PROXY_MARK, 16), FT_PROXY_ROUTE_TABLE)
    old = r"%d:\s+from all fwmark 0x0*%x(?:/0x[fF]{8})? lookup %d" % (FT_PROXY_LEGACY_RULE_PRIORITY, int(FT_PROXY_MARK, 16), FT_PROXY_ROUTE_TABLE)
    for line in lines:
        text = line.lower()
        mark = re.search(r"\bfwmark\s+(0x[0-9a-f]+)(?:/(0x[0-9a-f]+))?\b", text)
        has_mark = bool(mark and int(mark.group(1), 16) == int(FT_PROXY_MARK, 16))
        has_priority = line.startswith("%d:" % FT_PROXY_RULE_PRIORITY)
        has_table = bool(re.search(r"\blookup\s+%d\b" % FT_PROXY_ROUTE_TABLE, text))
        if re.fullmatch(old, text):
            if legacy:
                raise proxy_agent_error("policy_conflict")
            legacy = True
        elif has_mark or has_priority or has_table:
            if found or not re.fullmatch(exact, text):
                raise proxy_agent_error("policy_conflict")
            found = True
    return found, legacy


def inspect_proxy_policy():
    expected_rule, _legacy = proxy_mark_rules(ip_rule_lines())
    routes = proxy_route_lines()
    expected_routes = [line for line in routes if re.search(r"\blocal\s+(?:default|0\.0\.0\.0/0)\s+dev lo\b", line)]
    if routes and (len(routes) != 1 or len(expected_routes) != 1):
        raise proxy_agent_error("policy_conflict")
    return expected_rule, bool(expected_routes)


def proxy_block_rule_present(family, priority=FT_PROXY_BLOCK_PRIORITY, strict=True):
    code, text = run_tool(["ip", family, "rule", "show"], timeout=15)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")
    found = False
    exact = r"%d:\s+from all iif ft-wg0(?: \[detached\])? prohibit" % priority
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("%d:" % priority):
            if re.fullmatch(exact, line):
                if found:
                    raise proxy_agent_error("policy_conflict")
                found = True
            elif strict and priority == FT_PROXY_BLOCK_PRIORITY:
                raise proxy_agent_error("policy_conflict")
    return found


def proxy_block_rule_change(family, command, priority):
    code, _output = run_tool(["ip", family, "rule", command, "priority", str(priority), "iif", "ft-wg0", "prohibit"], timeout=15)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")


def ensure_proxy_block_rules():
    for family in ("-4", "-6"):
        if not proxy_block_rule_present(family):
            proxy_block_rule_change(family, "add", FT_PROXY_BLOCK_PRIORITY)
        if proxy_block_rule_present(family, FT_PROXY_LEGACY_BLOCK_PRIORITY):
            proxy_block_rule_change(family, "del", FT_PROXY_LEGACY_BLOCK_PRIORITY)


def remove_proxy_block_rules():
    for family in ("-4", "-6"):
        for priority in (FT_PROXY_BLOCK_PRIORITY, FT_PROXY_LEGACY_BLOCK_PRIORITY):
            if proxy_block_rule_present(family, priority, strict=False):
                proxy_block_rule_change(family, "del", priority)


def proxy_mark_rule_change(command, priority, scoped=True):
    args = ["ip", "-4", "rule", command, "priority", str(priority), "fwmark", "%s/%s" % (FT_PROXY_MARK, FT_PROXY_MARK_MASK)]
    if scoped:
        args.extend(["iif", "ft-wg0"])
    args.extend(["lookup", str(FT_PROXY_ROUTE_TABLE)])
    code, _output = run_tool(args, timeout=15)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")


def ensure_proxy_policy():
    rule_exists, route_exists = inspect_proxy_policy()
    _current, legacy = proxy_mark_rules(ip_rule_lines())
    ensure_proxy_block_rules()
    if not route_exists:
        code, _output = run_tool(["ip", "-4", "route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", str(FT_PROXY_ROUTE_TABLE)], timeout=15)
        if code != 0:
            raise proxy_agent_error("proxy_unavailable")
    if not rule_exists:
        proxy_mark_rule_change("add", FT_PROXY_RULE_PRIORITY)
    if legacy:
        proxy_mark_rule_change("del", FT_PROXY_LEGACY_RULE_PRIORITY, scoped=False)


def remove_proxy_policy():
    lines = ip_rule_lines()
    current = r"%d:\s+from all fwmark 0x0*%x(?:/0x[fF]{8})? iif ft-wg0(?: \[detached\])? lookup %d" % (FT_PROXY_RULE_PRIORITY, int(FT_PROXY_MARK, 16), FT_PROXY_ROUTE_TABLE)
    legacy = r"%d:\s+from all fwmark 0x0*%x(?:/0x[fF]{8})? lookup %d" % (FT_PROXY_LEGACY_RULE_PRIORITY, int(FT_PROXY_MARK, 16), FT_PROXY_ROUTE_TABLE)
    foreign_table = False
    for line in lines:
        text = line.lower()
        if re.fullmatch(current, text):
            proxy_mark_rule_change("del", FT_PROXY_RULE_PRIORITY)
        elif re.fullmatch(legacy, text):
            proxy_mark_rule_change("del", FT_PROXY_LEGACY_RULE_PRIORITY, scoped=False)
        elif re.search(r"\blookup\s+%d\b" % FT_PROXY_ROUTE_TABLE, text):
            foreign_table = True
    routes = proxy_route_lines()
    if not foreign_table and len(routes) == 1 and re.search(r"\blocal\s+(?:default|0\.0\.0\.0/0)\s+dev lo\b", routes[0]):
        code, _output = run_tool(["ip", "-4", "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", str(FT_PROXY_ROUTE_TABLE)], timeout=15)
        if code != 0:
            raise proxy_agent_error("proxy_unavailable")


def write_proxy_status(settings):
    safe = {
        "schema": 2,
        "config_sha256": hashlib.sha256(proxy_config_bytes(settings)).hexdigest(),
        "rules_sha256": hashlib.sha256(proxy_nft_text(settings).encode("utf-8")).hexdigest(),
        "mode": "proxy",
        "wg_net": str(validate_proxy_subnet(settings["wg_net"])),
        "host": str(settings["host"])[:253],
        "port": int(settings["port"]),
        "auth": bool(settings.get("username")),
        "udp_supported": bool(settings.get("udp_supported")),
    }
    atomic_private_write(FT_PROXY_STATUS_PATH, json.dumps(safe, sort_keys=True).encode("utf-8"), 0o600, True)


def proxy_private_file(path):
    if os.path.islink(path) or not os.path.isfile(path):
        return False
    try:
        info = os.stat(path)
    except OSError:
        return False
    return info.st_uid == 0 and info.st_nlink == 1 and info.st_mode & 0o777 == 0o600


def read_proxy_status():
    if not os.path.exists(FT_PROXY_STATUS_PATH):
        return {}
    if not proxy_private_file(FT_PROXY_STATUS_PATH):
        raise proxy_agent_error("proxy_unavailable")
    try:
        with open(FT_PROXY_STATUS_PATH, "r", encoding="utf-8") as stream:
            raw = json.load(stream)
    except (OSError, ValueError):
        raise proxy_agent_error("proxy_unavailable") from None
    if not isinstance(raw, dict) or raw.get("mode") != "proxy" or not isinstance(raw.get("udp_supported"), bool):
        raise proxy_agent_error("proxy_unavailable")
    network = validate_proxy_subnet(raw.get("wg_net", ""))
    port = raw.get("port")
    schema = raw.get("schema", 1)
    if type(port) is not int or not 1 <= port <= 65535 or type(schema) is not int or schema not in (1, 2) or not isinstance(raw.get("auth"), bool):
        raise proxy_agent_error("proxy_unavailable")
    result = {
        "schema": schema,
        "mode": "proxy",
        "wg_net": str(network),
        "host": validate_proxy_host(raw.get("host", "")),
        "port": port,
        "auth": raw["auth"],
        "udp_supported": raw["udp_supported"],
    }
    if schema == 2:
        for key in ("config_sha256", "rules_sha256"):
            digest = raw.get(key)
            if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise proxy_agent_error("proxy_unavailable")
            result[key] = digest
    return result


def read_private_proxy_bytes(path):
    if not proxy_private_file(path):
        raise proxy_agent_error("proxy_unavailable")
    try:
        with open(path, "rb") as stream:
            data = stream.read(1024 * 1024 + 1)
    except OSError:
        raise proxy_agent_error("proxy_unavailable") from None
    if not data or len(data) > 1024 * 1024:
        raise proxy_agent_error("proxy_unavailable")
    return data


def validate_proxy_generation(status, allow_legacy=False):
    config = read_private_proxy_bytes(FT_PROXY_CONFIG_PATH)
    if status.get("schema") == 2:
        rules = read_private_proxy_bytes(FT_PROXY_RULES_PATH)
        if hashlib.sha256(config).hexdigest() != status["config_sha256"] or hashlib.sha256(rules).hexdigest() != status["rules_sha256"]:
            raise proxy_agent_error("proxy_unavailable")
    elif not allow_legacy:
        raise proxy_agent_error("proxy_unavailable")
    return config


def proxy_unit_owned():
    require_no_proxy_unit_dropins(FT_PROXY_UNIT_PATH)
    text = read_owned_unit_text(FT_PROXY_UNIT_PATH)
    if text is None:
        return False
    current = proxy_unit_text()
    early = current.replace(" %s\n" % FT_PROXY_GUARD_UNIT_NAME, "\n", 1).replace("Requires=%s\n" % FT_PROXY_GUARD_UNIT_NAME, "").replace(" prepare\n", " guard\n", 1)
    legacy = {early.replace("/usr/bin/python3 ", interpreter + " ") for interpreter in ("/usr/bin/python3", "/usr/bin/python3.12", "/usr/bin/python3.13", "/usr/local/bin/python3", "/usr/local/bin/python3.12", "/usr/local/bin/python3.13", "/usr/bin/python3.11", "/usr/local/bin/python3.11")}
    return text in legacy or text in (current, current.replace(" prepare\n", " guard\n", 1))


def write_proxy_unit():
    if os.path.lexists(FT_PROXY_UNIT_PATH) and not proxy_unit_owned():
        raise proxy_agent_error("policy_conflict")
    data = proxy_unit_text().encode("utf-8")
    try:
        with open(FT_PROXY_UNIT_PATH, "rb") as stream:
            if stream.read(16384) == data:
                return False
    except OSError:
        pass
    atomic_private_write(FT_PROXY_UNIT_PATH, data, 0o644)
    return True


def proxy_dependency_text(path):
    if path == FT_PROXY_WG_DROPIN:
        return (
            "[Unit]\n"
            "Requires=%s\n"
            "After=%s\n"
        ) % (FT_PROXY_GUARD_UNIT_NAME, FT_PROXY_GUARD_UNIT_NAME)
    if path == FT_PROXY_FT_DROPIN:
        return (
            "[Unit]\n"
            "Requires=wg-quick@ft-wg0.service %s\n"
            "After=wg-quick@ft-wg0.service %s\n"
        ) % (FT_PROXY_GUARD_UNIT_NAME, FT_PROXY_GUARD_UNIT_NAME)
    raise proxy_agent_error("policy_conflict")


def proxy_dependency_owned(path):
    text = read_owned_unit_text(path)
    if text is None:
        return False
    expected = proxy_dependency_text(path)
    legacy = expected.replace(FT_PROXY_GUARD_UNIT_NAME, FT_PROXY_UNIT_NAME)
    return text in (expected, legacy, legacy.replace("\n", "\\n"))


def write_proxy_dependencies():
    changed = False
    for path in (FT_PROXY_WG_DROPIN, FT_PROXY_FT_DROPIN):
        if os.path.lexists(path) and not proxy_dependency_owned(path):
            raise proxy_agent_error("policy_conflict")
        data = proxy_dependency_text(path).encode("utf-8")
        try:
            with open(path, "rb") as stream:
                if stream.read(4096) == data:
                    continue
        except OSError:
            pass
        atomic_private_write(path, data, 0o644)
        changed = True
    return changed


def remove_proxy_dependencies():
    for path in (FT_PROXY_WG_DROPIN, FT_PROXY_FT_DROPIN):
        if not os.path.lexists(path):
            continue
        if not proxy_dependency_owned(path):
            raise proxy_agent_error("policy_conflict")
        try:
            os.unlink(path)
        except OSError:
            raise proxy_agent_error("proxy_unavailable") from None
        try:
            os.rmdir(os.path.dirname(path))
        except OSError:
            pass


def proxy_service_active():
    if not shutil.which("systemctl"):
        return False
    code, text = run_tool(["systemctl", "is-active", FT_PROXY_UNIT_NAME], timeout=15)
    return code == 0 and text.strip() == "active"


def proxy_listener_owned(proto):
    code, raw = run_tool(["systemctl", "show", "-p", "MainPID", "--value", FT_PROXY_UNIT_NAME], timeout=15)
    if code != 0 or not raw.isdigit() or int(raw) <= 0:
        return False
    flag = "-Hltpn" if proto == "tcp" else "-Hlupn"
    code, text = run_tool(["ss", flag, "sport = :%d" % FT_PROXY_LISTEN_PORT], timeout=15)
    return code == 0 and bool(text.strip()) and all(re.search(r"\bpid=" + raw + r",", line) for line in text.splitlines() if line.strip())


def proxy_service_start(force_restart=False):
    code, _output = run_tool(["systemctl", "daemon-reload"], timeout=30)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")
    code, _output = run_tool(["systemctl", "enable", FT_PROXY_UNIT_NAME], timeout=30)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")
    active = proxy_service_active()
    if active and force_restart:
        code, _output = run_tool(["systemctl", "restart", FT_PROXY_UNIT_NAME], timeout=60)
    elif not active:
        code, _output = run_tool(["systemctl", "enable", "--now", FT_PROXY_UNIT_NAME], timeout=60)
    else:
        code = 0
    if code != 0 or not proxy_service_active():
        raise proxy_agent_error("proxy_unavailable")
    if not proxy_listener_owned("tcp"):
        raise proxy_agent_error("proxy_unavailable")
    if read_proxy_status().get("udp_supported") and not proxy_listener_owned("udp"):
        raise proxy_agent_error("proxy_unavailable")


def proxy_resources_present():
    if any(
        os.path.lexists(path)
        for path in (
            FT_PROXY_CONFIG_PATH,
            FT_PROXY_STATUS_PATH,
            FT_PROXY_BLOCK_PATH,
            FT_PROXY_TRANSITION_PATH,
            FT_PROXY_RULES_PATH,
            FT_PROXY_GUARD_PATH,
            FT_PROXY_ACTIVATE_PATH,
            FT_PROXY_UNIT_PATH,
            FT_PROXY_GUARD_UNIT_PATH,
            FT_PROXY_WG_DROPIN,
            FT_PROXY_FT_DROPIN,
        )
    ):
        return True
    if shutil.which("nft"):
        try:
            for table, owner in ((FT_PROXY_NFT_TABLE, "ft_proxy_owner"), (FT_PROXY_LOCK_TABLE, "ft_lock_owner")):
                if nft_table_exists(table) and owner in nft_table_text(table):
                    return True
        except AgentError:
            pass
    if shutil.which("ip"):
        for family in ("-4", "-6"):
            for priority in (FT_PROXY_BLOCK_PRIORITY, FT_PROXY_LEGACY_BLOCK_PRIORITY):
                try:
                    if proxy_block_rule_present(family, priority):
                        return True
                except AgentError:
                    continue
        try:
            current, route = inspect_proxy_policy()
            _current, legacy = proxy_mark_rules(ip_rule_lines())
            if route and (current or legacy):
                return True
        except AgentError:
            pass
    return False


def require_failclosed_for_transition():
    if proxy_resources_present():
        ensure_failclosed_guard()


def preflight_proxy_request(settings):
    require_proxy_dependencies()
    validate_proxy_conntrack_scope(settings["wg_net"])
    reject_proxy_flowtables()
    if not proxy_unit_owned() and os.path.lexists(FT_PROXY_UNIT_PATH):
        raise proxy_agent_error("policy_conflict")
    proxy_guard_unit_owned()
    for path in (FT_PROXY_WG_DROPIN, FT_PROXY_FT_DROPIN):
        if os.path.lexists(path) and not proxy_dependency_owned(path):
            raise proxy_agent_error("policy_conflict")
    rule_exists, route_exists = inspect_proxy_policy()
    block_exists = any([proxy_block_rule_present(family) for family in ("-4", "-6")])
    if (rule_exists or route_exists or block_exists) and not proxy_resources_present():
        raise proxy_agent_error("policy_conflict")
    for table, owner, signature in (
        (
            FT_PROXY_NFT_TABLE,
            "ft_proxy_owner",
            (
                "chain ft_forward",
                "chain ft_input",
                'iifname != "ft-wg0" tcp dport %d drop' % FT_PROXY_LISTEN_PORT,
                'iifname != "ft-wg0" udp dport %d drop' % FT_PROXY_LISTEN_PORT,
            ),
        ),
        (
            FT_PROXY_LOCK_TABLE,
            "ft_lock_owner",
            ("chain ft_lock_forward", "chain ft_lock_input", 'iifname "ft-wg0" drop'),
        ),
    ):
        if nft_table_exists(table):
            current = nft_table_text(table)
            if owner not in current or not nft_signature_matches(current, signature):
                raise proxy_agent_error("policy_conflict")
    for proto in ("tcp", "udp"):
        if port_listening(FT_PROXY_LISTEN_PORT, proto) and not proxy_listener_owned(proto):
            raise proxy_agent_error("proxy_unavailable")
    proxy_xray_test(proxy_config_bytes(settings))


def preflight_existing_proxy():
    require_proxy_dependencies()
    status = read_proxy_status()
    if not status or not proxy_private_file(FT_PROXY_CONFIG_PATH) or not proxy_unit_owned():
        raise proxy_agent_error("proxy_unavailable")
    settings = load_proxy_settings_for_plan(status["wg_net"])
    proxy_xray_test(proxy_config_bytes(settings))
    inspect_proxy_policy()
    return status


def load_proxy_settings_for_plan(wg_net):
    status = read_proxy_status()
    if not status:
        raise proxy_agent_error("proxy_unavailable")
    try:
        config = json.loads(validate_proxy_generation(status, allow_legacy=True))
        if not isinstance(config, dict) or len(config["inbounds"]) != 1 or len(config["outbounds"]) != 1:
            raise ValueError
        inbound = config["inbounds"][0]
        raw = config["outbounds"][0]["settings"]
        legacy = isinstance(raw, dict) and set(raw) == {"servers"}
        if legacy:
            servers = raw["servers"]
            if not isinstance(servers, list) or len(servers) != 1:
                raise ValueError
            server = servers[0]
            users = server.get("users", [])
            if not isinstance(users, list) or len(users) > 1:
                raise ValueError
            user = users[0]["user"] if users else ""
            password = users[0]["pass"] if users else ""
        else:
            server = raw
            if not isinstance(server, dict) or set(server) not in ({"address", "port"}, {"address", "port", "user", "pass"}):
                raise ValueError
            user = server.get("user", "")
            password = server.get("pass", "")
        network = inbound["settings"]["allowedNetwork"]
        if network not in ("tcp", "tcp,udp"):
            raise ValueError
        request = {
            "mode": "proxy",
            "wg_net": wg_net,
            "socks5": {
                "host": server.get("address", ""),
                "port": server.get("port", 0),
                "username": user,
                "password": password,
                "udp_supported": network == "tcp,udp",
            },
        }
        settings = validate_proxy_request(request, {"backend": "new", "wg_net": wg_net})
        if (settings["host"], settings["port"], bool(user), settings["udp_supported"]) != (status["host"], status["port"], status["auth"], status["udp_supported"]):
            raise ValueError
        expected = proxy_xray_config(settings)
        if legacy:
            outbound = expected["outbounds"][0]
            old_server = dict(outbound["settings"])
            if "user" in old_server:
                old_server["users"] = [{"user": old_server.pop("user"), "pass": old_server.pop("pass")}]
            outbound["settings"] = {"servers": [old_server]}
        if status["schema"] == 1:
            expected["log"] = {"loglevel": "warning"}
            expected["inbounds"][0]["listen"] = "0.0.0.0"
        if config != expected:
            raise ValueError
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise proxy_agent_error("proxy_unavailable") from None
    return settings


def write_proxy_runtime_files(settings, config_bytes):
    files = (
        (FT_PROXY_CONFIG_PATH, config_bytes),
        (FT_PROXY_RULES_PATH, proxy_nft_text(settings).encode("utf-8")),
        (FT_PROXY_GUARD_PATH, failclosed_nft_text().encode("utf-8")),
        (FT_PROXY_ACTIVATE_PATH, proxy_activate_script_text().encode("utf-8")),
    )
    changed = False
    for path, data in files:
        if os.path.lexists(path) and not proxy_private_file(path):
            try:
                info = os.stat(path)
            except OSError:
                raise proxy_agent_error("policy_conflict") from None
            if info.st_uid != 0 or not os.path.isfile(path) or os.path.islink(path):
                raise proxy_agent_error("policy_conflict")
        try:
            with open(path, "rb") as stream:
                current = stream.read(2 * 1024 * 1024)
            if current == data and proxy_private_file(path):
                continue
        except OSError:
            pass
        atomic_private_write(path, data, 0o600, True)
        changed = True
    changed = write_proxy_guard_unit() or changed
    changed = write_proxy_unit() or changed
    changed = write_proxy_dependencies() or changed
    return changed


def validate_proxy_conntrack_scope(network, require_current=False):
    expected = validate_proxy_subnet(network)
    code, addresses = run_tool(["ip", "-j", "-4", "address", "show"], timeout=15)
    route_code, routes = run_tool(["ip", "-j", "-4", "route", "show", "table", "all"], timeout=15)
    if code != 0 or route_code != 0:
        raise proxy_agent_error("conntrack_unavailable")
    try:
        address_rows = json.loads(addresses)
        route_rows = json.loads(routes)
        if not isinstance(address_rows, list) or not isinstance(route_rows, list):
            raise ValueError
        for row in address_rows:
            if row.get("ifname") == "ft-wg0":
                current = {ipaddress.ip_interface("%s/%s" % (info["local"], info["prefixlen"])).network for info in row.get("addr_info", []) if info.get("family") == "inet"}
                if require_current and current and current != {expected}:
                    raise proxy_agent_error("policy_conflict")
                continue
            for info in row.get("addr_info", []):
                if info.get("family") != "inet":
                    continue
                other = ipaddress.ip_interface("%s/%s" % (info["local"], info["prefixlen"])).network
                if expected.overlaps(other):
                    raise proxy_agent_error("policy_conflict")
        for row in route_rows:
            destination = row.get("dst", "default")
            if destination == "default":
                continue
            devices = {row.get("dev")} | {item.get("dev") for item in row.get("nexthops", [])}
            if any(device and device != "ft-wg0" for device in devices):
                other = ipaddress.ip_network(destination, strict=False)
                if expected.overlaps(other):
                    raise proxy_agent_error("policy_conflict")
    except (ValueError, KeyError, TypeError, AttributeError):
        raise proxy_agent_error("conntrack_unavailable") from None
    return str(expected)


def flush_proxy_conntrack(network):
    if not shutil.which("conntrack"):
        raise proxy_agent_error("conntrack_unavailable")
    if not nft_table_exists(FT_PROXY_LOCK_TABLE):
        raise proxy_agent_error("conntrack_unavailable")
    guard = nft_table_text(FT_PROXY_LOCK_TABLE)
    if "ft_lock_owner" not in guard or not nft_signature_matches(guard, ("chain ft_lock_forward", "chain ft_lock_input")):
        raise proxy_agent_error("policy_conflict")
    subnet = validate_proxy_conntrack_scope(network, require_current=True)
    code, output = run_tool(["conntrack", "-D", "-f", "ipv4", "-s", subnet], timeout=30)
    if code != 0 and not (code == 1 and re.fullmatch(r"conntrack v[^\n]+: 0 flow entries have been deleted\.?", output.strip())):
        raise proxy_agent_error("conntrack_unavailable")


def cleanup_proxy_conntrack():
    installed = read_install_conf()
    if installed and installed.get("BACKEND", "new") == "new":
        network = installed.get("WG_NET", "10.13.13.0/24")
    else:
        try:
            status = read_proxy_status()
        except AgentError:
            status = {}
        network = status.get("wg_net")
    if network:
        flush_proxy_conntrack(network)
    elif os.path.isdir(WG_IFACE_PATH):
        raise proxy_agent_error("conntrack_unavailable")


def require_proxy_plan_network(network):
    expected = validate_proxy_subnet(network)
    if not os.path.isdir(WG_IFACE_PATH):
        raise proxy_agent_error("proxy_unavailable")
    code, text = run_tool(["ip", "-o", "-4", "address", "show", "dev", "ft-wg0"], timeout=15)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")
    try:
        actual = {ipaddress.ip_interface(value).network for value in re.findall(r"\binet\s+([0-9.]+/[0-9]+)\b", text)}
    except ValueError:
        raise proxy_agent_error("proxy_unavailable") from None
    if actual != {expected}:
        raise proxy_agent_error("socks5_invalid")


def ipv4_peer_networks(raw, network):
    value = str(raw or "").strip()
    if value == "(none)":
        return ()
    parts = value.replace(",", " ").split()
    if not parts:
        raise ValueError("missing peer addresses")
    parsed = tuple(ipaddress.ip_network(part, strict=True) for part in parts)
    if any(item.version != 4 or not item.subnet_of(network) for item in parsed):
        raise ValueError("invalid peer addresses")
    return parsed


def require_ipv4_only_plan(network):
    expected = validate_proxy_subnet(network)
    require_proxy_plan_network(str(expected))
    reject_proxy_flowtables()
    try:
        descriptor = os.open(WG_CONF_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > 1024 * 1024):
                raise ValueError("invalid plan configuration")
            text = stream.read(1024 * 1024 + 1).decode("utf-8")
        if len(text) > 1024 * 1024:
            raise ValueError("invalid plan configuration")
        section = ""
        peers = {}
        key = None
        allowed = []
        def finish():
            if section == "peer":
                if key is None or key in peers:
                    raise ValueError("invalid peer identity")
                peers[key] = set(allowed)
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                finish()
                section = line[1:-1].lower()
                if section not in {"peer", "interface"}:
                    raise ValueError("invalid plan configuration")
                key, allowed = None, []
                continue
            name, sep, value = line.partition("=")
            if not sep or section not in {"peer", "interface"}:
                raise ValueError("invalid plan configuration")
            name, value = name.strip().lower(), value.strip()
            if section == "interface" and name == "address":
                if any(ipaddress.ip_interface(item.strip()).version != 4 for item in value.split(",")):
                    raise ValueError("invalid plan address")
            if section == "peer" and name == "publickey":
                if key is not None or not WG_KEY_RE.fullmatch(value):
                    raise ValueError("invalid peer identity")
                key = value
            if section == "peer" and name == "allowedips":
                allowed.extend(ipv4_peer_networks(value, expected))
        finish()
        code, output = run_tool(["wg", "show", "ft-wg0", "allowed-ips"], timeout=15)
        if code != 0:
            raise ValueError("invalid active plan")
        active = {}
        for row in output.splitlines():
            parts = row.split(None, 1)
            if len(parts) != 2 or not WG_KEY_RE.fullmatch(parts[0]) or parts[0] in active:
                raise ValueError("invalid active peer")
            active[parts[0]] = set(ipv4_peer_networks(parts[1], expected))
        if active != peers:
            raise ValueError("active peer policy differs")
    except (OSError, ValueError, UnicodeError, TypeError):
        raise proxy_agent_error("policy_conflict") from None
    return True


def observed_ipv4_only_plan():
    try:
        installed = read_install_conf()
        if not installed or installed.get("BACKEND", "new") != "new" or installed.get("INSTALL_METHOD", "systemd") != "systemd":
            return False
        return require_ipv4_only_plan(installed.get("WG_NET", "10.13.13.0/24"))
    except AgentError:
        return False


def apply_proxy_request(settings, force_restart=True):
    require_proxy_dependencies()
    reject_proxy_flowtables()
    ensure_failclosed_guard()
    require_proxy_plan_network(settings["wg_net"])
    flush_proxy_conntrack(settings["wg_net"])
    config_bytes = proxy_config_bytes(settings)
    proxy_xray_test(config_bytes)
    write_proxy_runtime_files(settings, config_bytes)
    write_proxy_status(settings)
    ensure_proxy_policy()
    replace_proxy_nft(settings)
    proxy_service_start(force_restart=force_restart)
    if not os.path.lexists(FT_PROXY_BLOCK_PATH) and not os.path.lexists(FT_PROXY_TRANSITION_PATH):
        remove_failclosed_guard()


def ensure_proxy_runtime(force_restart=False, current_transition=False):
    if os.path.lexists(FT_PROXY_BLOCK_PATH):
        ensure_failclosed_guard()
        return False
    owns_repair = False
    if os.path.lexists(FT_PROXY_TRANSITION_PATH) and not current_transition:
        ensure_failclosed_guard()
        if read_private_proxy_bytes(FT_PROXY_TRANSITION_PATH) != b"repair\n":
            return False
        current_transition = owns_repair = True
    status = read_proxy_status()
    if not status:
        return False
    if not force_restart and not current_transition:
        data = {}
        proxy_egress_snapshot(data)
        if data.get("egress_status", {}).get("mode") == "proxy" and data["egress_status"].get("ready") is True:
            return True
    require_proxy_dependencies()
    if not current_transition:
        begin_proxy_transition("repair")
    reject_proxy_flowtables()
    if not proxy_private_file(FT_PROXY_CONFIG_PATH) or not proxy_unit_owned():
        raise proxy_agent_error("proxy_unavailable")
    require_proxy_plan_network(status["wg_net"])
    flush_proxy_conntrack(status["wg_net"])
    settings = load_proxy_settings_for_plan(status["wg_net"])
    config_bytes = proxy_config_bytes(settings)
    proxy_xray_test(config_bytes)
    write_proxy_runtime_files(settings, config_bytes)
    write_proxy_status(settings)
    ensure_proxy_policy()
    replace_proxy_nft(settings)
    proxy_service_start(force_restart=True)
    if not current_transition or owns_repair:
        finish_proxy_transition()
    return True


def delete_owned_nft_table(table, owner_chain, signature):
    if not nft_table_exists(table):
        return
    current = nft_table_text(table)
    if owner_chain not in current or not nft_signature_matches(current, signature):
        raise proxy_agent_error("policy_conflict")
    code, _output = run_tool(["nft", "delete", "table", "inet", table], timeout=15)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")


def disable_proxy_egress():
    unit_owned = proxy_unit_owned()
    if os.path.lexists(FT_PROXY_UNIT_PATH) and not unit_owned:
        raise proxy_agent_error("policy_conflict")
    guard_owned = proxy_guard_unit_owned()
    cleanup_proxy_conntrack()
    if unit_owned or guard_owned or any(os.path.lexists(path) for path in (FT_PROXY_WG_DROPIN, FT_PROXY_FT_DROPIN)):
        if not proxy_systemd_available():
            raise proxy_agent_error("proxy_unavailable")
        if unit_owned and not guard_owned:
            atomic_private_write(FT_PROXY_GUARD_PATH, failclosed_nft_text().encode("utf-8"), 0o600, True)
            atomic_private_write(FT_PROXY_ACTIVATE_PATH, proxy_activate_script_text().encode("utf-8"), 0o600, True)
            write_proxy_guard_unit()
            guard_owned = True
        if guard_owned:
            write_proxy_dependencies()
        code, _output = run_tool(["systemctl", "daemon-reload"], timeout=30)
        if code != 0:
            raise proxy_agent_error("proxy_unavailable")
    if unit_owned:
        if not proxy_systemd_available():
            raise proxy_agent_error("proxy_unavailable")
        code, _output = run_tool(["systemctl", "disable", "--now", FT_PROXY_UNIT_NAME], timeout=60)
        if code != 0:
            raise proxy_agent_error("proxy_unavailable")
    delete_owned_nft_table(
        FT_PROXY_NFT_TABLE,
        "ft_proxy_owner",
        (
            "chain ft_forward",
            "chain ft_input",
            'iifname != "ft-wg0" tcp dport %d drop' % FT_PROXY_LISTEN_PORT,
            'iifname != "ft-wg0" udp dport %d drop' % FT_PROXY_LISTEN_PORT,
        ),
    )
    if shutil.which("ip"):
        remove_proxy_policy()
    elif any(
        os.path.lexists(path)
        for path in (
            FT_PROXY_CONFIG_PATH,
            FT_PROXY_STATUS_PATH,
            FT_PROXY_BLOCK_PATH,
            FT_PROXY_TRANSITION_PATH,
            FT_PROXY_RULES_PATH,
            FT_PROXY_GUARD_PATH,
            FT_PROXY_ACTIVATE_PATH,
            FT_PROXY_UNIT_PATH,
            FT_PROXY_GUARD_UNIT_PATH,
            FT_PROXY_WG_DROPIN,
            FT_PROXY_FT_DROPIN,
        )
    ):
        raise proxy_agent_error("proxy_unavailable")
    remove_proxy_dependencies()
    if proxy_systemd_available():
        code, _output = run_tool(["systemctl", "daemon-reload"], timeout=30)
        if code != 0:
            raise proxy_agent_error("proxy_unavailable")
    if guard_owned:
        code, _output = run_tool(["systemctl", "stop", FT_PROXY_GUARD_UNIT_NAME], timeout=60)
        if code != 0:
            raise proxy_agent_error("proxy_unavailable")
    for path in (
        FT_PROXY_CONFIG_PATH,
        FT_PROXY_STATUS_PATH,
        FT_PROXY_BLOCK_PATH,
        FT_PROXY_TRANSITION_PATH,
        FT_PROXY_RULES_PATH,
        FT_PROXY_GUARD_PATH,
        FT_PROXY_ACTIVATE_PATH,
        FT_PROXY_UNIT_PATH,
        FT_PROXY_GUARD_UNIT_PATH,
    ):
        if os.path.lexists(path):
            if os.path.islink(path) or not os.path.isfile(path):
                raise proxy_agent_error("policy_conflict")
            try:
                os.unlink(path)
            except OSError:
                raise proxy_agent_error("proxy_unavailable") from None
    if proxy_systemd_available():
        code, _output = run_tool(["systemctl", "daemon-reload"], timeout=30)
        if code != 0:
            raise proxy_agent_error("proxy_unavailable")
    if shutil.which("ip"):
        remove_proxy_block_rules()
    remove_failclosed_guard()
    try:
        os.rmdir(FT_PROXY_ROOT)
    except OSError:
        pass


def block_proxy_egress():
    if os.geteuid() != 0:
        raise AgentError("needs_root", "the transparent proxy needs root", "freeturn_proxy")
    installed = read_install_conf()
    if not installed or installed.get("BACKEND", "new") != "new" or installed.get("INSTALL_METHOD", "systemd") != "systemd":
        raise proxy_agent_error("socks5_invalid")
    ensure_failclosed_guard()
    atomic_private_write(FT_PROXY_BLOCK_PATH, b"blocked\n", 0o600, True)
    ensure_proxy_block_rules()
    if not proxy_systemd_available():
        raise proxy_agent_error("proxy_unavailable")
    atomic_private_write(FT_PROXY_GUARD_PATH, failclosed_nft_text().encode("utf-8"), 0o600, True)
    atomic_private_write(FT_PROXY_ACTIVATE_PATH, proxy_activate_script_text().encode("utf-8"), 0o600, True)
    write_proxy_guard_unit()
    write_proxy_dependencies()
    code, _output = run_tool(["systemctl", "daemon-reload"], timeout=30)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")
    code, _output = run_tool(["systemctl", "start", FT_PROXY_GUARD_UNIT_NAME], timeout=60)
    if code != 0:
        raise proxy_agent_error("proxy_unavailable")
    ensure_failclosed_guard()
    return {"egress_status": {"mode": "blocked", "ready": False, "udp_supported": None}}


def remove_proxy_marker(path):
    if not os.path.lexists(path):
        return
    if not proxy_private_file(path):
        raise proxy_agent_error("policy_conflict")
    try:
        os.unlink(path)
        descriptor = os.open(FT_PROXY_ROOT, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError:
        raise proxy_agent_error("proxy_unavailable") from None


def begin_proxy_transition(kind="transition"):
    marker = b"repair\n" if kind == "repair" else b"transition\n"
    atomic_private_write(FT_PROXY_TRANSITION_PATH, marker, 0o600, True)
    ensure_failclosed_guard()
    if kind != "direct":
        ensure_proxy_block_rules()


def finish_proxy_transition():
    remove_proxy_marker(FT_PROXY_TRANSITION_PATH)
    if not os.path.lexists(FT_PROXY_BLOCK_PATH):
        remove_failclosed_guard()


def remove_proxy_block_marker():
    remove_proxy_marker(FT_PROXY_BLOCK_PATH)


def change_proxy_egress(request):
    if os.geteuid() != 0:
        raise AgentError("needs_root", "the transparent proxy needs root", "freeturn_proxy")
    installed = read_install_conf()
    if not installed:
        raise proxy_agent_error("socks5_invalid")
    flags = {"backend": installed.get("BACKEND", "new"), "method": installed.get("INSTALL_METHOD", "systemd")}
    settings = validate_proxy_request(request, flags)
    if settings["mode"] == "proxy":
        network = validate_proxy_subnet(installed.get("WG_NET", "10.13.13.0/24"))
        if settings["wg_net"] != str(network):
            raise proxy_agent_error("socks5_invalid")
        require_proxy_plan_network(settings["wg_net"])
        preflight_proxy_request(settings)
    elif settings.get("ipv4_only"):
        try:
            require_ipv4_only_plan(installed.get("WG_NET", "10.13.13.0/24"))
        except AgentError:
            block_proxy_egress()
            raise
    previous_exists = proxy_resources_present()
    was_blocked = os.path.lexists(FT_PROXY_BLOCK_PATH) or os.path.lexists(FT_PROXY_TRANSITION_PATH)
    previous = None
    if previous_exists:
        try:
            status = read_proxy_status()
            if status:
                previous = load_proxy_settings_for_plan(status["wg_net"])
        except AgentError:
            was_blocked = True
    if settings["mode"] == "direct" and not previous_exists:
        result = {"mode": "direct", "ready": True, "udp_supported": None}
        if settings.get("ipv4_only"):
            result["ipv4_only"] = True
        return {"egress_status": result}
    try:
        begin_proxy_transition("direct" if settings["mode"] == "direct" else "transition")
        if settings["mode"] == "proxy":
            apply_proxy_request(settings)
            if was_blocked:
                remove_proxy_block_marker()
            finish_proxy_transition()
        else:
            if settings.get("ipv4_only"):
                require_ipv4_only_plan(installed.get("WG_NET", "10.13.13.0/24"))
            disable_proxy_egress()
        data = {}
        proxy_egress_snapshot(data)
        if settings["mode"] == "proxy":
            attach_endpoint_proof(data, expected=settings)
        result = data["egress_status"]
        if result["mode"] != settings["mode"] or not result["ready"] or settings.get("ipv4_only") and result.get("ipv4_only") is not True:
            raise proxy_agent_error("proxy_unavailable")
    except AgentError:
        try:
            begin_proxy_transition()
            if was_blocked:
                block_proxy_egress()
                finish_proxy_transition()
            elif previous is not None:
                apply_proxy_request(previous)
                finish_proxy_transition()
            elif settings.get("ipv4_only"):
                block_proxy_egress()
                finish_proxy_transition()
            elif not previous_exists:
                disable_proxy_egress()
        except AgentError:
            try:
                block_proxy_egress()
            except AgentError:
                pass
        raise
    return {"egress_status": result}


def proxy_egress_snapshot(data):
    if not isinstance(data, dict):
        return
    status_error = False
    try:
        status = read_proxy_status()
    except AgentError:
        status = {}
        status_error = True
    paths = (
        FT_PROXY_CONFIG_PATH,
        FT_PROXY_STATUS_PATH,
        FT_PROXY_BLOCK_PATH,
        FT_PROXY_TRANSITION_PATH,
        FT_PROXY_RULES_PATH,
        FT_PROXY_GUARD_PATH,
        FT_PROXY_ACTIVATE_PATH,
        FT_PROXY_UNIT_PATH,
        FT_PROXY_GUARD_UNIT_PATH,
        FT_PROXY_WG_DROPIN,
        FT_PROXY_FT_DROPIN,
    )
    files_present = any(os.path.lexists(path) for path in paths)
    locked = os.path.lexists(FT_PROXY_BLOCK_PATH) or os.path.lexists(FT_PROXY_TRANSITION_PATH)
    lock_proven = False
    proxy_table = False
    lock_table_present = False
    proxy_table_present = False
    nft_available = bool(shutil.which("nft"))
    if nft_available:
        try:
            lock_table_present = nft_table_exists(FT_PROXY_LOCK_TABLE)
            locked = locked or lock_table_present
            if lock_table_present:
                lock_text = nft_table_text(FT_PROXY_LOCK_TABLE)
                lock_proven = "ft_lock_owner" in lock_text and nft_signature_matches(lock_text, ("chain ft_lock_forward", "chain ft_lock_input"))
            proxy_table_present = nft_table_exists(FT_PROXY_NFT_TABLE)
            proxy_table = proxy_table_present
            if proxy_table_present:
                table_text = nft_table_text(FT_PROXY_NFT_TABLE)
                expected = [
                    "ft_proxy_owner",
                    "chain ft_forward",
                    "chain ft_input",
                    'iifname != "ft-wg0" tcp dport %d drop' % FT_PROXY_LISTEN_PORT,
                    'iifname != "ft-wg0" udp dport %d drop' % FT_PROXY_LISTEN_PORT,
                ]
                if status:
                    expected.extend(
                        item.strip()
                        for item in proxy_nft_text(status).splitlines()
                        if "tproxy ip to" in item or " udp drop" in item or "meta nfproto ipv6 drop" in item or 'iifname "ft-wg0" drop' in item
                    )
                proxy_table = nft_signature_matches(table_text, expected) and proxy_input_gate_matches(table_text)
                if proxy_table and status:
                    wanted = proxy_nft_text(status)
                    proxy_table = all(nft_chain_exact(table_text, wanted, chain) for chain in ("ft_prerouting", "ft_forward", "ft_input"))
        except AgentError:
            locked = True
            proxy_table = False
            lock_table_present = True
            proxy_table_present = proxy_table_present or bool(status or files_present)
    artifacts = bool(status or status_error or files_present or lock_table_present or proxy_table_present)
    policy_rule = False
    policy_route = False
    block_v4 = block_v6 = False
    policy_error = False
    if artifacts or shutil.which("ip"):
        try:
            policy_rule, policy_route = inspect_proxy_policy()
            block_v4 = proxy_block_rule_present("-4")
            block_v6 = proxy_block_rule_present("-6")
        except AgentError:
            policy_error = bool(artifacts)
    artifacts = artifacts or policy_rule or policy_route or block_v4 or block_v6 or policy_error
    unit_owned = False
    generation_valid = False
    if status:
        try:
            unit_owned = proxy_unit_owned()
            validate_proxy_generation(status)
            require_proxy_plan_network(status["wg_net"])
            generation_valid = True
        except AgentError:
            pass
    ready = False
    if status and not status_error:
        ready = bool(
            not locked
            and not policy_error
            and proxy_table
            and policy_rule
            and policy_route
            and block_v4 and block_v6
            and unit_owned and generation_valid
            and proxy_service_active()
            and proxy_listener_owned("tcp")
        )
        if status.get("udp_supported"):
            ready = ready and proxy_listener_owned("udp")
    proxy_enabled = bool(artifacts)
    config = data.get("config") if isinstance(data.get("config"), dict) else {}
    config["egress"] = "proxy" if proxy_enabled else "direct"
    config["socks5"] = {
        "enabled": proxy_enabled,
        "udp_supported": status.get("udp_supported") if status else None,
    }
    if status:
        config["socks5"].update(host=status["host"], port=status["port"])
    data["config"] = config
    data["egress_status"] = {
        "mode": "proxy" if ready else "blocked" if proxy_enabled and (lock_proven or proxy_table) else "mismatch" if proxy_enabled else "direct",
        "ready": bool(ready or not proxy_enabled),
        "udp_supported": status.get("udp_supported") if status else None,
    }
    if status:
        data["egress_status"].update(host=status["host"], port=status["port"], auth=status.get("auth") is True or bool(status.get("username")))
    elif not proxy_enabled and observed_ipv4_only_plan():
        data["egress_status"]["ipv4_only"] = True


def network_status_snapshot():
    installed = read_install_conf()
    if not installed:
        return {"installed": False, "running": False, "listening": False, "listen_ports": []}
    method = installed.get("INSTALL_METHOD", "systemd")
    backend = installed.get("BACKEND", "new")
    raw_port = installed.get("LISTEN_PORT", "")
    wg_port = installed.get("WG_PORT", "51820")
    if (method not in {"systemd", "docker"} or backend not in {"new", "external"} or not PORT_RE.fullmatch(raw_port)
            or not 1 <= int(raw_port) <= 65535 or not PORT_RE.fullmatch(wg_port) or not 1 <= int(wg_port) <= 65535):
        raise AgentError("bad_arg", "the installed plan route could not be verified", "egress_status")
    network = installed.get("WG_NET", "10.13.13.0/24")
    if backend == "new":
        validate_proxy_subnet(network)
    if method == "systemd":
        code, result = run_tool(["systemctl", "is-active", "free-turn-proxy.service"], timeout=15)
        result = result.strip()
        if result not in {"active", "inactive", "failed", "activating", "deactivating", "reloading", "maintenance"}:
            raise proxy_agent_error("proxy_unavailable")
        running = code == 0 and result == "active"
    else:
        code, result = run_tool(["docker", "inspect", "-f", "{{.State.Running}}", "free-turn-proxy"], timeout=15)
        if code != 0 or result.strip() not in {"true", "false"}:
            raise proxy_agent_error("proxy_unavailable")
        running = result.strip() == "true"
    data = {"installed": True, "running": running, "config": {
        "method": method, "backend": backend, "listen_port": int(raw_port), "wg_port": int(wg_port), "wg_net": network,
        "mode": installed.get("PROXY_MODE", installed.get("MODE", "udp")),
    }}
    listener_snapshot(data, "egress-status", installed)
    proxy_egress_snapshot(data)
    return data


def listener_snapshot(data, command, installed=None):
    if not isinstance(data, dict):
        return
    if not data.get("installed") or not data.get("running"):
        data["listening"] = False
        data["listen_ports"] = []
        return
    config = data.get("config") if isinstance(data.get("config"), dict) else {}
    source = installed if isinstance(installed, dict) else read_install_conf()
    raw_port = config.get("listen_port", source.get("LISTEN_PORT", ""))
    try:
        port = int(raw_port or 0)
    except (TypeError, ValueError):
        port = 0
    listening = bool(port and port_listening(port, "udp"))
    data["listening"] = listening
    data["listen_ports"] = [port] if listening else []

def ensure_wg_forward():
    if not os.path.isdir(WG_IFACE_PATH) or not shutil.which("iptables"):
        return
    if run_tool(["iptables", "-C", "FORWARD", "-i", "ft-wg0", "-j", "ACCEPT"])[0] != 0:
        run_tool(["iptables", "-I", "FORWARD", "1", "-i", "ft-wg0", "-j", "ACCEPT"])
    if run_tool(["iptables", "-C", "FORWARD", "-o", "ft-wg0", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"])[0] != 0:
        run_tool(["iptables", "-I", "FORWARD", "1", "-o", "ft-wg0", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"])


def _relax_rp_filter():
    if not shutil.which("sysctl"):
        return
    keys = ["net.ipv4.conf.all.rp_filter", "net.ipv4.conf.default.rp_filter"]
    conf_root = "/proc/sys/net/ipv4/conf"
    if os.path.isdir(conf_root):
        try:
            for name in sorted(os.listdir(conf_root))[:32]:
                if re.match(r"^[A-Za-z0-9_.-]+$", name) and name not in {"all", "default", "lo"}:
                    keys.append("net.ipv4.conf.%s.rp_filter" % name)
        except OSError:
            pass
    for key in keys:
        rp = tool_text(["sysctl", "-n", key], timeout=10).strip()
        if rp == "1":
            run_tool(["sysctl", "-q", "-w", "%s=2" % key], timeout=10)



def ensure_runtime_network(installed):
    if not isinstance(installed, dict) or str(installed.get("BACKEND", "new") or "new").strip().lower() != "new":
        return
    if shutil.which("sysctl"):
        run_tool(["sysctl", "-q", "-w", "net.ipv4.ip_forward=1"], timeout=10)
        _relax_rp_filter()
    ensure_wg_forward()

def owner_allowlisted(root=INSTALL_ROOT):
    meta_path = os.path.join(root, "clients.list")
    auth_path = os.path.join(root, "auth", "clients.json")
    if not os.path.isfile(meta_path) or not os.path.isfile(auth_path):
        return False
    owner_cid = ""
    has_owner = False
    try:
        with open(meta_path, "r", encoding="utf-8", errors="replace") as handle:
            for raw in handle:
                parts = raw.strip().split("|")
                if len(parts) >= 2 and parts[0] == "owner":
                    has_owner = True
                    owner_cid = parts[1].strip().lower()
                    break
        if not has_owner:
            return True
        if not owner_cid:
            return False
        with open(auth_path, "r", encoding="utf-8", errors="replace") as handle:
            auth_text = handle.read(262144).lower()
    except OSError:
        return False
    return owner_cid in auth_text


def runtime_drift(installed, root=INSTALL_ROOT):
    raw_port = str(installed.get("LISTEN_PORT", "") or "").strip()
    if not raw_port.isdigit() or not 1 <= int(raw_port) <= 65535:
        return False
    if not owner_allowlisted(root):
        return True
    port = int(raw_port)
    method = str(installed.get("INSTALL_METHOD", "systemd") or "systemd").strip().lower()
    backend = str(installed.get("BACKEND", "new") or "new").strip().lower()
    mode = str(installed.get("PROXY_MODE", "") or installed.get("MODE", "udp") or "udp").strip().lower()
    wg_port = str(installed.get("WG_PORT", "51820") or "51820").strip()
    connect = ("127.0.0.1:%s" % wg_port) if backend == "new" else str(installed.get("CONNECT", "") or "").strip()
    obf_profile = str(installed.get("OBF_PROFILE", "rtpopus3") or "rtpopus3").strip()
    obf_key = str(installed.get("OBF_KEY", "") or "").strip().lower()
    if obf_profile != "none" and not (len(obf_key) == 64 and all(ch in "0123456789abcdef" for ch in obf_key)):
        return True
    listen_tok = "0.0.0.0:%d" % port
    if method == "docker":
        info = tool_text(["docker", "inspect", "-f", "{{.State.Status}}|{{json .Args}}", "free-turn-proxy"], timeout=15)
        if not info:
            return True
        for needle in (listen_tok, connect, mode):
            if needle and needle not in info:
                return True
        if obf_profile != "none":
            if obf_profile not in info or obf_key not in info.lower():
                return True
        return False
    bin_path = os.path.join(root, "server")
    ver_path = os.path.join(root, "version")
    env_path = os.path.join(root, "run.env")
    if not os.path.isfile(bin_path) or not os.access(bin_path, os.X_OK):
        return True
    try:
        with open(ver_path, "r", encoding="utf-8", errors="replace") as handle:
            ver_text = handle.read(64).strip()
        with open(env_path, "r", encoding="utf-8", errors="replace") as handle:
            env_text = handle.read(8192)
    except OSError:
        return True
    if not ver_text or ver_text.lower() == "latest":
        return True
    required = [
        "-listen %s" % listen_tok,
        "-connect %s" % connect,
        "-mode %s" % mode,
        "-clients-file ",
    ]
    if obf_profile != "none":
        required.append("-obf-profile %s" % obf_profile)
        required.append("-obf-key %s" % obf_key)
    env_low = env_text.lower()
    for item in required:
        if item.lower() not in env_low:
            return True
    return False


def reapply_argv(installed, root=INSTALL_ROOT):
    backend = str(installed.get("BACKEND", "new") or "new").strip().lower()
    obf_profile = str(installed.get("OBF_PROFILE", "rtpopus3") or "rtpopus3").strip()
    obf_key = str(installed.get("OBF_KEY", "") or "").strip().lower()
    host = str(installed.get("PUBLIC_HOST", "") or "").strip()
    connect = str(installed.get("CONNECT", "") or "").strip()
    ver_raw = str(installed.get("VERSION", "") or "").strip()
    plan_flags = {
        "method": str(installed.get("INSTALL_METHOD", "systemd") or "systemd").strip().lower(),
        "backend": backend,
        "listen_port": str(installed.get("LISTEN_PORT", "56000") or "56000").strip(),
        "mode": str(installed.get("PROXY_MODE", "") or installed.get("MODE", "udp") or "udp").strip().lower(),
        "obf_profile": obf_profile,
        "version": "local" if ver_raw == "local" else "latest",
    }
    if backend == "new":
        plan_flags["wg_port"] = str(installed.get("WG_PORT", "51820") or "51820").strip()
        plan_flags["wg_net"] = str(installed.get("WG_NET", "10.13.13.0/24") or "10.13.13.0/24").strip()
    elif connect:
        plan_flags["connect"] = connect
    if host:
        plan_flags["host"] = host
    if obf_profile != "none" and len(obf_key) == 64 and all(ch in "0123456789abcdef" for ch in obf_key):
        plan_flags["obf_key"] = obf_key
    ver_path = os.path.join(root, "version")
    try:
        with open(ver_path, "r", encoding="utf-8", errors="replace") as handle:
            disk_ver = handle.read(64).strip().lower()
    except OSError:
        disk_ver = ""
    if disk_ver == "latest":
        plan_flags["update"] = "1"
    installed_tag = ver_raw if ver_raw.startswith("v") else "v" + ver_raw
    if PIN_RE.fullmatch(installed_tag):
        require_supported_version(installed_tag)
        return command_argv("apply", plan_flags, lookup=lambda _repo: (installed_tag, ""))
    return command_argv("apply", plan_flags)


def heal_runtime(script, command, flags, body):
    if command == "uninstall":
        return
    installed = read_install_conf()
    reapplied = False
    if command in {"probe", "restart", "client-list", "client-conf"} and installed and runtime_drift(installed):
        lifecycle_ownership_preflight()
        heal_text, _heal_rc = run_script(script, reapply_argv(installed), TIMEOUTS["apply"])
        heal_payload = last_json(heal_text)
        if heal_payload and heal_payload.get("result") == "ok":
            installed = read_install_conf()
            reapplied = True
    if command in {"apply", "probe", "restart", "client-list", "client-conf"} and (command == "apply" or installed):
        if installed.get("BACKEND", "new") == "new" and os.path.isfile(WG_CONF_PATH) and not os.path.isdir(WG_IFACE_PATH):
            if shutil.which("systemctl"):
                run_tool(["systemctl", "restart", "wg-quick@ft-wg0"], timeout=30)
        ensure_runtime_network(installed)
    if reapplied and command in {"probe", "client-list", "client-conf"}:
        plan = command_argv(command, flags)
        refreshed_text, _ref_rc = run_script(script, plan, TIMEOUTS.get(command, 120))
        refreshed_payload = last_json(refreshed_text)
        if refreshed_payload and refreshed_payload.get("result") == "ok" and isinstance(refreshed_payload.get("data"), dict):
            body["data"] = dict(refreshed_payload["data"])
    if command == "apply":
        apply_data = dict(body.get("data") or {})
        probe_text, _code = run_script(script, ["probe"], TIMEOUTS["probe"])
        probe_payload = last_json(probe_text)
        if probe_payload and probe_payload.get("result") == "ok" and isinstance(probe_payload.get("data"), dict):
            merged = dict(probe_payload["data"])
            for key in ("owner", "obf_key", "needs_restart"):
                if key in apply_data:
                    merged[key] = apply_data[key]
            body["data"] = merged
    if command in {"apply", "probe", "restart", "client-list", "client-conf"}:
        data_dict = body.get("data") if isinstance(body.get("data"), dict) else {}
        cfg = data_dict.get("config") or {}
        port = int(cfg.get("listen_port", 0) or installed.get("LISTEN_PORT", 0) or 0)
        if port and (command == "apply" or installed) and not port_listening(port, "udp"):
            lifecycle_ownership_preflight()
            run_script(script, ["restart"], TIMEOUTS["restart"])
            if command in {"apply", "probe"} and isinstance(body.get("data"), dict):
                probe_text, _code = run_script(script, ["probe"], TIMEOUTS["probe"])
                probe_payload = last_json(probe_text)
                if probe_payload and probe_payload.get("result") == "ok" and isinstance(probe_payload.get("data"), dict):
                    for key, value in probe_payload["data"].items():
                        body["data"][key] = value
        if port and command in {"apply", "restart"} and shutil.which("conntrack"):
            run_tool(["conntrack", "-D", "-p", "udp", "--dport", str(port)], timeout=10)
        if command in {"apply", "probe"} and isinstance(body.get("data"), dict):
            links = read_client_links()
            if links:
                body["data"]["links"] = links
            if port:
                body["data"]["listening"] = port_listening(port, "udp")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
