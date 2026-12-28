import base64
import errno
import fcntl
import hashlib
import hmac
import http.client
import io
import ipaddress
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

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
    return release_versions.agent_config("xray")


_RELEASE_CONFIG = _central_release_config()
PROTO = 3
PINNED = _RELEASE_CONFIG["recommended_version"]
RECOMMENDED_VERSION = PINNED
MIN_CORE = tuple(_RELEASE_CONFIG["min_core"])
MIN_CORE_TAG = _RELEASE_CONFIG["min_core_tag"]
MIN_CORE_ADVISORY = "CVE-2026-98432"
GODEBUG = "multipathtcp=0"
PROC_MPTCP = "/proc/sys/net/mptcp/enabled"
PROC_MIGRATE = "/proc/sys/net/ipv4/tcp_migrate_req"
ASSETS = {
    "x86_64": "64",
    "amd64": "64",
    "aarch64": "arm64-v8a",
    "arm64": "arm64-v8a",
    "armv7l": "arm32-v7a",
    "armv7": "arm32-v7a",
    "armv6l": "arm32-v6",
    "i686": "32",
    "i386": "32",
    "s390x": "s390x",
    "riscv64": "riscv64",
}
DIGESTS = dict(_RELEASE_CONFIG["digests"])
API_URL = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
API_TTL = 600
API_FAIL_TTL = 300
API_CACHE = {}
API_REASON = ""
ROOT = os.environ.get("XRAY_ROOT", "")
LOGS = []


def path_of(base):
    return os.path.join(ROOT, base.lstrip("/")) if ROOT else base


CORE = path_of("/usr/local/bin/xray")
CONF_DIR = path_of("/usr/local/etc/xray")
CONF = os.path.join(CONF_DIR, "config.json")
SHARE = path_of("/usr/local/share/xray")
UNIT_DIR = path_of("/etc/systemd/system")
UNIT = os.path.join(UNIT_DIR, "xray.service")
STATE = path_of("/var/lib/xray-manager")
INB_CONF_ROOT = path_of("/etc/obhod/xray/inbounds")
INB_LOG_ROOT = path_of("/var/log/obhod/xray")
INB_STATE_ROOT = path_of("/var/lib/obhod/xray/inbounds")
DEFAULT_ACCESS_LOG = "/var/log/xray/access.log"
DEFAULT_ERROR_LOG = "/var/log/xray/error.log"


def note(text):
    LOGS.append(str(text))


def machine():
    return os.uname().machine


def asset_for(arch):
    return ASSETS.get(arch, "")


def sha256_file(target):
    digest = hashlib.sha256()
    with open(target, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def sha256_bytes(payload):
    return hashlib.sha256(payload).hexdigest()


def run(argv, timeout=180, check=False):
    env = dict(os.environ)
    env.setdefault("XRAY_LOCATION_ASSET", SHARE)
    try:
        proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        raw_out = exc.stdout or b""
        if isinstance(raw_out, str):
            partial = raw_out.strip()
        else:
            partial = raw_out.decode("utf-8", "replace").strip()
        raise ScriptError("timeout", "command timed out after %ss: %s" % (timeout, partial[:320]))
    text = proc.stdout.decode("utf-8", "replace").strip()
    if check and proc.returncode != 0:
        raise ScriptError("internal", "command exited with code %s: %s" % (proc.returncode, text[:400]))
    return proc.returncode, text


_ORIG_RUN = run


def has_systemd():
    if os.environ.get("XRAY_NO_SYSTEMD"):
        return False
    return os.path.isdir("/run/systemd/system") and shutil.which("systemctl") is not None


class ScriptError(Exception):
    def __init__(self, code, message, stage="", data=None):
        Exception.__init__(self, message)
        self.code = code
        self.message = message
        self.stage = stage
        self.data = dict(data) if isinstance(data, dict) else {}


def core_version():
    if not os.path.isfile(CORE):
        return ""
    try:
        code, text = run([CORE, "version"], timeout=20)
    except (OSError, subprocess.SubprocessError):
        return ""
    for line in text.splitlines():
        token = line.strip()
        if token.startswith("Xray"):
            parts = token.split()
            if len(parts) >= 2:
                return parts[1]
    return ""


def config_digest():
    if not os.path.isfile(CONF):
        return ""
    return sha256_file(CONF)


def read_config():
    if not os.path.isfile(CONF):
        return {}
    try:
        with open(CONF, "r", encoding="utf-8") as handle:
            value = json.load(handle)
            return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def listen_ports(config):
    ports = []
    entries = config.get("inbounds")
    for inbound in entries if isinstance(entries, list) else []:
        if not isinstance(inbound, dict):
            continue
        port = inbound.get("port")
        if type(port) is int and 1 <= port <= 65535 and port not in ports:
            ports.append(port)
    return ports


def exposed_listener_ports(config):
    ports = []
    for inbound in config.get("inbounds") or []:
        if not isinstance(inbound, dict):
            continue
        port = inbound.get("port")
        if type(port) is not int or not 1 <= port <= 65535:
            continue
        listen = str(inbound.get("listen") or "").strip().strip("[]")
        if listen.startswith(("/", "@")) or listen.lower().rstrip(".") == "localhost":
            continue
        try:
            address = ipaddress.ip_address(listen)
            if address.is_loopback or (getattr(address, "ipv4_mapped", None) is not None and address.ipv4_mapped.is_loopback):
                continue
        except ValueError:
            pass
        if port not in ports:
            ports.append(port)
    return ports


def added_listener_ports(config, previous):
    existing = set(exposed_listener_ports(previous))
    return [port for port in exposed_listener_ports(config) if port not in existing]


def port_open(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.5)
        return sock.connect_ex(("127.0.0.1", int(port))) == 0


def unit_state():
    if not os.path.isfile(UNIT):
        if has_systemd():
            return "absent"
        return pid_state()
    if not has_systemd():
        return pid_state()
    code, text = run(["systemctl", "is-active", "xray.service"], timeout=20)
    token = text.strip().splitlines()[0] if text.strip() else ""
    return token or "unknown"


def pid_file():
    return os.path.join(STATE, "xray.pid")


def process_matches(pid, config_path):
    if pid <= 0:
        return False
    try:
        with open("/proc/%d/stat" % pid, "rb") as handle:
            if handle.read().rsplit(b")", 1)[-1].lstrip()[:1] == b"Z":
                return False
        with open("/proc/%d/cmdline" % pid, "rb") as handle:
            argv = handle.read().split(b"\0")
        expected = os.fsencode(config_path)
        core = os.fsencode(CORE)
        return core in argv and any(argv[index:index + 2] == [b"-c", expected] for index in range(len(argv)))
    except (OSError, ValueError):
        return False


def read_pid(target):
    try:
        with open(target, "r", encoding="utf-8") as handle:
            return int(handle.read().strip() or 0)
    except (OSError, ValueError):
        return 0


def pid_state():
    return "active" if process_matches(read_pid(pid_file()), CONF) else "inactive"


def write_state(pid):
    write_bytes_atomic(pid_file(), str(pid).encode("utf-8"), 0o600)


def stop_pid_file(target, config_path):
    pid = read_pid(target)
    for sig, attempts in ((signal.SIGTERM, 30), (signal.SIGKILL, 10)):
        if not process_matches(pid, config_path):
            break
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            break
        for _ in range(attempts):
            if not process_matches(pid, config_path):
                break
            time.sleep(0.1)
    if process_matches(pid, config_path):
        raise ScriptError("stop_failed", "the Xray daemon did not stop", "stop")
    try:
        os.unlink(target)
    except FileNotFoundError:
        pass


def systemctl_checked(action, unit="", timeout=60):
    argv = ["systemctl", action] + ([unit] if unit else [])
    try:
        code, text = run(argv, timeout=timeout)
    except ScriptError as exc:
        raise ScriptError(exc.code, "systemctl %s failed" % action, "service") from None
    if code != 0:
        raise ScriptError("service_failed", "systemctl %s failed" % action, "service")
    return text


def stop_core():
    if has_systemd() and os.path.isfile(UNIT):
        systemctl_checked("stop", "xray.service", timeout=90)
        return
    stop_pid_file(pid_file(), CONF)


def start_core():
    if has_systemd():
        write_unit()
        systemctl_checked("daemon-reload")
        systemctl_checked("enable", "xray.service", timeout=90)
        systemctl_checked("restart", "xray.service", timeout=120)
        return
    if not os.path.isdir(STATE):
        os.makedirs(STATE, exist_ok=True)
    log_path = os.path.join(STATE, "xray.log")
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = SHARE
    env["GODEBUG"] = GODEBUG
    fd = os.open(log_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "ab") as log:
        proc = subprocess.Popen(
            [CORE, "run", "-c", CONF],
            stdout=log,
            stderr=log,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            env=env,
        )
    try:
        write_state(proc.pid)
    except (OSError, ScriptError):
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        raise
    time.sleep(0.8)
    if proc.poll() is not None:
        raise ScriptError("start_failed", "the core exited right after the start", "start")


def write_unit():
    if not os.path.isdir(UNIT_DIR):
        os.makedirs(UNIT_DIR, exist_ok=True)
    body = "\n".join(
        [
            "[Unit]",
            "Description=Xray Service",
            "Documentation=https://github.com/XTLS/Xray-core",
            "After=network.target nss-lookup.target",
            "",
            "[Service]",
            "User=root",
            "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
            "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE",
            "NoNewPrivileges=true",
            "Environment=XRAY_LOCATION_ASSET=" + SHARE,
            "Environment=GODEBUG=" + GODEBUG,
            "ExecStart=" + CORE + " run -c " + CONF,
            "Restart=on-failure",
            "RestartSec=2s",
            "PrivateTmp=true",
            "PrivateDevices=true",
            "ProtectHome=true",
            "ProtectClock=true",
            "ProtectKernelTunables=true",
            "ProtectKernelModules=true",
            "ProtectControlGroups=true",
            "ProtectKernelLogs=true",
            "ProtectHostname=true",
            "RestrictNamespaces=true",
            "RestrictSUIDSGID=true",
            "LockPersonality=true",
            "LimitNOFILE=1048576",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )
    with open(UNIT, "w", encoding="utf-8") as handle:
        handle.write(body)
    note("the unit is written")


ALLOWED_HOSTS = ("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")
ALLOWED_FILES = ("/usr/local/bin/", "/tmp/", "/opt/")
SAFE_VERSION = re.compile(r"^v[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$")


def safe_url(url, redirect=False):
    value = str(url or "")
    if not value or value != value.strip() or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ScriptError("bad_arg", "the release url is malformed", "download")
    try:
        parsed = urllib.parse.urlsplit(value)
    except ValueError:
        raise ScriptError("bad_arg", "the release url is malformed", "download") from None
    if parsed.scheme == "file":
        if not value.startswith("file://") or not parsed.path.startswith("/") or parsed.path.startswith("//"):
            raise ScriptError("bad_arg", "a local release url must use a local absolute file path", "download")
        if redirect or parsed.netloc or parsed.query or parsed.fragment:
            raise ScriptError("bad_arg", "a local release url must be a plain absolute path", "download")
        path = os.path.realpath(parsed.path)
        roots = tuple(os.path.realpath(item).rstrip("/") + "/" for item in ALLOWED_FILES)
        if not any(path.startswith(item) for item in roots):
            raise ScriptError("bad_arg", "a local release must live under /opt, /tmp or /usr/local/bin", "download")
        return value
    if parsed.scheme != "https":
        raise ScriptError("bad_arg", "the release must be fetched over https", "download")
    try:
        port = parsed.port
    except ValueError:
        raise ScriptError("bad_arg", "the release url has an invalid port", "download") from None
    if parsed.netloc.endswith(":") or port not in (None, 443):
        raise ScriptError("bad_arg", "the release url must use the standard https port", "download")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise ScriptError("bad_arg", "the release host %s is not allowed" % host, "download")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ScriptError("bad_arg", "the release url must not carry credentials", "download")
    if parsed.fragment:
        raise ScriptError("bad_arg", "the release url must not contain a fragment", "download")
    if not redirect and not parsed.path.endswith(".zip") and not parsed.path.endswith(".dgst"):
        raise ScriptError("bad_arg", "only a release archive or its digest can be fetched", "download")
    return value


DOWNLOAD_LIMIT = 256 * 1024 * 1024
MAX_REDIRECTS = 3


def allowed_api_url(url):
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except (TypeError, ValueError):
        return False
    return (
        parsed.scheme == "https"
        and (parsed.hostname or "").lower() == "api.github.com"
        and parsed.username is None
        and parsed.password is None
        and port in (None, 443)
        and re.fullmatch(r"/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/releases/latest", parsed.path) is not None
        and not parsed.query
        and not parsed.fragment
    )


class GuardedRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if allowed_api_url(req.full_url):
            if not allowed_api_url(newurl):
                raise ValueError("the metadata redirect is not allowed")
        else:
            safe_url(newurl, redirect=True)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_url(request, timeout):
    opener = urllib.request.build_opener(GuardedRedirect)
    return opener.open(request, timeout=timeout)


def copy_limited(response, target):
    total = 0
    with open(target, "wb") as handle:
        while True:
            chunk = response.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            if total > DOWNLOAD_LIMIT:
                raise ScriptError("download_failed", "the release archive is larger than the allowed size", "download")
            handle.write(chunk)
    return total


def download(url, target):
    url = safe_url(url)
    if url.startswith("file://"):
        source = url[len("file://") :]
        try:
            size = os.path.getsize(source)
        except OSError as exc:
            raise ScriptError("download_failed", "the local release is missing: " + str(exc), "download") from None
        if size > DOWNLOAD_LIMIT:
            raise ScriptError("download_failed", "the local release is larger than the allowed size", "download")
        shutil.copyfile(source, target)
        return
    request = urllib.request.Request(url, headers={"User-Agent": "curl/8.5.0"})
    try:
        with open_url(request, 120) as response:
            final_url = getattr(response, "geturl", lambda: url)()
            safe_url(final_url, redirect=True)
            copy_limited(response, target)
    except ScriptError:
        raise
    except (OSError, ValueError) as exc:
        raise ScriptError("download_failed", "the download failed: " + str(exc)[:200], "download") from None


def api_rate_limited(exc):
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


def latest_tag(timeout=15, use_cache=True):
    global API_REASON
    now = time.monotonic()
    cached = API_CACHE.get("Xray-core")
    if use_cache and cached and cached[0] > now:
        API_REASON = cached[2]
        return cached[1]
    tag = ""
    reason = "unreachable"
    try:
        request = urllib.request.Request(
            API_URL,
            headers={"User-Agent": "curl/8.5.0", "Accept": "application/vnd.github+json"},
        )
        with open_url(request, timeout) as response:
            final_url = getattr(response, "geturl", lambda: API_URL)()
            if not allowed_api_url(final_url):
                raise ValueError("the metadata URL is not allowed")
            body = json.loads(response.read(1024 * 1024).decode("utf-8"))
        candidate = str(body.get("tag_name", "") or "").strip() if isinstance(body, dict) else ""
        if SAFE_VERSION.fullmatch(candidate):
            tag = candidate
            reason = ""
        else:
            reason = "no_tag"
    except urllib.error.HTTPError as exc:
        reason = "rate_limited" if api_rate_limited(exc) else "http_%d" % int(getattr(exc, "code", 0) or 0)
    except (OSError, ValueError):
        reason = "unreachable"
    API_REASON = reason
    API_CACHE["Xray-core"] = (now + (API_TTL if tag else API_FAIL_TTL), tag, reason)
    return tag


def fetch_digest(version, asset, url):
    if url:
        base = url
    else:
        base = "https://github.com/XTLS/Xray-core/releases/download/%s/Xray-linux-%s.zip" % (version, asset)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "core.dgst")
            download(base + ".dgst", target)
            with open(target, "r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    token = line.strip()
                    if token.upper().startswith("SHA2-256="):
                        return token.split("=", 1)[1].strip().lower()
    except (OSError, ValueError):
        return ""
    return ""


def core_numbers(tag):
    numbers = re.findall(r"[0-9]+", str(tag or ""))
    return tuple(int(number) for number in numbers[:3])


def core_too_old(tag):
    numbers = core_numbers(tag)
    if len(numbers) < 3:
        return False
    return numbers < MIN_CORE


def read_flag(path):
    try:
        with open(path, "r") as handle:
            return int(str(handle.read()).strip() or "-1")
    except (OSError, ValueError):
        return -1


def mptcp_state():
    return {
        "release": os.uname().release,
        "mptcp": read_flag(PROC_MPTCP),
        "migrate": read_flag(PROC_MIGRATE),
        "godebug": GODEBUG,
    }


def mptcp_warnings(state):
    out = []
    if state.get("mptcp") == 1:
        out.append("net.mptcp.enabled is 1, the kernel still answers mptcp for every program")
    if state.get("migrate") == 1:
        out.append("net.ipv4.tcp_migrate_req is 1, connection migration is open")
    return out


def release_file_identity(path, missing_ok=False):
    if os.path.realpath(path) != os.path.abspath(path):
        raise ScriptError("unpack_failed", "a managed core path contains a symbolic link", "unpack")
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        if missing_ok:
            return None
        raise
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
        raise ScriptError("unpack_failed", "a managed core path is not a private owned regular file", "unpack")
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def release_config_paths():
    return [CONF, *[inb_conf_path(ident) for ident in list_inbound_ids()],
            path_of("/etc/obhod/freeturn-socks/config.json")]


def validate_release_candidate(binary, assets, version):
    env = dict(os.environ, XRAY_LOCATION_ASSET=assets, GODEBUG=GODEBUG)
    try:
        check = subprocess.run([binary, "version"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
        versions = [line.split()[1] for line in check.stdout.decode("utf-8", "replace").splitlines()
                    if line.startswith("Xray ") and len(line.split()) >= 2]
        if check.returncode != 0 or not versions or versions[0].lstrip("v") != version.lstrip("v"):
            raise ScriptError("start_failed", "the staged core version does not match the requested release", "verify")
        configs = {}
        for path in release_config_paths():
            metadata = release_file_identity(path, missing_ok=True)
            configs[path] = metadata
            if metadata is None:
                continue
            status, _, _ = strict_route_json(path)
            if status != "valid":
                raise ScriptError("config_invalid", "an existing managed configuration cannot be validated", "verify")
            result = subprocess.run([binary, "run", "-test", "-c", path], cwd=os.path.dirname(path), env=env,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
            if result.returncode != 0:
                kind = "FreeTurn" if path.endswith("/freeturn-socks/config.json") else "Xray"
                raise ScriptError("config_invalid", "the staged core rejected an existing %s configuration; reapply it on the current core first" % kind, "verify")
        if set(configs) != set(release_config_paths()) or any(release_file_identity(path, missing_ok=True) != identity for path, identity in configs.items()):
            raise ScriptError("config_invalid", "a managed configuration changed during core validation", "verify")
        return configs
    except (OSError, subprocess.SubprocessError):
        raise ScriptError("start_failed", "the staged core could not be verified", "verify") from None


def install_release_archive(archive, version):
    import contextlib

    targets = {CORE: "xray"}
    for extra in ("geoip.dat", "geosite.dat"):
        for folder in (SHARE, os.path.dirname(CORE)):
            targets[os.path.join(folder, extra)] = extra
    with contextlib.ExitStack() as stack:
        bundle = stack.enter_context(zipfile.ZipFile(archive))
        members = {}
        for name in bundle.namelist():
            leaf = name.rstrip("/").split("/")[-1]
            if leaf in ("xray", "geoip.dat", "geosite.dat") and not name.endswith("/"):
                if leaf in members:
                    raise ScriptError("unpack_failed", "the archive has duplicate release members", "unpack")
                members[leaf] = name
        if set(members) != {"xray", "geoip.dat", "geosite.dat"}:
            raise ScriptError("unpack_failed", "the archive lacks required core files", "unpack")
        originals = {target: release_file_identity(target, missing_ok=True) for target in targets}
        staging = {}
        keep_backups = [False]
        def cleanup_stage(path):
            if not keep_backups[0]:
                shutil.rmtree(path, ignore_errors=True)

        for folder in sorted({os.path.dirname(target) for target in targets}):
            if os.path.realpath(folder) != os.path.abspath(folder):
                raise ScriptError("unpack_failed", "a managed core directory contains a symbolic link", "unpack")
            os.makedirs(folder, exist_ok=True)
            staging[folder] = tempfile.mkdtemp(prefix=".obhod-core-", dir=folder)
            stack.callback(cleanup_stage, staging[folder])
        candidates, backups = {}, {}
        for target, leaf in targets.items():
            stage = staging[os.path.dirname(target)]
            candidate = os.path.join(stage, leaf)
            with bundle.open(members[leaf]) as source, open(candidate, "xb") as handle:
                shutil.copyfileobj(source, handle, 1 << 20)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(candidate, 0o755 if leaf == "xray" else 0o644)
            candidates[target] = candidate
            if originals[target] is not None:
                backup = candidate + ".previous"
                shutil.copy2(target, backup, follow_symlinks=False)
                previous = os.stat(target, follow_symlinks=False)
                saved = os.stat(backup, follow_symlinks=False)
                if (previous.st_uid, previous.st_gid) != (saved.st_uid, saved.st_gid):
                    os.chown(backup, previous.st_uid, previous.st_gid, follow_symlinks=False)
                with open(backup, "rb") as handle:
                    os.fsync(handle.fileno())
                backups[target] = backup
        configs = validate_release_candidate(candidates[CORE], staging[SHARE], version)
        if any(release_file_identity(target, missing_ok=True) != identity for target, identity in originals.items()):
            raise ScriptError("unpack_failed", "a managed core file changed during validation", "unpack")
        if set(configs) != set(release_config_paths()) or any(release_file_identity(path, missing_ok=True) != identity for path, identity in configs.items()):
            raise ScriptError("config_invalid", "a managed configuration changed before core publication", "verify")
        committed = []
        try:
            for target in [item for item in targets if item != CORE] + [CORE]:
                os.replace(candidates[target], target)
                committed.append(target)
            for folder in staging:
                fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            installed = core_version()
            if installed.lstrip("v") != version.lstrip("v"):
                raise ScriptError("start_failed", "the installed core version could not be verified", "verify")
        except (OSError, ScriptError):
            failed = False
            for target in reversed(committed):
                try:
                    if target in backups:
                        os.replace(backups[target], target)
                    else:
                        os.unlink(target)
                except OSError:
                    failed = True
            for folder in staging:
                try:
                    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                except OSError:
                    failed = True
            if failed:
                keep_backups[0] = True
                raise ScriptError("unpack_failed", "core publication failed and rollback could not be confirmed; private backups retained", "unpack") from None
            raise
        return installed


def install_core(version, url, sha256, force):
    if not SAFE_VERSION.match(str(version or "")):
        raise ScriptError("bad_arg", "the version tag is malformed", "download")
    if core_too_old(version):
        raise ScriptError(
            "core_too_old",
            "%s is below %s, it keeps the MPTCP listeners open and allows a remote root through %s"
            % (version, MIN_CORE_TAG, MIN_CORE_ADVISORY),
            "download",
        )
    asset = asset_for(machine())
    if not asset:
        raise ScriptError("unsupported_arch", "architecture %s is not supported" % machine(), "download")
    current = core_version()
    if current and current.lstrip("v") == version.lstrip("v") and os.path.isfile(CORE) and not force:
        note("the core is already installed: " + version)
        return {"version": current, "core_path": CORE, "downloaded": False, "sha256": sha256_file(CORE)}
    official_url = "https://github.com/XTLS/Xray-core/releases/download/%s/Xray-linux-%s.zip" % (version, asset)
    if not url:
        url = official_url
    expected = (sha256 or "").strip().lower()
    if not expected and version == PINNED and url == official_url:
        expected = DIGESTS.get(asset, "")
    if not expected:
        expected = fetch_digest(version, asset, url if not url.startswith("file://") else "")
    note("downloading " + url)
    with tempfile.TemporaryDirectory() as tmp:
        archive = os.path.join(tmp, "core.zip")
        try:
            download(url, archive)
        except (OSError, ValueError) as exc:
            raise ScriptError("download_failed", "the download failed: %s" % exc, "download")
        if not expected:
            raise ScriptError("digest_missing", "the release digest is not available, the download is refused", "download")
        if expected:
            actual = sha256_file(archive)
            if actual != expected:
                raise ScriptError(
                    "digest_mismatch",
                    "expected %s, got %s" % (expected, actual),
                    "download",
                )
            note("the digest matches")
        try:
            installed = install_release_archive(archive, version)
        except (zipfile.BadZipFile, OSError, ValueError):
            raise ScriptError("unpack_failed", "the release could not be staged or installed safely", "unpack") from None
    note("the core is installed: " + installed)
    return {"version": installed, "core_path": CORE, "downloaded": True, "sha256": sha256_file(CORE)}


def test_config(payload):
    if not payload:
        raise ScriptError("config_missing", "no configuration was supplied", "config")
    if not os.path.isfile(CORE):
        raise ScriptError("not_installed", "the core is not installed", "config")
    try:
        body = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return False, "the configuration is not json"
    protected = config_has_socks_password(body)
    with tempfile.TemporaryDirectory() as tmp:
        target = os.path.join(tmp, "config.json")
        log = body.get("log") if isinstance(body, dict) else None
        if isinstance(log, dict):
            for field in ("access", "error"):
                value = log.get(field)
                if isinstance(value, str) and value.lower() != "none":
                    log[field] = os.path.join(tmp, field + ".log")
            payload = json.dumps(body, ensure_ascii=False).encode("utf-8")
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        try:
            code, text = run([CORE, "run", "-test", "-c", target], timeout=60)
        except ScriptError as exc:
            if protected:
                raise ScriptError(exc.code, "the SOCKS5 configuration check failed", "config") from None
            raise
    if protected:
        text = "Configuration OK." if code == 0 else "the core rejected the SOCKS5 configuration"
    return code == 0, text


def write_bytes_atomic(target, payload, mode=0o644):
    folder = os.path.dirname(target) or "."
    if not os.path.isdir(folder):
        os.makedirs(folder, exist_ok=True)
    handle, tmp = tempfile.mkstemp(dir=folder, prefix=".obhod-", suffix=".tmp")
    try:
        with os.fdopen(handle, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, target)
        dir_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except BaseException:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise
    return target


def backup_config():
    if not os.path.isfile(CONF):
        return ""
    try:
        with open(CONF, "rb") as handle:
            previous = handle.read()
    except OSError:
        return ""
    if not previous:
        return ""
    try:
        write_bytes_atomic(CONF + ".bak", previous, 0o600)
    except OSError:
        return ""
    return CONF + ".bak"


def restore_config(backup):
    if not backup or not os.path.isfile(backup):
        return False
    try:
        with open(backup, "rb") as handle:
            previous = handle.read()
        write_bytes_atomic(CONF, previous, 0o600)
    except OSError:
        return False
    note("the previous configuration is restored")
    return True


def inbound_log_paths(config, ident):
    if not isinstance(config, dict):
        return config
    log_cfg = config.get("log") if isinstance(config.get("log"), dict) else {}
    access = str(log_cfg.get("access") or "").strip()
    error = str(log_cfg.get("error") or "").strip()
    inbound_logs = inb_log_dir(ident)
    if not access or access == DEFAULT_ACCESS_LOG:
        access = os.path.join(inbound_logs, "access.log")
    elif access.lower() == "none":
        access = "none"
    if not error or error == DEFAULT_ERROR_LOG:
        error = os.path.join(inbound_logs, "error.log")
    elif error.lower() == "none":
        error = "none"
    log_cfg["access"] = access
    log_cfg["error"] = error
    config["log"] = log_cfg
    return config


def log_file_path(raw_path):
    if not ROOT:
        return raw_path
    root = os.path.abspath(ROOT)
    resolved = os.path.abspath(raw_path)
    try:
        if os.path.commonpath((root, resolved)) == root:
            return resolved
    except ValueError:
        pass
    return path_of(raw_path)


def prepare_log_files(config):
    if not isinstance(config, dict):
        return
    log_cfg = config.get("log")
    if not isinstance(log_cfg, dict):
        return
    prepared = set()
    for field_name in ("access", "error"):
        raw_path = str(log_cfg.get(field_name) or "").strip()
        if not raw_path or raw_path.lower() == "none" or raw_path in prepared:
            continue
        if (
            not os.path.isabs(raw_path)
            or "\x00" in raw_path
            or "\n" in raw_path
            or "\r" in raw_path
            or ".." in raw_path.split("/")
            or raw_path.startswith(("/proc/", "/sys/", "/dev/"))
        ):
            raise ScriptError("bad_arg", "the Xray log path must be a safe absolute file path or none", "logs")
        target = log_file_path(raw_path)
        parent = os.path.dirname(target)
        if parent:
            os.makedirs(parent, mode=0o750, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        flags |= getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags, 0o600)
        except OSError as exc:
            raise ScriptError("log_prepare_failed", "could not prepare the Xray log file: " + str(exc), "logs") from None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ScriptError("bad_arg", "the Xray log target must be a regular file", "logs")
            os.fchmod(fd, 0o600)
        except OSError as exc:
            raise ScriptError("log_prepare_failed", "could not secure the Xray log file: " + str(exc), "logs") from None
        finally:
            os.close(fd)
        prepared.add(raw_path)


def socks_credentials(config):
    found = set()
    if not isinstance(config, dict):
        return found
    outbounds = config.get("outbounds")
    if not isinstance(outbounds, list):
        return found
    for outbound in outbounds:
        if not isinstance(outbound, dict) or outbound.get("protocol") != "socks":
            continue
        settings = outbound.get("settings")
        if not isinstance(settings, dict):
            continue
        entries = [settings]
        servers = settings.get("servers")
        for server in servers if isinstance(servers, list) else []:
            if isinstance(server, dict):
                users = server.get("users")
                entries.extend(item for item in (users if isinstance(users, list) else []) if isinstance(item, dict))
        for entry in entries:
            password = entry.get("pass")
            if isinstance(password, str) and password:
                found.add(password)
    return found


def config_has_socks_password(config):
    return bool(socks_credentials(config))


def redact_text(text, secrets):
    patterns = set()
    for value in secrets:
        patterns.update((value, json.dumps(value, ensure_ascii=True)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]))
    for pattern in sorted(patterns, key=len, reverse=True):
        if pattern:
            text = text.replace(pattern, "[redacted]")
    return text


def snapshot_file(target):
    try:
        with open(target, "rb") as handle:
            return handle.read()
    except FileNotFoundError:
        return None


def snapshot_config(payload):
    if not payload:
        return {}
    try:
        body = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {}
    return body if isinstance(body, dict) else {}


def restore_file(target, previous, mode):
    if previous is None:
        if os.path.lexists(target):
            try:
                os.unlink(target)
            except FileNotFoundError:
                pass
    else:
        write_bytes_atomic(target, previous, mode)


def checked_config(payload):
    if not payload:
        raise ScriptError("config_missing", "no configuration was supplied", "config")
    config = snapshot_config(payload)
    if not config.get("inbounds"):
        raise ScriptError("config_invalid", "the configuration has no inbound", "config")
    ok, text = test_config(payload)
    if not ok:
        message = "the core rejected the SOCKS5 configuration" if config_has_socks_password(config) else text[:600] or "the core rejected the configuration"
        raise ScriptError("config_invalid", message, "config")
    return config


def write_config(payload):
    config = checked_config(payload)
    prepare_log_files(config)
    previous = snapshot_file(CONF)
    if previous is not None:
        write_bytes_atomic(CONF + ".bak", previous, 0o600)
    write_bytes_atomic(CONF, payload, 0o600)
    note("the configuration is written")
    return config


def valid_inbound_id(raw_value):
    try:
        ident = int(str(raw_value or "").strip())
    except (TypeError, ValueError):
        raise ScriptError("bad_arg", "inbound id must be a positive integer", "args") from None
    if ident < 1 or ident > 100000:
        raise ScriptError("bad_arg", "inbound id is out of range", "args")
    return ident


def inb_unit_name(ident):
    return "obhod-xray-%d.service" % int(ident)


def inb_unit_path(ident):
    return os.path.join(UNIT_DIR, inb_unit_name(ident))


def inb_conf_dir(ident):
    return os.path.join(INB_CONF_ROOT, "inbound-%d" % int(ident))


def inb_conf_path(ident):
    return os.path.join(inb_conf_dir(ident), "config.json")


def inb_log_dir(ident):
    return os.path.join(INB_LOG_ROOT, "inbound-%d" % int(ident))


def inb_state_dir(ident):
    return os.path.join(INB_STATE_ROOT, "inbound-%d" % int(ident))


def inb_pid_path(ident):
    return os.path.join(inb_state_dir(ident), "xray.pid")


def list_inbound_ids():
    found = set()
    if os.path.isdir(INB_CONF_ROOT):
        for entry in os.listdir(INB_CONF_ROOT):
            if entry.startswith("inbound-"):
                tail = entry[len("inbound-") :]
                if tail.isdigit() and int(tail) > 0:
                    found.add(int(tail))
    if os.path.isdir(UNIT_DIR):
        for entry in os.listdir(UNIT_DIR):
            if entry.startswith("obhod-xray-") and entry.endswith(".service"):
                tail = entry[len("obhod-xray-") : -len(".service")]
                if tail.isdigit() and int(tail) > 0:
                    found.add(int(tail))
    return sorted(found)


def inb_daemon_state(ident):
    unit_file = inb_unit_path(ident)
    if has_systemd():
        if not os.path.isfile(unit_file):
            return "absent"
        code, text = run(["systemctl", "is-active", inb_unit_name(ident)], timeout=15)
        token = text.strip().splitlines()[0] if text.strip() else ""
        return token or "inactive"
    return "active" if process_matches(read_pid(inb_pid_path(ident)), inb_conf_path(ident)) else "inactive"


def stop_inbound_daemon(ident):
    unit_file = inb_unit_path(ident)
    if has_systemd() and os.path.isfile(unit_file):
        systemctl_checked("stop", inb_unit_name(ident))
        systemctl_checked("disable", inb_unit_name(ident))
    stop_pid_file(inb_pid_path(ident), inb_conf_path(ident))


def write_inbound_unit(ident, remark=""):
    if not os.path.isdir(UNIT_DIR):
        os.makedirs(UNIT_DIR, exist_ok=True)
    safe_remark = re.sub(r"[^A-Za-z0-9._ -]+", "", str(remark or ""))[:48].strip()
    desc = ("OBHOD Xray Inbound #%d (%s)" % (ident, safe_remark)) if safe_remark else ("OBHOD Xray Inbound #%d" % ident)
    c_path = inb_conf_path(ident)
    l_dir = inb_log_dir(ident)
    c_dir = inb_conf_dir(ident)
    body = "\n".join(
        [
            "[Unit]",
            "Description=" + desc,
            "Documentation=https://github.com/XTLS/Xray-core",
            "After=network.target network-online.target nss-lookup.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "User=root",
            "WorkingDirectory=" + c_dir,
            "Environment=XRAY_LOCATION_ASSET=" + SHARE,
            "Environment=GODEBUG=" + GODEBUG,
            "ExecStartPre=/bin/mkdir -p " + l_dir,
            "ExecStart=" + CORE + " run -c " + c_path,
            "Restart=on-failure",
            "RestartSec=2s",
            "PrivateTmp=true",
            "NoNewPrivileges=true",
            "LimitNOFILE=1048576",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )
    write_bytes_atomic(inb_unit_path(ident), body.encode("utf-8"), 0o644)


def start_inbound_daemon(ident, remark=""):
    c_dir = inb_conf_dir(ident)
    l_dir = inb_log_dir(ident)
    s_dir = inb_state_dir(ident)
    os.makedirs(c_dir, mode=0o700, exist_ok=True)
    os.makedirs(l_dir, mode=0o750, exist_ok=True)
    os.makedirs(s_dir, mode=0o700, exist_ok=True)
    if has_systemd():
        write_inbound_unit(ident, remark)
        systemctl_checked("daemon-reload")
        systemctl_checked("enable", inb_unit_name(ident))
        systemctl_checked("restart", inb_unit_name(ident), timeout=90)
        return
    log_path = os.path.join(s_dir, "xray.log")
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = SHARE
    env["GODEBUG"] = GODEBUG
    fd = os.open(log_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "ab") as log_fh:
        proc = subprocess.Popen(
            [CORE, "run", "-c", inb_conf_path(ident)],
            stdout=log_fh,
            stderr=log_fh,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            env=env,
        )
    try:
        write_bytes_atomic(inb_pid_path(ident), str(proc.pid).encode("utf-8"), 0o600)
    except (OSError, ScriptError):
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        raise
    time.sleep(0.8)
    if proc.poll() is not None:
        raise ScriptError("start_failed", "the inbound daemon exited right after start", "start")


def stop_legacy_monolith():
    if os.path.isfile(UNIT) or os.path.isfile(pid_file()):
        stop_core()
        if has_systemd() and os.path.isfile(UNIT):
            systemctl_checked("disable", "xray.service")


def read_inbound_config(ident):
    target = inb_conf_path(ident)
    if not os.path.isfile(target):
        return {}
    try:
        with open(target, "r", encoding="utf-8") as handle:
            value = json.load(handle)
            return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def strict_route_json(path):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError()
            result[key] = value
        return result

    def reject_constant(value):
        raise ValueError()

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            metadata = os.fstat(handle.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 16 * 1024 * 1024:
                return "invalid", {}, None
            raw = handle.read(16 * 1024 * 1024 + 1)
            final = os.fstat(handle.fileno())
            if len(raw) != metadata.st_size or final.st_mtime_ns != metadata.st_mtime_ns or final.st_ctime_ns != metadata.st_ctime_ns:
                return "ambiguous", {}, None
        current = os.stat(path, follow_symlinks=False)
        if (current.st_dev, current.st_ino, current.st_ctime_ns, current.st_mtime_ns) != (metadata.st_dev, metadata.st_ino, metadata.st_ctime_ns, metadata.st_mtime_ns):
            return "ambiguous", {}, None
        parsed = json.loads(raw, object_pairs_hook=pairs, parse_constant=reject_constant)
        if not isinstance(parsed, dict):
            return "invalid", {}, None
        return "valid", parsed, metadata
    except FileNotFoundError:
        return "missing", {}, None
    except (OSError, ValueError, UnicodeError, RecursionError):
        return "invalid", {}, None


def route_fingerprint(outbound):
    settings = outbound.get("settings")
    if not isinstance(settings, dict) or set(settings) - {"address", "port", "user", "pass"}:
        return ""
    if set(outbound) != {"protocol", "settings", "tag"}:
        return ""
    host, port = settings.get("address"), settings.get("port")
    user, password = settings.get("user", ""), settings.get("pass", "")
    if not isinstance(host, str) or not 1 <= len(host) <= 253 or type(port) is not int or not 1 <= port <= 65535:
        return ""
    if not isinstance(user, str) or not isinstance(password, str) or bool(user) != bool(password):
        return ""
    try:
        if any(len(part.encode()) > 255 or any(ord(char) < 32 or ord(char) == 127 for char in part) for part in (user, password)):
            return ""
    except UnicodeError:
        return ""
    try:
        address = ipaddress.ip_address(host)
        if address.is_unspecified or address.is_multicast or "%" in host:
            return ""
        host = str(address)
    except ValueError:
        if ":" in host or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host):
            return ""
        if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in host.split(".")):
            return ""
    payload = {"host": host, "port": port, "auth": bool(user)}
    return sha256_bytes(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode())


def inspect_egress_route(tag, port, rules, outbounds, proofs=None):
    route = {"tag": tag, "port": port, "mode": "ambiguous", "outbound_id": None, "endpoint_fingerprint": ""}
    targets = {entry["tag"]: entry for entry in outbounds}
    ipv6_blocked = private_blocked = bittorrent_blocked = udp_blocked = False
    for rule in rules:
        selector = rule.get("inboundTag")
        if selector is not None:
            if not isinstance(selector, list) or not selector or not all(isinstance(item, str) for item in selector):
                return route
            if tag not in selector:
                continue
        if rule.get("type", "field") != "field" or "balancerTag" in rule:
            return route
        target = targets.get(rule.get("outboundTag"))
        if target is None:
            return route
        kind = target.get("protocol")
        conditions = set(rule) - {"type", "inboundTag", "outboundTag", "ruleTag"}
        if kind == "blackhole":
            if not conditions:
                route["mode"] = "blocked"
                return route
            if conditions == {"ip"} and rule.get("ip") == ["::/0"]:
                ipv6_blocked = True
            if conditions == {"ip"} and rule.get("ip") == ["geoip:private"]:
                private_blocked = True
            if conditions == {"protocol"} and rule.get("protocol") == ["bittorrent"]:
                bittorrent_blocked = True
            if conditions == {"network"} and rule.get("network") == "udp" and selector == [tag]:
                udp_blocked = True
            continue
        if conditions:
            return route
        if kind == "freedom":
            if target["tag"].startswith("obhod-fallback-"):
                match = re.fullmatch(r"obhod-fallback-([1-9][0-9]{0,5})", target["tag"])
                settings = target.get("settings")
                if (not match or int(match[1]) > 100000 or selector != [tag] or outbounds[0].get("protocol") != "blackhole"
                        or set(target) != {"protocol", "settings", "tag", "streamSettings"}
                        or not all((ipv6_blocked, private_blocked, bittorrent_blocked)) or not isinstance(settings, dict)
                        or settings != {"finalRules": [{"action": "block", "ip": ["geoip:private", "::/0"]}, {"action": "allow"}]}
                        or target.get("streamSettings") != {"sockopt": {"domainStrategy": "ForceIPv4"}}):
                    return route
                route.update(mode="direct", outbound_id=int(match[1]), guarded=True)
                return route
            route["mode"] = "direct"
            return route
        if kind != "socks" or selector != [tag] or outbounds[0].get("protocol") != "blackhole":
            return route
        match = re.fullmatch(r"obhod-socks5-([1-9][0-9]{0,5})", target["tag"])
        fingerprint = route_fingerprint(target)
        if not match or int(match[1]) > 100000 or not fingerprint or not all((ipv6_blocked, private_blocked, bittorrent_blocked)):
            return route
        ident = int(match[1])
        route.update(mode="proxy", outbound_id=ident, endpoint_fingerprint=fingerprint)
        if proofs is not None:
            proof = proofs.get(str(ident))
            valid = False
            if proof is not None:
                settings = target["settings"]
                host = settings["address"]
                try:
                    host = str(ipaddress.ip_address(host))
                except ValueError:
                    pass
                payload = json.dumps([proof["nonce"], ident, tag, port, host, settings["port"], settings.get("user", ""), settings.get("pass", ""), udp_blocked], ensure_ascii=True, separators=(",", ":")).encode("ascii")
                valid = hmac.compare_digest(sha256_bytes(payload), proof["digest"])
            route["endpoint_verified"] = valid
        return route
    first = outbounds[0].get("protocol")
    if first in ("freedom", "blackhole"):
        route["mode"] = "direct" if first == "freedom" else "blocked"
    return route


def classify_egress_config(config, single=False, proofs=None):
    if not isinstance(config, dict):
        return "invalid", []
    entries = client_inbounds(config)
    outbounds = config.get("outbounds")
    routing = config.get("routing")
    if isinstance(routing, dict) and routing.get("script") not in (None, ""):
        return "ambiguous", []
    rules = routing.get("rules") if isinstance(routing, dict) else None
    if entries is None or len(entries) > 4096 or (single and len(entries) != 1) or not isinstance(outbounds, list) or not outbounds or len(outbounds) > 8192 or not isinstance(rules, list) or len(rules) > 32768:
        return "invalid", []
    if not all(isinstance(item, dict) and isinstance(item.get("tag"), str) and item["tag"] for item in outbounds):
        return "invalid", []
    if len({item["tag"] for item in outbounds}) != len(outbounds) or not all(isinstance(item, dict) for item in rules):
        return "invalid", []
    secrets = socks_credentials(config)
    for outbound in outbounds:
        if outbound.get("protocol") == "socks" and isinstance(outbound.get("settings"), dict):
            username = outbound["settings"].get("user")
            if isinstance(username, str) and username:
                secrets.add(username)
    tags, routes = set(), []
    for entry in entries:
        tag, port = entry.get("tag"), entry.get("port")
        if not isinstance(tag, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", tag) or any(secret == tag or (len(secret) >= 8 and secret in tag) for secret in secrets):
            return "invalid", []
        if tag in tags or type(port) is not int or not 1 <= port <= 65535:
            return "invalid", []
        tags.add(tag)
        try:
            route = inspect_egress_route(tag, port, rules, outbounds, proofs)
            if route["mode"] == "proxy" and routing.get("domainStrategy", "AsIs") != "AsIs":
                route.update(mode="ambiguous", outbound_id=None, endpoint_fingerprint="")
                route.pop("endpoint_verified", None)
            routes.append(route)
        except (TypeError, ValueError):
            return "invalid", []
    proxy_ids = [route["outbound_id"] for route in routes if route["mode"] == "proxy"]
    if len(set(proxy_ids)) != len(proxy_ids):
        return "ambiguous", []
    return "ambiguous" if any(route["mode"] == "ambiguous" for route in routes) else "valid", routes


def probe_autostart(unit, unit_path):
    if not has_systemd() or not os.path.lexists(unit_path):
        return False
    try:
        _, value = run(["systemctl", "is-enabled", unit], timeout=15)
    except (OSError, ScriptError):
        return None
    token = value.strip()
    if token in {"disabled", "masked", "masked-runtime"}:
        return False
    if token in {"enabled", "enabled-runtime", "linked", "linked-runtime", "alias", "indirect", "static", "generated"}:
        return True
    return None


def process_identity_for_config(pid, config_path):
    if pid <= 0:
        return None
    root = "/proc/%d" % pid
    with open(root + "/stat", "rb") as handle:
        fields = handle.read().rsplit(b")", 1)[1].split()
    if fields[0] == b"Z":
        return None
    with open(root + "/cmdline", "rb") as handle:
        argv = handle.read().split(b"\0")
    expected = [os.fsencode(CORE), b"run", b"-c", os.fsencode(config_path), b""]
    if argv != expected or not os.path.samefile(root + "/exe", CORE):
        return None
    return int(fields[19])


def active_config_matches_process(config_path, unit, pid_path, metadata):
    def current_pid():
        if has_systemd():
            code, value = run(["systemctl", "show", "--property=MainPID", "--value", unit], timeout=15)
            return int(value.strip()) if code == 0 else 0
        return read_pid(pid_path)

    try:
        pid = current_pid()
        identity = process_identity_for_config(pid, config_path)
        if identity is None:
            return False
        tick = 1 / os.sysconf("SC_CLK_TCK")
        start = identity * tick
        boot = time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)
        if max(metadata.st_mtime_ns, metadata.st_ctime_ns) / 1e9 > boot + start + tick:
            return False
        current = os.stat(config_path, follow_symlinks=False)
        return ((current.st_dev, current.st_ino, current.st_ctime_ns, current.st_mtime_ns)
                == (metadata.st_dev, metadata.st_ino, metadata.st_ctime_ns, metadata.st_mtime_ns)
                and current_pid() == pid and process_identity_for_config(pid, config_path) == identity)
    except (OSError, ValueError, IndexError, ScriptError):
        return False


def egress_service_evidence(config_path, unit, unit_path, pid_path, state, single=False, quarantined=False, proofs=None):
    try:
        status = state()
    except (OSError, ScriptError):
        status = "unknown"
    if status not in {"active", "inactive", "absent", "failed", "activating", "deactivating", "reloading"}:
        status = "unknown"
    autostart = probe_autostart(unit, unit_path)
    config_status, parsed, metadata = strict_route_json(config_path)
    routes = []
    if config_status == "valid":
        config_status, routes = classify_egress_config(parsed, single, proofs)
        if status == "active" and not active_config_matches_process(config_path, unit, pid_path, metadata):
            config_status = "ambiguous"
        if status != "active" or config_status != "valid":
            for route in routes:
                route.pop("endpoint_verified", None)
    return {"status": status, "autostart": autostart, "quarantined": quarantined, "config": config_status, "routes": routes}


def egress_report(daemon_ids, proofs=None):
    legacy = egress_service_evidence(CONF, "xray.service", UNIT, pid_file(), unit_state, quarantined=os.path.lexists(legacy_quarantine_path()), proofs=proofs)
    daemons = {str(ident): egress_service_evidence(inb_conf_path(ident), inb_unit_name(ident), inb_unit_path(ident), inb_pid_path(ident), lambda: inb_daemon_state(ident), single=True, proofs=proofs) for ident in daemon_ids}
    return {"legacy": legacy, "daemons": daemons}


def state_report(proofs=None):
    daemon_ids = list_inbound_ids()
    if daemon_ids:
        ports = []
        active_count = 0
        daemon_map = {}
        for ident in daemon_ids:
            st = inb_daemon_state(ident)
            daemon_map[str(ident)] = st
            cfg = read_inbound_config(ident)
            inb_ports = listen_ports(cfg)
            for p in inb_ports:
                if p not in ports:
                    ports.append(p)
            if st == "active":
                active_count += 1
        listening = [port for port in ports if port_open(port)]
        service = "active" if active_count > 0 else "inactive"
        mptcp = mptcp_state()
        return {
            "installed": os.path.isfile(CORE),
            "version": core_version(),
            "pinned": PINNED,
            "core_path": CORE,
            "config_path": INB_CONF_ROOT,
            "config_exists": bool(daemon_ids),
            "config_digest": "",
            "inbounds": active_count,
            "port": ports[0] if ports else 0,
            "ports": ports,
            "listening": listening,
            "service": service,
            "unit": any(os.path.isfile(inb_unit_path(i)) for i in daemon_ids),
            "daemons": daemon_map,
            "egress": egress_report(daemon_ids, proofs),
            "systemd": has_systemd(),
            "arch": machine(),
            "asset": asset_for(machine()),
            "min_core": MIN_CORE_TAG,
            "advisory": MIN_CORE_ADVISORY,
            "core_ok": not core_too_old(core_version()),
            "mptcp": mptcp,
            "mptcp_warnings": mptcp_warnings(mptcp),
        }
    config = read_config()
    ports = listen_ports(config)
    service = unit_state()
    listening = [port for port in ports if port_open(port)]
    mptcp = mptcp_state()
    return {
        "installed": os.path.isfile(CORE),
        "version": core_version(),
        "pinned": PINNED,
        "core_path": CORE,
        "config_path": CONF,
        "config_exists": os.path.isfile(CONF),
        "config_digest": config_digest(),
        "inbounds": len(config["inbounds"]) if isinstance(config.get("inbounds"), list) else 0,
        "port": ports[0] if ports else 0,
        "ports": ports,
        "listening": listening,
        "service": service,
        "unit": os.path.isfile(UNIT),
        "daemons": {},
        "egress": egress_report([], proofs),
        "systemd": has_systemd(),
        "arch": machine(),
        "asset": asset_for(machine()),
        "min_core": MIN_CORE_TAG,
        "advisory": MIN_CORE_ADVISORY,
        "core_ok": not core_too_old(core_version()),
        "mptcp": mptcp,
        "mptcp_warnings": mptcp_warnings(mptcp),
    }


def parse_flags(tokens):
    flags = {}
    rest = []
    for token in tokens:
        if token.startswith("--"):
            body = token[2:]
            if "=" in body:
                key, value = body.split("=", 1)
                flags[key.replace("-", "_")] = value
            else:
                flags[body.replace("-", "_")] = True
        else:
            rest.append(token)
    return flags, rest


STDIN_MARK = "-"
STDIN_MAX = 16 * 1024 * 1024


def payload_of(flags, name):
    value = flags.get(name, "")
    if not value:
        return b""
    if value == STDIN_MARK:
        raw = sys.stdin.buffer.read(STDIN_MAX + 1)
        if len(raw) > STDIN_MAX:
            raise ScriptError("bad_arg", "the field %s is too large" % name, "args")
        try:
            return base64.b64decode(raw.strip())
        except (ValueError, TypeError):
            raise ScriptError("bad_arg", "the field %s is not decodable" % name, "args")
    try:
        return base64.b64decode(value)
    except (ValueError, TypeError):
        raise ScriptError("bad_arg", "the field %s is not decodable" % name, "args")


def version_of(flags):
    version = str(flags.get("version", "latest")).strip()
    if version.lower() in {"latest", "auto", ""}:
        return "latest"
    if not version.startswith("v"):
        version = "v" + version
    return version


def read_endpoint_proofs():
    def strict_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError()
            result[key] = value
        return result
    try:
        raw = sys.stdin.buffer.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError()
        proofs = json.loads(raw.decode("ascii"), object_pairs_hook=strict_pairs)
        if not isinstance(proofs, dict) or not 1 <= len(proofs) <= 4096:
            raise ValueError()
        for ident, proof in proofs.items():
            if (not re.fullmatch(r"[1-9][0-9]{0,5}", ident) or int(ident) > 100000 or not isinstance(proof, dict)
                    or set(proof) != {"nonce", "digest"} or not isinstance(proof["nonce"], str) or not re.fullmatch(r"[0-9a-f]{32}", proof["nonce"])
                    or not isinstance(proof["digest"], str) or not re.fullmatch(r"[0-9a-f]{64}", proof["digest"])):
                raise ValueError()
        return proofs
    except (OSError, ValueError, UnicodeError, RecursionError, TypeError, AttributeError):
        raise ScriptError("bad_arg", "invalid route verification request", "args") from None


def cmd_probe(flags, rest):
    if "egress_proof" in flags:
        if flags["egress_proof"] != "-" or rest:
            raise ScriptError("bad_arg", "invalid route verification request", "args")
        return state_report(read_endpoint_proofs()), None
    return state_report(), None


def wants_latest(version):
    return version.strip().lower() in {"latest", "auto", ""}


def pinned_with_fallback(version, url, sha256, force, tag="", fallback_url="", fallback_sha256=""):
    resolved = version
    fallback = False
    if wants_latest(version):
        resolved = str(tag or "").strip() or latest_tag()
        if resolved:
            note("latest release: " + resolved)
        else:
            resolved = PINNED
            fallback = True
            reason = API_REASON or "unreachable"
            if reason == "rate_limited":
                note("the github api is rate limited, using the pinned " + PINNED)
            else:
                note("the github api is unreachable, using the pinned " + PINNED)
    data = install_core(resolved, url, sha256, force)
    data["fallback"] = fallback
    if fallback:
        data["fallback_version"] = PINNED
    return data


OFF_TEXT = {"0", "no", "false", "off", "disabled", "none", ""}


def flag_on(value, default=True):
    if value is None:
        return bool(default)
    if value is True:
        return True
    if value is False:
        return False
    return str(value).strip().lower() not in OFF_TEXT


def cmd_install(flags, rest):
    version = version_of(flags)
    url = str(flags.get("url", ""))
    sha256 = str(flags.get("sha256", ""))
    force = flag_on(flags.get("force"), False)
    tag = str(flags.get("tag", ""))
    fallback_url = str(flags.get("fallback_url", ""))
    fallback_sha256 = str(flags.get("fallback_sha256", ""))
    data = pinned_with_fallback(version, url, sha256, force, tag, fallback_url, fallback_sha256)
    data.update(state_report())
    return data, None


def service_enabled(unit):
    if not has_systemd():
        return False
    code, text = run(["systemctl", "is-enabled", unit], timeout=15)
    return code == 0 and text.strip() in {"enabled", "enabled-runtime"}


def wait_healthy(state, config, timeout=12):
    deadline = time.monotonic() + timeout
    while True:
        status = state()
        if status == "active" and config_ports_open(config):
            return True
        if status in {"failed", "absent"} or time.monotonic() >= deadline:
            return False
        time.sleep(0.35)


def config_ports_open(config):
    for inbound in config.get("inbounds") or []:
        if not isinstance(inbound, dict) or type(inbound.get("port")) is not int:
            continue
        port = inbound["port"]
        listen = str(inbound.get("listen") or "")
        if listen in {"", "0.0.0.0", "127.0.0.1"}:
            if not port_open(port):
                return False
            continue
        if listen == "::":
            listen = "::1"
        try:
            with socket.create_connection((listen, port), timeout=1.5):
                pass
        except OSError:
            return False
    return True


def restore_runtime(conf, unit, unit_name, previous_config, previous_backup, previous_unit, previous_active, previous_enabled, stop, start, state):
    restored = True
    unit_changed = previous_unit is not None or os.path.isfile(unit)
    try:
        stop()
        if has_systemd() and os.path.isfile(unit):
            systemctl_checked("disable", unit_name)
    except (OSError, ScriptError, subprocess.SubprocessError):
        restored = False
    for target, previous, mode in ((conf, previous_config, 0o600), (conf + ".bak", previous_backup, 0o600), (unit, previous_unit, 0o644)):
        try:
            restore_file(target, previous, mode)
        except OSError:
            restored = False
    if not restored:
        return False
    try:
        if has_systemd() and unit_changed:
            systemctl_checked("daemon-reload")
            if previous_unit is not None:
                systemctl_checked("enable" if previous_enabled else "disable", unit_name)
                if previous_active:
                    systemctl_checked("restart", unit_name, timeout=90)
        elif previous_active and previous_config is not None:
            start()
        if previous_active and not wait_healthy(state, snapshot_config(previous_config)):
            restored = False
    except (OSError, ScriptError, subprocess.SubprocessError):
        restored = False
    return restored


def apply_failure(exc, restored, protected):
    code = exc.code if isinstance(exc, ScriptError) else "start_failed"
    stage = exc.stage if isinstance(exc, ScriptError) else "start"
    detail = exc.message if isinstance(exc, ScriptError) else "the Xray configuration could not be applied"
    if protected:
        detail = "the SOCKS5 configuration could not be applied"
    detail += "; the previous configuration is restored" if restored else "; rollback did not fully restore the previous runtime"
    return ScriptError(code, detail, stage)


def legacy_quarantine_path():
    return os.path.join(STATE, "legacy.start-blocked")


def require_legacy_start_allowed(stage):
    if os.path.lexists(legacy_quarantine_path()):
        raise ScriptError("legacy_quarantined", "the legacy Xray runtime is blocked after an uncertain route rollback; apply a verified full configuration first", stage)


def quarantine_legacy_start():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    write_bytes_atomic(legacy_quarantine_path(), b"blocked after uncertain route rollback\n", 0o600)


def clear_legacy_quarantine():
    path = legacy_quarantine_path()
    if os.path.lexists(path):
        os.unlink(path)
        folder = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(folder)
        finally:
            os.close(folder)


def cmd_apply(flags, rest):
    payload = payload_of(flags, "config_b64")
    if not payload:
        raise ScriptError("config_missing", "no configuration was supplied", "config")
    version = version_of(flags)
    install = {}
    if not os.path.isfile(CORE):
        install = pinned_with_fallback(
            version,
            str(flags.get("url", "")),
            str(flags.get("sha256", "")),
            False,
            str(flags.get("tag", "")),
            str(flags.get("fallback_url", "")),
            str(flags.get("fallback_sha256", "")),
        )
    config = checked_config(payload)
    restart = not flag_on(flags.get("no_restart"), False)
    if not restart:
        require_legacy_start_allowed("config")
    prepare_log_files(config)
    previous_config = snapshot_file(CONF)
    previous_backup = snapshot_file(CONF + ".bak")
    previous_unit = snapshot_file(UNIT)
    quarantined = os.path.lexists(legacy_quarantine_path())
    previous_active = unit_state() == "active" and not quarantined
    previous_enabled = service_enabled("xray.service") if previous_unit is not None and not quarantined else False
    previous_body = snapshot_config(previous_config)
    protected = config_has_socks_password(config) or config_has_socks_password(previous_body)
    proxy_change = (config.get("outbounds") != previous_body.get("outbounds") or config.get("routing") != previous_body.get("routing")) and any(item.get("protocol") == "socks" for body in (config, previous_body) for item in (body.get("outbounds") or []) if isinstance(item, dict))
    if previous_active and not restart and proxy_change:
        raise ScriptError("config_invalid", "a SOCKS5 routing change requires restart", "config")
    try:
        if restart:
            stop_core()
        if previous_config is not None:
            write_bytes_atomic(CONF + ".bak", previous_config, 0o600)
        write_bytes_atomic(CONF, payload, 0o600)
        if restart:
            start_core()
            if not wait_healthy(unit_state, config):
                raise ScriptError("start_failed", "the Xray service did not become healthy", "start")
            ports = added_listener_ports(config, previous_body)
            if ports:
                open_ufw_ports(ports)
        data = state_report()
    except (ScriptError, OSError, ValueError, subprocess.SubprocessError) as exc:
        if restart:
            restored = restore_runtime(CONF, UNIT, "xray.service", previous_config, previous_backup, previous_unit, previous_active, previous_enabled, stop_core, start_core, unit_state)
        else:
            restored = True
            for target, previous in ((CONF, previous_config), (CONF + ".bak", previous_backup)):
                try:
                    restore_file(target, previous, 0o600)
                except OSError:
                    restored = False
        raise apply_failure(exc, restored, protected) from None
    if restart:
        try:
            clear_legacy_quarantine()
        except OSError:
            note("the verified new configuration is active, but the start quarantine could not be cleared")
    data["legacy_start_quarantined"] = os.path.lexists(legacy_quarantine_path())
    data["applied"] = True
    data["config_digest"] = sha256_bytes(payload)
    if install:
        data["fallback"] = bool(install.get("fallback", False))
        if data["fallback"]:
            data["fallback_version"] = str(install.get("fallback_version", PINNED))
    return data, None


def open_ufw_ports(ports):
    ufw_bin = shutil.which("ufw")
    if not ports or not ufw_bin:
        return
    code, status_text = run([ufw_bin, "status"], timeout=15)
    if code != 0 or "status: active" not in (status_text or "").lower():
        return
    for item in ports:
        try:
            port_num = int(item)
        except (TypeError, ValueError):
            continue
        if 1 <= port_num <= 65535:
            run([ufw_bin, "allow", f"{port_num}/tcp"], timeout=15)


def cmd_test(flags, rest):
    payload = payload_of(flags, "config_b64")
    ok, text = test_config(payload)
    try:
        config = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        config = {}
    if config_has_socks_password(config):
        text = "Configuration OK." if ok else "the core rejected the SOCKS5 configuration"
    return {"valid": ok, "output": text[:4000]}, None


def cmd_restart(flags, rest):
    require_legacy_start_allowed("restart")
    if not os.path.isfile(CORE):
        raise ScriptError("not_installed", "the core is not installed", "restart")
    if not os.path.isfile(CONF):
        raise ScriptError("config_missing", "no configuration is set", "restart")
    stop_core()
    start_core()
    time.sleep(0.6)
    return state_report(), None


def verify_stopped_disabled(unit_path, unit_name, state):
    if state() not in {"inactive", "failed", "absent"}:
        raise ScriptError("stop_failed", "the Xray runtime did not stop", "stop")
    if has_systemd() and os.path.isfile(unit_path):
        _, text = run(["systemctl", "is-enabled", unit_name], timeout=15)
        if text.strip() not in {"disabled", "masked", "masked-runtime"}:
            raise ScriptError("stop_failed", "the Xray service could still start after reboot", "stop")


def cmd_stop(flags, rest):
    disable = flag_on(flags.get("disable"), False)
    quarantine_failed = False
    if disable:
        try:
            quarantine_legacy_start()
        except OSError:
            quarantine_failed = True
    stop_core()
    if disable:
        if has_systemd() and os.path.isfile(UNIT):
            systemctl_checked("disable", "xray.service")
        verify_stopped_disabled(UNIT, "xray.service", unit_state)
        if quarantine_failed:
            raise ScriptError("stop_failed", "the legacy service stopped but the persistent start quarantine could not be saved", "stop")
    data = state_report()
    if disable:
        data["legacy_stopped"] = True
        data["legacy_disabled"] = True
    return data, None


def cmd_start(flags, rest):
    require_legacy_start_allowed("start")
    if not os.path.isfile(CORE):
        raise ScriptError("not_installed", "the core is not installed", "start")
    start_core()
    time.sleep(0.6)
    return state_report(), None


def client_inbounds(config):
    if not isinstance(config, dict):
        return None
    entries = config.get("inbounds")
    if not isinstance(entries, list) or not entries or not all(isinstance(item, dict) for item in entries):
        return None
    api = config.get("api")
    api_tag = api.get("tag") if isinstance(api, dict) else None
    return [item for item in entries if not (api_tag and item.get("tag") == api_tag and item.get("protocol") in ("dokodemo-door", "tunnel") and item.get("listen") in ("127.0.0.1", "::1"))]


def same_client_inbound(left, right):
    old_tag, new_tag = left.get("tag"), right.get("tag")
    if isinstance(old_tag, str) and old_tag and isinstance(new_tag, str) and new_tag:
        return old_tag == new_tag and left.get("protocol") == right.get("protocol")
    return all(left.get(field) == right.get(field) for field in ("port", "listen", "protocol"))


def require_safe_legacy_migration(config, legacy_status, legacy_enabled, explicit=False):
    if legacy_status in {"activating", "reloading", "deactivating", "unknown"}:
        raise ScriptError("legacy_migration_required", "the legacy Xray runtime state is uncertain; retry after it settles", "config")
    if not legacy_enabled and legacy_status != "active":
        return
    if os.path.lexists(legacy_quarantine_path()):
        raise ScriptError("legacy_quarantined", "the blocked legacy runtime requires a verified full configuration before migration", "config")
    if explicit:
        return
    previous, requested = client_inbounds(read_config()), client_inbounds(config)
    if previous is not None and requested is not None and len(requested) == 1:
        if not previous or (len(previous) == 1 and same_client_inbound(previous[0], requested[0])):
            return
    raise ScriptError("legacy_migration_required", "legacy Xray still owns other or unidentified inbounds; apply its full configuration or perform a deliberate migration", "config")


def cmd_inbound_apply(flags, rest):
    ident = valid_inbound_id(flags.get("id"))
    remark = str(flags.get("remark", ""))[:64]
    payload = payload_of(flags, "config_b64")
    if not payload:
        raise ScriptError("config_missing", "no configuration was supplied", "config")
    version = version_of(flags)
    if not os.path.isfile(CORE):
        pinned_with_fallback(
            version,
            str(flags.get("url", "")),
            str(flags.get("sha256", "")),
            False,
            str(flags.get("tag", "")),
            str(flags.get("fallback_url", "")),
            str(flags.get("fallback_sha256", "")),
        )
    config = snapshot_config(payload)
    if not config.get("inbounds"):
        raise ScriptError("config_invalid", "the configuration has no inbound", "config")
    c_dir, l_dir, s_dir = inb_conf_dir(ident), inb_log_dir(ident), inb_state_dir(ident)
    c_path, unit_path, unit_name = inb_conf_path(ident), inb_unit_path(ident), inb_unit_name(ident)
    backup_path = c_path + ".bak"
    inbound_log_paths(config, ident)
    final_payload = json.dumps(config, ensure_ascii=False, indent=2).encode("utf-8")
    checked_config(final_payload)
    previous_config = snapshot_file(c_path)
    previous_backup = snapshot_file(backup_path)
    previous_unit = snapshot_file(unit_path)
    previous_active = inb_daemon_state(ident) == "active"
    previous_enabled = service_enabled(unit_name) if previous_unit is not None else False
    legacy_status = unit_state()
    legacy_active = legacy_status == "active"
    legacy_enabled = service_enabled("xray.service") if os.path.isfile(UNIT) else False
    require_safe_legacy_migration(config, legacy_status, legacy_enabled, explicit=flag_on(flags.get("migrate_legacy"), False))
    new_directories = [folder for folder in (c_dir, l_dir, s_dir) if not os.path.isdir(folder)]
    protected = config_has_socks_password(config) or config_has_socks_password(snapshot_config(previous_config))
    try:
        os.makedirs(c_dir, mode=0o700, exist_ok=True)
        os.makedirs(l_dir, mode=0o750, exist_ok=True)
        os.makedirs(s_dir, mode=0o700, exist_ok=True)
        prepare_log_files(config)
    except (ScriptError, OSError, ValueError, subprocess.SubprocessError):
        for folder in new_directories:
            if os.path.isdir(folder):
                shutil.rmtree(folder, ignore_errors=True)
        raise
    legacy_stopped = False
    try:
        if legacy_active or legacy_enabled:
            legacy_stopped = True
            stop_legacy_monolith()
        stop_inbound_daemon(ident)
        if previous_config is not None:
            write_bytes_atomic(backup_path, previous_config, 0o600)
        write_bytes_atomic(c_path, final_payload, 0o600)
        start_inbound_daemon(ident, remark)
        if not wait_healthy(lambda: inb_daemon_state(ident), config):
            raise ScriptError("start_failed", "the Xray inbound did not become healthy", "start")
        ports = added_listener_ports(config, snapshot_config(previous_config))
        if ports:
            open_ufw_ports(ports)
        data = state_report()
    except (ScriptError, OSError, ValueError, subprocess.SubprocessError) as exc:
        restored = restore_runtime(c_path, unit_path, unit_name, previous_config, previous_backup, previous_unit, previous_active, previous_enabled, lambda: stop_inbound_daemon(ident), lambda: start_inbound_daemon(ident), lambda: inb_daemon_state(ident))
        if legacy_stopped:
            try:
                if has_systemd():
                    if legacy_active:
                        systemctl_checked("restart", "xray.service", timeout=120)
                    systemctl_checked("enable" if legacy_enabled else "disable", "xray.service")
                elif legacy_active:
                    start_core()
                if legacy_active and not wait_healthy(unit_state, read_config()):
                    restored = False
            except (ScriptError, OSError, subprocess.SubprocessError):
                restored = False
        if restored:
            for folder in new_directories:
                if os.path.isdir(folder):
                    shutil.rmtree(folder, ignore_errors=True)
        raise apply_failure(exc, restored, protected) from None
    data["applied"] = True
    data["inbound_id"] = ident
    data["unit_name"] = unit_name
    data["conf_dir"] = c_dir
    data["log_dir"] = l_dir
    return data, None


def cmd_inbound_stop(flags, rest):
    ident = valid_inbound_id(flags.get("id"))
    stop_inbound_daemon(ident)
    verify_stopped_disabled(inb_unit_path(ident), inb_unit_name(ident), lambda: inb_daemon_state(ident))
    data = state_report()
    data["inbound_id"] = ident
    return data, None


def cmd_inbound_remove(flags, rest):
    ident = valid_inbound_id(flags.get("id"))
    stop_inbound_daemon(ident)
    verify_stopped_disabled(inb_unit_path(ident), inb_unit_name(ident), lambda: inb_daemon_state(ident))
    unit_file = inb_unit_path(ident)
    if os.path.isfile(unit_file):
        os.unlink(unit_file)
        if has_systemd():
            systemctl_checked("daemon-reload")
    for folder in (inb_conf_dir(ident), inb_log_dir(ident), inb_state_dir(ident)):
        if os.path.isdir(folder):
            shutil.rmtree(folder)
    data = state_report()
    data["inbound_id"] = ident
    return data, None


def cmd_logs(flags, rest):
    tail = int(str(flags.get("tail", "120")))
    lines = []
    daemon_ids = list_inbound_ids()
    if has_systemd() and daemon_ids:
        units_args = []
        for ident in daemon_ids:
            units_args.extend(["-u", inb_unit_name(ident)])
        code, text = run(["journalctl", *units_args, "-n", str(tail), "--no-pager"], timeout=60)
        lines = [line for line in text.splitlines()]
    if not lines and daemon_ids:
        for ident in daemon_ids:
            for candidate in (os.path.join(inb_log_dir(ident), "error.log"), os.path.join(inb_state_dir(ident), "xray.log")):
                if os.path.isfile(candidate):
                    with open(candidate, "r", encoding="utf-8", errors="replace") as handle:
                        lines.extend(handle.read().splitlines()[-tail:])
    if not lines and has_systemd():
        code, text = run(["journalctl", "-u", "xray.service", "-n", str(tail), "--no-pager"], timeout=60)
        lines = [line for line in text.splitlines()]
    log_path = os.path.join(STATE, "xray.log")
    if not lines and os.path.isfile(log_path):
        with open(log_path, "r", encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()[-tail:]
    protected = set()
    paths = [CONF, CONF + ".bak"]
    for ident in daemon_ids:
        paths.extend((inb_conf_path(ident), inb_conf_path(ident) + ".bak"))
    for path in paths:
        try:
            protected.update(socks_credentials(snapshot_config(snapshot_file(path))))
        except OSError:
            return {"lines": ["Xray logs unavailable while credentials cannot be verified"]}, None
    return {"lines": [redact_text(line, protected) for line in lines[-tail:]]}, None


def cmd_x25519(flags, rest):
    if not os.path.isfile(CORE):
        raise ScriptError("not_installed", "the core is not installed", "keys")
    code, text = run([CORE, "x25519"], timeout=30)
    if code != 0:
        raise ScriptError("internal", "the core returned no keys: " + text[:200], "keys")
    private = ""
    public = ""
    for line in text.splitlines():
        token = line.strip()
        lower = token.lower()
        if lower.startswith("private") or lower.startswith("privatekey"):
            private = token.split(":", 1)[1].strip() if ":" in token else token.split()[-1]
        elif lower.startswith("public") or lower.startswith("password"):
            public = token.split(":", 1)[1].strip() if ":" in token else token.split()[-1]
    if not private or not public:
        raise ScriptError("internal", "the core answer is not parseable: " + text[:200], "keys")
    return {"private": private, "public": public}, None


def api_endpoint():
    try:
        config = read_config()
    except ScriptError:
        return ""
    for inbound in config.get("inbounds") or []:
        if not isinstance(inbound, dict):
            continue
        port = 0
        try:
            port = int(inbound.get("port") or 0)
        except (TypeError, ValueError):
            port = 0
        if not port or not 1 <= port <= 65535:
            continue
        if str(inbound.get("tag") or "") == "api" or str(inbound.get("protocol") or "") == "tunnel":
            return "127.0.0.1:%d" % port
    return ""


def parse_stats(text):
    found = {}
    raw = (text or "").strip()
    if not raw:
        return found
    items = []
    try:
        document = json.loads(raw)
    except ValueError:
        document = None
    if isinstance(document, dict):
        items = document.get("stat") or document.get("stats") or []
    elif isinstance(document, list):
        items = document
    else:
        for line in raw.splitlines():
            token = line.strip()
            if not token:
                continue
            try:
                items.append(json.loads(token))
            except ValueError:
                continue
    for item in items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if not name or len(name) > 300:
            continue
        try:
            number = int(item.get("value") or 0)
        except (TypeError, ValueError):
            number = 0
        found[name] = max(number, 0)
    return found


def api_endpoints():
    endpoints = []
    for ident in list_inbound_ids():
        if inb_daemon_state(ident) != "active":
            continue
        cfg = read_inbound_config(ident)
        for inbound in cfg.get("inbounds") or []:
            if not isinstance(inbound, dict):
                continue
            try:
                port = int(inbound.get("port") or 0)
            except (TypeError, ValueError):
                port = 0
            if 1 <= port <= 65535 and (str(inbound.get("tag") or "") == "api" or str(inbound.get("protocol") or "") == "tunnel"):
                ep = "127.0.0.1:%d" % port
                if ep not in endpoints:
                    endpoints.append(ep)
    if endpoints:
        return endpoints
    single = api_endpoint()
    return [single] if single else []


def cmd_stats(flags, rest):
    if not os.path.isfile(CORE):
        raise ScriptError("not_installed", "the core is not installed", "stats")
    servers = api_endpoints()
    if not servers:
        raise ScriptError("not_found", "the api inbound is not in the config, turn the api on in the core settings", "stats")
    pattern = str(flags.get("pattern", "user>>>"))[:64]
    merged = {}
    for server in servers:
        code, text = run([CORE, "api", "statsquery", "--server=" + server, "-pattern", pattern, "-reset=false"], timeout=60)
        if code != 0 or not (text or "").strip():
            code, text = run([CORE, "api", "stats", "--server=" + server, "-pattern", pattern, "-reset=false"], timeout=60)
        if code == 0:
            for key, val in parse_stats(text).items():
                merged[key] = merged.get(key, 0) + val
    return {"stats": merged, "server": servers[0]}, None


def cmd_uninstall(flags, rest):
    stop_core()
    removed = []
    for ident in list_inbound_ids():
        stop_inbound_daemon(ident)
        u_path = inb_unit_path(ident)
        if os.path.isfile(u_path):
            try:
                os.unlink(u_path)
            except OSError:
                pass
            removed.append(u_path)
    if os.path.isfile(UNIT):
        if has_systemd():
            run(["systemctl", "disable", "xray.service"], timeout=60)
        os.unlink(UNIT)
        removed.append("unit")
    if has_systemd():
        run(["systemctl", "daemon-reload"], timeout=60)
    if flags.get("purge", False):
        for target in (CONF_DIR, SHARE, STATE, INB_CONF_ROOT, INB_LOG_ROOT, INB_STATE_ROOT):
            if os.path.isdir(target):
                shutil.rmtree(target, ignore_errors=True)
                removed.append(target)
        if os.path.isfile(CORE):
            os.unlink(CORE)
            removed.append(CORE)
    return {"removed": removed, "purge": flag_on(flags.get("purge"), False)}, None


def _strip_quotes(text):
    return str(text or "").strip().rstrip(",").strip().strip('"').strip("'").strip()


def _auto_install_core_for_keys(flags):
    try:
        code_obj = getattr(pinned_with_fallback, "__code__", None)
        if code_obj is not None and code_obj.co_argcount <= 2:
            pinned_with_fallback(flags, False)
            return
    except Exception:
        pass
    pinned_with_fallback(
        version_of(flags),
        str(flags.get("url", "")),
        str(flags.get("sha256", "")),
        False,
    )


def cmd_mldsa65(flags, rest):
    if not os.path.isfile(CORE):
        if flag_on(flags.get("auto_install") or flags.get("auto-install"), False):
            _auto_install_core_for_keys(flags)
        else:
            raise ScriptError("not_installed", "the core is not installed", "keys")
    code, text = run([CORE, "mldsa65"], timeout=60)
    if code != 0:
        raise ScriptError("internal", "the core returned no ml-dsa-65 keys: " + text[:200], "keys")
    seed = ""
    verify = ""
    for line in text.splitlines():
        token = line.strip()
        if not token:
            continue
        raw_key, sep, raw_val = token.partition(":")
        key_clean = _strip_quotes(raw_key).lower()
        value = _strip_quotes(raw_val) if sep else _strip_quotes(token.split()[-1])
        if key_clean.startswith("seed") or key_clean.startswith("private"):
            seed = value
        elif key_clean.startswith("verify") or key_clean.startswith("public"):
            verify = value
    if not seed or not verify:
        raise ScriptError("internal", "the ml-dsa-65 answer is not parseable: " + text[:200], "keys")
    return {"seed": seed, "verify": verify}, None


def cmd_vlessenc(flags, rest):
    if not os.path.isfile(CORE):
        if flag_on(flags.get("auto_install") or flags.get("auto-install"), False):
            _auto_install_core_for_keys(flags)
        else:
            raise ScriptError("not_installed", "the core is not installed", "keys")
    code, text = run([CORE, "vlessenc"], timeout=60)
    if code != 0:
        raise ScriptError("internal", "the core returned no vless encryption: " + text[:200], "keys")
    items = []
    current = {"auth": "", "decryption": "", "encryption": ""}
    for line in text.splitlines():
        token = line.strip()
        if not token or token in {"{", "}"}:
            continue
        raw_key, sep, raw_val = token.partition(":")
        key_clean = _strip_quotes(raw_key).lower()
        value = _strip_quotes(raw_val) if sep else _strip_quotes(token.split()[-1])
        if key_clean.startswith("authentication"):
            if current["decryption"] or current["encryption"]:
                items.append(current)
                current = {"auth": "", "decryption": "", "encryption": ""}
            low_val = value.lower()
            if "ml-kem-768" in low_val or "mlkem768" in low_val:
                current["auth"] = "ML-KEM-768"
            elif "x25519" in low_val:
                current["auth"] = "X25519"
            else:
                current["auth"] = value
        elif key_clean.startswith("decryption"):
            current["decryption"] = value
        elif key_clean.startswith("encryption") or key_clean.startswith("password"):
            if not current["encryption"]:
                current["encryption"] = value
    if current["decryption"] or current["encryption"]:
        items.append(current)
    valid_items = [item for item in items if item["decryption"] or item["encryption"]]
    if not valid_items:
        raise ScriptError("internal", "the core returned no vless encryption: " + text[:200], "keys")
    chosen = valid_items[0]
    wanted = str(flags.get("auth") or "").strip().lower()
    if wanted:
        target_auth = "ML-KEM-768" if ("mlkem" in wanted or "ml-kem" in wanted) else ("X25519" if "x25519" in wanted else "")
        for candidate in valid_items:
            if target_auth and candidate["auth"] == target_auth:
                chosen = candidate
                break
    out = {
        "items": valid_items,
        "decryption": chosen["decryption"],
        "encryption": chosen["encryption"],
    }
    return out, None


def sub_paths():
    server = os.path.join(path_of("/usr/local/bin"), "obhod-sub")
    registry = os.path.join(STATE, "subscriptions.json")
    unit = os.path.join(UNIT_DIR, "obhod-sub.service")
    return server, registry, unit


def write_sub_unit(server, registry, port):
    unit = sub_paths()[2]
    if not os.path.isdir(UNIT_DIR):
        os.makedirs(UNIT_DIR, exist_ok=True)
    py_exec = (shutil.which("python3") or sys.executable) if run is _ORIG_RUN else sys.executable
    body = "\n".join(
        [
            "[Unit]",
            "Description=OBHOD subscription server",
            "After=network.target network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "User=root",
            "Environment=OBHOD_SUB_REGISTRY=" + registry,
            "Environment=OBHOD_SUB_PORT=" + str(int(port)),
            "Environment=OBHOD_SUB_BIND=127.0.0.1",
            "Environment=OBHOD_SUB_ACCESS_LOG=" + os.path.join(path_of("/var/log/xray"), "sub.log"),
            "Environment=OBHOD_SECURITY_LOG=" + os.path.join(path_of("/var/log/obhod"), "security.log"),
            "ExecStart=" + py_exec + " " + server,
            "Restart=always",
            "RestartSec=3",
            "NoNewPrivileges=true",
            "PrivateTmp=true",
            "ProtectSystem=strict",
            "ProtectHome=read-only",
            "ReadWritePaths=-" + STATE + " -" + path_of("/var/log/xray") + " -" + path_of("/var/log/obhod"),
            "RestrictAddressFamilies=AF_INET AF_INET6",
            "MemoryDenyWriteExecute=true",
            "LogsDirectory=obhod",
            "LogsDirectoryMode=0700",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )
    write_atomic(unit, body, 0o644)
    return unit


def sub_process_pid(pid_file, server):
    try:
        descriptor = os.open(pid_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "r", encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size > 64:
                return 0
            pid = int(handle.read())
        if pid <= 1:
            return 0
        with open("/proc/%d/cmdline" % pid, "rb") as handle:
            argv = handle.read(64 * 1024).split(b"\0")
        return pid if len(argv) >= 2 and argv[1] == os.fsencode(server) else 0
    except (OSError, ValueError):
        return 0


def subscription_port_closed(port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(1.5)
            return sock.connect_ex(("127.0.0.1", int(port))) == errno.ECONNREFUSED
    except (OSError, ValueError, TypeError):
        return False


def stop_sub(expected_port=0):
    server, registry, unit = sub_paths()
    unit_present = os.path.lexists(unit)
    port = configured_sub_port(unit)
    if unit_present:
        body = read_subscription_file(unit, 64 * 1024, private=False).decode("utf-8", "replace")
        starts = [line for line in body.splitlines() if line.startswith("ExecStart=")]
        if (not port or len(starts) != 1 or not starts[0].endswith(" " + server)
                or "Environment=OBHOD_SUB_REGISTRY=" + registry not in body.splitlines()):
            raise ScriptError("stop_failed", "the subscription service file is not trusted", "sub")
    port = port or configured_backend() or expected_port
    pid_file = os.path.join(STATE, "sub.pid")
    if os.path.islink(pid_file):
        raise ScriptError("stop_failed", "the subscription PID file is not trusted", "sub")
    systemd = has_systemd()
    if systemd and unit_present:
        code, _text = run(["systemctl", "stop", "obhod-sub.service"], timeout=60)
        if code != 0:
            raise ScriptError("stop_failed", "systemd could not stop the subscription service", "sub")
    pid = sub_process_pid(pid_file, server)
    if pid:
        try:
            os.kill(pid, 15)
        except ProcessLookupError:
            pass
        except OSError:
            raise ScriptError("stop_failed", "the subscription process could not be stopped", "sub") from None
    deadline = time.monotonic() + 6
    while True:
        active = False
        if systemd:
            _code, text = run(["systemctl", "is-active", "obhod-sub.service"], timeout=30)
            active = text.strip().lower() not in {"inactive", "failed", "unknown", "not-found", "dead"}
        process = sub_process_pid(pid_file, server)
        closed = subscription_port_closed(port) if port else True
        if not active and not process and closed:
            break
        if time.monotonic() >= deadline:
            raise ScriptError("stop_failed", "the subscription service is still active or its stop could not be confirmed", "sub")
        time.sleep(0.2)
    if systemd and unit_present:
        code, _text = run(["systemctl", "disable", "obhod-sub.service"], timeout=60)
        if code != 0:
            raise ScriptError("stop_failed", "systemd could not disable the stopped subscription service", "sub")
    if os.path.isfile(pid_file):
        os.unlink(pid_file)
    if unit_present:
        os.unlink(unit)
        if systemd:
            run(["systemctl", "daemon-reload"], timeout=60)


def sub_listener_revision(port):
    if not port:
        return None
    connection = http.client.HTTPConnection("127.0.0.1", int(port), timeout=1.5)
    try:
        connection.request("GET", "/health")
        response = connection.getresponse()
        if response.status != 200 or response.getheader("Server", "").strip() != "obhod-sub/1" or response.read(64) != b"ok\n":
            return None
        return response.getheader("X-OBHOD-Server-Revision", "")
    except (OSError, http.client.HTTPException):
        return None
    finally:
        connection.close()


def sub_revision(server):
    body = read_subscription_file(server, 1024 * 1024, private=False)
    return hashlib.sha256(body).hexdigest() if body else ""


def read_subscription_file(target, maximum, private=True):
    try:
        descriptor = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink not in {0, 1} or info.st_size > maximum or info.st_mode & (0o077 if private else 0o022):
                return b""
            body = handle.read(maximum + 1)
            return body if len(body) <= maximum else b""
    except OSError:
        return b""


def configured_sub_port(unit):
    try:
        body = read_subscription_file(unit, 64 * 1024, private=False).decode("utf-8")
    except UnicodeDecodeError:
        return 0
    ports = re.findall(r"^Environment=OBHOD_SUB_PORT=([0-9]{1,5})$", body, re.M)
    return int(ports[0]) if len(ports) == 1 and 1 <= int(ports[0]) <= 65535 and int(ports[0]) not in {80, 443} else 0


def sub_state(port):
    server, registry, unit = sub_paths()
    entries = 0
    if os.path.isfile(registry):
        try:
            body = json.loads(read_subscription_file(registry, 64 * 1024 * 1024))
            values = body.get("entries")
            entries = len(values) if isinstance(values, dict) else 0
        except (OSError, ValueError, AttributeError):
            entries = 0
    revision = sub_listener_revision(port) if configured_sub_port(unit) == port else None
    listening = bool(port and revision is not None)
    service = "inactive"
    if has_systemd():
        code, text = run(["systemctl", "is-active", "obhod-sub.service"], timeout=30)
        service = text.strip() or "unknown"
    else:
        pid_file = os.path.join(STATE, "sub.pid")
        service = "active" if sub_process_pid(pid_file, server) else "inactive"
    return {
        "installed": os.path.isfile(server),
        "registry": registry if os.path.isfile(registry) else "",
        "unit": unit if os.path.isfile(unit) else "",
        "entries": entries,
        "port": int(port or 0),
        "listening": bool(listening),
        "service": service,
        "revision": revision or "",
        "systemd": has_systemd(),
    }


def start_sub(port, registry):
    if has_systemd():
        run(["systemctl", "daemon-reload"], timeout=60)
        run(["systemctl", "enable", "obhod-sub.service"], timeout=90)
        code, text = run(["systemctl", "restart", "obhod-sub.service"], timeout=120)
        if code != 0:
            raise ScriptError("start_failed", "systemctl restart obhod-sub: " + text[:400], "sub")
        return
    if not os.path.isdir(STATE):
        os.makedirs(STATE, exist_ok=True)
    server = sub_paths()[0]
    log_path = os.path.join(STATE, "sub.log")
    env = dict(os.environ)
    env["OBHOD_SUB_REGISTRY"] = registry
    env["OBHOD_SUB_PORT"] = str(int(port))
    env["OBHOD_SUB_BIND"] = "127.0.0.1"
    env["OBHOD_SECURITY_LOG"] = os.path.join(path_of("/var/log/obhod"), "security.log")
    with open(log_path, "ab") as log:
        proc = subprocess.Popen(
            [sys.executable, server],
            stdout=log,
            stderr=log,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            env=env,
        )
    write_atomic(os.path.join(STATE, "sub.pid"), str(proc.pid), 0o600)
    time.sleep(0.8)
    if proc.poll() is not None:
        raise ScriptError("start_failed", "the subscription server exited right after the start", "sub")


SUB_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9-]{1,63}){2,4}(?::(?:443|8443|10000))?$")


def sub_domain(flags):
    host = str(flags.get("domain", "") or "").strip().lower()
    if not host:
        raise ScriptError("no_domain", "the subscription needs a public domain, bring the tunnel up first", "sub")
    bare = host.split(":", 1)[0]
    if not SUB_DOMAIN_RE.fullmatch(host) or not bare.endswith(".ts.net") or (":" in host and host.rsplit(":", 1)[1] not in {"443", "8443", "10000"}):
        raise ScriptError("bad_arg", "the subscription domain is not valid", "sub")
    return host


def cmd_sub_install(flags, rest):
    sub_domain(flags)
    payload = payload_of(flags, "server_b64")
    if not payload or len(payload) > 1024 * 1024:
        raise ScriptError("bad_arg", "the subscription server body is missing or too large", "sub")
    server, registry, unit = sub_paths()
    if not os.path.isdir(os.path.dirname(server)):
        os.makedirs(os.path.dirname(server), exist_ok=True)
    try:
        compile(payload, server, "exec")
        text = payload.decode("utf-8")
    except (SyntaxError, UnicodeDecodeError):
        raise ScriptError("bad_arg", "the subscription server source is invalid", "sub") from None
    if os.path.islink(server):
        raise ScriptError("bad_arg", "the subscription server path is a symbolic link", "sub")
    if os.path.isfile(server):
        previous = read_subscription_file(server, 1024 * 1024, private=False)
        if not previous:
            raise ScriptError("bad_arg", "the previous subscription server is not a trusted source file", "sub")
        if previous == payload:
            return sub_state(int(str(flags.get("port", "2096")))), None
        backup = server + ".bak"
        if os.path.islink(backup):
            raise ScriptError("bad_arg", "the subscription server backup path is a symbolic link", "sub")
        loaded = sub_listener_revision(configured_sub_port(unit))
        if not os.path.isfile(backup) or loaded == hashlib.sha256(previous).hexdigest():
            write_atomic(backup, previous.decode("utf-8"), 0o600)
    write_atomic(server, text, 0o755)
    note("the subscription server is written")
    return sub_state(int(str(flags.get("port", "2096")))), None


def write_atomic(target, payload, mode=0o600):
    folder = os.path.dirname(target) or "."
    if not os.path.isdir(folder):
        os.makedirs(folder, exist_ok=True)
    handle, tmp = tempfile.mkstemp(dir=folder, prefix=".obhod-", suffix=".tmp")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except OSError:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass
        raise
    return target


def cmd_sub_sync(flags, rest):
    domain = sub_domain(flags)
    payload = payload_of(flags, "registry_b64")
    if not payload:
        raise ScriptError("bad_arg", "the subscription registry is required", "sub")
    server, registry, unit = sub_paths()
    if not os.path.isfile(server) or os.path.islink(server):
        raise ScriptError("not_installed", "the subscription server is not installed", "sub")
    try:
        body = json.loads(payload.decode("utf-8"))
        if not isinstance(body, dict) or not isinstance(body.get("entries"), dict):
            raise ValueError()
        port = int(str(flags.get("port", body.get("port", 2096))))
    except (ValueError, UnicodeDecodeError, TypeError):
        raise ScriptError("bad_arg", "the subscription registry or port is invalid", "sub") from None
    if not 1 <= port <= 65535 or port in {80, 443}:
        raise ScriptError("bad_arg", "the subscription backend port is invalid", "sub")
    if os.path.islink(registry) or os.path.islink(unit):
        raise ScriptError("bad_arg", "the subscription registry or service path is a symbolic link", "sub")
    body["port"] = port
    body["public_base"] = "https://" + domain.removesuffix(":443")
    for key, entry in body["entries"].items():
        if not re.fullmatch(r"[A-Za-z0-9_-]{64}", key) or not isinstance(entry, dict) or not isinstance(entry.get("key"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{64}", entry["key"]):
            raise ScriptError("bad_arg", "the subscription registry has an invalid keyed entry", "sub")
        entry["path"] = "/" + key + "/" + entry["key"]
    new_body = json.dumps(body, ensure_ascii=False, sort_keys=True)
    state = sub_state(port)
    expected_revision = sub_revision(server)
    if not expected_revision:
        raise ScriptError("bad_arg", "the subscription server is not a trusted source file", "sub")
    own_port = configured_sub_port(unit)
    if state["listening"] and state["service"] == "active" and own_port == port and state["revision"] == expected_revision:
        write_atomic(registry, new_body, 0o600)
        if os.path.isfile(server + ".bak"):
            os.unlink(server + ".bak")
        note("the subscription registry is rewritten, the service keeps running")
        return sub_state(port), None
    if own_port != port and port_open(port):
        raise ScriptError("port_busy", "the subscription backend port is held by another service", "sub")
    previous = None
    if os.path.isfile(registry):
        descriptor = os.open(registry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "r", encoding="utf-8") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_size > 64 * 1024 * 1024:
                raise ScriptError("bad_arg", "the subscription registry is not a trusted file", "sub")
            previous = handle.read()
    stopped = False
    try:
        stop_sub()
        stopped = True
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline and port_open(port):
            time.sleep(0.3)
        if port_open(port):
            raise ScriptError("port_busy", "the subscription backend port remains busy", "sub")
        write_atomic(registry, new_body, 0o600)
        write_sub_unit(server, registry, port)
        start_sub(port, registry)
        deadline = time.monotonic() + 10
        final = sub_state(port)
        while time.monotonic() < deadline and not (final["listening"] and final["revision"] == expected_revision):
            time.sleep(0.3)
            final = sub_state(port)
        if not final["listening"] or final["revision"] != expected_revision:
            raise ScriptError("start_failed", "the subscription listener did not confirm the installed revision", "sub")
    except (OSError, ScriptError):
        if not stopped:
            raise
        stop_sub()
        if previous is not None:
            write_atomic(registry, previous, 0o600)
            backup = server + ".bak"
            if own_port:
                if os.path.isfile(backup) and not os.path.islink(backup):
                    with open(backup, "r", encoding="utf-8") as handle:
                        last_source = handle.read()
                    write_atomic(server, last_source, 0o755)
                write_sub_unit(server, registry, own_port)
                if not port_open(own_port):
                    start_sub(own_port, registry)
        elif os.path.isfile(registry):
            os.unlink(registry)
        raise
    if os.path.isfile(server + ".bak"):
        os.unlink(server + ".bak")
    note("the subscription registry is written")
    return final, None


def cmd_sub_status(flags, rest):
    return sub_state(int(str(flags.get("port", "2096")))), None


def cmd_sub_stop(flags, rest):
    port = int(str(flags.get("port", "2096")))
    if not 1 <= port <= 65535 or port in {80, 443}:
        raise ScriptError("bad_arg", "the subscription backend port is invalid", "sub")
    stop_sub(port)
    return sub_state(port), None


TUNNEL_KEY_RE = re.compile(
    r"(tskey-(?:auth|client)-[A-Za-z0-9_]{4,96}(?:-[A-Za-z0-9_]{2,96}){0,6}(?:\?[A-Za-z0-9_=&%-]{1,96})?)"
)
TUNNEL_API_KEY_RE = re.compile(r"(tskey-api-[A-Za-z0-9_-]{6,160})")
TUNNEL_TAGS_FLAG_RE = re.compile(r"--advertise-tags(?:=|\s+)['\"]?([A-Za-z0-9_:,.-]+)['\"]?")
TUNNEL_TAG_ITEM_RE = re.compile(r"^tag:[A-Za-z0-9_-]{1,48}$")
TUNNEL_HOST_FLAG_RE = re.compile(r"--hostname(?:=|\s+)['\"]?([A-Za-z0-9][A-Za-z0-9-]{0,61})['\"]?")
APPROVAL_URL_RE = re.compile(r"https://(?:login|console)\.tailscale\.com/[^\s\"'<>]+")
TUNNEL_HOST_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
TUNNEL_FQDN_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9-]{1,63}){1,4}(?::[0-9]{2,5})?$")
TUNNEL_CODENAME_RE = re.compile(r"^[a-z]{2,16}$")
TUNNEL_URL_RE = re.compile(r"https://[A-Za-z0-9.-]+\.ts\.net(?::[0-9]{2,5})?")
TUNNEL_FUNNEL_PORTS = (443, 8443, 10000)
TAILSCALE_INSTALL_URL = "https://tailscale.com/install.sh"
TAILSCALE_DNS_ADMIN_URL = "https://login.tailscale.com/admin/dns"
AUTOFUNNEL_UNIT = "obhod-ts-autofunnel"
FUNNEL_PROMPT_HINTS = (
    "to enable, visit",
)


def extract_tailnet_key(raw):
    text = str(raw or "").strip()
    if not text:
        return ""
    match = TUNNEL_KEY_RE.search(text)
    return match.group(1) if match else ""


def clean_tunnel_tags(raw):
    found = []
    for part in str(raw or "").split(","):
        token = part.strip()
        if token and TUNNEL_TAG_ITEM_RE.match(token) and token not in found:
            found.append(token)
    return ",".join(found[:8])


def extract_tunnel_tags(raw):
    match = TUNNEL_TAGS_FLAG_RE.search(str(raw or ""))
    if not match:
        return ""
    return clean_tunnel_tags(match.group(1))


def extract_tunnel_host_flag(raw):
    match = TUNNEL_HOST_FLAG_RE.search(str(raw or ""))
    return match.group(1).lower() if match else ""


def pick_funnel_url(text, prefer_port=0):
    candidates = []
    for line in str(text or "").splitlines():
        low = line.lower()
        if "tailnet only" in low and "funnel" not in low:
            continue
        for match in TUNNEL_URL_RE.finditer(line):
            url = match.group(0)[:128]
            if url not in candidates:
                candidates.append(url)
    if not candidates:
        return ""
    if prefer_port:
        suffix = ":%d" % int(prefer_port)
        for item in candidates:
            if item.endswith(suffix):
                return item
    return candidates[0]


def funnel_config(found):
    code, text = run_host([found, "funnel", "status", "--json"], timeout=30)
    if code != 0:
        raise ScriptError("internal", "the tunnel mapping could not be verified", "tunnel")
    try:
        body = json.loads(text)
    except ValueError:
        raise ScriptError("internal", "the tunnel mapping response is invalid", "tunnel") from None
    if body is None:
        return {}
    if not isinstance(body, dict) or any(value is not None and not isinstance(value, dict) for name, value in body.items() if name in {"TCP", "Web", "AllowFunnel"}):
        raise ScriptError("internal", "the tunnel mapping response is invalid", "tunnel")
    return body


def loopback_proxy_port(proxy):
    if not isinstance(proxy, str):
        return 0
    match = re.fullmatch(r"(?:[0-9]{1,5}|(?:http://)?(?:127\.0\.0\.1|localhost):[0-9]{1,5}/?)", proxy)
    port_match = re.search(r"([0-9]{1,5})/?$", proxy) if match else None
    return int(port_match.group(1)) if port_match and 1 <= int(port_match.group(1)) <= 65535 else 0


def parsed_funnel_routes(body):
    web = body.get("Web") or {}
    allow = body.get("AllowFunnel") or {}
    tcp = body.get("TCP") or {}
    if not all(isinstance(item, dict) for item in (web, allow, tcp)):
        return {}
    routes = {}
    for host_port, row in web.items():
        host, sep, raw_port = str(host_port).rpartition(":")
        if not sep or not raw_port.isdigit() or not host.endswith(".ts.net") or not TUNNEL_FQDN_RE.fullmatch(host):
            continue
        external = int(raw_port)
        if external not in TUNNEL_FUNNEL_PORTS:
            continue
        handlers = row.get("Handlers") if isinstance(row, dict) else None
        root = handlers.get("/") if isinstance(handlers, dict) and set(handlers) == {"/"} else None
        proxy = root.get("Proxy") if isinstance(root, dict) and set(root) == {"Proxy"} else None
        backend = loopback_proxy_port(proxy)
        listener = tcp.get(str(external))
        https = isinstance(listener, dict) and listener.get("HTTPS") is True
        if external in routes:
            routes[external] = {"host": "", "backend": 0, "public": False}
        else:
            routes[external] = {"host": host, "backend": backend, "public": allow.get(host_port) is True and https}
    return routes


def occupied_funnel_ports(body):
    found = set(parsed_funnel_routes(body))
    tcp = body.get("TCP") or {}
    if isinstance(tcp, dict):
        found.update(int(port) for port in tcp if str(port).isdigit())
    web = body.get("Web") or {}
    if isinstance(web, dict):
        found.update(int(host.rpartition(":")[2]) for host in web if isinstance(host, str) and host.rpartition(":")[2].isdigit())
    return found


def shared_subscription_mapping(body, backends):
    parsed = parsed_funnel_routes(body)
    web = body.get("Web") or {}
    if not isinstance(web, dict):
        return True
    for host_port, row in web.items():
        handlers = row.get("Handlers") if isinstance(row, dict) else None
        root = handlers.get("/") if isinstance(handlers, dict) else None
        backend = loopback_proxy_port(root.get("Proxy")) if isinstance(root, dict) else 0
        if backend not in backends:
            continue
        _, sep, raw_port = str(host_port).rpartition(":")
        external = int(raw_port) if sep and raw_port.isdigit() else 0
        if parsed.get(external, {}).get("backend") != backend:
            return True
    return False


def managed_funnel_url(body, backend, preferred=0):
    routes = parsed_funnel_routes(body)
    for port in ([preferred] if preferred else sorted(routes)):
        row = routes.get(port)
        if row and row["backend"] == backend and backend and row["public"]:
            return "https://%s%s" % (row["host"], "" if port == 443 else ":%d" % port)
    return ""


def tunnel_marker_path():
    return os.path.join(STATE, "sub-tunnel.json")


def saved_tunnel_marker():
    target = tunnel_marker_path()
    try:
        data = json.loads(read_subscription_file(target, 4096))
        if not isinstance(data, dict):
            return {}
        port, https_port = data.get("port"), data.get("https_port")
        if type(port) is not int or not 1 <= port <= 65535 or port in {80, 443} or type(https_port) is not int or https_port not in TUNNEL_FUNNEL_PORTS:
            return {}
        return {"port": port, "https_port": https_port}
    except (OSError, ValueError, TypeError):
        return {}


def remember_tunnel_mapping(backend, external):
    target = tunnel_marker_path()
    if os.path.islink(target):
        raise ScriptError("bad_arg", "the subscription tunnel marker is a symbolic link", "tunnel")
    write_atomic(target, json.dumps({"port": backend, "https_port": external}, sort_keys=True), 0o600)


def configured_backend():
    _, registry, unit = sub_paths()
    port = configured_sub_port(unit)
    if port:
        return port
    try:
        value = json.loads(read_subscription_file(registry, 64 * 1024 * 1024)).get("port", 0)
        if type(value) is int and 1 <= value <= 65535 and value not in {80, 443}:
            return value
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return saved_tunnel_marker().get("port", 0)


def adopt_funnel_mapping(state, config, backend, external=0):
    candidate = managed_funnel_url(config, backend, external)
    actual_host = str(state.get("hostname") or "").lower().rstrip(".")
    valid = candidate and urllib.parse.urlsplit(candidate).hostname == actual_host and state.get("backend") == "Running" and not state.get("expired")
    state["url"] = candidate if valid else ""
    state["funnel"] = bool(state["url"])
    state["backend_port"] = int(backend) if valid else 0
    state["https_port"] = (urllib.parse.urlsplit(candidate).port or 443) if valid else 0
    return state


TAILSCALE_STABLE_JSON_URL = "https://pkgs.tailscale.com/stable/?mode=json"
TAILSCALE_STABLE_BASE_URL = "https://pkgs.tailscale.com/stable/"
TAILSCALE_ARCH_MAP = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "armv7l": "arm",
    "armv7": "arm",
    "armv6l": "arm",
    "i686": "386",
    "i386": "386",
    "riscv64": "riscv64",
}
SYSTEMD_RUN_ERRORS = (
    "Failed to start transient service unit",
    "Failed to connect to bus",
    "Access denied",
)


def ensure_standard_path():
    cur = os.environ.get("PATH", "")
    parts = [item for item in cur.split(":") if item]
    for folder in ("/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"):
        if folder not in parts:
            parts.append(folder)
    os.environ["PATH"] = ":".join(parts)


def sandboxed_host():
    if run is not _ORIG_RUN:
        return False
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        return False
    if not has_systemd() or not shutil.which("systemd-run"):
        return False
    for probe in ("/usr/share", "/usr", "/etc", "/proc/sys/net/ipv4"):
        if os.path.exists(probe) and not os.access(probe, os.W_OK):
            return True
    return False


def systemd_run_argv(argv, unit_name=""):
    systemd_bin = shutil.which("systemd-run") or "systemd-run"
    cmd = [
        systemd_bin,
        "--pipe",
        "--wait",
        "--quiet",
        "--collect",
    ]
    if unit_name:
        cmd.append("--unit=" + unit_name)
    cmd.extend(
        [
            "-p",
            "WorkingDirectory=/",
            "-p",
            "KillMode=control-group",
            "-E",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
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
            "--",
        ]
    )
    cmd.extend([str(item) for item in argv])
    return cmd


def run_host(argv, timeout=180, stdin_bytes=None):
    if run is not _ORIG_RUN:
        return run(argv, timeout=timeout)
    ensure_standard_path()
    host_env = dict(os.environ)
    host_env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    host_env["HOME"] = "/root"
    host_env["DEBIAN_FRONTEND"] = "noninteractive"
    if sandboxed_host():
        cmd = systemd_run_argv(argv)
        try:
            escaped = subprocess.run(
                cmd,
                input=stdin_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                env=host_env,
                cwd="/",
                check=False,
            )
            out_text = (escaped.stdout or b"").decode("utf-8", "replace").strip()
            rc = int(escaped.returncode or 0)
            if rc == 0 or not any(marker in out_text for marker in SYSTEMD_RUN_ERRORS):
                return rc, out_text
        except subprocess.TimeoutExpired as exc:
            raw_out = exc.stdout or b""
            partial = raw_out.strip() if isinstance(raw_out, str) else raw_out.decode("utf-8", "replace").strip()
            raise ScriptError("timeout", "command timed out after %ss: %s" % (timeout, partial[:320]))
        except OSError:
            pass
    if stdin_bytes is not None:
        try:
            proc = subprocess.run(
                argv,
                input=stdin_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                env=host_env,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raw_out = exc.stdout or b""
            partial = raw_out.strip() if isinstance(raw_out, str) else raw_out.decode("utf-8", "replace").strip()
            raise ScriptError("timeout", "command timed out after %ss: %s" % (timeout, partial[:320]))
        return int(proc.returncode or 0), (proc.stdout or b"").decode("utf-8", "replace").strip()
    return run(argv, timeout=timeout)


def detect_netcheck_ip(found):
    if run is not _ORIG_RUN:
        return ""
    try:
        code, text = run_host([found, "netcheck", "--format=json"], timeout=6)
    except ScriptError:
        return ""
    if code != 0 or not text:
        return ""
    try:
        data = json.loads(text)
    except ValueError:
        return ""
    if not isinstance(data, dict):
        return ""
    raw = str(data.get("GlobalV4", "") or "").strip()
    if not raw:
        return ""
    host = raw.rsplit(":", 1)[0] if ":" in raw else raw
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        return ""
    if parsed.is_private or parsed.is_loopback or parsed.is_link_local or parsed.is_unspecified or parsed.is_multicast:
        return ""
    return str(parsed)


def run_funnel(argv, timeout=30):
    if run is not _ORIG_RUN:
        return run(argv, timeout=timeout)
    ensure_standard_path()
    unit_name = ""
    spawn_argv = list(argv)
    if sandboxed_host():
        unit_name = "obhod-ts-funnel-%s" % os.urandom(4).hex()
        spawn_argv = systemd_run_argv(argv, unit_name=unit_name)
    proc = subprocess.Popen(
        spawn_argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
    )
    chunks = []
    deadline = time.time() + float(timeout)
    drain_until = None
    fd = proc.stdout.fileno() if proc.stdout is not None else -1
    try:
        while True:
            now = time.time()
            limit = drain_until if drain_until is not None else deadline
            if now >= limit:
                break
            if fd >= 0:
                ready, _, _ = select.select([fd], [], [], min(0.25, max(0.05, limit - now)))
                if ready:
                    piece = os.read(fd, 4096)
                    if piece:
                        chunks.append(piece)
                        joined = b"".join(chunks).decode("utf-8", "replace")
                        low = joined.lower()
                        if drain_until is None and (
                            APPROVAL_URL_RE.search(joined)
                            or any(hint in low for hint in FUNNEL_PROMPT_HINTS)
                        ):
                            drain_until = min(deadline, time.time() + 0.5)
                    elif proc.poll() is not None:
                        break
            if proc.poll() is not None:
                if fd >= 0:
                    while True:
                        ready, _, _ = select.select([fd], [], [], 0.05)
                        if not ready:
                            break
                        rest = os.read(fd, 4096)
                        if not rest:
                            break
                        chunks.append(rest)
                return proc.returncode, b"".join(chunks).decode("utf-8", "replace").strip()
        if unit_name and shutil.which("systemctl"):
            subprocess.run(
                ["systemctl", "stop", unit_name],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
        return 1, b"".join(chunks).decode("utf-8", "replace").strip()
    finally:
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass


def tunnel_binary():
    if run is _ORIG_RUN:
        ensure_standard_path()
    return shutil.which("tailscale")


def tunnel_state(prefer_port=0):
    found = tunnel_binary()
    out = {
        "installed": bool(found),
        "version": "",
        "backend": "absent",
        "hostname": "",
        "url": "",
        "funnel": False,
        "key_expiry": "",
        "expired": False,
        "have_node_key": False,
        "tags": [],
        "public_ip": "",
        "tailscale_ip": "",
    }
    if not found:
        return out
    code, text = run_host([found, "version"], timeout=20)
    if code == 0 and text:
        out["version"] = text.split()[0][:32]
    code, text = run_host([found, "status", "--json"], timeout=30)
    if code == 0 and text:
        try:
            data = json.loads(text)
        except ValueError:
            data = {}
        if isinstance(data, dict):
            out["backend"] = str(data.get("BackendState", "unknown"))[:24]
            out["have_node_key"] = bool(data.get("HaveNodeKey", False))
            self_node = data.get("Self") or {}
            if isinstance(self_node, dict):
                name = str(self_node.get("DNSName", "") or "").rstrip(".")
                if name:
                    out["hostname"] = name[:96]
                raw_tags = self_node.get("Tags") or []
                if isinstance(raw_tags, list):
                    out["tags"] = [str(item) for item in raw_tags if TUNNEL_TAG_ITEM_RE.match(str(item))][:8]
                raw_ips = self_node.get("TailscaleIPs") or []
                if isinstance(raw_ips, list):
                    for item in raw_ips:
                        try:
                            parsed = ipaddress.ip_address(str(item or "").strip())
                        except ValueError:
                            continue
                        if not parsed.is_unspecified and not parsed.is_multicast:
                            out["tailscale_ip"] = str(parsed)[:64]
                            break
                raw_exp = str(self_node.get("KeyExpiry", "") or "").strip()
                if raw_exp.startswith("0001-"):
                    raw_exp = ""
                expired = bool(self_node.get("Expired", False)) or (out["have_node_key"] and out["backend"] == "NeedsLogin")
                out["expired"] = expired
                if out["backend"] == "Running" and not expired and (not raw_exp or out["tags"]):
                    out["key_expiry"] = "never"
                else:
                    out["key_expiry"] = raw_exp[:32]
    if out["backend"] == "Running":
        out["public_ip"] = detect_netcheck_ip(found)
    try:
        mapping = funnel_config(found)
    except ScriptError:
        return out
    marker = saved_tunnel_marker()
    return adopt_funnel_mapping(out, mapping, marker.get("port") or configured_backend(), prefer_port or marker.get("https_port", 0))


def cmd_tunnel_status(flags, rest):
    return tunnel_state(), None


def fetch_url_bytes(url, timeout=120):
    handler = urllib.request.build_opener()
    try:
        with handler.open(url, timeout=timeout) as answer:
            return answer.read()
    except (urllib.error.URLError, OSError) as exc:
        if shutil.which("curl"):
            proc = subprocess.run(
                ["curl", "-fsSL", url],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                return proc.stdout
        raise ScriptError("internal", "download failed (%s): %s" % (url, str(exc)[:200]), "tunnel")


def fetch_tailscale_installer():
    return fetch_url_bytes(TAILSCALE_INSTALL_URL, timeout=90)


def install_tailscale_tarball():
    machine = os.uname().machine.lower()
    ts_arch = TAILSCALE_ARCH_MAP.get(machine, "")
    if not ts_arch:
        raise ScriptError("unsupported_arch", "tailscale static archive is not available for " + machine, "tunnel")
    meta_raw = fetch_url_bytes(TAILSCALE_STABLE_JSON_URL, timeout=60)
    try:
        meta = json.loads(meta_raw.decode("utf-8", "replace"))
    except ValueError:
        raise ScriptError("internal", "tailscale stable metadata is invalid json", "tunnel")
    tarballs = (meta.get("Tarballs") or {}) if isinstance(meta, dict) else {}
    tar_name = str(tarballs.get(ts_arch, "") or "").strip()
    if not tar_name or "/" in tar_name or not tar_name.endswith(".tgz"):
        raise ScriptError("internal", "tailscale tarball name is missing for " + ts_arch, "tunnel")
    archive_bytes = fetch_url_bytes(TAILSCALE_STABLE_BASE_URL + tar_name, timeout=300)
    bin_dir = path_of("/usr/local/bin")
    os.makedirs(bin_dir, exist_ok=True)
    extracted = {}
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile():
                continue
            base = os.path.basename(member.name)
            if base in ("tailscale", "tailscaled"):
                extracted[base] = tar.extractfile(member).read()
    if "tailscale" not in extracted or "tailscaled" not in extracted:
        raise ScriptError("internal", "tailscale tarball did not contain tailscale and tailscaled", "tunnel")
    for name, payload in extracted.items():
        target = os.path.join(bin_dir, name)
        fd, tmp_bin = tempfile.mkstemp(dir=bin_dir, prefix=".obhod-" + name + "-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_bin, 0o755)
            os.replace(tmp_bin, target)
        except OSError:
            if os.path.exists(tmp_bin):
                try:
                    os.unlink(tmp_bin)
                except OSError:
                    pass
            raise
    os.makedirs(UNIT_DIR, exist_ok=True)
    unit_file = os.path.join(UNIT_DIR, "tailscaled.service")
    daemon_bin = os.path.join(bin_dir, "tailscaled")
    unit_body = "\n".join(
        [
            "[Unit]",
            "Description=Tailscale node agent",
            "Documentation=https://tailscale.com/kb/",
            "Wants=network-pre.target",
            "After=network-pre.target NetworkManager.service systemd-resolved.service",
            "",
            "[Service]",
            "ExecStart=" + daemon_bin + " --state=/var/lib/tailscale/tailscaled.state --socket=/run/tailscale/tailscaled.sock --port=41641",
            "ExecStopPost=" + daemon_bin + " --cleanup",
            "Restart=on-failure",
            "RuntimeDirectory=tailscale",
            "RuntimeDirectoryMode=0755",
            "StateDirectory=tailscale",
            "StateDirectoryMode=0700",
            "CacheDirectory=tailscale",
            "CacheDirectoryMode=0750",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )
    write_atomic(unit_file, unit_body, 0o644)
    if has_systemd():
        run_host(["systemctl", "daemon-reload"], timeout=60)
        run_host(["systemctl", "enable", "--now", "tailscaled"], timeout=60)


def enable_exit_node_forwarding():
    if run is not _ORIG_RUN:
        return
    sysctl_dir = path_of("/etc/sysctl.d")
    conf_path = os.path.join(sysctl_dir, "99-obhod-tailscale.conf")
    try:
        os.makedirs(sysctl_dir, exist_ok=True)
        write_atomic(conf_path, "net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n", 0o644)
    except OSError:
        pass
    try:
        run_host(["sysctl", "-p", conf_path], timeout=15)
    except ScriptError:
        pass


def cmd_tunnel_install(flags, rest):
    found = tunnel_binary()
    if found:
        if has_systemd():
            run_host(["systemctl", "enable", "--now", "tailscaled"], timeout=60)
        return tunnel_state(), None
    if not has_systemd():
        raise ScriptError("unsupported", "tailscale needs systemd", "tunnel")
    if not shutil.which("curl") and shutil.which("apt-get"):
        run_host(["apt-get", "update"], timeout=300)
        run_host(["apt-get", "install", "-y", "curl", "ca-certificates"], timeout=300)
    script = fetch_tailscale_installer()
    if len(script) < 200 or not script.lstrip().startswith(b"#!/bin/sh"):
        raise ScriptError("internal", "tailscale install.sh looks broken", "tunnel")
    code = 1
    text = ""
    if sandboxed_host():
        code, text = run_host(["/bin/sh", "-s"], timeout=900, stdin_bytes=script)
    else:
        fd, script_path = tempfile.mkstemp(prefix="obhod-tailscale-", suffix=".sh")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(script)
            os.chmod(script_path, 0o700)
            code, text = run(["sh", script_path], timeout=900)
        finally:
            try:
                os.unlink(script_path)
            except OSError:
                pass
    if (code != 0 or not tunnel_binary()) and run is _ORIG_RUN:
        note("install.sh exited with %s, falling back to official static tarball" % code)
        try:
            install_tailscale_tarball()
            code = 0
        except ScriptError as fallback_exc:
            raise ScriptError(
                "internal",
                "tailscale install failed (script: %s; tarball: %s)" % (text[:180], fallback_exc.message[:160]),
                "tunnel",
            )
    if code != 0:
        raise ScriptError("internal", "tailscale install.sh failed: " + text[:300], "tunnel")
    if has_systemd():
        run_host(["systemctl", "enable", "--now", "tailscaled"], timeout=60)
    if not tunnel_binary():
        raise ScriptError("internal", "tailscale is still missing after install.sh", "tunnel")
    return tunnel_state(), None


def stop_funnel_autofinish():
    if run is not _ORIG_RUN:
        return
    if shutil.which("systemctl"):
        subprocess.run(
            ["systemctl", "stop", AUTOFUNNEL_UNIT],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )


def start_funnel_autofinish(found, https_port, port):
    if run is not _ORIG_RUN:
        return
    stop_funnel_autofinish()
    loop_script = """import json, re, subprocess, sys, time
ts, hp, lp = sys.argv[1:]
def status():
    result = subprocess.run([ts, "funnel", "status", "--json"], capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError()
    return json.loads(result.stdout) or {}
def mapping(data):
    web, tcp, allowed = data.get("Web") or {}, data.get("TCP") or {}, data.get("AllowFunnel") or {}
    matching = [(host, row) for host, row in web.items() if host.rpartition(":")[2] == hp]
    if not matching:
        return False if hp not in tcp else None
    if len(matching) != 1:
        return None
    host, row = matching[0]
    handlers = row.get("Handlers") or {}
    handler = handlers.get("/") or {}
    if set(handlers) != {"/"} or set(handler) != {"Proxy"}:
        return None
    target = handler["Proxy"]
    valid = {lp, "localhost:" + lp, "127.0.0.1:" + lp}
    valid |= {"http://" + value for value in valid if ":" in value}
    if not isinstance(target, str) or target.rstrip("/") not in valid:
        return None
    return allowed.get(host) is True and (tcp.get(hp) or {}).get("HTTPS") is True
for _ in range(100):
    try:
        current = mapping(status())
        if current is None or current is True:
            break
        result = subprocess.run([ts, "funnel", "--bg", "--https=" + hp, "http://127.0.0.1:" + lp], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        if result.returncode == 0 and mapping(status()) is True:
            break
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        break
    time.sleep(3)
"""
    shell_argv = [sys.executable, "-c", loop_script, str(found), str(int(https_port)), str(int(port))]
    systemd_bin = shutil.which("systemd-run")
    if has_systemd() and systemd_bin:
        cmd = [
            systemd_bin,
            "--quiet",
            "--collect",
            "--unit=" + AUTOFUNNEL_UNIT,
            "-p",
            "WorkingDirectory=/",
            "-p",
            "KillMode=control-group",
            "-E",
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "-E",
            "HOME=/root",
            "--",
        ] + shell_argv
        try:
            subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            return
        except (OSError, subprocess.TimeoutExpired):
            pass


TUNNEL_AUTH_TEMP_RE = re.compile(r"\.tailscale-auth-[a-z0-9_]{8}")
TUNNEL_AUTH_TEMP_AGE = 900
TUNNEL_AUTH_TEMP_SCAN = 256
TUNNEL_AUTH_TEMP_REMOVE = 32


def tunnel_auth_directory():
    folder = os.path.abspath(os.path.dirname(INB_STATE_ROOT))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    if os.path.realpath(folder) != folder:
        raise ScriptError("internal", "the private Tailscale credential directory is unsafe", "tunnel")
    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    info = os.fstat(directory)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        os.close(directory)
        raise ScriptError("internal", "the private Tailscale credential directory is unsafe", "tunnel")
    return folder, directory


def cleanup_stale_tunnel_authorizations(directory, now=None):
    current = time.time() if now is None else float(now)
    removed = 0
    with os.scandir(directory) as entries:
        for index, entry in enumerate(entries):
            if index >= TUNNEL_AUTH_TEMP_SCAN or removed >= TUNNEL_AUTH_TEMP_REMOVE:
                break
            if not TUNNEL_AUTH_TEMP_RE.fullmatch(entry.name):
                continue
            try:
                info = os.stat(entry.name, dir_fd=directory, follow_symlinks=False)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                        or not 0 <= info.st_size <= 512
                        or current - max(info.st_mtime, info.st_ctime) <= TUNNEL_AUTH_TEMP_AGE):
                    continue
                os.unlink(entry.name, dir_fd=directory)
                removed += 1
            except OSError:
                continue
    return removed


def run_tunnel_authorization(found, key, extra_flags, force_reauth):
    folder, directory = tunnel_auth_directory()
    try:
        cleanup_stale_tunnel_authorizations(directory)
        descriptor, filename = tempfile.mkstemp(prefix=".tailscale-auth-", dir=folder)
    finally:
        os.close(directory)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(key.encode("utf-8"))
            stream.flush()
        command = [found, "up", "--auth-key=file:" + filename]
        if force_reauth:
            command.append("--force-reauth")
        command.extend(extra_flags)
        return run_host(command, timeout=180)
    except ScriptError as exc:
        raise ScriptError(exc.code, "the Tailscale authorization command failed", "tunnel") from None
    except Exception:
        raise ScriptError("internal", "the Tailscale authorization command failed", "tunnel") from None
    finally:
        try:
            os.unlink(filename)
        except FileNotFoundError:
            pass


def cmd_tunnel_up(flags, rest):
    raw_key = str(flags.get("key", "") or "").strip()
    if str(flags.get("key_stdin", "") or "") == "1":
        if raw_key:
            raise ScriptError("bad_arg", "the Tailscale credential source is ambiguous", "tunnel")
        raw = sys.stdin.buffer.read(513)
        if not raw or len(raw) > 512:
            raise ScriptError("bad_arg", "the Tailscale credential input is invalid", "tunnel")
        try:
            raw_key = raw.decode("utf-8").strip()
        except UnicodeError:
            raise ScriptError("bad_arg", "the Tailscale credential input is invalid", "tunnel") from None
    key = extract_tailnet_key(raw_key)
    if raw_key and not key:
        if TUNNEL_API_KEY_RE.search(raw_key):
            raise ScriptError("api_key_wrong", "tskey-api is a REST API token, paste a tskey-auth auth key instead", "tunnel")
        raise ScriptError("bad_arg", "the tailscale auth key is not valid", "tunnel")
    raw_host = str(flags.get("hostname", "") or "").strip().lower() or extract_tunnel_host_flag(raw_key)
    if not raw_host:
        hostname = ""
    elif TUNNEL_HOST_RE.match(raw_host):
        hostname = raw_host
    elif TUNNEL_FQDN_RE.match(raw_host):
        hostname = raw_host.split(".", 1)[0]
    else:
        raise ScriptError("bad_arg", "the tunnel hostname is not valid", "tunnel")
    port = int(str(flags.get("port", "2096")))
    if not 1 <= port <= 65535 or port in {80, 443}:
        raise ScriptError("bad_arg", "the tunnel port is out of range", "tunnel")
    https_port = int(str(flags.get("https_port", "0") or "0"))
    if https_port and https_port not in TUNNEL_FUNNEL_PORTS:
        raise ScriptError("bad_arg", "the tunnel HTTPS port is not supported", "tunnel")
    found = tunnel_binary()
    if not found and str(flags.get("auto_install", "")) == "1":
        cmd_tunnel_install(flags, rest)
        found = tunnel_binary()
    if not found:
        raise ScriptError("not_installed", "tailscale is not installed", "tunnel")
    if port_open(port) and (configured_backend() != port or sub_listener_revision(port) is None):
        raise ScriptError("sub_port_busy", "the subscription backend belongs to another local service", "tunnel")
    stop_funnel_autofinish()
    before = tunnel_state(https_port)
    if not hostname and before.get("hostname"):
        prev_short = str(before["hostname"]).split(".", 1)[0].strip().lower()
        if TUNNEL_HOST_RE.match(prev_short):
            hostname = prev_short
    exit_node = str(flags.get("exit_node", "")) == "1" or "--advertise-exit-node" in raw_key
    if exit_node:
        enable_exit_node_forwarding()
    tags = clean_tunnel_tags(flags.get("tags", "")) or extract_tunnel_tags(raw_key)
    if key and (key in hostname or key in tags):
        raise ScriptError("bad_arg", "the Tailscale credential input is invalid", "tunnel")
    extra_flags = ["--accept-dns=false", "--accept-routes=false"]
    if hostname:
        extra_flags.append("--hostname=" + hostname)
    if tags:
        extra_flags.append("--advertise-tags=" + tags)
    if exit_node:
        extra_flags.append("--advertise-exit-node")
    if key:
        code, text = run_tunnel_authorization(found, key, extra_flags, bool(before.get("have_node_key")))
        if code != 0:
            cur = tunnel_state(https_port)
            if cur.get("backend") == "Running" and cur.get("have_node_key") and not cur.get("expired"):
                reconf = [found, "up"] + extra_flags
                rc2, txt2 = run_host(reconf, timeout=120)
                if rc2 != 0:
                    raise ScriptError("internal", "tailscale authorization settings could not be updated without resetting existing settings", "tunnel")
            else:
                raise ScriptError("internal", "the Tailscale authorization command failed", "tunnel")
    else:
        if before.get("expired") or before.get("backend") in {"NeedsLogin", "NoState", "absent"}:
            raise ScriptError("key_expired", "the tailscale node key expired, paste a new tskey-auth key", "tunnel")
        if before.get("backend") != "Running":
            reconf = [found, "up"] + extra_flags
            code, text = run_host(reconf, timeout=120)
            if code != 0:
                raise ScriptError("internal", "the Tailscale authorization command failed", "tunnel")
    mapping = funnel_config(found)
    routes = parsed_funnel_routes(mapping)
    occupied = occupied_funnel_ports(mapping)
    if not https_port:
        candidates = [ext for ext in (8443, 10000) if ext not in occupied]
        own = [ext for ext, row in routes.items() if row["backend"] == port]
        if own:
            https_port = own[0]
        elif candidates:
            https_port = candidates[os.urandom(1)[0] % len(candidates)]
        else:
            raise ScriptError("port_busy", "all subscription HTTPS ports are occupied", "tunnel")
    selected = routes.get(https_port)
    if https_port in occupied and (not selected or selected["backend"] != port):
        raise ScriptError("port_busy", "the requested HTTPS port belongs to another tunnel mapping", "tunnel")
    remember_tunnel_mapping(port, https_port)
    before = adopt_funnel_mapping(tunnel_state(https_port), mapping, port, https_port)
    if not key and before.get("url"):
        return before, None
    latest_mapping = funnel_config(found)
    latest_route = parsed_funnel_routes(latest_mapping).get(https_port)
    if https_port in occupied_funnel_ports(latest_mapping) and (not latest_route or latest_route["backend"] != port):
        raise ScriptError("port_busy", "the requested HTTPS port changed during setup", "tunnel")
    code, text = run_funnel([found, "funnel", "--bg", "--https=%d" % https_port, "http://127.0.0.1:%d" % port], timeout=65)
    if code != 0:
        approval = APPROVAL_URL_RE.search(text or "")
        if not approval and run is _ORIG_RUN:
            current_mapping = funnel_config(found)
            current_route = parsed_funnel_routes(current_mapping).get(https_port)
            if https_port in occupied_funnel_ports(current_mapping) and (not current_route or current_route["backend"] != port):
                raise ScriptError("port_busy", "the requested HTTPS port changed during setup", "tunnel")
            _, serve_text = run_funnel(
                [found, "serve", "--bg", "--https=%d" % https_port, "http://127.0.0.1:%d" % port],
                timeout=15,
            )
            if serve_text:
                serve_match = APPROVAL_URL_RE.search(serve_text)
                if serve_match:
                    approval = serve_match
                    text = serve_text
                elif not text:
                    text = serve_text
        cur = adopt_funnel_mapping(tunnel_state(https_port), funnel_config(found), port, https_port)
        if cur.get("url"):
            return cur, None
        low = (text or "").lower()
        if approval or any(word in low for word in ("funnel", "https", "certificate", "policy", "nodeattrs", "enable", "serve", "dns")):
            approval_link = approval.group(0)[:200] if approval else TAILSCALE_DNS_ADMIN_URL
            step = "funnel"
            if "/f/serve" in approval_link:
                step = "serve"
            elif not approval:
                step = "dns"
            start_funnel_autofinish(found, https_port, port)
            raise ScriptError(
                "funnel_disabled",
                "tailscale funnel is not enabled in the admin console",
                "tunnel",
                data={
                    "hostname": cur.get("hostname", ""),
                    "key_expiry": cur.get("key_expiry", ""),
                    "expired": bool(cur.get("expired", False)),
                    "have_node_key": bool(cur.get("have_node_key", False)),
                    "approval_url": approval_link,
                    "step": step,
                    "https_port": int(https_port),
                    "public_ip": cur.get("public_ip", ""),
                },
            )
        raise ScriptError(
            "internal",
            "the funnel did not start",
            "tunnel",
        )
    state = adopt_funnel_mapping(tunnel_state(https_port), funnel_config(found), port, https_port)
    for _ in range(5):
        if state["url"]:
            break
        time.sleep(0.6)
        state = adopt_funnel_mapping(tunnel_state(https_port), funnel_config(found), port, https_port)
    if not state["url"]:
        raise ScriptError("internal", "the requested public subscription mapping is not confirmed", "tunnel")
    return state, None


def cmd_tunnel_down(flags, rest):
    stop_funnel_autofinish()
    found = tunnel_binary()
    if not found:
        return tunnel_state(), None
    backends = {configured_backend(), saved_tunnel_marker().get("port", 0)} - {0}
    if backends:
        config = funnel_config(found)
        if shared_subscription_mapping(config, backends):
            raise ScriptError("port_busy", "the subscription root is shared with another tunnel mapping; it was not changed", "tunnel")
        for port, row in parsed_funnel_routes(config).items():
            if row["backend"] in backends:
                command = "funnel" if row["public"] else "serve"
                code, _text = run_host([found, command, "--https=%d" % port, "off"], timeout=60)
                if code != 0:
                    raise ScriptError("internal", "the subscription mapping could not be disabled", "tunnel")
        remaining = funnel_config(found)
        if shared_subscription_mapping(remaining, backends) or any(row["backend"] in backends for row in parsed_funnel_routes(remaining).values()):
            raise ScriptError("internal", "the subscription mapping is still active", "tunnel")
    state = tunnel_state()
    if state.get("url"):
        raise ScriptError("internal", "the subscription mapping is still active", "tunnel")
    return state, None


COMMANDS = {
    "probe": cmd_probe,
    "install-core": cmd_install,
    "apply": cmd_apply,
    "inbound-apply": cmd_inbound_apply,
    "inbound-stop": cmd_inbound_stop,
    "inbound-remove": cmd_inbound_remove,
    "test-config": cmd_test,
    "restart": cmd_restart,
    "stop": cmd_stop,
    "start": cmd_start,
    "logs": cmd_logs,
    "x25519": cmd_x25519,
    "mldsa65": cmd_mldsa65,
    "vlessenc": cmd_vlessenc,
    "sub-install": cmd_sub_install,
    "sub-sync": cmd_sub_sync,
    "stats": cmd_stats,
    "sub-status": cmd_sub_status,
    "sub-stop": cmd_sub_stop,
    "tunnel-status": cmd_tunnel_status,
    "tunnel-install": cmd_tunnel_install,
    "tunnel-up": cmd_tunnel_up,
    "tunnel-down": cmd_tunnel_down,
    "uninstall": cmd_uninstall,
}


def emit(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()


def cancel_runtime(_sig, _frame):
    raise ScriptError("cancelled", "the operation was cancelled", "runtime")


def main(argv):
    if not argv:
        emit({"proto": PROTO, "result": "err", "code": "bad_arg", "msg": "no command was given", "stage": "args"})
        return 2
    name = argv[0]
    handler = COMMANDS.get(name)
    if handler is None:
        emit({"proto": PROTO, "result": "err", "code": "bad_arg", "msg": "unknown command %s" % name, "stage": "args"})
        return 2
    flags, rest = parse_flags(argv[1:])
    try:
        mutations = {"install-core", "apply", "inbound-apply", "inbound-stop", "inbound-remove", "restart", "stop", "start", "uninstall",
                     "sub-install", "sub-sync", "sub-stop", "tunnel-install", "tunnel-up", "tunnel-down"}
        reads = {"sub-status", "tunnel-status"}
        if name == "probe" and "egress_proof" in flags:
            reads.add("probe")
        if name in mutations or name in reads:
            previous_handler = signal.signal(signal.SIGTERM, cancel_runtime)
            try:
                lock_dir = os.path.dirname(INB_STATE_ROOT)
                os.makedirs(lock_dir, mode=0o700, exist_ok=True)
                fd = os.open(os.path.join(lock_dir, ".transaction.lock"), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
                with os.fdopen(fd, "wb") as lock:
                    fcntl.flock(lock.fileno(), fcntl.LOCK_EX if name in mutations else fcntl.LOCK_SH)
                    data, _ = handler(flags, rest)
            finally:
                signal.signal(signal.SIGTERM, previous_handler)
        else:
            data, _ = handler(flags, rest)
    except ScriptError as exc:
        err_payload = {
            "proto": PROTO,
            "result": "err",
            "code": exc.code,
            "msg": exc.message,
            "stage": exc.stage,
            "logs": LOGS,
        }
        if exc.data:
            err_payload["data"] = exc.data
        emit(err_payload)
        return 1
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        emit({"proto": PROTO, "result": "err", "code": "internal", "msg": str(exc)[:600], "stage": name, "logs": LOGS})
        return 1
    emit({"proto": PROTO, "result": "ok", "data": data, "logs": LOGS})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))