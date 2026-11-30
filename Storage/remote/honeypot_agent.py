import base64
import errno
import hashlib
import ipaddress
import json
import math
import os
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

PROTO = 3
VERSION = "1.1.0"
SERVE = "serve"
SERVICE = "obhod-honeypot.service"
DEFAULT_PORTS = (2222, 2323, 2121, 8081, 6379)
DEFAULT_READ = 8192
DEFAULT_MAX_CONN = 64
DEFAULT_PER_IP = 2
DEFAULT_IDLE = 20.0
DEFAULT_GREET = 0.35
MAX_PORTS = 12
MAX_AGENT_BYTES = 512 * 1024
MAX_TAIL_BYTES = 512 * 1024
UNIT_DIR = "/etc/systemd/system"
UNIT = os.path.join(UNIT_DIR, SERVICE)
CONF_DIR = "/etc/obhod"
CONF = os.path.join(CONF_DIR, "honeypot.json")
LIB_DIR = "/usr/local/lib/obhod"
AGENT_FILE = os.path.join(LIB_DIR, "honeypot_agent.py")
STATE_DIR = "/var/lib/obhod-honeypot"
LOG_PATH = "/var/log/obhod/honeypot.log"
PROFILE_PORTS = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    80: "http",
    443: "http",
    2222: "ssh",
    2121: "ftp",
    2323: "telnet",
    3389: "rdp",
    8080: "http",
    8081: "http",
    6379: "redis",
}
PROFILE_NAMES = {"ssh", "ftp", "telnet", "http", "redis", "rdp", "raw"}
SAFE_TEXT = re.compile(r"[^\x20-\x7e]")
EVENT_TOKEN = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
FIELD_KEY = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
MAX_LINE = 512


class HoneyError(Exception):
    def __init__(self, code, message, stage="honeypot"):
        Exception.__init__(self, message)
        self.code = code
        self.message = message
        self.stage = stage


def clean(value, limit=MAX_LINE):
    text = SAFE_TEXT.sub("?", str(value or ""))[:limit]
    return text.replace("=", "_").replace(" ", "_")


def safe_ip(value):
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        raise HoneyError("bad_arg", "the address is not valid", "arg") from None


def safe_path_under(value, root, label):
    text = str(value or "")
    if not text or "\x00" in text or not os.path.isabs(text):
        raise HoneyError("bad_path", "%s must be an absolute path" % label, "path")
    base = os.path.realpath(str(root))
    target = os.path.realpath(os.path.abspath(text))
    if target == base or not target.startswith(base + os.sep):
        raise HoneyError("bad_path", "%s must stay below %s" % (label, base), "path")
    return target


def safe_log_path(value):
    target = safe_path_under(value or LOG_PATH, os.path.dirname(LOG_PATH), "the log path")
    if target != os.path.realpath(LOG_PATH):
        raise HoneyError("bad_path", "the honeypot log path is fixed for fail2ban integration", "path")
    return target


def conf_path(override=""):
    raw = override or os.environ.get("HONEYPOT_CONF", "") or CONF
    return safe_path_under(raw, os.path.dirname(CONF), "the config path")


def agent_file_path():
    path = safe_path_under(AGENT_FILE, LIB_DIR, "the agent path")
    if os.path.dirname(path) != os.path.realpath(LIB_DIR):
        raise HoneyError("bad_path", "the agent path must be directly inside its private directory", "agent")
    return path


def ssh_banner():
    path = "/etc/ssh/sshd_config"
    version = ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for row in handle.read().splitlines()[:200]:
                token = row.strip()
                if token.lower().startswith("versionaddendum"):
                    parts = token.split(None, 1)
                    if len(parts) == 2:
                        version = parts[1].strip().strip('"')
    except OSError:
        version = ""
    base = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
    return base + (" " + clean(version, 40) if version else "") + "\r\n"


KEX_ALGOS = [
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ext-info-c",
    "kex-strict-c-v00@openssh.com",
]
HOSTKEYS = [
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ecdsa-sha2-nistp256",
    "ssh-ed25519",
]
CIPHERS = ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"]
MACS = ["umac-64-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"]
COMPRESSION = ["none", "zlib@openssh.com"]

HTTP_BODY = (
    "HTTP/1.1 200 OK\r\n"
    "Server: nginx/1.24.0 (Ubuntu)\r\n"
    "Date: {date}\r\n"
    "Content-Type: text/html\r\n"
    "Content-Length: {size}\r\n"
    "Connection: close\r\n"
    "\r\n"
    "{body}"
)
HTTP_PAGE = (
    "<!DOCTYPE html><html><head><title>Welcome to nginx!</title></head>"
    "<body><h1>Welcome to nginx!</h1><p>If you see this page, the nginx web server is "
    "successfully installed and working.</p></body></html>"
)


def kexinit():
    lists = [
        ",".join(KEX_ALGOS),
        ",".join(HOSTKEYS),
        ",".join(CIPHERS),
        ",".join(CIPHERS),
        ",".join(MACS),
        ",".join(MACS),
        ",".join(COMPRESSION),
        ",".join(COMPRESSION),
        "",
        "",
    ]
    payload = bytearray([20])
    payload.extend(os.urandom(16))
    for item in lists:
        raw = item.encode("ascii")
        payload.extend(struct.pack(">I", len(raw)))
        payload.extend(raw)
    payload.append(0)
    payload.extend(struct.pack(">I", 0))
    block = 8
    pad = block - ((len(payload) + 5) % block)
    if pad < 4:
        pad += block
    return struct.pack(">I", len(payload) + pad + 1) + bytes([pad]) + bytes(payload) + os.urandom(pad)


def credentials(raw):
    text = raw.decode("utf-8", "replace")
    found = []
    rows = re.split(r"[\r\n\x00]+", text)
    user = ""
    for row in rows[:60]:
        token = row.strip()
        if not token:
            continue
        upper = token.upper()
        if upper.startswith("USER "):
            user = token.split(None, 1)[1][:64]
            found.append(("user", user))
        elif upper.startswith("PASS "):
            found.append(("pass", token.split(None, 1)[1][:64]))
        elif upper.startswith("AUTH "):
            found.append(("pass", token.split(None, 1)[1][:64]))
        elif upper.startswith("LOGIN:") or token.lower() == "login:":
            continue
        elif user and len(found) and found[-1][0] == "user" and len(token) <= 64 and token.isprintable():
            found.append(("pass", token))
    return found[:6]


def digest(value):
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()[:16]


def profile(port, overrides=None):
    table = overrides if isinstance(overrides, dict) else {}
    chosen = str(table.get(str(int(port)), "") or "").lower()
    if chosen in PROFILE_NAMES:
        return chosen
    return PROFILE_PORTS.get(int(port), "raw")


def log_ip(value):
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        return "0.0.0.0"


def line(ip, port, proto, event, **extra):
    try:
        number = int(port)
    except (TypeError, ValueError):
        number = 0
    if not 0 <= number <= 65535:
        number = 0
    proto_text = str(proto or "").lower()
    event_text = str(event or "").lower()
    parts = [
        "honeypot",
        "ip=" + log_ip(ip),
        "port=%d" % number,
        "proto=" + (proto_text if proto_text in PROFILE_NAMES else "raw"),
        "event=" + (event_text if EVENT_TOKEN.fullmatch(event_text) else "probe"),
    ]
    for key in sorted(extra):
        name = str(key or "")
        value = extra[key]
        if name in {"ip", "port", "proto", "event"} or not FIELD_KEY.fullmatch(name) or value in (None, ""):
            continue
        parts.append("%s=%s" % (name, clean(value)))
    return " ".join(parts)


def event_fields(row):
    parts = str(row or "").split()
    names = ("ip", "port", "proto", "event")
    if len(parts) < 5 or parts[0] != "honeypot":
        return {}
    fields = {}
    for index, name in enumerate(names, 1):
        token = parts[index]
        prefix = name + "="
        if not token.startswith(prefix):
            return {}
        fields[name] = token[len(prefix) :]
    for token in parts[5:]:
        if "=" not in token:
            return {}
        key, value = token.split("=", 1)
        if not FIELD_KEY.fullmatch(key) or key in fields:
            return {}
        fields[key] = value
    try:
        if log_ip(fields["ip"]) != fields["ip"]:
            return {}
        port = int(fields["port"])
    except (TypeError, ValueError):
        return {}
    if not 0 <= port <= 65535 or fields["proto"] not in PROFILE_NAMES or not EVENT_TOKEN.fullmatch(fields["event"]):
        return {}
    return fields


class Sink:
    def __init__(self, path=LOG_PATH, echo=False):
        self.path = safe_log_path(path) if path else ""
        self.echo = bool(echo)
        self.lock = threading.Lock()
        self.rows = []
        self.failed = 0
        if self.path:
            try:
                os.makedirs(os.path.dirname(self.path), mode=0o750, exist_ok=True)
            except OSError:
                pass

    def write(self, row):
        with self.lock:
            self.rows.append(row)
            if len(self.rows) > 512:
                self.rows = self.rows[-512:]
            if self.echo:
                sys.stdout.write(row + "\n")
                sys.stdout.flush()
                return
            if not self.path:
                return
            try:
                flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
                if hasattr(os, "O_NOFOLLOW"):
                    flags |= os.O_NOFOLLOW
                descriptor = os.open(self.path, flags, 0o600)
                try:
                    os.fchmod(descriptor, 0o600)
                    with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
                        descriptor = -1
                        handle.write(row + "\n")
                finally:
                    if descriptor >= 0:
                        os.close(descriptor)
            except OSError:
                if self.failed < 3:
                    self.failed += 1
                    sys.stderr.write("honeypot log is not writable: " + self.path + "\n")
                    sys.stderr.flush()


class Guard:
    def __init__(self, max_conn=DEFAULT_MAX_CONN, per_ip=DEFAULT_PER_IP):
        self.max_conn = int(max_conn)
        self.per_ip = int(per_ip)
        self.lock = threading.Lock()
        self.active = 0
        self.by_ip = {}

    def take(self, ip):
        with self.lock:
            if self.active >= self.max_conn:
                return False
            if self.by_ip.get(ip, 0) >= self.per_ip:
                return False
            self.active += 1
            self.by_ip[ip] = self.by_ip.get(ip, 0) + 1
            return True

    def drop(self, ip):
        with self.lock:
            self.active = max(self.active - 1, 0)
            left = self.by_ip.get(ip, 0) - 1
            if left <= 0:
                self.by_ip.pop(ip, None)
            else:
                self.by_ip[ip] = left


def read_some(conn, limit, idle):
    conn.settimeout(idle)
    chunks = []
    total = 0
    deadline = time.time() + idle
    while total < limit and time.time() < deadline:
        try:
            chunk = conn.recv(min(1024, limit - total))
        except (socket.timeout, OSError):
            break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if b"\n" in chunk or total >= limit:
            break
    return b"".join(chunks)


class Handler:
    def __init__(self, config, sink, guard):
        self.config = config
        self.sink = sink
        self.guard = guard

    def serve(self, conn, addr, port):
        ip = addr[0]
        proto = profile(port, self.config.get("profiles"))
        started = time.time()
        try:
            time.sleep(float(self.config.get("greet", DEFAULT_GREET)) + random.random() * 0.08)
            conn.settimeout(float(self.config.get("idle", DEFAULT_IDLE)))
            banner = self.greeting(proto)
            if banner:
                conn.sendall(banner)
            raw = read_some(conn, int(self.config.get("limit", DEFAULT_READ)), float(self.config.get("idle", DEFAULT_IDLE)))
            for kind, value in credentials(raw):
                self.sink.write(
                    line(
                        ip,
                        port,
                        proto,
                        "auth",
                        role=kind,
                        user=value if kind == "user" else "",
                        secret=digest(value) if kind == "pass" else "",
                        size=len(value) if kind == "pass" else "",
                    )
                )
            self.reply(conn, proto, raw)
            self.sink.write(
                line(
                    ip,
                    port,
                    proto,
                    "probe",
                    bytes=len(raw),
                    ms=int((time.time() - started) * 1000),
                    head=digest(raw[:256]) if raw else "",
                )
            )
        except (OSError, ValueError):
            self.sink.write(line(ip, port, proto, "reset"))
        except Exception:
            self.sink.write(line(ip, port, proto, "error"))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def greeting(self, proto):
        if proto == "ssh":
            return ssh_banner().encode("ascii") + kexinit()
        if proto == "ftp":
            return b"220 (vsFTPd 3.0.5)\r\n"
        if proto == "telnet":
            return bytes([255, 253, 24, 255, 253, 32, 255, 251, 1, 255, 251, 3]) + b"\r\nlogin: "
        if proto == "redis":
            return b"-NOAUTH Authentication required.\r\n"
        if proto == "http":
            return b""
        if proto == "rdp":
            return b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x00\x08\x00\x02\x00\x00\x00"
        return b""

    def reply(self, conn, proto, raw):
        if proto == "http":
            body = HTTP_PAGE.encode("ascii")
            head = HTTP_BODY.format(
                date=time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime()),
                size=len(body),
                body=HTTP_PAGE,
            )
            conn.sendall(head.encode("ascii"))
            return
        if proto == "ftp":
            conn.sendall(b"530 Login incorrect.\r\n")
            return
        if proto == "telnet":
            conn.sendall(b"Login incorrect\r\n")
            return
        if proto == "redis":
            conn.sendall(b"-ERR invalid password\r\n" if raw else b"")
            return
        if proto in {"ssh", "rdp"}:
            time.sleep(0.05)


def listener(host, port):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host, int(port)))
        sock.listen(16)
        sock.settimeout(0.5)
        return sock
    except OSError:
        sock.close()
        raise


def port_available(host, port):
    try:
        sock = listener(host, port)
    except OSError:
        return False
    try:
        return True
    finally:
        sock.close()


class Server:
    def __init__(self, config, sink=None):
        self.config = config
        self.sink = sink or Sink(config.get("log", LOG_PATH))
        self.guard = Guard(config.get("max_conn", DEFAULT_MAX_CONN), config.get("per_ip", DEFAULT_PER_IP))
        self.handler = Handler(config, self.sink, self.guard)
        self.sockets = []
        self.threads = []
        self.stop = threading.Event()
        self.started = time.time()

    def bind(self):
        host = str(self.config.get("bind", "0.0.0.0"))
        ports = [int(item) for item in self.config.get("ports", DEFAULT_PORTS)]
        opened = []
        for port in ports:
            try:
                sock = listener(host, port)
            except OSError as exc:
                self.sink.write(line("127.0.0.1", port, profile(port), "bind_failed", reason=errno.errorcode.get(exc.errno, "error")))
                for item, _number in opened:
                    try:
                        item.close()
                    except OSError:
                        pass
                self.sockets = []
                raise HoneyError("bind_failed", "port %d could not be bound; refusing a partial decoy" % port, "serve") from None
            opened.append((sock, int(sock.getsockname()[1])))
        if not opened:
            raise HoneyError("bind_failed", "no decoy port could be bound", "serve")
        self.sockets = opened

    def start(self):
        self.bind()
        for sock, port in self.sockets:
            thread = threading.Thread(target=self.accept, args=(sock, port), daemon=True)
            thread.start()
            self.threads.append(thread)
        self.sink.write(line("127.0.0.1", self.sockets[0][1], "raw", "start", ports=len(self.sockets)))
        return len(self.sockets)

    def run(self):
        self.start()
        try:
            while not self.stop.is_set():
                time.sleep(0.3)
        finally:
            self.close()

    def accept(self, sock, port):
        while not self.stop.is_set():
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            ip = addr[0]
            if not self.guard.take(ip):
                self.sink.write(line(ip, port, profile(port, self.config.get("profiles")), "throttled"))
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            worker = threading.Thread(target=self.serve, args=(conn, addr, port), daemon=True)
            worker.start()

    def serve(self, conn, addr, port):
        ip = addr[0]
        try:
            self.handler.serve(conn, addr, port)
        finally:
            self.guard.drop(ip)

    def close(self):
        self.stop.set()
        for sock, _port in self.sockets:
            try:
                sock.close()
            except OSError:
                pass


def read_text(path, limit=1 << 20):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read(limit)
    except OSError:
        return ""


def parse_ports(raw):
    if isinstance(raw, (list, tuple)):
        tokens = [str(item).strip() for item in raw]
    else:
        tokens = str(raw or "").replace(" ", "").split(",")
    out = []
    for token in tokens:
        if not token:
            continue
        if not token.isdigit():
            raise HoneyError("bad_arg", "the port list holds a value that is not a number", "arg")
        port = int(token)
        if not 1 <= port <= 65535:
            raise HoneyError("bad_arg", "the port must be between 1 and 65535", "arg")
        if port not in out:
            out.append(port)
    if not out:
        return list(DEFAULT_PORTS)
    if len(out) > MAX_PORTS:
        raise HoneyError("bad_arg", "twelve decoy ports are enough", "arg")
    return out


def bounded_int(value, default, minimum, maximum, label):
    if value in (None, ""):
        return int(default)
    if isinstance(value, bool) or not re.fullmatch(r"[0-9]+", str(value)):
        raise HoneyError("bad_arg", "%s must be a whole number" % label, "config")
    number = int(value)
    if not minimum <= number <= maximum:
        raise HoneyError("bad_arg", "%s must be between %d and %d" % (label, minimum, maximum), "config")
    return number


def bounded_float(value, default, minimum, maximum, label):
    if value in (None, ""):
        return float(default)
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise HoneyError("bad_arg", "%s must be a number" % label, "config") from None
    if not math.isfinite(number) or not minimum <= number <= maximum:
        raise HoneyError("bad_arg", "%s must be between %g and %g" % (label, minimum, maximum), "config")
    return number


def profiles_of(flags, ports):
    forced = str(flags.get("profile", "") or "").lower()
    if not forced:
        return {}
    if forced not in PROFILE_NAMES:
        raise HoneyError("bad_arg", "the decoy profile is not supported", "config")
    return {str(int(port)): forced for port in ports}


def normalise_profiles(raw, ports):
    if raw in (None, ""):
        return {}
    if not isinstance(raw, dict):
        raise HoneyError("bad_config", "the profile map is not an object", "config")
    table = {}
    wanted = {int(item) for item in ports}
    for key, value in raw.items():
        try:
            port = int(key)
        except (TypeError, ValueError):
            raise HoneyError("bad_config", "the profile map has an invalid port", "config") from None
        name = str(value or "").lower()
        if port not in wanted or name not in PROFILE_NAMES:
            raise HoneyError("bad_config", "the profile map has an invalid entry", "config")
        table[str(port)] = name
    return table


def default_config():
    return {
        "ports": list(DEFAULT_PORTS),
        "bind": "0.0.0.0",
        "log": safe_log_path(LOG_PATH),
        "max_conn": DEFAULT_MAX_CONN,
        "per_ip": DEFAULT_PER_IP,
        "profiles": {},
        "idle": DEFAULT_IDLE,
        "greet": DEFAULT_GREET,
        "limit": DEFAULT_READ,
    }


def normalise_config(raw):
    if not isinstance(raw, dict):
        raise HoneyError("bad_config", "the honeypot config is not an object", "config")
    ports = parse_ports(raw.get("ports", list(DEFAULT_PORTS)))
    bind = safe_ip(raw.get("bind", "0.0.0.0"))
    config = {
        "ports": ports,
        "bind": bind,
        "log": safe_log_path(raw.get("log", LOG_PATH)),
        "max_conn": bounded_int(raw.get("max_conn", DEFAULT_MAX_CONN), DEFAULT_MAX_CONN, 1, 256, "max connections"),
        "per_ip": bounded_int(raw.get("per_ip", DEFAULT_PER_IP), DEFAULT_PER_IP, 1, 64, "per address connections"),
        "profiles": normalise_profiles(raw.get("profiles", {}), ports),
        "idle": bounded_float(raw.get("idle", DEFAULT_IDLE), DEFAULT_IDLE, 0.2, 120.0, "idle timeout"),
        "greet": bounded_float(raw.get("greet", DEFAULT_GREET), DEFAULT_GREET, 0.0, 5.0, "greeting delay"),
        "limit": bounded_int(raw.get("limit", DEFAULT_READ), DEFAULT_READ, 256, 65536, "read limit"),
    }
    if config["per_ip"] > config["max_conn"]:
        raise HoneyError("bad_config", "per address connections cannot exceed total connections", "config")
    return config


def read_config(path="", required=False):
    target = conf_path(path)
    body = read_text(target)
    if not body:
        if required:
            raise HoneyError("config_missing", "the honeypot config is missing", "config")
        return default_config()
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        raise HoneyError("bad_config", "the honeypot config is not valid JSON", "config") from None
    return normalise_config(data)


def write_file(path, body, mode=0o600):
    target = os.path.abspath(path)
    folder = os.path.dirname(target)
    if folder:
        os.makedirs(folder, mode=0o700, exist_ok=True)
    temp = "%s.tmp.%d.%s" % (target, os.getpid(), os.urandom(4).hex())
    descriptor = -1
    try:
        descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            descriptor = -1
            handle.write(str(body))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp, mode)
        os.replace(temp, target)
        os.chmod(target, mode)
    except OSError as exc:
        raise HoneyError("write_failed", "could not write %s: %s" % (target, str(exc)[:160]), "write") from None
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.unlink(temp)
        except OSError:
            pass


def write_config(data):
    target = conf_path()
    write_file(target, json.dumps(normalise_config(data), indent=2, sort_keys=True) + "\n", 0o600)


def agent_source(flags):
    raw = str(flags.get("agent_b64", "") or "")
    body = b""
    if raw:
        if len(raw) > MAX_AGENT_BYTES * 2:
            raise HoneyError("bad_agent", "the install payload is too large", "install")
        try:
            body = base64.b64decode(raw.encode("ascii"), validate=True)
        except (ValueError, UnicodeEncodeError):
            raise HoneyError("bad_agent", "the install payload is not base64", "install") from None
    else:
        source = str(globals().get("__file__", "") or "")
        try:
            with open(source, "rb") as handle:
                body = handle.read(MAX_AGENT_BYTES + 1)
        except OSError:
            raise HoneyError("agent_missing", "the install command needs the packaged agent payload", "install") from None
    if not body or len(body) > MAX_AGENT_BYTES:
        raise HoneyError("bad_agent", "the packaged agent is empty or too large", "install")
    try:
        text = body.decode("utf-8")
        compile(text, AGENT_FILE, "exec")
    except (UnicodeDecodeError, SyntaxError):
        raise HoneyError("bad_agent", "the packaged agent is not valid Python", "install") from None
    if "PROTO" not in text or "def main(" not in text:
        raise HoneyError("bad_agent", "the packaged agent is incomplete", "install")
    return text


def ensure_agent_dir():
    target = os.path.abspath(LIB_DIR)
    try:
        os.makedirs(target, mode=0o700, exist_ok=True)
        if os.path.islink(target) or os.path.realpath(target) != target:
            raise HoneyError("bad_path", "the agent directory is not a real directory", "agent")
        info = os.stat(target)
        if not os.path.isdir(target) or info.st_mode & 0o022:
            raise HoneyError("bad_path", "the agent directory is writable by another account", "agent")
        if hasattr(os, "geteuid") and os.geteuid() == 0 and info.st_uid != 0:
            raise HoneyError("bad_path", "the agent directory is not owned by root", "agent")
        os.chmod(target, 0o700)
    except OSError as exc:
        raise HoneyError("write_failed", "could not prepare the agent directory: " + str(exc)[:160], "agent") from None


def write_agent(source):
    ensure_agent_dir()
    write_file(agent_file_path(), source, 0o700)


def unit_body(_ports=None):
    return "\n".join(
        [
            "[Unit]",
            "Description=OBHOD honeypot",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            "ExecStart=/usr/bin/env python3 " + agent_file_path() + " serve --config=" + conf_path(),
            "Restart=always",
            "RestartSec=3",
            "User=root",
            "NoNewPrivileges=true",
            "PrivateTmp=true",
            "PrivateDevices=true",
            "ProtectHome=true",
            "ProtectSystem=strict",
            "ProtectKernelTunables=true",
            "ProtectControlGroups=true",
            "LockPersonality=true",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
            "ReadWritePaths=" + os.path.dirname(LOG_PATH) + " " + STATE_DIR,
            "MemoryMax=256M",
            "LimitNOFILE=4096",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )


def run(argv, timeout=120):
    proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    return proc.returncode, proc.stdout.decode("utf-8", "replace").strip()


def have(tool):
    for folder in ("/usr/bin", "/bin", "/usr/sbin", "/sbin"):
        if os.path.isfile(os.path.join(folder, tool)):
            return True
    return False


def systemctl(action, timeout=120):
    argv = ["systemctl", action]
    if action != "daemon-reload":
        argv.append(SERVICE)
    return run(argv, timeout=timeout)


def service_active():
    if not have("systemctl"):
        return False
    try:
        code, _text = run(["systemctl", "is-active", "--quiet", SERVICE], timeout=30)
    except subprocess.SubprocessError:
        return False
    return code == 0


def tail(path, limit=200):
    target = safe_log_path(path)
    try:
        with open(target, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            start = max(0, size - MAX_TAIL_BYTES)
            handle.seek(start)
            body = handle.read(MAX_TAIL_BYTES)
    except OSError:
        return []
    if start and b"\n" in body:
        body = body.split(b"\n", 1)[1]
    rows = body.decode("utf-8", "replace").splitlines()
    return [row for row in rows if row.strip()][-max(1, int(limit)) :]


def own_rows(path, limit=200):
    return [row for row in tail(path, limit) if event_fields(row)]


def local_address(value):
    try:
        parsed = ipaddress.ip_address(str(value or ""))
    except ValueError:
        return True
    return parsed.is_loopback or parsed.is_unspecified


def summarise(rows):
    counts = {}
    ips = {}
    for row in rows:
        fields = event_fields(row)
        if not fields:
            continue
        event = fields["event"]
        counts[event] = counts.get(event, 0) + 1
        ip = fields["ip"]
        if not local_address(ip) and event not in {"start", "bind_failed"}:
            ips[ip] = ips.get(ip, 0) + 1
    top = sorted(ips.items(), key=lambda item: (-item[1], item[0]))[:8]
    return {"events": counts, "top": top, "total": sum(counts.values())}


def installed_files():
    try:
        return os.path.isfile(UNIT) and os.path.isfile(agent_file_path()) and os.path.isfile(conf_path())
    except HoneyError:
        return False


def status():
    config_error = ""
    try:
        config = read_config()
    except HoneyError as exc:
        config = default_config()
        config_error = exc.message
    rows = own_rows(config["log"])
    installed = bool(not config_error and installed_files())
    return {
        "installed": installed,
        "running": bool(installed and service_active()),
        "ports": list(config["ports"]),
        "profiles": {str(port): profile(port, config.get("profiles")) for port in config["ports"]},
        "unit": UNIT,
        "agent": AGENT_FILE,
        "config": conf_path(),
        "log": config["log"],
        "summary": summarise(rows),
        "recent": rows[-12:],
        "version": VERSION,
        "config_error": config_error,
    }


def install_config(flags):
    ports = parse_ports(flags.get("ports", ""))
    raw = {
        "ports": ports,
        "bind": flags.get("bind", "0.0.0.0"),
        "log": LOG_PATH,
        "max_conn": flags.get("max_conn", DEFAULT_MAX_CONN),
        "per_ip": flags.get("per_ip", DEFAULT_PER_IP),
        "profiles": profiles_of(flags, ports),
        "idle": flags.get("idle", DEFAULT_IDLE),
        "greet": flags.get("greet", DEFAULT_GREET),
        "limit": flags.get("limit", DEFAULT_READ),
    }
    return normalise_config(raw)


def systemctl_ok(action, timeout, stage):
    code, text = systemctl(action, timeout)
    if code != 0:
        message = text[:300] or "systemctl %s failed" % action
        raise HoneyError("control_failed", message, stage)


def install(flags):
    if not have("systemctl"):
        raise HoneyError("no_systemd", "systemd is required to install the honeypot", "install")
    config = install_config(flags)
    source = agent_source(flags)
    busy = [port for port in config["ports"] if not port_available(config["bind"], port)]
    if busy:
        raise HoneyError("port_busy", "port %d is already in use, refusing to shadow a real service" % busy[0], "install")
    try:
        os.makedirs(os.path.dirname(config["log"]), mode=0o750, exist_ok=True)
        os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    except OSError as exc:
        raise HoneyError("write_failed", "could not prepare the honeypot directories: " + str(exc)[:160], "install") from None
    write_agent(source)
    write_config(config)
    write_file(UNIT, unit_body(config["ports"]), 0o644)
    systemctl_ok("daemon-reload", 60, "install")
    systemctl_ok("enable", 60, "install")
    systemctl_ok("restart", 120, "install")
    state = status()
    if not state["running"]:
        raise HoneyError("start_failed", "the honeypot service is not active after restart", "install")
    return state


def control(action):
    if action not in {"start", "stop", "restart"}:
        raise HoneyError("bad_command", "unknown control command", "arg")
    if not have("systemctl"):
        raise HoneyError("no_systemd", "systemd is required to control the honeypot", action)
    if action != "stop" and not status()["installed"]:
        raise HoneyError("not_installed", "the honeypot is not installed", action)
    code, text = systemctl(action, 120)
    if code != 0 and not (action == "stop" and not os.path.isfile(UNIT)):
        raise HoneyError("control_failed", text[:300] or "systemctl %s failed" % action, action)
    state = status()
    if action != "stop" and not state["running"]:
        raise HoneyError("start_failed", "the honeypot service is not active after %s" % action, action)
    return state


def remove(_flags=None):
    if have("systemctl"):
        try:
            systemctl("disable", 60)
            systemctl("stop", 60)
        except subprocess.SubprocessError:
            pass
    targets = [UNIT]
    try:
        targets.extend([agent_file_path(), conf_path()])
    except HoneyError:
        pass
    for path in targets:
        try:
            os.unlink(path)
        except OSError:
            pass
    if have("systemctl"):
        try:
            systemctl("daemon-reload", 60)
        except subprocess.SubprocessError:
            pass
    return status()


def events(flags):
    raw_limit = flags.get("limit", 100)
    limit = bounded_int(raw_limit, 100, 1, 500, "event limit")
    if flags.get("log", ""):
        path = safe_log_path(flags["log"])
    else:
        try:
            path = read_config().get("log", LOG_PATH)
        except HoneyError:
            path = safe_log_path(LOG_PATH)
    rows = own_rows(path, limit)
    return {"rows": rows, "summary": summarise(rows), "log": path}


def selfcheck_profile(flags):
    forced = str(flags.get("profile", "ssh") or "ssh").lower()
    if forced not in PROFILE_NAMES:
        raise HoneyError("bad_arg", "the decoy profile is not supported", "selfcheck")
    return forced


def selfcheck(flags):
    raw_ports = flags.get("ports", "")
    ports = parse_ports(raw_ports) if raw_ports else [0]
    chosen = selfcheck_profile(flags)
    config = {
        "ports": ports[:1],
        "bind": "127.0.0.1",
        "log": "",
        "greet": 0.0,
        "idle": 2.0,
        "limit": DEFAULT_READ,
        "profiles": {},
        "max_conn": DEFAULT_MAX_CONN,
        "per_ip": DEFAULT_PER_IP,
    }
    sink = Sink(path="", echo=False)
    server = Server(config, sink)
    try:
        server.start()
        port = server.sockets[0][1]
        config["profiles"][str(port)] = chosen
        result = {"port": port, "banner": "", "proto": chosen, "rows": [], "banned_line": ""}
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(3.0)
        try:
            probe.connect(("127.0.0.1", port))
            result["banner"] = probe.recv(200)[:90].decode("ascii", "replace")
            probe.sendall(b"USER root\r\nPASS hunter2\r\n\r\n")
            try:
                probe.recv(200)
            except OSError:
                pass
        except OSError as exc:
            raise HoneyError("selfcheck_failed", str(exc)[:200], "selfcheck") from None
        finally:
            probe.close()
        time.sleep(0.3)
        rows = list(sink.rows)
        result["rows"] = rows[:6]
        for row in rows:
            if " event=auth " in row or " event=probe " in row:
                result["banned_line"] = row
                break
        return result
    finally:
        server.close()


def parse_flags(tokens):
    flags = {}
    for token in tokens:
        text = str(token or "")
        if not text.startswith("--") or "=" not in text:
            raise HoneyError("bad_arg", "arguments must use --name=value", "arg")
        key, value = text[2:].split("=", 1)
        key = key.replace("-", "_")
        if not FIELD_KEY.fullmatch(key) or key in flags:
            raise HoneyError("bad_arg", "the argument name is not valid", "arg")
        flags[key] = value
    return flags


COMMAND_FLAGS = {
    "status": set(),
    "install": {"ports", "bind", "max_conn", "per_ip", "profile", "idle", "greet", "limit", "agent_b64"},
    "start": set(),
    "stop": set(),
    "restart": set(),
    "remove": set(),
    "uninstall": set(),
    "events": {"limit"},
    "selfcheck": {"ports", "profile"},
    SERVE: {"config"},
}


def check_flags(command, flags):
    unknown = sorted(set(flags) - COMMAND_FLAGS[command])
    if unknown:
        raise HoneyError("bad_arg", "the argument is not valid for %s: %s" % (command, unknown[0]), "arg")


def emit(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n")
    sys.stdout.flush()


def error_payload(code, message, stage):
    return {"proto": PROTO, "result": "err", "code": code, "msg": str(message or "")[:600], "stage": stage, "logs": []}


def serve(flags):
    config = read_config(str(flags.get("config", "") or ""), required=True)
    server = Server(config)

    def stop(_signum, _frame):
        server.close()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    server.run()
    return 0


def main(argv):
    command = str(argv[0] if argv else "status")
    if command not in COMMAND_FLAGS:
        emit(error_payload("bad_command", "unknown command: " + command, "arg"))
        return 2
    try:
        flags = parse_flags(argv[1:])
        check_flags(command, flags)
    except HoneyError as exc:
        if command == SERVE:
            sys.stderr.write("honeypot %s: %s\n" % (exc.code, exc.message))
            sys.stderr.flush()
            return 2
        emit(error_payload(exc.code, exc.message, exc.stage))
        return 2
    if command == SERVE:
        try:
            return serve(flags)
        except HoneyError as exc:
            sys.stderr.write("honeypot %s: %s\n" % (exc.code, exc.message))
            sys.stderr.flush()
            return 2
        except Exception as exc:
            sys.stderr.write("honeypot internal: %s\n" % str(exc)[:300])
            sys.stderr.flush()
            return 2
    try:
        if command == "status":
            payload = status()
        elif command == "install":
            payload = install(flags)
        elif command in {"start", "stop", "restart"}:
            payload = control(command)
        elif command in {"remove", "uninstall"}:
            payload = remove(flags)
        elif command == "events":
            payload = events(flags)
        else:
            payload = selfcheck(flags)
        emit({"proto": PROTO, "result": "ok", "data": payload, "logs": []})
        return 0
    except HoneyError as exc:
        emit(error_payload(exc.code, exc.message, exc.stage))
        return 2
    except Exception as exc:
        emit(error_payload("internal", str(exc)[:300], command))
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
