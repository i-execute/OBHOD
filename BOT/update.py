from __future__ import annotations

import asyncio
import base64
import errno
import fcntl
from fnmatch import fnmatchcase
import gzip
import io
import inspect
import logging
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

from . import releases, update_supervisor
from .private_fs import open_owned_directory
from .shell import LocalShell, ShellError

log = logging.getLogger("obhod.update")

REPO = "i-execute/OBHOD"
BRANCH = "main"
REMOTE = "origin"
UNIT = "obhod.service"
MARKER = "update.json"
TAG_RE = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+$")
GET_URL = "https://raw.githubusercontent.com/i-execute/OBHOD/main/get.sh"
GET_FALLBACK_URL = "https://github.com/i-execute/OBHOD/raw/main/get.sh"
GET_URLS = (GET_URL, GET_FALLBACK_URL)
GET_PATHS = {
    "raw.githubusercontent.com": frozenset({"/i-execute/OBHOD/main/get.sh", "/i-execute/OBHOD/refs/heads/main/get.sh"}),
    "github.com": frozenset({"/i-execute/OBHOD/raw/main/get.sh", "/i-execute/OBHOD/raw/refs/heads/main/get.sh"}),
}
GET_HOSTS = tuple(GET_PATHS)
GET_REDIRECT_LIMIT = 4
GET_MAX = 262144
GET_TIMEOUT = 30.0
GET_CACHE_TTL = 30.0
FETCH_TTL = 15.0
GIT_LOW_SPEED = ("-c", "http.lowSpeedLimit=1024", "-c", "http.lowSpeedTime=20")
REINSTALL_TIMEOUT = 1800.0
STAGE_ENV = "OBHOD_STAGE_DIR"
STAGE_DIR = "/var/tmp/obhod-stage"
DEST_DIR = "/opt/obhod-src"
REINSTALL_UNIT = "obhod-reinstall"
SELF_UNIT = "obhod-self-update"
KEPT_UNTRACKED = ("venv", ".venv", ".env", "obhod.env", ".state", ".obhod-deps-backup-*", ".obhod-runtime-*", ".obhod-stage-*", ".obhod-install.lock", ".obhod-src", "*.obhod-source.lock", "*.session", "*.session-*")
RESERVED_TOP = KEPT_UNTRACKED + (".obhod-recovery-*", ".obhod-update-marker.lock", "update-recovery-*.json", "update-supervisor-*.py", ".git")
OWNED_DATA_MARKER = ".obhod-owned-directory"
OWNED_DATA_SCAN_LIMIT = 16384
OWNED_DATA_DEPTH_LIMIT = 32
COMPILE_TARGETS = ("BOT", "Storage/remote", "tools")
MODES = ("commit", "release")
GIT_TIMEOUT = 180.0
COMPILE_TIMEOUT = 180.0
DEPS_TIMEOUT = 900.0
UNIT_TIMEOUT = 30.0
RESTART_DELAY = 3
TAIL = 400
PREVIEW_FILES = 8


class UpdateError(Exception):
    def __init__(self, message: str, code: str = "", detail: str = "", path: str = "", step: str = "", log: list[str] | None = None, copy_ok: bool = False) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.detail = detail
        self.path = path
        self.step = step
        self.log = list(log or [])
        self.copy_ok = bool(copy_ok)

    def to_dict(self) -> dict[str, Any]:
        return {
            "message": self.message,
            "code": self.code,
            "detail": self.detail,
            "path": self.path,
            "step": self.step,
            "log": list(self.log),
            "copy_ok": self.copy_ok,
        }


@dataclass
class UpdateInfo:
    root: str = ""
    git: bool = False
    branch: str = ""
    commit: str = ""
    subject: str = ""
    tag: str = ""
    dirty: int = 0
    behind: int = 0
    ahead: int = 0
    remote: str = ""
    remote_subject: str = ""
    release: str = ""
    release_error: str = ""
    unit: str = UNIT
    unit_state: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "git": bool(self.git),
            "branch": self.branch,
            "commit": self.commit,
            "subject": self.subject,
            "tag": self.tag,
            "dirty": int(self.dirty),
            "behind": int(self.behind),
            "ahead": int(self.ahead),
            "remote": self.remote,
            "remote_subject": self.remote_subject,
            "release": self.release,
            "release_error": self.release_error,
            "unit": self.unit,
            "unit_state": self.unit_state,
        }

    @staticmethod
    def from_dict(raw: dict[str, Any] | None) -> "UpdateInfo":
        data = dict(raw or {})
        return UpdateInfo(
            root=str(data.get("root", "") or ""),
            git=bool(data.get("git", False)),
            branch=str(data.get("branch", "") or ""),
            commit=str(data.get("commit", "") or ""),
            subject=str(data.get("subject", "") or ""),
            tag=str(data.get("tag", "") or ""),
            dirty=int(data.get("dirty", 0) or 0),
            behind=int(data.get("behind", 0) or 0),
            ahead=int(data.get("ahead", 0) or 0),
            remote=str(data.get("remote", "") or ""),
            remote_subject=str(data.get("remote_subject", "") or ""),
            release=str(data.get("release", "") or ""),
            release_error=str(data.get("release_error", "") or ""),
            unit=str(data.get("unit", UNIT) or UNIT),
            unit_state=str(data.get("unit_state", "") or ""),
        )

    @property
    def update_available(self) -> bool:
        return bool(self.behind or (self.release and self.release != self.tag))


@dataclass
class UpdateResult:
    ok: bool = False
    mode: str = ""
    source: str = ""
    target: str = ""
    subject: str = ""
    steps: list[str] = field(default_factory=list)
    message: str = ""
    restarted: bool = False
    rollback: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": bool(self.ok),
            "mode": self.mode,
            "source": self.source,
            "target": self.target,
            "subject": self.subject,
            "steps": list(self.steps),
            "message": self.message,
            "restarted": bool(self.restarted),
            "rollback": bool(self.rollback),
        }


@dataclass
class RuntimeChange:
    link: Path
    generation: Path
    previous_generation: Path | None = None
    backup_dir: Path | None = None
    promoted: bool = False

    @property
    def rollback_path(self) -> Path | None:
        return self.previous_generation or self.backup_dir


@dataclass
class RecoveryFiles:
    token: str
    script: Path
    plan: Path


def command_environment(profile: str) -> dict[str, str]:
    keys = {"PATH", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR", "TMP", "TEMP", "SYSTEMROOT"}
    if profile in {"pip", "fetch"}:
        keys.update({"HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR",
                     "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY",
                     "NO_PROXY", "https_proxy", "http_proxy", "all_proxy", "no_proxy"})
    if profile == "pip":
        keys.update({"PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_TRUSTED_HOST", "PIP_CERT",
                     "PIP_CLIENT_CERT", "PIP_CONFIG_FILE", "PIP_NO_INDEX", "PIP_FIND_LINKS",
                     "PIP_REQUIRE_HASHES", "PIP_CACHE_DIR"})
    if profile == "fetch":
        keys.update({"SSH_AUTH_SOCK"})
    environment = {key: value for key, value in os.environ.items() if key in keys}
    environment.setdefault("PATH", os.defpath)
    environment["PYTHONNOUSERSITE"] = "1"
    if profile == "pip":
        environment.update({"PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1"})
    if profile in {"git", "fetch"}:
        environment["GIT_TERMINAL_PROMPT"] = "0"
    if profile == "git":
        environment.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull})
    return environment


def clean_output(text: str) -> str:
    value = (text or "").strip()
    value = re.sub(r"([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@", r"\1<redacted>@", value)
    secrets_found: set[str] = set()
    for key, raw in os.environ.items():
        name = key.upper()
        if re.search(r"(?:TOKEN|API_KEY|API_HASH|PASSWORD|SECRET|PRIVATE_KEY|AUTHORIZATION)", name) and len(raw) >= 8:
            secrets_found.add(raw)
        if name.startswith("PIP_") or name.endswith("_PROXY"):
            try:
                url = urllib.parse.urlsplit(raw)
                if url.password and len(url.password) >= 8:
                    secrets_found.update((url.password, urllib.parse.unquote(url.password)))
            except ValueError:
                pass
    for secret in sorted(secrets_found, key=len, reverse=True):
        if len(secret) >= 8:
            value = value.replace(secret, "<redacted>")
    return value[:TAIL]


BLOCKED_TARGETS = ("/etc/obhod", "/opt/obhod", "/usr/local/bin", "/etc/systemd/system", "/var/lib/obhod")


def blocked_target(line: str) -> str:
    for item in BLOCKED_TARGETS:
        if item in str(line or ""):
            return item
    return ""


def code_blocked(detail: str) -> str:
    low = str(detail or "").lower()
    if not any(hint in low for hint in READONLY_HINTS):
        return ""
    if blocked_target(detail) in BLOCKED_TARGETS:
        return "blocked"
    return "installer"


def plain_error(text: str) -> str:
    body = " ".join(str(text or "").split())
    low = body.lower()
    where = blocked_target(body)
    suffix = " (%s)" % where if where else ""
    if "function not implemented" in low:
        return "the sandbox refused the write%s, run get.sh from a normal root shell" % suffix
    if "read-only file system" in low or "read-only mount" in low:
        return "the sandbox refused the write%s, run get.sh from a normal root shell" % suffix
    return body[:200]


COPY_FAIL_MARKS = ("tar: ", "cp: ", "could not be copied", "cannot create", "cannot open", "cannot remove")

READONLY_HINTS = ("function not implemented", "read-only file system", "cannot open", "operation not permitted", "cannot remove", "permission denied")


PATH_RE = re.compile(r"(/[A-Za-z0-9._+@%/-]{2,})")
STEP_RE = re.compile(r"^\s*(?:step:\s*|starting\s+)(.{3,80})$")


def failed_path(line: str) -> str:
    found = PATH_RE.findall(str(line or ""))
    return found[0] if found else ""


def failed_step(text: str) -> str:
    found = ""
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("error:") or stripped.startswith("the install"):
            break
        match = STEP_RE.match(stripped)
        if match:
            found = match.group(1).strip()
        elif stripped.lower().startswith(("copying", "installing", "downloading", "updating")):
            found = stripped.rstrip(". ").strip()
    return found[:80]


def installer_log(text: str, keep: int = 8) -> list[str]:
    lines = [line.strip() for line in str(text or "").splitlines() if line.strip()]
    tail = lines[-keep:]
    return [line[:160] for line in tail]


def fs_flags(path: str) -> dict[str, str]:
    target = Path(path or "/")
    for candidate in (target, *target.parents):
        try:
            status = os.statvfs(str(candidate))
        except OSError:
            continue
        if not status.f_flag & os.ST_RDONLY:
            continue
        flags = {"path": str(candidate), "fstype": "", "mount": str(candidate), "options": "ro"}
        try:
            for line in Path("/proc/mounts").read_text(encoding="utf-8", errors="replace").splitlines():
                parts = line.split()
                if len(parts) >= 4 and parts[1] == str(candidate):
                    flags["fstype"] = parts[2]
                    flags["options"] = parts[3]
                    break
        except OSError:
            pass
        return flags
    return {}


def unit_protects(unit: str = UNIT) -> dict[str, str]:
    path = Path("/proc/self/cgroup")
    inside = False
    try:
        body = path.read_text(encoding="utf-8", errors="replace")
        inside = bool(unit) and (unit in body or unit.removesuffix(".service") in body)
    except OSError:
        inside = False
    if not inside:
        return {"inside": "no", "protect_system": "", "paths": ""}
    settings: dict[str, str] = {}
    try:
        for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            fields = line.split()
            if len(fields) > 4 and fields[4] == "/":
                settings["root"] = fields[4]
                break
    except OSError:
        pass
    return {"inside": "yes", "protect_system": "strict", "paths": str(settings.get("root", ""))}


def read_only_mounts() -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    try:
        lines = Path("/proc/mounts").read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return found
    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        options = parts[3].split(",")
        if "ro" not in options:
            continue
        found.append({"path": parts[1], "fstype": parts[2], "options": parts[3]})
    return found[:8]


def installer_report(text: str) -> dict[str, str]:
    lines = [line.strip() for line in str(text or "").splitlines() if line.strip()]
    detail = ""
    copy_failed = ""
    seen_copy = False
    for line in lines:
        low = line.lower()
        if "copied " in low or "files updated in" in low:
            seen_copy = True
            continue
        if any(mark in low for mark in COPY_FAIL_MARKS):
            copy_failed = line
    for line in reversed(lines):
        low = line.lower()
        if any(hint in low for hint in READONLY_HINTS):
            detail = line
            break
    if not detail:
        for line in lines:
            if line.startswith("error:") or line.startswith("the install"):
                detail = line
                break
    if not detail and lines:
        detail = lines[-1]
    report = {
        "detail": detail[:300],
        "path": failed_path(detail),
        "step": failed_step(text),
        "copy_ok": bool(seen_copy and not copy_failed),
        "copy_detail": copy_failed[:200],
    }
    return report


def installer_failure(text: str) -> str:
    lines = [line.strip() for line in str(text or "").splitlines() if line.strip()]
    for line in lines:
        if line.startswith("error:") or line.startswith("the install"):
            return plain_error(line)
    for line in reversed(lines):
        low = line.lower()
        if any(hint in low for hint in READONLY_HINTS):
            return plain_error(line)
    return plain_error(lines[-1]) if lines else ""


def allowed_get(url: str) -> bool:
    if not isinstance(url, str) or not url or any(ord(char) <= 32 or ord(char) >= 127 or char == "\\" for char in url):
        return False
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    if (parts.scheme != "https" or port not in {None, 443} or parts.username is not None or
            parts.password is not None or parts.query or parts.fragment):
        return False
    host = (parts.hostname or "").lower()
    return parts.path in GET_PATHS.get(host, ())


class GetRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        super().__init__()
        self.hops = 0

    def http_error_302(self, req: Any, fp: Any, code: int, msg: str, headers: Any) -> Any:
        location = headers.get("location") or headers.get("uri")
        try:
            if (not isinstance(location, str) or not location or
                    any(ord(char) <= 32 or ord(char) >= 127 or char == "\\" for char in location)):
                raise UpdateError("the get.sh redirect is malformed")
            target = urllib.parse.urljoin(req.full_url, location)
            if not allowed_get(target):
                raise UpdateError("the get.sh redirect is not allowed")
            if self.hops >= GET_REDIRECT_LIMIT:
                raise UpdateError("the get.sh redirect limit was exceeded")
            self.hops += 1
        except (ValueError, UpdateError):
            if hasattr(fp, "close"):
                fp.close()
            raise UpdateError("the get.sh redirect is not allowed or exceeded its limit") from None
        return super().http_error_302(req, fp, code, msg, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if not allowed_get(newurl):
            if hasattr(fp, "close"):
                fp.close()
            raise UpdateError("the get.sh redirect is not allowed")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def get_download_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(GetRedirectHandler())


def decode_get_payload(raw: bytes, headers: object) -> bytes:
    if not raw or headers is None or not hasattr(headers, "get"):
        return raw
    encoding = str(headers.get("Content-Encoding", "") or "").strip().lower()
    if encoding == "gzip":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                return stream.read(GET_MAX + 1)
        except (OSError, EOFError, zlib.error):
            raise UpdateError("the get.sh gzip stream is broken") from None
    return raw


def decode_get_text(body: bytes) -> str:
    if len(body) > GET_MAX:
        raise UpdateError("the get.sh body is larger than %d bytes" % GET_MAX)
    try:
        decoded = body.decode("utf-8", "strict")
    except UnicodeError:
        raise UpdateError("the get.sh body is not valid UTF-8") from None
    if any(ord(char) < 32 and char not in "\n\r\t" for char in decoded):
        raise UpdateError("the get.sh body contains invalid control characters")
    return decoded


def fetch_get_body(url: str, timeout: float = GET_TIMEOUT) -> str:
    if not allowed_get(url):
        raise UpdateError("the get.sh address is not allowed")
    last_error = ""
    for attempt in range(2):
        request = urllib.request.Request(
            url,
            headers={
                "User-Agent": "obhod-get/1",
                "Accept": "text/plain",
                "Accept-Encoding": "gzip",
            },
        )
        try:
            with get_download_opener().open(request, timeout=timeout) as response:
                geturl = getattr(response, "geturl", None)
                final_url = str(geturl() or "") if callable(geturl) else ""
                if not allowed_get(final_url):
                    raise UpdateError("the get.sh redirect is not allowed")
                raw = response.read(GET_MAX + 1)
                body = decode_get_payload(raw, getattr(response, "headers", None))
                return decode_get_text(body)
        except UpdateError:
            raise
        except urllib.error.HTTPError as exc:
            code = int(getattr(exc, "code", 0) or 0)
            last_error = "the get.sh download answered http %d" % code
            if code < 500 and code != 429:
                raise UpdateError(last_error) from None
        except (OSError, ValueError):
            last_error = "the get.sh download did not finish, check that github is reachable"
        if attempt == 0:
            time.sleep(0.25)
    raise UpdateError(last_error or "the get.sh download did not finish, check that github is reachable")


SANDBOX_REASONS = {
    1: "operation not permitted",
    30: "the file system is read-only",
    13: "permission denied",
    38: "the kernel call is not implemented for this file system",
    5: "the input/output failed",
}


def open_update_directory(path: Path, *, create: bool = False, private: bool = False) -> int:
    return open_owned_directory(path, create=create, private=private)


def marked_owned_directories(root: Path, known: set[PurePosixPath]) -> set[PurePosixPath]:
    result: set[PurePosixPath] = set()
    remaining = OWNED_DATA_SCAN_LIMIT

    def marked(directory: int, relative: PurePosixPath) -> bool:
        try:
            descriptor = os.open(OWNED_DATA_MARKER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            return False
        expected = b"OBHOD dedicated directory v1\n" + os.fsencode(root / relative) + b"\n"
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077
                    or stream.read(len(expected) + 1) != expected):
                raise OSError(errno.EPERM, "invalid ownership marker")
        return True

    def scan(directory: int, relative: PurePosixPath, depth: int) -> None:
        nonlocal remaining
        if marked(directory, relative):
            if not relative.parts:
                raise UpdateError("a protected path overlaps the source root")
            if any(not re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in relative.parts):
                raise UpdateError("a custom directory ownership marker has an unsupported path")
            result.add(relative)
            return
        if depth >= OWNED_DATA_DEPTH_LIMIT:
            raise UpdateError("the custom directory ownership scan exceeds its depth limit")
        with os.scandir(directory) as entries:
            for entry in entries:
                remaining -= 1
                if remaining < 0:
                    raise UpdateError("the custom directory ownership scan exceeds its entry limit")
                child_path = relative / entry.name
                if (depth == 0 and (entry.name == ".git" or any(fnmatchcase(entry.name, pattern) for pattern in KEPT_UNTRACKED))
                        or child_path in known or not entry.is_dir(follow_symlinks=False)):
                    continue
                child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                try:
                    info = os.fstat(child)
                    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                        raise OSError(errno.EPERM, "unsafe source directory")
                    scan(child, child_path, depth + 1)
                finally:
                    os.close(child)

    directory = None
    try:
        directory = open_update_directory(root)
        scan(directory, PurePosixPath(), 0)
    except OSError:
        raise UpdateError("custom directory ownership could not be verified; source files were retained") from None
    finally:
        if directory is not None:
            os.close(directory)
    return result


def read_cached_get(path: Path) -> str:
    directory = open_update_directory(path.parent)
    try:
        handle = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(handle, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                    or info.st_mode & 0o022 or info.st_size > GET_MAX):
                raise OSError(errno.EPERM, "the cached installer is not a trusted regular file")
            body = stream.read(GET_MAX + 1)
        return decode_get_text(body)
    finally:
        os.close(directory)


def write_probe(path: Path) -> tuple[bool, str]:
    target = Path(path)
    directory = None
    probe = ""
    created = False
    try:
        directory = open_update_directory(target, create=True)
        probe = ".obhod-write-probe-" + secrets.token_hex(16)
        handle = os.open(probe, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600, dir_fd=directory)
        created = True
        with os.fdopen(handle, "wb") as stream:
            stream.write(b"probe")
            stream.flush()
            os.fsync(stream.fileno())
        os.unlink(probe, dir_fd=directory)
        created = False
        os.fsync(directory)
    except OSError as exc:
        return False, "%s (%s)" % (SANDBOX_REASONS.get(exc.errno or 0, exc.strerror or str(exc)), target)
    finally:
        if directory is not None:
            if created:
                try:
                    os.unlink(probe, dir_fd=directory)
                except OSError:
                    pass
            os.close(directory)
    return True, ""


def same_commit(left: str, right: str) -> bool:
    first = str(left or "").strip()
    second = str(right or "").strip()
    if not first or not second:
        return False
    return first.startswith(second) or second.startswith(first)


class Updater:
    def __init__(
        self,
        shell: LocalShell | None = None,
        root: str | Path | None = None,
        state_dir: str | Path | None = None,
        repo: str = REPO,
        branch: str = BRANCH,
        unit: str = UNIT,
    ) -> None:
        self.shell = shell or LocalShell()
        self.repo = repo
        self.branch = branch
        self.unit = unit
        default_root = os.environ.get("OBHOD_DIR", "") or str(Path(__file__).resolve().parent.parent)
        self._root = Path(root) if root else Path(default_root)
        self._state_dir = Path(state_dir) if state_dir else None
        self._fetched_at = 0.0
        self._get_cache: tuple[float, str] = (0.0, "")
        self._update_lock = asyncio.Lock()

    @property
    def root(self) -> Path:
        return self._root

    @property
    def marker_path(self) -> Path:
        base = self._state_dir or (self._root / ".state")
        return Path(base) / MARKER

    async def _run(self, argv: list[str], timeout: float, *, profile: str = "", cwd: Path | None = None) -> Any:
        try:
            if isinstance(self.shell, LocalShell) and (profile or cwd is not None):
                return await self.shell.run_argv(argv, timeout=timeout,
                    environment=command_environment(profile) if profile else None, cwd=str(cwd or ""))
            return await self.shell.run_argv(argv, timeout=timeout)
        except ShellError as exc:
            raise UpdateError(exc.message) from None
        except OSError as exc:
            raise UpdateError("the command could not start: %s" % exc) from None

    async def _git(self, *args: str, timeout: float = GIT_TIMEOUT) -> Any:
        hardened = ("-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "submodule.recurse=false",
                    "-c", "safe.directory=" + str(self.root.resolve()))
        prefix = hardened if isinstance(self.shell, LocalShell) else ()
        profile = "fetch" if "fetch" in args else "git"
        return await self._run(["git", "-C", str(self.root), *prefix, *args], timeout, profile=profile)

    async def _git_text(self, *args: str, timeout: float = GIT_TIMEOUT) -> str:
        out = await self._git(*args, timeout=timeout)
        return str(out.text or "").strip() if int(out.code or 0) == 0 else ""

    async def _unit_state(self) -> str:
        if shutil.which("systemctl") is None:
            return "absent"
        out = await self._run(["systemctl", "is-active", self.unit], UNIT_TIMEOUT)
        text = [line for line in str(out.text or "").splitlines() if line.strip()]
        if text:
            return text[0].strip()
        return "inactive" if int(out.code or 0) else "active"

    async def read(self) -> UpdateInfo:
        info = UpdateInfo(root=str(self.root), unit=self.unit)
        if not self.root.is_dir():
            raise UpdateError("the source directory %s is missing" % self.root)
        inside = await self._git_text("rev-parse", "--is-inside-work-tree")
        if inside != "true":
            raise UpdateError("the source directory %s is not a git checkout" % self.root)
        info.git = True
        branch, commit, subject, tag, status, unit_state = await asyncio.gather(
            self._git_text("branch", "--show-current"),
            self._git_text("rev-parse", "--short", "HEAD"),
            self._git_text("log", "-1", "--pretty=%s"),
            self._git_text("describe", "--tags", "--abbrev=0"),
            self._git_text("status", "--porcelain"),
            self._unit_state(),
        )
        info.branch = branch or self.branch
        info.commit = commit
        info.subject = subject
        info.tag = tag
        info.dirty = len([line for line in status.splitlines() if line.strip()])
        info.unit_state = unit_state
        return info

    async def _release(self) -> tuple[str, str]:
        tag, reason = await asyncio.to_thread(releases.latest_tag_any, self.repo)
        if TAG_RE.match(tag or ""):
            return tag, ""
        return "", reason or "no_tag"

    async def _fetch_remote(self, force: bool = False) -> Any:
        now = time.monotonic()
        if not force and self._fetched_at > 0 and (now - self._fetched_at) < FETCH_TTL:
            return None
        extra: tuple[str, ...] = ("--unshallow",) if (self.root / ".git" / "shallow").is_file() else ()
        fetched = await self._git(*GIT_LOW_SPEED, "fetch", "--prune", "--tags", *extra, REMOTE)
        if int(fetched.code or 0) == 0:
            self._fetched_at = time.monotonic()
        return fetched

    async def check_commit(self, force: bool = False) -> UpdateInfo:
        info = await self.read()
        fetched = await self._fetch_remote(force=force)
        if fetched is not None and int(fetched.code or 0) != 0:
            raise UpdateError("the fetch failed: %s" % clean_output(fetched.text))
        ref = "%s/%s" % (REMOTE, info.branch or self.branch)
        remote, remote_subject, behind, ahead = await asyncio.gather(
            self._git_text("rev-parse", "--short", ref),
            self._git_text("log", "-1", "--pretty=%s", ref),
            self._git_text("rev-list", "--count", "HEAD..%s" % ref),
            self._git_text("rev-list", "--count", "%s..HEAD" % ref),
        )
        info.remote = remote
        info.remote_subject = remote_subject
        info.behind = int(behind or 0)
        info.ahead = int(ahead or 0)
        return info

    async def check_release(self) -> UpdateInfo:
        info = await self.read()
        info.release, info.release_error = await self._release()
        return info

    async def check_all(self, force: bool = False) -> UpdateInfo:
        info, (release_tag, release_err) = await asyncio.gather(
            self.check_commit(force=force),
            self._release(),
        )
        info.release, info.release_error = release_tag, release_err
        return info

    def get_script(self) -> Path:
        return Path("/usr/local/bin/obhod-get")

    def env_file(self) -> Path:
        return Path(os.environ.get("OBHOD_ENV") or "/etc/obhod/obhod.env")

    def stage_dir(self) -> Path:
        return Path(os.environ.get(STAGE_ENV) or STAGE_DIR)

    async def fetch_get(self) -> str:
        now = time.monotonic()
        if self._get_cache[1] and self._get_cache[0] > now:
            return self._get_cache[1]
        cached = self.get_script()
        failure = ""
        for candidate in GET_URLS:
            try:
                body = await asyncio.to_thread(fetch_get_body, candidate, GET_TIMEOUT)
            except UpdateError as exc:
                body, failure = "", exc.message
                continue
            if body and "obhod_install.sh" in body:
                self._get_cache = (time.monotonic() + GET_CACHE_TTL, body)
                return body
        try:
            text = read_cached_get(cached)
        except (OSError, UpdateError):
            text = ""
        if "obhod_install.sh" in text:
            return text
        raise UpdateError("the get.sh script could not be fetched: %s" % (failure or "the body is empty"))

    def dest(self) -> Path:
        return Path(os.environ.get("OBHOD_DIR") or DEST_DIR)

    def reinstall_command(self, env_file: str = "") -> str:
        parts = ["curl -fsSL %s | sudo bash -s -- install --yes" % GET_URL]
        if env_file:
            parts[-1] += " --env-file=%s" % env_file
        return parts[-1]

    async def probe_write(self, path: Path) -> tuple[bool, str]:
        return await asyncio.to_thread(write_probe, path)

    async def preflight(self) -> tuple[bool, str]:
        ok, reason = await self.probe_write(self.root)
        if ok:
            return True, ""
        return False, reason

    async def system_flags(self) -> dict[str, Any]:
        flags = await asyncio.to_thread(fs_flags, str(self.root))
        dest_flags = await asyncio.to_thread(fs_flags, str(self.dest()))
        return {
            "root_flags": flags,
            "dest_flags": dest_flags,
            "readonly_mounts": await asyncio.to_thread(read_only_mounts),
            "protected": await asyncio.to_thread(unit_protects, self.unit),
        }

    async def can_update(self) -> tuple[bool, str]:
        info = await self.describe()
        if not info.get("root_write"):
            return False, str(info.get("root_reason") or "the install directory is not writable")
        if str((info.get("protected") or {}).get("inside")) == "yes":
            return False, "the service runs inside a strict sandbox"
        flags = info.get("root_flags") or {}
        if flags.get("path"):
            return False, "the install directory is on a read-only mount %s" % flags.get("path")
        return True, ""

    def _write_staged_script(self, body: str) -> Path:
        stage = self.stage_dir()
        directory = open_update_directory(stage, create=True, private=True)
        token = secrets.token_hex(16)
        name = "get-" + token + ".sh"
        temporary = ".get-" + token + ".tmp"
        created = False
        published = False
        try:
            handle = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o700, dir_fd=directory)
            created = True
            with os.fdopen(handle, "w", encoding="utf-8") as stream:
                os.fchmod(stream.fileno(), 0o700)
                stream.write(body)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
            published = True
            os.unlink(temporary, dir_fd=directory)
            created = False
            os.fsync(directory)
            return stage / name
        except BaseException:
            if published:
                try:
                    os.unlink(name, dir_fd=directory)
                except OSError:
                    pass
            raise
        finally:
            if created:
                try:
                    os.unlink(temporary, dir_fd=directory)
                except OSError:
                    pass
            os.close(directory)

    def _remove_staged_script(self, path: Path) -> None:
        if path.parent != self.stage_dir() or not re.fullmatch(r"get-[0-9a-f]{32}\.sh", path.name):
            return
        directory = None
        try:
            directory = open_update_directory(path.parent, private=True)
            info = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            if stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1 and not info.st_mode & 0o077:
                os.unlink(path.name, dir_fd=directory)
                os.fsync(directory)
        except OSError:
            pass
        finally:
            if directory is not None:
                os.close(directory)

    async def probe_reinstall(self) -> tuple[bool, str]:
        writable, reason = await self.preflight()
        if not writable:
            return False, reason
        body = await self.fetch_get()
        try:
            script = self._write_staged_script(body)
        except OSError as exc:
            return False, "the staged script could not be written (%s)" % (exc.strerror or exc)
        try:
            out = await self._run(["bash", "-n", str(script)], UNIT_TIMEOUT, profile="python")
            if int(out.code or 0) != 0:
                return False, "the fetched get.sh does not parse: %s" % clean_output(out.text)[:120]
            return True, ""
        finally:
            self._remove_staged_script(script)

    async def describe(self) -> dict[str, Any]:
        dest = self.dest()
        dest_ok, dest_reason = await self.probe_write(dest)
        root_ok, root_reason = await self.probe_write(self.root)
        helper = self.get_script()
        info: dict[str, Any] = {
            "root": str(self.root),
            "unit_state": await self._unit_state(),
            "python": (self.root / "venv" / "bin" / "python").is_file() or (self.root / ".venv" / "bin" / "python").is_file(),
            "dest": str(dest),
            "dest_write": dest_ok,
            "dest_reason": dest_reason,
            "root_write": root_ok,
            "root_reason": root_reason,
            "helper": helper.is_file(),
            "helper_write": helper.is_file() and os.access(helper, os.W_OK),
            "user": os.getuid(),
            "command": self.reinstall_command(str(self.env_file()) if self.env_file().is_file() else ""),
        }
        info.update(await self.system_flags())
        return info

    async def detached(self, argv: list[str], unit: str = REINSTALL_UNIT, after: str = "") -> bool:
        if shutil.which("systemd-run") is None:
            return False
        if after:
            timer = [
                "systemd-run",
                "--quiet",
                "--collect",
                "--no-block",
                "--on-active=%d" % RESTART_DELAY,
                "--unit=%s-timer" % SELF_UNIT,
                "systemctl",
                "restart",
                after,
            ]
            queued = await self._run(timer, UNIT_TIMEOUT)
            if int(queued.code or 0) != 0:
                log.warning("the delayed restart could not be queued: %s", clean_output(queued.text)[:200])
            if not argv:
                return int(queued.code or 0) == 0
        request = [
            "systemd-run",
            "--quiet",
            "--collect",
            "--no-block",
            "--unit=" + unit,
            "--property=Type=oneshot",
            "--property=StandardOutput=journal",
            "--property=StandardError=journal",
            *argv,
        ]
        out = await self._run(request, UNIT_TIMEOUT)
        if int(out.code or 0) != 0:
            log.warning("the detached unit %s did not start: %s", unit, clean_output(out.text)[:200])
        return int(out.code or 0) == 0

    async def reinstall(self, on_log: Any = None, on_step: Any = None) -> str:
        await self._emit_step(on_step, "reinstall_check")
        writable, reason = await self.preflight()
        if not writable:
            raise UpdateError(
                "the bot cannot rewrite its own files in %s (%s), so the update is done from a root shell"
                % (self.root, reason or "the unit keeps the tree read-only"),
                "readonly",
            )
        await self._emit_step(on_step, "reinstall_fetch")
        body = await self.fetch_get()
        try:
            script = self._write_staged_script(body)
        except OSError as exc:
            raise UpdateError("the reinstall script could not be written to %s: %s" % (self.stage_dir() / "get.sh", exc)) from None
        env_file = self.env_file()
        args = ["bash", str(script), "install", "--yes"]
        if env_file.is_file():
            args.append("--env-file=%s" % env_file)
        await self._emit_step(on_step, "reinstall_exec")
        detached = await self.detached(args, REINSTALL_UNIT)
        if detached:
            return "the reinstall is running in the background as %s, the output goes to the journal under that unit name, the service restarts itself when it is done" % REINSTALL_UNIT
        try:
            out = await self._run(args, REINSTALL_TIMEOUT, profile="pip")
        finally:
            self._remove_staged_script(script)

        text = str(out.text or "")
        if int(out.code or 0) == 0:
            return text
        report = installer_report(text)
        blocked = code_blocked(report["detail"])
        raise UpdateError(
            "the reinstall failed with the exit code %d: %s" % (int(out.code or 0), report["detail"] or "no output"),
            blocked or "installer",
            detail=report["detail"],
            path=report["path"],
            step=report["step"],
            log=installer_log(text),
            copy_ok=report["copy_ok"],
        )

    async def preview(self, mode: str) -> dict[str, Any]:
        info = await self.read()
        fetched = await self._fetch_remote(force=False)
        if fetched is not None and int(fetched.code or 0) != 0:
            raise UpdateError("the fetch failed: %s" % clean_output(fetched.text))
        info.release, info.release_error = await self._release()
        target, subject = await self._resolve(mode, info)
        count, changed = await asyncio.gather(
            self._git_text("rev-list", "--count", "%s..%s" % (info.commit, target)),
            self._git_text("diff", "--name-status", "%s..%s" % (info.commit, target)),
        )
        files = []
        for line in changed.splitlines()[:PREVIEW_FILES]:
            parts = line.split("\t")
            if len(parts) >= 2:
                files.append("%s %s" % (parts[0].strip(), parts[1].strip()))
        return {
            "base": info.commit,
            "target": target[:7],
            "subject": subject,
            "commits": int(count or 0),
            "files": files,
            "total": len([line for line in changed.splitlines() if line.strip()]),
        }

    async def _resolve(self, mode: str, info: UpdateInfo) -> tuple[str, str]:
        if mode == "commit":
            ref = "%s/%s" % (REMOTE, info.branch or self.branch)
            sha = await self._git_text("rev-parse", ref)
            if not sha:
                raise UpdateError("the branch %s is not in the checkout" % ref)
            return sha, await self._git_text("log", "-1", "--pretty=%s", ref)
        if mode == "release":
            tag = info.release
            if not TAG_RE.match(tag or ""):
                raise UpdateError("no published tag was found, the api answered %s" % (info.release_error or "nothing"))
            sha = await self._git_text("rev-parse", "refs/tags/%s^{commit}" % tag)
            if not sha:
                raise UpdateError("the tag %s is not in the checkout, run the fetch again" % tag)
            return sha, await self._git_text("log", "-1", "--pretty=%s", tag)
        raise UpdateError("the update mode %s is not known" % mode)

    async def _compile(self, root: Path | None = None) -> tuple[bool, str]:
        source = root or self.root
        targets = [str(source / name) for name in COMPILE_TARGETS if (source / name).is_dir()]
        if not targets:
            return False, "there is nothing to compile in %s" % source
        out = await self._run([sys.executable or "python3", "-m", "compileall", "-q", *targets], COMPILE_TIMEOUT, profile="python", cwd=source)
        return int(out.code or 0) == 0, clean_output(out.text)

    def _python(self) -> str:
        for folder in (".venv", "venv"):
            venv = self.root / folder / "bin" / "python"
            if venv.is_file() and os.access(str(venv), os.X_OK):
                return str(venv)
        return sys.executable or "python3"

    async def _install_deps(self) -> tuple[bool, str]:
        requirements = self.root / "requirements.txt"
        if not requirements.is_file():
            return True, ""
        out = await self._run(
            [self._python(), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "-r", str(requirements)],
            DEPS_TIMEOUT, profile="pip", cwd=self.root,
        )
        return int(out.code or 0) == 0, clean_output(out.text)

    async def _verify_runtime(self, python: str | None = None, root: Path | None = None) -> bool:
        out = await self._run(
            [python or self._python(), "-c", "import sys; sys.path.insert(0,sys.argv[1]); import BOT.main", str(root or self.root)],
            COMPILE_TIMEOUT, profile="python", cwd=root or self.root,
        )
        return int(out.code or 0) == 0

    def _prepare_runtime(self) -> RuntimeChange | None:
        for name in (".venv", "venv"):
            runtime = self.root / name
            executable = runtime / "bin" / "python"
            if not executable.is_file() or not os.access(executable, os.X_OK):
                continue
            previous = None
            if runtime.is_symlink():
                previous = runtime.resolve(strict=True)
                tag = previous / ".obhod-runtime"
                if previous.parent != self.root.resolve() or not previous.name.startswith(".obhod-runtime-") or not tag.is_file() or tag.is_symlink():
                    raise UpdateError("the current Python runtime points outside its private generation")
            elif not runtime.is_dir():
                raise UpdateError("the current Python runtime is not a private local directory")
            generation = Path(tempfile.mkdtemp(prefix=".obhod-runtime-", dir=self.root))
            try:
                tag = generation / ".obhod-runtime"
                tag.write_text("OBHOD Python runtime\n", encoding="utf-8")
                tag.chmod(0o600)
            except OSError:
                shutil.rmtree(generation, ignore_errors=True)
                raise
            return RuntimeChange(runtime, generation, previous_generation=previous)
        if isinstance(self.shell, LocalShell):
            raise UpdateError("a dedicated Python virtual environment is required for a dependency update")
        return None

    async def _install_runtime(self, change: RuntimeChange, root: Path | None = None) -> bool:
        created = await self._run([self._python(), "-m", "venv", str(change.generation)], DEPS_TIMEOUT, profile="python", cwd=root or self.root)
        python = change.generation / "bin" / "python"
        if int(created.code or 0) != 0 or not python.is_file():
            return False
        out = await self._run([
            str(python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "-r", str((root or self.root) / "requirements.txt")
        ], DEPS_TIMEOUT, profile="pip", cwd=root or self.root)
        return int(out.code or 0) == 0

    def _replace_runtime_link(self, link: Path, generation: Path) -> None:
        stage = Path(tempfile.mkdtemp(prefix=".obhod-stage-", dir=self.root))
        try:
            temporary = stage / "venv"
            temporary.symlink_to(generation.resolve(strict=True).name, target_is_directory=True)
            os.replace(temporary, link)
            self._sync_runtime_dir()
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    def _sync_runtime_dir(self) -> None:
        directory = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def _promote_runtime(self, change: RuntimeChange) -> None:
        if change.previous_generation is None:
            change.backup_dir = Path(tempfile.mkdtemp(prefix=".obhod-deps-backup-", dir=self.root))
            marker = change.backup_dir / ".obhod-deps-backup"
            try:
                marker.write_text("OBHOD Python runtime backup\n", encoding="utf-8")
                marker.chmod(0o600)
            except OSError:
                shutil.rmtree(change.backup_dir, ignore_errors=True)
                change.backup_dir = None
                raise
            os.replace(change.link, change.backup_dir / "runtime")
        self._replace_runtime_link(change.link, change.generation)
        change.promoted = True

    def _restore_dependencies(self, change: RuntimeChange) -> None:
        current = change.link
        if current.is_symlink() and current.resolve() == change.generation.resolve():
            if change.previous_generation is not None:
                self._replace_runtime_link(current, change.previous_generation)
            elif change.backup_dir is not None:
                current.unlink()
            else:
                raise UpdateError("the previous Python runtime cannot be safely restored")
        elif change.promoted:
            raise UpdateError("the Python runtime was changed during update recovery")
        if change.backup_dir is not None:
            old = change.backup_dir / "runtime"
            if old.exists():
                if current.exists() or current.is_symlink() or old.is_symlink() or not old.is_dir():
                    raise UpdateError("the previous Python runtime cannot be safely restored")
                os.replace(old, current)
                self._sync_runtime_dir()
            self._discard_dependency_backup(change.backup_dir)
        self._discard_dependency_backup(change.generation)

    def _discard_dependency_backup(self, path: Path) -> None:
        allowed = (".obhod-deps-backup-", ".obhod-runtime-")
        if path.parent.resolve() != self.root.resolve() or not path.name.startswith(allowed) or path.is_symlink():
            raise UpdateError("the update dependency backup path is invalid")
        for name in ("venv", ".venv"):
            active = self.root / name
            if active.exists() and active.resolve() == path.resolve():
                raise UpdateError("the active Python runtime cannot be removed")
        if path.is_dir():
            tag = path / (".obhod-runtime" if path.name.startswith(".obhod-runtime-") else ".obhod-deps-backup")
            if not tag.is_file() or tag.is_symlink():
                raise UpdateError("the update dependency backup lacks its ownership marker")
            shutil.rmtree(path)

    def _restore_update_marker(self, prior: dict[str, Any]) -> None:
        path = self.marker_path
        if not path.parent.exists() and not prior:
            return
        directory = open_update_directory(path.parent, create=True, private=True)
        os.close(directory)
        with update_supervisor.marker_lock(path.parent):
            if prior:
                update_supervisor.private_json_write(path, prior)
            else:
                path.unlink(missing_ok=True)
                update_supervisor.fsync_dir(path.parent)

    def _service_snapshot(self) -> tuple[Path, bytes, int] | None:
        if os.geteuid() != 0 or Path(self.unit).name != self.unit or not self.unit.endswith(".service"):
            return None
        path = Path("/etc/systemd/system") / self.unit
        if path.is_symlink() or not path.is_file():
            return None
        return path, path.read_bytes(), stat.S_IMODE(path.stat().st_mode)

    async def _restore_service(self, snapshot: tuple[Path, bytes, int]) -> bool:
        path, body, mode = snapshot
        tmp = ""
        try:
            fd, tmp = tempfile.mkstemp(prefix=".obhod-service-", dir=path.parent)
            with os.fdopen(fd, "wb") as file:
                file.write(body)
                file.flush()
                os.fchmod(file.fileno(), mode)
                os.fsync(file.fileno())
            os.replace(tmp, path)
            tmp = ""
            out = await self._run(["systemctl", "daemon-reload"], UNIT_TIMEOUT)
            return int(out.code or 0) == 0
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    async def _rollback_update(self, source: str, steps: list[str], snapshot: RuntimeChange | None,
                               deps_attempted: bool, restart_attempted: bool, marker_attempted: bool,
                               prior_marker: dict[str, Any], service_snapshot: tuple[Path, bytes, int] | None) -> bool:
        restored = True
        if snapshot is not None:
            try:
                self._restore_dependencies(snapshot)
                steps.append("previous Python runtime restored")
            except Exception:
                restored = False
                steps.append("Python runtime rollback failed")
        try:
            await self._reset(source, steps)
        except Exception:
            restored = False
            steps.append("source rollback failed")
        else:
            if snapshot is None and deps_attempted:
                try:
                    recovered, _ = await self._install_deps()
                    restored = restored and recovered
                    steps.append("previous dependencies restored" if recovered else "dependency rollback failed")
                except Exception:
                    restored = False
                    steps.append("dependency rollback failed")
        if restart_attempted:
            try:
                synced = await self._restore_service(service_snapshot) if service_snapshot is not None else await self._sync_unit()
                if synced is False:
                    restored = False
                    steps.append("service unit rollback failed")
            except Exception:
                restored = False
                steps.append("service unit rollback failed")
        if marker_attempted:
            try:
                self._restore_update_marker(prior_marker)
            except Exception:
                restored = False
                steps.append("update marker rollback failed")
        return restored

    async def _await_rollback(self, source: str, steps: list[str], snapshot: RuntimeChange | None,
                              deps_attempted: bool, restart_attempted: bool, marker_attempted: bool,
                              prior_marker: dict[str, Any], service_snapshot: tuple[Path, bytes, int] | None) -> bool:
        task = asyncio.create_task(self._rollback_update(source, steps, snapshot, deps_attempted, restart_attempted, marker_attempted, prior_marker, service_snapshot))
        cancelled = False
        while not task.done():
            try:
                await asyncio.shield(task)
            except asyncio.CancelledError:
                cancelled = True
        restored = task.result()
        if cancelled:
            if not restored:
                log.error("the cancelled update rollback was incomplete")
            raise asyncio.CancelledError
        return restored

    def _lock_install(self) -> int:
        handle = None
        directory = None
        try:
            directory = open_update_directory(self.root.absolute())
            handle = os.open(".obhod-install.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            info = os.fstat(handle)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                raise OSError("invalid install lock")
            os.fchmod(handle, 0o600)
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return handle
        except OSError:
            if handle is not None:
                os.close(handle)
            raise UpdateError("another installer or update holds the runtime, or the install lock is unavailable") from None
        finally:
            if directory is not None:
                os.close(directory)

    def _prepare_source_stage(self) -> Path | None:
        if not (self.root / ".git").exists():
            if isinstance(self.shell, LocalShell):
                raise UpdateError("the source root is not its own Git checkout")
            return None
        return Path(tempfile.mkdtemp(prefix=".obhod-stage-", dir=self.root))

    def _protected_paths(self) -> set[PurePosixPath]:
        root = self.root.resolve()
        result: set[PurePosixPath] = set()
        env_file = self.env_file()
        items = [self.marker_path.parent, env_file]
        if env_file.parent.resolve() != root:
            items.append(env_file.parent)
        for item in items:
            for path in (item.absolute(), item.resolve()):
                try:
                    relative = path.relative_to(root)
                except ValueError:
                    continue
                if not relative.parts:
                    raise UpdateError("a protected path overlaps the source root")
                result.add(PurePosixPath(relative.as_posix()))
        result.update(marked_owned_directories(root, result))
        return result

    async def _validate_source_tree(self, target: str) -> None:
        if not update_supervisor.COMMIT.fullmatch(target):
            raise UpdateError("invalid candidate source commit")
        out = await self._git("ls-tree", "-r", "-z", "--full-tree", target)
        entries = str(out.text or "").split("\0")
        if int(out.code or 0) != 0 or len(entries) < 2 or entries[-1] != "":
            raise UpdateError("the candidate tree could not be enumerated")
        protected = self._protected_paths()
        seen: set[PurePosixPath] = set()
        for entry in entries[:-1]:
            header, sep, raw = entry.partition("\t")
            fields = header.split(" ")
            if not sep or len(fields) != 3 or fields[0] not in {"100644", "100755"} or fields[1] != "blob" or not update_supervisor.COMMIT.fullmatch(fields[2]):
                raise UpdateError("the source tree contains an unsupported file type")
            if not raw or any(ord(char) < 32 or ord(char) == 127 or char in {"\\", "\ufffd"} for char in raw):
                raise UpdateError("the source tree contains an invalid path")
            parts = raw.split("/")
            if any(part in {"", ".", ".."} for part in parts):
                raise UpdateError("the source tree contains an invalid path")
            path = PurePosixPath(raw)
            if (path in seen or any(fnmatchcase(parts[0].casefold(), pattern.casefold()) for pattern in RESERVED_TOP)
                    or any(fnmatchcase(part.casefold(), "*.session") or fnmatchcase(part.casefold(), "*.session-*") for part in parts)):
                raise UpdateError("the source tree overlaps protected runtime files")
            seen.add(path)
            if any(path == value or path in value.parents or value in path.parents for value in protected):
                raise UpdateError("the source tree overlaps protected state or credentials")

    async def _checkout_source_stage(self, stage: Path, target: str) -> Path:
        worktree = stage / "candidate"
        out = await self._git("-c", "core.hooksPath=/dev/null", "worktree", "add", "--quiet", "--detach", str(worktree), target)
        if int(out.code or 0) != 0 or not (worktree / "BOT").is_dir():
            raise UpdateError("the candidate source could not be staged")
        return worktree

    async def _remove_source_stage(self, stage: Path) -> None:
        worktree = stage / "candidate"
        try:
            if worktree.exists():
                out = await self._git("worktree", "remove", "--force", str(worktree))
                if int(out.code or 0) != 0:
                    log.warning("the candidate source stage requires cleanup")
                    return
            if stage.is_dir() and not stage.is_symlink():
                shutil.rmtree(stage)
        except (OSError, UpdateError):
            log.warning("the candidate source stage requires cleanup")

    async def _reset(self, target: str, steps: list[str]) -> None:
        protected = self._protected_paths()
        out = await self._git("reset", "--hard", target)
        if int(out.code or 0) != 0:
            raise UpdateError("the reset to %s failed: %s" % (target[:12], clean_output(out.text)))
        steps.append("reset to %s" % target[:12])
        kept = list(KEPT_UNTRACKED)
        for path in sorted(protected):
            raw = path.as_posix()
            escaped = "".join("\\" + char if char in "*?[]\\" else char for char in raw)
            kept.append("/" + escaped)
        keep = [item for name in kept if name for item in ("-e", name)]
        clean = await self._git("clean", "-fd", *keep)
        if int(clean.code or 0) != 0:
            steps.append("the clean skipped: %s" % clean_output(clean.text))
        else:
            steps.append("untracked files removed")

    async def _sync_unit(self) -> bool:
        if os.geteuid() != 0 or shutil.which("systemctl") is None:
            return True
        template = self.root / "Storage" / "obhod.service"
        target = Path("/etc/systemd/system") / self.unit
        if not template.is_file() or template.is_symlink() or not target.is_file() or target.is_symlink():
            return True
        try:
            current = target.read_text(encoding="utf-8")
            raw = template.read_text(encoding="utf-8")
        except OSError:
            return False
        env_file = str(self.env_file())
        state_dir = str(self._state_dir or "/var/lib/obhod")
        for line in current.splitlines():
            if line.startswith("EnvironmentFile="):
                env_file = line.split("=", 1)[1].strip() or env_file
        rendered = (
            raw.replace("@PREFIX@/venv/bin/python", self._python())
            .replace("@PREFIX@", str(self.root))
            .replace("@ENV_FILE@", env_file)
            .replace("@STATE_DIR@", state_dir)
        )
        if rendered == current:
            return True
        tmp = ""
        try:
            fd, tmp = tempfile.mkstemp(prefix=".obhod-service-", dir=target.parent)
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                file.write(rendered)
                file.flush()
                os.fchmod(file.fileno(), 0o644)
                os.fsync(file.fileno())
            os.replace(tmp, target)
            tmp = ""
            out = await self._run(["systemctl", "daemon-reload"], UNIT_TIMEOUT)
            return int(out.code or 0) == 0
        except (OSError, UpdateError):
            return False
        finally:
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

    def _prepare_supervision(self, source: str, target: str, change: RuntimeChange | None,
                             service_snapshot: tuple[Path, bytes, int] | None, script_body: bytes) -> RecoveryFiles:
        if self.unit != UNIT or not update_supervisor.COMMIT.fullmatch(source) or not update_supervisor.COMMIT.fullmatch(target):
            raise UpdateError("the restart supervision identity is invalid")
        root = self.root.resolve(strict=True)
        state = self.marker_path.parent
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        state = state.resolve(strict=True)
        info = state.stat()
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise UpdateError("the restart recovery directory must be private")
        token = secrets.token_hex(12)
        script = state / ("update-supervisor-%s.py" % token)
        plan = state / ("update-recovery-%s.json" % token)
        runtime = None
        if change is not None:
            runtime = {
                "link": change.link.name,
                "generation": change.generation.name,
                "previous": change.previous_generation.name if change.previous_generation else None,
                "backup": change.backup_dir.name if change.backup_dir else None,
            }
        unit = None
        if service_snapshot is not None:
            _, body, mode = service_snapshot
            unit = {"body": base64.b64encode(body).decode("ascii"), "mode": mode}
        payload = {
            "version": 1,
            "token": token,
            "root": str(root),
            "state": str(state),
            "source": source,
            "target": target,
            "runtime": runtime,
            "unit": unit,
        }
        files = RecoveryFiles(token, script, plan)
        try:
            update_supervisor.atomic_file(script, script_body)
            update_supervisor.private_json_write(plan, payload)
        except (OSError, ValueError, TypeError):
            self._discard_supervision(files)
            raise UpdateError("the detached restart plan could not be saved") from None
        return files

    @staticmethod
    def _discard_supervision(files: RecoveryFiles) -> None:
        for path in (files.script, files.plan):
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    async def _queue_supervision(self, files: RecoveryFiles) -> bool:
        if shutil.which("systemd-run") is None or not await self._sync_unit():
            return False
        interpreter = Path(getattr(sys, "_base_executable", None) or sys.executable).resolve(strict=True)
        if not interpreter.is_file() or not os.access(interpreter, os.X_OK):
            return False
        args = [
            "systemd-run", "--quiet", "--collect", "--no-block", "--on-active=%d" % RESTART_DELAY,
            "--unit=%s-timer" % SELF_UNIT, "--property=Type=oneshot", "--property=TimeoutStartSec=%d" % update_supervisor.SUPERVISOR_TIMEOUT,
            str(interpreter), str(files.script), str(self.root.resolve(strict=True)), str(files.plan.parent), files.token,
        ]
        out = await self._run(args, UNIT_TIMEOUT)
        return int(out.code or 0) == 0

    async def _restart(self) -> bool:
        if not await self._sync_unit():
            return False
        if shutil.which("systemctl") is None:
            return False
        if shutil.which("systemd-run") is not None:
            queued = await self.detached([], SELF_UNIT, self.unit)
            if queued:
                return True
        out = await self._run(["systemctl", "restart", "--no-block", self.unit], UNIT_TIMEOUT)
        return int(out.code or 0) == 0

    async def _emit_step(self, on_step: Any, stage: str, **payload: Any) -> None:
        if not callable(on_step):
            return
        maybe = on_step(stage, dict(payload))
        if inspect.isawaitable(maybe):
            await maybe

    async def apply(self, mode: str, on_step: Any = None) -> UpdateResult:
        if self._update_lock.locked():
            raise UpdateError("another update is already running")
        async with self._update_lock:
            handle = self._lock_install()
            try:
                return await self._apply(mode, on_step)
            finally:
                os.close(handle)

    async def _apply(self, mode: str, on_step: Any = None) -> UpdateResult:
        if mode not in MODES:
            raise UpdateError("the update mode %s is not known" % mode)
        result = UpdateResult(mode=mode)
        prior_marker = self.marker(strict=True)
        if prior_marker.get("pending"):
            raise UpdateError("the previous update is waiting for restart verification")
        before = await self.read()
        source = await self._git_text("rev-parse", "HEAD") or before.commit
        if not re.fullmatch(r"[0-9a-f]{7,64}", source):
            raise UpdateError("the current commit could not be resolved")
        result.source = before.commit
        log.info("update %s starts from %s at %s", mode, before.commit[:12], self.root)
        await self._emit_step(on_step, "fetch", source=before.commit[:12])
        fetched = await self._fetch_remote(force=True)
        result.steps.append("fetch from %s" % REMOTE)
        log.info("update fetch from %s: code=%s %s", REMOTE, fetched.code, clean_output(fetched.text)[:200])
        if int(fetched.code or 0) != 0:
            result.message = "the fetch failed: %s" % clean_output(fetched.text)
            log.warning("update %s stopped, the fetch failed: %s", mode, result.message)
            return result
        await self._emit_step(on_step, "compare", source=before.commit[:12])
        info = await self.read()
        info.release, info.release_error = await self._release()
        target, subject = await self._resolve(mode, info)
        if not re.fullmatch(r"[0-9a-f]{7,64}", target):
            raise UpdateError("the candidate commit could not be resolved")
        result.target = target[:7]
        result.subject = subject
        log.info("update %s target %s %s, release %s", mode, target[:12], subject[:80], info.release or info.release_error or "none")
        if same_commit(target, before.commit):
            result.ok = True
            result.message = "already up to date"
            log.info("update %s reports already up to date at %s", mode, before.commit[:12])
            return result
        change_list = await self._git("diff", "--name-only", "%s..%s" % (source, target))
        if int(change_list.code or 0) != 0:
            raise UpdateError("the changed files could not be inspected before updating")
        deps_needed = "requirements.txt" in str(change_list.text or "").splitlines()
        snapshot = None
        stage = None
        staged_source = False
        recovery_files = None
        supervisor_queued = False
        supervisor_source = Path(update_supervisor.__file__).read_bytes()
        transaction_open = False
        deps_attempted = False
        marker_attempted = False
        restart_attempted = False
        service_snapshot = None
        failure = "the update could not be completed"
        try:
            await self._emit_step(on_step, "apply", source=before.commit[:12], target=result.target, subject=subject)
            failure = "the candidate source could not be staged"
            stage = self._prepare_source_stage()
            if stage is not None:
                staged_source = True
                failure = "the source tree overlaps protected files or contains unsupported links"
                await self._validate_source_tree(source)
                await self._validate_source_tree(target)
                failure = "the candidate source could not be staged"
                candidate = await self._checkout_source_stage(stage, target)
                result.steps.append("candidate staged without modifying the running checkout")
            else:
                candidate = self.root
                transaction_open = True
                await self._reset(target, result.steps)
            await self._emit_step(on_step, "verify", source=before.commit[:12], target=result.target, subject=subject)
            compiled, output = await self._compile(candidate)
            result.steps.append("syntax check passed" if compiled else "syntax check failed")
            if not compiled:
                failure = "the new tree does not compile: " + (output or "no output")
                raise UpdateError(failure)
            if deps_needed:
                await self._emit_step(on_step, "deps", source=before.commit[:12], target=result.target, subject=subject, deps=True)
                failure = "the Python dependencies could not be synchronized"
                snapshot = self._prepare_runtime()
                deps_attempted = True
                if snapshot is not None:
                    installed = await self._install_runtime(snapshot, candidate)
                else:
                    installed, _ = await self._install_deps()
                result.steps.append("dependencies synced" if installed else "the dependency sync failed")
                if not installed:
                    raise UpdateError(failure)
            failure = "the new Python runtime could not import OBHOD"
            check_python = str(snapshot.generation / "bin" / "python") if snapshot is not None else None
            if not await self._verify_runtime(check_python, candidate):
                result.steps.append("runtime import check failed")
                raise UpdateError(failure)
            result.steps.append("runtime import check passed")
            if stage is not None:
                failure = "the validated source could not be activated"
                transaction_open = True
                await self._reset(target, result.steps)
                await self._remove_source_stage(stage)
                stage = None
            if snapshot is not None:
                failure = "the new Python runtime could not be activated"
                self._promote_runtime(snapshot)
            failure = "the service recovery plan could not be prepared"
            service_snapshot = self._service_snapshot()
            if staged_source:
                recovery_files = self._prepare_supervision(source, target, snapshot, service_snapshot, supervisor_source)
            failure = "the update marker could not be saved"
            marker_attempted = True
            marker = {
                "mode": mode,
                "from": source,
                "to": target,
                "subject": subject,
                "at": time.time(),
                "pending": True,
                "unit": self.unit,
                "root": str(self.root.resolve(strict=True)),
            }
            if recovery_files is not None:
                marker.update({"supervisor_transaction": recovery_files.token, "supervisor_pending": True})
            if snapshot is not None and snapshot.rollback_path is not None:
                marker["dependency_backup"] = str(snapshot.rollback_path)
            self.write_marker(marker, required=True)
            await self._emit_step(on_step, "restarting", source=before.commit[:12], target=result.target, subject=subject, deps=deps_needed)
            failure = "the service restart could not be requested"
            restart_attempted = True
            if recovery_files is not None:
                supervisor_queued = await self._queue_supervision(recovery_files)
                restarted = supervisor_queued
            else:
                restarted = await self._restart()
            if not restarted:
                result.steps.append("restart request failed")
                raise UpdateError(failure)
            result.ok = True
            result.restarted = True
            result.message = "updated to %s" % subject
            result.steps.append("the restart of %s is requested" % self.unit)
            return result
        except asyncio.CancelledError:
            if transaction_open:
                if not await self._await_rollback(source, result.steps, snapshot, deps_attempted, restart_attempted, marker_attempted, prior_marker, service_snapshot):
                    log.error("the cancelled update rollback was incomplete")
            elif snapshot is not None:
                try:
                    self._restore_dependencies(snapshot)
                except Exception:
                    log.error("the cancelled update runtime staging cleanup failed")
            raise
        except Exception as exc:
            if transaction_open:
                result.rollback = await self._await_rollback(source, result.steps, snapshot, deps_attempted, restart_attempted, marker_attempted, prior_marker, service_snapshot)
            else:
                result.rollback = True
                if snapshot is not None:
                    try:
                        self._restore_dependencies(snapshot)
                    except Exception:
                        result.rollback = False
            result.message = failure + ("; previous version restored" if result.rollback else "; rollback incomplete, manual recovery is required")
            log.warning("update failed (%s), rollback %s", type(exc).__name__, "completed" if result.rollback else "incomplete")
            return result
        finally:
            if recovery_files is not None and not supervisor_queued:
                self._discard_supervision(recovery_files)
            if stage is not None:
                cleanup = asyncio.create_task(self._remove_source_stage(stage))
                cancelled = False
                while not cleanup.done():
                    try:
                        await asyncio.shield(cleanup)
                    except asyncio.CancelledError:
                        cancelled = True
                cleanup.result()
                if cancelled:
                    raise asyncio.CancelledError

    def marker(self, *, strict: bool = False) -> dict[str, Any]:
        path = self.marker_path
        directory = None
        try:
            directory = open_update_directory(path.parent)
            raw = update_supervisor.private_json(path, update_supervisor.MARKER_LIMIT)
            for key in ("pending", "supervisor_pending", "supervisor_confirmed"):
                if key in raw and type(raw[key]) is not bool:
                    raise update_supervisor.RecoveryError("invalid update marker status")
            if raw.get("supervisor_pending") and not raw.get("pending"):
                raise update_supervisor.RecoveryError("invalid update marker status")
            return raw
        except FileNotFoundError:
            return {}
        except (OSError, ValueError, TypeError, RecursionError, update_supervisor.RecoveryError):
            if strict:
                raise UpdateError("the existing update marker is invalid; recover the previous update first") from None
            return {}
        finally:
            if directory is not None:
                os.close(directory)

    def patch_marker(self, extra: dict[str, Any]) -> None:
        path = self.marker_path
        if not path.parent.is_dir():
            return
        try:
            directory = open_update_directory(path.parent, private=True)
            os.close(directory)
            with update_supervisor.marker_lock(path.parent):
                current = self.marker(strict=True)
                if current:
                    current.update(extra)
                    update_supervisor.private_json_write(path, current)
        except (OSError, ValueError, TypeError, UpdateError, update_supervisor.RecoveryError):
            return

    def write_marker(self, payload: dict[str, Any], required: bool = False) -> None:
        path = self.marker_path
        try:
            directory = open_update_directory(path.parent, create=True, private=True)
            os.close(directory)
            with update_supervisor.marker_lock(path.parent):
                self.marker(strict=True)
                update_supervisor.private_json_write(path, payload)
        except (OSError, ValueError, TypeError, UpdateError, update_supervisor.RecoveryError):
            if required:
                raise UpdateError("the update marker could not be saved") from None

    async def verify(self) -> dict[str, Any]:
        marker = self.marker(strict=True)
        if not marker or not marker.get("pending"):
            return {}
        target = str(marker.get("to", "") or "")
        try:
            info = await self.read()
        except UpdateError:
            return {}
        compiled, output = await self._compile()
        state = await self._unit_state()
        matched = not target or same_commit(info.commit, target)
        runtime_ready = False
        if compiled and matched:
            try:
                runtime_ready = await self._verify_runtime()
            except UpdateError:
                runtime_ready = False
        healthy = bool(compiled) and matched and runtime_ready and state in {"active", "activating"}
        if marker.get("supervisor_pending"):
            transaction = marker.get("supervisor_transaction")
            try:
                with update_supervisor.marker_lock(self.marker_path.parent):
                    current = self.marker()
                    if (current.get("supervisor_transaction") != transaction or current.get("to") != target
                            or not current.get("pending") or not current.get("supervisor_pending")):
                        return {}
                    current.update({"application_ready": healthy, "application_pid": os.getpid()})
                    update_supervisor.private_json_write(self.marker_path, current)
            except (OSError, ValueError, TypeError, update_supervisor.RecoveryError):
                return {}
            if not healthy:
                return {}
            deadline = time.monotonic() + update_supervisor.APP_TIMEOUT + 10
            while time.monotonic() < deadline:
                current = self.marker()
                if current.get("supervisor_transaction") != transaction or current.get("to") != target:
                    return {}
                if current.get("supervisor_confirmed") is True:
                    marker = current
                    break
                if not current.get("pending") or not current.get("supervisor_pending"):
                    return {}
                await asyncio.sleep(0.25)
            else:
                return {}
        handle = None
        for _ in range(40):
            try:
                handle = self._lock_install()
                break
            except UpdateError:
                await asyncio.sleep(0.25)
        if handle is None:
            return {}
        try:
            with update_supervisor.marker_lock(self.marker_path.parent):
                current = self.marker()
                if current.get("supervisor_transaction") != marker.get("supervisor_transaction") or current.get("to") != marker.get("to") or not current.get("pending") or current.get("supervisor_pending"):
                    return {}
                marker = current
                rolled_back = marker.get("supervisor_state") == "rolled_back"
                update_healthy = healthy and not rolled_back
                if update_healthy and marker.get("dependency_backup"):
                    try:
                        self._discard_dependency_backup(Path(str(marker["dependency_backup"])))
                        marker.pop("dependency_backup", None)
                    except (OSError, UpdateError):
                        log.warning("the previous Python runtime backup was not removed")
                marker.update({
                    "pending": False,
                    "healthy": update_healthy,
                    "state": state,
                    "verified": time.time(),
                    "commit": info.commit,
                    "subject": info.subject,
                    "branch": info.branch,
                    "repo": self.repo,
                    "output": "" if update_healthy else marker.get("output", "") if rolled_back else output or "runtime verification failed",
                })
                update_supervisor.private_json_write(self.marker_path, marker)
        except (OSError, ValueError, TypeError, update_supervisor.RecoveryError):
            return {}
        finally:
            os.close(handle)
        return marker
