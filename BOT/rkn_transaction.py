from __future__ import annotations

import fcntl
import json
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path
from typing import Any

from . import antiddos
from .private_fs import open_owned_directory

CACHE_NAME = "rkn_sources_cache.json"
LOCK_NAME = ".rkn-update.lock"
PENDING_NAME = ".rkn-cache-pending"
PENDING_PREFIX = b"OBHOD RKN cache pending\n"


def _read_private(path: Path, maximum: int) -> bytes | None:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or info.st_mode & 0o077 or info.st_size > maximum):
            raise antiddos.DDoSerror("RKN source cache is not a trusted private file")
        with os.fdopen(descriptor, "rb", closefd=False) as handle:
            body = handle.read(maximum + 1)
        if len(body) > maximum:
            raise antiddos.DDoSerror("RKN source cache is invalid")
        return body
    finally:
        os.close(descriptor)


def _read_cache(path: Path) -> bytes | None:
    body = _read_private(path, 32 * antiddos.MAX_RKN_BYTES)
    if body is not None and not isinstance(json.loads(body), dict):
        raise antiddos.DDoSerror("RKN source cache is invalid")
    return body


def _write_file(path: Path, body: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(body)
        handle.flush()
        os.fsync(handle.fileno())


def _lock(directory: int, exclusive: bool) -> int:
    descriptor = os.open(LOCK_NAME, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                or info.st_mode & 0o077 or info.st_size != 0):
            raise antiddos.DDoSerror("RKN update lock is not trusted")
        try:
            fcntl.flock(descriptor, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise antiddos.DDoSerror("another RKN source update is running") from None
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def read_committed_cache(state_dir: Path) -> dict[str, Any]:
    directory = lock = None
    try:
        directory = open_owned_directory(state_dir, reject_shared=True)
        lock = _lock(directory, False)
        if os.path.lexists(state_dir / PENDING_NAME):
            return {}
        body = _read_cache(state_dir / CACHE_NAME)
        return json.loads(body) if body is not None else {}
    except (OSError, ValueError, UnicodeError, antiddos.DDoSerror):
        return {}
    finally:
        if lock is not None:
            os.close(lock)
        if directory is not None:
            os.close(directory)


def active_sources(policy: antiddos.Policy) -> list[str]:
    urls = list(dict.fromkeys([*(url for _, url in antiddos.RKN_SOURCES), *policy.custom_sources]))
    return [url for url in urls if url not in set(policy.disabled_sources)]


def policy_matches(left: antiddos.Policy, right: antiddos.Policy) -> bool:
    return not antiddos.firewall_policy_differs(left, right) and (left.custom_sources, left.disabled_sources) == (right.custom_sources, right.disabled_sources)


def verify_status(status: antiddos.Status, policy: antiddos.Policy, digest: str = "", counts: tuple[int, int] | None = None) -> str:
    observed = status.policy_sha256
    if (not status.installed or not status.enabled or not status.rkn_enabled or not status.table
            or status.table_inspection != "present" or status.transaction_state != "none"
            or status.saved_policy_consistency != "matched" or status.live_rate_consistency != "matched" or status.live_rkn_consistency != "matched"
            or antiddos.firewall_policy_differs(policy, status.policy) or not re.fullmatch(r"[0-9a-f]{64}", observed)
            or (digest and observed != digest) or (counts is not None and counts != (status.rkn_v4_count, status.rkn_v6_count))):
        raise antiddos.DDoSerror("firewall policy or source application could not be confirmed")
    return observed


class SourceUpdate:
    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        self.cache = state_dir / CACHE_NAME
        self.pending = state_dir / PENDING_NAME
        self.directory: int | None = None
        self.lock: int | None = None
        self.temp: Path | None = None
        self.previous: bytes | None = None
        self.stage: Path | None = None
        self.backup: Path | None = None
        self.replaced = False
        self.accepted = False
        self.pending_created = False

    def __enter__(self) -> "SourceUpdate":
        try:
            self.directory = open_owned_directory(self.state_dir, reject_shared=True)
            self.lock = _lock(self.directory, True)
            self._recover()
            self.previous = _read_cache(self.cache)
            self.temp = Path(tempfile.mkdtemp(prefix=".rkn-stage-", dir=self.state_dir))
            self.stage = self.temp / CACHE_NAME
            self.backup = self.temp / "previous.json"
            if self.previous is not None:
                _write_file(self.stage, self.previous)
                _write_file(self.backup, self.previous)
            return self
        except BaseException:
            self._close()
            raise

    def _recover(self) -> None:
        assert self.directory is not None
        marker = _read_private(self.pending, 32 * antiddos.MAX_RKN_BYTES + 128)
        if marker is None:
            return
        if marker == PENDING_PREFIX + b"absent\n":
            previous = None
        elif marker.startswith(PENDING_PREFIX + b"previous\n"):
            previous = marker[len(PENDING_PREFIX + b"previous\n"):]
            if not isinstance(json.loads(previous), dict):
                raise antiddos.DDoSerror("RKN cache recovery marker is invalid; inspect existing protection")
        else:
            raise antiddos.DDoSerror("RKN cache recovery marker is invalid; inspect existing protection")
        current = _read_cache(self.cache)
        if current != previous:
            if previous is None:
                self.cache.unlink(missing_ok=True)
            else:
                descriptor, name = tempfile.mkstemp(prefix=".rkn-recover-", dir=self.state_dir)
                recovery = Path(name)
                try:
                    with os.fdopen(descriptor, "wb") as handle:
                        handle.write(previous)
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(recovery, self.cache)
                finally:
                    recovery.unlink(missing_ok=True)
            os.fsync(self.directory)
        self.pending.unlink()
        os.fsync(self.directory)

    def _close(self, preserve: bool = False) -> None:
        try:
            if self.temp is not None and not preserve:
                shutil.rmtree(self.temp)
        finally:
            if self.lock is not None:
                os.close(self.lock)
                self.lock = None
            if self.directory is not None:
                os.close(self.directory)
                self.directory = None

    def fetch(self, policy: antiddos.Policy, extra: list[str], timeout: float = 10.0) -> tuple[list[str], list[str], int, list[str]]:
        assert self.stage is not None
        return antiddos.fetch_rkn_subnets(custom_sources=policy.custom_sources, disabled_sources=policy.disabled_sources,
                                         extra_protected=extra, timeout=timeout, cache_path=self.stage)

    def validate(self, policy: antiddos.Policy, extra: list[str], v4: list[str], v6: list[str], count: int, errors: list[str]) -> None:
        assert self.stage is not None
        urls = active_sources(policy)
        if errors or not urls or count != len(urls):
            raise antiddos.DDoSerror("RKN feed update was incomplete; existing protection retained")
        body = _read_cache(self.stage)
        if body is None:
            raise antiddos.DDoSerror("RKN candidate cache was not written; existing protection retained")
        candidate = json.loads(body)
        networks = []
        for url in urls:
            item = candidate.get(url)
            if (not isinstance(item, dict) or item.get("error") or not isinstance(item.get("v4"), list)
                    or not isinstance(item.get("v6"), list) or type(item.get("updated_at")) is not int or item["updated_at"] <= 0):
                raise antiddos.DDoSerror("RKN candidate cache is incomplete; existing protection retained")
            networks.extend(item["v4"])
            networks.extend(item["v6"])
        checked = antiddos.sanitize_rkn_networks(networks, extra_protected=extra)
        if not any(checked) or checked != (v4, v6):
            raise antiddos.DDoSerror("RKN candidate could not be verified; existing protection retained")

    def prepare(self) -> None:
        assert self.stage is not None and self.directory is not None
        if _read_cache(self.cache) != self.previous or _read_cache(self.stage) is None:
            raise antiddos.DDoSerror("RKN cache changed during update; existing protection retained")
        descriptor = os.open(self.stage, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        marker = PENDING_PREFIX + (b"absent\n" if self.previous is None else b"previous\n" + self.previous)
        _write_file(self.pending, marker)
        self.pending_created = True
        os.fsync(self.directory)
        os.replace(self.stage, self.cache)
        self.replaced = True
        os.fsync(self.directory)

    def commit(self) -> None:
        self.accepted = True
        if self.pending_created:
            try:
                self.pending.unlink()
                assert self.directory is not None
                os.fsync(self.directory)
                self.pending_created = False
            except OSError:
                raise antiddos.DDoSerror("RKN source apply confirmed, but pending cache cleanup is unconfirmed") from None

    def __exit__(self, exc_type, exc, traceback) -> None:
        preserve = False
        try:
            if self.replaced and not self.accepted:
                assert self.backup is not None and self.directory is not None
                if self.previous is None:
                    self.cache.unlink(missing_ok=True)
                else:
                    os.replace(self.backup, self.cache)
                os.fsync(self.directory)
            if self.pending_created and not self.accepted:
                self.pending.unlink()
                assert self.directory is not None
                os.fsync(self.directory)
                self.pending_created = False
        except OSError:
            preserve = True
            raise antiddos.DDoSerror("RKN cache rollback could not be confirmed; inspect existing protection") from None
        finally:
            self._close(preserve)
