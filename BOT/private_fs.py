from __future__ import annotations

import errno
import os
import stat
from pathlib import Path


SHARED_DIRECTORIES = frozenset({
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/media", "/mnt", "/opt",
    "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var", "/var/lib",
    "/var/log", "/var/cache", "/var/tmp", "/etc/systemd", "/usr/local", "/usr/local/bin", "/usr/local/etc",
})


def open_owned_directory(path: Path, *, create: bool = False, private: bool = False, reject_shared: bool = False) -> int:
    if not path.is_absolute() or not path.parts or any(part in {"..", "."} for part in path.parts[1:]):
        raise OSError(errno.EINVAL, "the directory path is not absolute and canonical")
    if reject_shared and str(path) in SHARED_DIRECTORIES:
        raise OSError(errno.EPERM, "the directory is shared system storage")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open("/", flags)
    try:
        if len(path.parts) == 1:
            raise OSError(errno.EPERM, "the root is not an update directory")
        for index, part in enumerate(path.parts[1:]):
            final = index == len(path.parts) - 2
            try:
                child = os.open(part, flags, dir_fd=descriptor)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700 if final and private else 0o755, dir_fd=descriptor)
                except FileExistsError:
                    pass
                child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            info = os.fstat(descriptor)
            trusted = info.st_uid in {0, os.geteuid()}
            writable = bool(info.st_mode & 0o022)
            sticky_parent = not final and bool(info.st_mode & stat.S_ISVTX)
            if not stat.S_ISDIR(info.st_mode) or not trusted or (writable and not sticky_parent):
                raise OSError(errno.EPERM, "the directory ownership or permissions are unsafe")
            if final:
                if info.st_uid != os.geteuid():
                    raise OSError(errno.EPERM, "the update directory is not owned by the updater")
                if private:
                    os.fchmod(descriptor, 0o700)
                    if os.fstat(descriptor).st_mode & 0o077:
                        raise OSError(errno.EPERM, "the update staging directory is not private")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise
