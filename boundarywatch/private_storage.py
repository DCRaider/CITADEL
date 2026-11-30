"""Private local SQLite path preparation for passive evidence stores.

The database and its parent directory must not be readable by other local
users. Keeping the parent private also protects transient SQLite sidecars.
This is a local filesystem boundary, not a substitute for host isolation.
"""

from __future__ import annotations

import os
from pathlib import Path
import stat


class PrivateStorageError(ValueError):
    """A SQLite path is unavailable or has unsafe local permissions."""


def ensure_private_sqlite_file(path: Path, *, create: bool) -> None:
    """Require a service-owned private parent and database; create at 0600.

    Call this again before opening an existing file so a path swap does not
    silently broaden access. The caller still checks its database domain.
    """
    parent = path.parent
    try:
        if parent.is_symlink():
            raise PrivateStorageError("Database directory must not be a symlink")
        if create:
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        parent_info = parent.stat()
        if (not stat.S_ISDIR(parent_info.st_mode)
                or stat.S_IMODE(parent_info.st_mode) & 0o077
                or parent_info.st_uid != os.geteuid()):
            raise PrivateStorageError("Database directory must be service-owned and private")
        if path.is_symlink():
            raise PrivateStorageError("Database file must not be a symlink")
        if create:
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            try:
                descriptor = os.open(path, flags, 0o600)
            except FileExistsError:
                pass
            else:
                try:
                    os.fchmod(descriptor, 0o600)
                finally:
                    os.close(descriptor)
        file_info = path.lstat()
        if (not stat.S_ISREG(file_info.st_mode)
                or stat.S_IMODE(file_info.st_mode) & 0o077
                or file_info.st_uid != os.geteuid()):
            raise PrivateStorageError("Database file must be service-owned, private and regular")
    except OSError as exc:
        raise PrivateStorageError("Private database storage is unavailable") from exc
