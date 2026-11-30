"""BoundaryWatch SQLite stays private on shared local hosts."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from boundarywatch.core import BoundaryWatch, BoundaryWatchError
from boundarywatch.private_storage import PrivateStorageError, ensure_private_sqlite_file


class PrivateStorageTests(unittest.TestCase):
    def test_existing_db_requires_service_owned_directory_and_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory) / "private"
            parent.mkdir(mode=0o700)
            db = parent / "posture.sqlite"
            db.write_bytes(b"SQLite placeholder")
            db.chmod(0o600)
            ensure_private_sqlite_file(db, create=False)
            with patch("boundarywatch.private_storage.os.geteuid",
                       return_value=os.geteuid() + 1):
                with self.assertRaisesRegex(
                    PrivateStorageError, "service-owned and private"
                ):
                    ensure_private_sqlite_file(db, create=False)

            real_lstat = Path.lstat

            def foreign_file_lstat(path: Path):
                info = real_lstat(path)
                if path == db:
                    fields = list(info)
                    fields[4] = os.geteuid() + 1
                    return os.stat_result(fields)
                return info

            with patch("boundarywatch.private_storage.Path.lstat",
                       foreign_file_lstat):
                with self.assertRaisesRegex(
                    PrivateStorageError, "service-owned, private and regular"
                ):
                    ensure_private_sqlite_file(db, create=False)

    def test_public_parent_is_rejected_under_umask_022(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            parent.chmod(0o755)
            old = os.umask(0o022)
            try:
                with self.assertRaises(BoundaryWatchError) as error:
                    BoundaryWatch(parent / "posture.sqlite",
                                  security_domain="mission-test")
            finally:
                os.umask(old)
            self.assertEqual(error.exception.code, "storage")
            self.assertFalse((parent / "posture.sqlite").exists())

    def test_new_private_parent_and_file_are_checked_on_each_open(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o755)
            parent = root / "private"
            path = parent / "posture.sqlite"
            old = os.umask(0o022)
            try:
                store = BoundaryWatch(path, security_domain="mission-test")
            finally:
                os.umask(old)
            self.assertEqual(stat.S_IMODE(parent.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(store.list_findings()["total"], 0)
            self.assertEqual(BoundaryWatch(
                path, security_domain="mission-test", read_only=True
            ).list_findings()["total"], 0)
            parent.chmod(0o755)
            with self.assertRaises(BoundaryWatchError) as error:
                store.list_findings()
            self.assertEqual(error.exception.code, "storage")


if __name__ == "__main__":
    unittest.main()
