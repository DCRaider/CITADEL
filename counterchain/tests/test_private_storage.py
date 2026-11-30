"""Filesystem confidentiality boundary for passive evidence databases."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from counterchain.artex_attribution import AttributionDossierStore, AttributionError
from counterchain.lab_store import LabStore, LabStoreError
from counterchain.private_storage import PrivateStorageError, ensure_private_sqlite_file


class PrivateStorageTests(unittest.TestCase):
    def test_existing_db_requires_service_owned_directory_and_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory) / "private"
            parent.mkdir(mode=0o700)
            db = parent / "events.sqlite"
            db.write_bytes(b"SQLite placeholder")
            db.chmod(0o600)
            ensure_private_sqlite_file(db, create=False)
            with patch("counterchain.private_storage.os.geteuid",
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

            with patch("counterchain.private_storage.Path.lstat",
                       foreign_file_lstat):
                with self.assertRaisesRegex(
                    PrivateStorageError, "service-owned, private and regular"
                ):
                    ensure_private_sqlite_file(db, create=False)

    def test_public_parent_rejected_under_permissive_umask(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            public = Path(directory)
            public.chmod(0o755)
            previous = os.umask(0o022)
            try:
                with self.assertRaises(LabStoreError) as lab_error:
                    LabStore(public / "lab.sqlite", security_domain="lab-test")
                with self.assertRaises(AttributionError) as dossier_error:
                    AttributionDossierStore(public / "identity.sqlite",
                                            security_domain="mission-test")
            finally:
                os.umask(previous)
            self.assertEqual(lab_error.exception.code, "storage")
            self.assertEqual(dossier_error.exception.code, "storage")
            self.assertEqual(list(public.glob("*.sqlite")), [])

    def test_new_private_parent_and_files_survive_umask_022(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            root.chmod(0o755)
            private = root / "private"
            previous = os.umask(0o022)
            try:
                lab_path = private / "lab.sqlite"
                identity_path = private / "identity.sqlite"
                lab = LabStore(lab_path, security_domain="lab-test")
                dossier = AttributionDossierStore(identity_path,
                                                  security_domain="mission-test")
            finally:
                os.umask(previous)
            self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o700)
            for path in (lab_path, identity_path):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(lab.list_runs()["total"], 0)
            self.assertEqual(dossier.get_dossier("case-test")["observation_count"], 0)
            self.assertEqual(LabStore(lab_path, security_domain="lab-test",
                                      read_only=True).list_runs()["total"], 0)
            self.assertEqual(AttributionDossierStore(
                identity_path, security_domain="mission-test", read_only=True
            ).get_dossier("case-test")["observation_count"], 0)

            private.chmod(0o755)
            with self.assertRaises(LabStoreError) as lab_error:
                lab.list_runs()
            with self.assertRaises(AttributionError) as dossier_error:
                dossier.get_dossier("case-test")
            self.assertEqual(lab_error.exception.code, "storage")
            self.assertEqual(dossier_error.exception.code, "storage")


if __name__ == "__main__":
    unittest.main()
