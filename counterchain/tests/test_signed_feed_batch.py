"""Offline feed admission must fail before creating a case DB on bad input."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from counterchain.core import CounterChain
from counterchain.signed_feed_batch import (
    SignedFeedError, _canonical_unsigned, _private_read,
    import_signed_batch, sign_batch,
)


POLICY = {
    "schema_version": "1.0", "security_domain": "mission-a",
    "feed_id": "waf-prod", "source": "splunk-waf",
    "source_index": "waf-index", "source_type": "http-access",
    "mapping_version": "norm-v1",
}
KEY = bytes.fromhex("9b" * 32)


class SignedFeedBatchTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.db = self.base / "cases.sqlite"
        self.policy_path = self.base / "policy.json"
        self.key_path = self.base / "key.hex"
        self.batch_path = self.base / "batch.json"
        self._write(self.policy_path, POLICY)
        self.key_path.write_text(KEY.hex() + "\n", encoding="ascii")
        self.key_path.chmod(0o600)

    def _write(self, path: Path, value: object) -> None:
        path.write_text(json.dumps(value, sort_keys=True), encoding="utf-8")
        path.chmod(0o600)

    def _events(self) -> list[dict]:
        rows = []
        for case in range(10):
            for path in range(10):
                event_id = f"waf-prod:{case:02d}:{path:02d}"
                rows.append({
                    "event_id": event_id,
                    "timestamp": f"2026-11-28T12:{case:02d}:{path:02d}Z",
                    "event_type": "web_request", "source_ip": "192.0.2.10",
                    "target": f"portal-{case:02d}.example.test", "path": f"/route/{path}",
                    "source": POLICY["source"],
                    "source_index": POLICY["source_index"],
                    "source_type": POLICY["source_type"],
                    "query_version": POLICY["mapping_version"],
                    "raw_ref": f"splunk-export:{event_id}",
                    "source_record_sha256": hashlib.sha256(event_id.encode()).hexdigest(),
                    "http_status": 200,
                })
        return rows

    def _resign(self, bundle: dict) -> None:
        manifest = bundle["manifest"]
        manifest["hmac_sha256"] = hmac.new(
            KEY, _canonical_unsigned(manifest, bundle["events"]), hashlib.sha256
        ).hexdigest()

    def _import(self) -> dict:
        return import_signed_batch(self.db, self.policy_path,
                                   self.key_path, self.batch_path)

    def test_multiple_cases_and_idempotent_replay(self) -> None:
        self._write(self.batch_path, sign_batch(POLICY, "batch-001", self._events(), KEY))
        first = self._import()
        self.assertEqual((first["accepted"], first["duplicates"]), (100, 0))
        cases = CounterChain(self.db, security_domain="mission-a").list_incidents(limit=100)
        self.assertEqual(cases["total"], 10)
        second = self._import()
        self.assertEqual((second["accepted"], second["duplicates"]), (0, 100))
        self.assertEqual(second["batch_id"], "batch-001")

    def test_tamper_and_cross_feed_records_fail_before_db_creation(self) -> None:
        signed = sign_batch(POLICY, "batch-002", self._events(), KEY)
        signed["events"][0]["path"] = "/tampered"
        self._write(self.batch_path, signed)
        with self.assertRaisesRegex(SignedFeedError, "authentication failed"):
            self._import()
        self.assertFalse(self.db.exists())

        # Even a collector with the right key cannot claim another feed's
        # index or security domain through a source-supplied event/manifest.
        signed["events"][0]["source_index"] = "other-feed-index"
        self._resign(signed)
        self._write(self.batch_path, signed)
        with self.assertRaisesRegex(SignedFeedError, "source_index differs"):
            self._import()
        self.assertFalse(self.db.exists())
        signed["events"][0]["source_index"] = POLICY["source_index"]
        signed["manifest"]["security_domain"] = "mission-b"
        self._resign(signed)
        self._write(self.batch_path, signed)
        with self.assertRaisesRegex(SignedFeedError, "security_domain differs"):
            self._import()
        self.assertFalse(self.db.exists())

    def test_private_key_and_strict_json_are_required(self) -> None:
        self._write(self.batch_path, sign_batch(POLICY, "batch-003", self._events(), KEY))
        self.key_path.chmod(0o644)
        with self.assertRaisesRegex(SignedFeedError, "mode-0600"):
            self._import()
        self.assertFalse(self.db.exists())
        self.key_path.chmod(0o600)
        self.batch_path.write_text('{"manifest":{},"events":[],"events":[]}',
                                   encoding="utf-8")
        self.batch_path.chmod(0o600)
        with self.assertRaisesRegex(SignedFeedError, "Duplicate JSON key"):
            self._import()
        self.assertFalse(self.db.exists())

    def test_batch_symlink_and_permissive_directory_are_denied(self) -> None:
        bundle = sign_batch(POLICY, "batch-004", self._events(), KEY)
        other = self.base / "other.json"
        self._write(other, bundle)
        self.batch_path.symlink_to(other)
        with self.assertRaises(SignedFeedError):
            self._import()
        self.assertFalse(self.db.exists())
        self.batch_path.unlink()
        self._write(self.batch_path, bundle)
        self.base.chmod(0o755)
        with self.assertRaisesRegex(SignedFeedError, "directory must be service-owned and mode 0700"):
            self._import()
        self.assertFalse(self.db.exists())

    def test_feed_inputs_require_service_ownership_and_nonblocking_open(self) -> None:
        with patch("counterchain.signed_feed_batch.os.geteuid",
                   return_value=os.geteuid() + 1):
            with self.assertRaisesRegex(SignedFeedError, "directory must be service-owned"):
                _private_read(self.key_path, 256, "Feed key")

        real_fstat = os.fstat

        def foreign_file_fstat(fd: int):
            info = real_fstat(fd)
            if stat.S_ISREG(info.st_mode):
                fields = list(info)
                fields[4] = os.geteuid() + 1
                return os.stat_result(fields)
            return info

        with patch("counterchain.signed_feed_batch.os.fstat",
                   side_effect=foreign_file_fstat):
            with self.assertRaisesRegex(SignedFeedError, "service-owned regular"):
                _private_read(self.key_path, 256, "Feed key")

        fifo = self.base / "blocked.fifo"
        os.mkfifo(fifo, 0o600)
        child = subprocess.run(
            [sys.executable, "-c",
             "from pathlib import Path; from counterchain.signed_feed_batch import _private_read; "
             f"_private_read(Path({str(fifo)!r}), 256, 'Feed batch')"],
            cwd=Path(__file__).resolve().parents[2],
            capture_output=True, text=True, timeout=3,
        )
        self.assertNotEqual(child.returncode, 0)
        self.assertIn("service-owned regular", child.stderr)


if __name__ == "__main__":
    unittest.main()
