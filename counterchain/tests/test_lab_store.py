"""Boundary tests for passive, domain-separated lab evidence capture."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from counterchain.lab_store import CATEGORIES, LabStore, LabStoreError


def capture_hash(observations: list[dict]) -> str:
    canonical = json.dumps(observations, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class LabStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.db = Path(self.directory.name) / "lab.sqlite"
        self.store = LabStore(self.db, security_domain="lab-exercise")
        self.start = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)

    def observation(self, event_id: str, category: str = "surface_probe",
                    minute: int = 1) -> dict:
        return {
            "event_id": event_id,
            "timestamp": (self.start + timedelta(minutes=minute)).isoformat().replace(
                "+00:00", "Z"),
            "category": category,
            "actor": "",
            "target": "portal.example.test",
            "outcome": "blocked",
            "source_ref": f"sensor:{event_id}",
            "source_record_sha256": hashlib.sha256(event_id.encode()).hexdigest(),
        }

    def manifest(self, run_id: str, observations: list[dict]) -> dict:
        return {
            "run_id": run_id,
            "scenario_id": "defensive-exercise-1",
            "source_kind": "synthetic",
            "source_revision": "fixture-v1",
            "collector_id": "lab-collector",
            "authorization_ref": "training-approved",
            "started_at": self.start.isoformat().replace("+00:00", "Z"),
            "ended_at": (self.start + timedelta(minutes=10)).isoformat().replace(
                "+00:00", "Z"),
            "scope_targets": ["portal.example.test"],
            "capture_sha256": capture_hash(observations),
            "expected_event_count": len(observations),
        }

    def test_ingest_replay_summary_and_order(self) -> None:
        observations = [self.observation("lab:1", "surface_probe", 2),
                        self.observation("lab:2", "identity_access", 1)]
        manifest = self.manifest("run-1", observations)
        result = self.store.ingest_run(manifest, observations)
        self.assertEqual((result["accepted"], result["idempotent_replay"]), (2, False))
        self.assertEqual(result["attribution"], "not_inferred")
        replay = self.store.ingest_run(manifest, observations)
        self.assertEqual((replay["accepted"], replay["idempotent_replay"]), (0, True))

        run = self.store.get_run("run-1")
        self.assertEqual([item["event_id"] for item in run["observations"]],
                         ["lab:1", "lab:2"])
        self.assertEqual(run["capture_validation"], "internal_consistency_only")
        self.assertEqual(run["manifest"], manifest)
        self.assertTrue(all(item["provenance_status"] == "source_supplied_unverified"
                            for item in run["observations"]))
        stages = {stage["stage_id"]: stage["status"] for stage in run["summary"]["stages"]}
        self.assertEqual(stages["surface_probe"], "observed")
        self.assertEqual(stages["identity_access"], "observed")
        self.assertEqual(stages["egress_connection"], "unknown")
        self.assertEqual(len(stages), len(CATEGORIES))
        self.assertEqual(self.store.list_runs()["total"], 1)

    def test_zero_event_run_and_pagination(self) -> None:
        empty: list[dict] = []
        self.store.ingest_run(self.manifest("run-empty", empty), empty)
        self.store.ingest_run(self.manifest("run-second", [self.observation("lab:2")]),
                              [self.observation("lab:2")])
        summary = self.store.get_run("run-empty")["summary"]
        self.assertTrue(all(stage["status"] == "unknown" for stage in summary["stages"]))
        first = self.store.list_runs(limit=1)
        self.assertEqual(first["total"], 2)
        self.assertEqual(first["next_offset"], 1)
        self.assertEqual(len(self.store.list_runs(offset=1, limit=1)["runs"]), 1)

    def test_digest_schema_and_time_fail_closed(self) -> None:
        observation = self.observation("lab:1")
        observations = [observation]
        manifest = self.manifest("run-invalid", observations)
        cases = [
            (dict(manifest, capture_sha256="0" * 64), observations, "capture_mismatch"),
            (dict(manifest, expected_event_count=2), observations, "invalid_manifest"),
            (dict(manifest, source_kind=[]), observations, "invalid_manifest"),
            (manifest, [dict(observation, payload="run commands")], "invalid_observation"),
            (manifest, [dict(observation, timestamp="2026-11-28T12:01:00+01:00")],
             "invalid_observation"),
            (manifest, [dict(observation, timestamp="2026-11-28T12:11:00Z")],
             "invalid_observation"),
            (manifest, [dict(observation, target="outside.example.test")],
             "invalid_observation"),
            (manifest, [observation] * 257, "invalid_observation"),
        ]
        for bad_manifest, bad_observations, expected_code in cases:
            with self.subTest(expected_code=expected_code, bad=bad_manifest != manifest):
                with self.assertRaises(LabStoreError) as error:
                    self.store.ingest_run(bad_manifest, bad_observations)
                self.assertEqual(error.exception.code, expected_code)
                self.assertEqual(self.store.list_runs()["total"], 0)

    def test_run_and_event_conflicts_do_not_partially_insert(self) -> None:
        original = [self.observation("shared")]
        self.store.ingest_run(self.manifest("run-first", original), original)
        changed_manifest = dict(self.manifest("run-first", original), source_revision="fixture-v2")
        with self.assertRaises(LabStoreError) as same_run:
            self.store.ingest_run(changed_manifest, original)
        self.assertEqual(same_run.exception.code, "run_conflict")

        second = [self.observation("new"), self.observation("shared")]
        with self.assertRaises(LabStoreError) as reused_event:
            self.store.ingest_run(self.manifest("run-second", second), second)
        self.assertEqual(reused_event.exception.code, "event_conflict")
        self.assertEqual(self.store.list_runs()["total"], 1)
        with self.assertRaises(LabStoreError) as absent:
            self.store.get_run("run-second")
        self.assertEqual(absent.exception.code, "not_found")
        with sqlite3.connect("file:" + str(self.db) + "?mode=ro", uri=True) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM observations").fetchone()[0], 1)

    def test_read_only_domain_and_unbound_database(self) -> None:
        self.store.ingest_run(self.manifest("run-first", []), [])
        reader = LabStore(self.db, security_domain="lab-exercise", read_only=True)
        self.assertEqual(reader.list_runs()["total"], 1)
        with self.assertRaises(LabStoreError) as blocked:
            reader.ingest_run(self.manifest("run-other", []), [])
        self.assertEqual(blocked.exception.code, "read_only")
        for read_only in (False, True):
            with self.assertRaises(LabStoreError) as wrong_domain:
                LabStore(self.db, security_domain="lab-other", read_only=read_only)
            self.assertEqual(wrong_domain.exception.code, "domain_mismatch")
        with self.assertRaises(LabStoreError) as nonlab:
            LabStore(Path(self.directory.name) / "wrong.sqlite", security_domain="mission")
        self.assertEqual(nonlab.exception.code, "invalid_args")

        legacy = Path(self.directory.name) / "unbound.sqlite"
        with sqlite3.connect(legacy) as db:
            db.execute("CREATE TABLE existing(id INTEGER)")
        # sqlite3.connect uses the process umask; CI may create this fixture
        # as 0644. Keep it private so this assertion tests domain binding.
        legacy.chmod(0o600)
        with self.assertRaises(LabStoreError) as unbound:
            LabStore(legacy, security_domain="lab-exercise")
        self.assertEqual(unbound.exception.code, "domain_mismatch")

        symlink = Path(self.directory.name) / "linked.sqlite"
        symlink.symlink_to(self.db)
        with self.assertRaises(LabStoreError) as linked:
            LabStore(symlink, security_domain="lab-exercise")
        self.assertEqual(linked.exception.code, "invalid_args")

    def test_stored_observation_change_is_not_reported_as_valid_capture(self) -> None:
        observations = [self.observation("lab:original")]
        self.store.ingest_run(self.manifest("run-original", observations), observations)
        altered = dict(observations[0], outcome="success")
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE observations SET payload_json=? WHERE event_id=?",
                       (json.dumps(altered, sort_keys=True, separators=(",", ":"),
                                   ensure_ascii=False), "lab:original"))
        with self.assertRaises(LabStoreError) as changed:
            self.store.get_run("run-original")
        self.assertEqual(changed.exception.code, "storage")

    def test_valid_large_capture_remains_readable_with_https_envelope(self) -> None:
        target = "😀" * 200

        def wide_observations(actor_length: int) -> list[dict]:
            return [
                dict(self.observation(f"wide-{index:03d}"), actor="😀" * actor_length,
                     target=target, source_ref="😀" * 512)
                for index in range(256)
            ]

        accepted = wide_observations(100)
        manifest = dict(self.manifest("run-wide", accepted), scope_targets=[target])
        self.store.ingest_run(manifest, accepted)
        response_bytes = json.dumps(
            {"result": self.store.get_run("run-wide")}, ensure_ascii=False,
            separators=(",", ":")
        ).encode("utf-8")
        self.assertLess(len(response_bytes), 1_048_576)

        too_large = wide_observations(110)
        rejected_manifest = dict(self.manifest("run-too-wide", too_large),
                                 scope_targets=[target])
        with self.assertRaises(LabStoreError) as rejected:
            self.store.ingest_run(rejected_manifest, too_large)
        self.assertEqual(rejected.exception.code, "invalid_observation")
        self.assertEqual(self.store.list_runs()["total"], 1)


if __name__ == "__main__":
    unittest.main()
