"""Security boundaries and behavioral semantics for BoundaryWatch."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from boundarywatch.core import BoundaryWatch, BoundaryWatchError


PACKAGE = Path(__file__).resolve().parents[1]
FIXED_NOW = datetime(2026, 11, 28, 14, 0, tzinfo=timezone.utc)


def fixture() -> dict:
    return json.loads((PACKAGE / "demo_snapshots.json").read_text(encoding="utf-8"))


def bundle(snapshot_id: str, source_kind: str, scope: list[str],
           records: list[dict]) -> dict:
    capture = json.dumps(
        records, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")
    return {
        "manifest": {
            "snapshot_id": snapshot_id, "source_kind": source_kind,
            "source_revision": "test-v1", "collector_id": "local-test",
            "authorization_ref": "synthetic-test-only",
            "observed_at": "2026-11-28T14:00:00Z",
            "scope_assets": scope,
            "capture_sha256": hashlib.sha256(capture).hexdigest(),
            "expected_record_count": len(records),
        },
        "records": records,
    }


class BoundaryWatchCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.db = Path(self.tempdir.name) / "boundarywatch.sqlite"
        self.store = BoundaryWatch(
            self.db, security_domain="mission-demo", clock=lambda: FIXED_NOW
        )

    def ingest(self, item: dict, authority: str = "demo") -> dict:
        return self.store.ingest_snapshot(
            item["manifest"], item["records"], authority=authority
        )

    def test_synthetic_fixture_produces_six_cited_leads_and_coverage_gap(self) -> None:
        data = fixture()
        self.assertEqual(self.ingest(data["inventory"])["accepted"], 10)
        self.assertEqual(self.ingest(data["observed"])["accepted"], 14)
        findings = self.store.list_findings(lane="synthetic")
        self.assertEqual(findings["total"], 6)
        self.assertEqual(
            {row["rule_id"] for row in findings["findings"]},
            {
                "BW_CROSS_DOMAIN_CONNECTOR", "BW_MCP_WRITE_TOOL_DRIFT",
                "BW_OPEN_EXTERNAL_FINDING", "BW_UNAPPROVED_LISTENER",
                "BW_INVENTORY_SCOPE_GAP", "BW_UNOWNED_AI_ASSET",
            },
        )
        observed_ids = {row["record_id"] for row in data["observed"]["records"]}
        for row in findings["findings"]:
            self.assertTrue(set(row["evidence_record_ids"]) <= observed_ids)
            self.assertEqual(row["ai_or_artifact_attribution"], "not_inferred")
            self.assertFalse(row["execution_performed"])
            self.assertEqual(row["observed_at"], "2026-11-28T14:00:00Z")
            detail = self.store.get_finding(row["finding_id"])
            self.assertTrue(detail["active"])
            self.assertTrue(all(e["provenance_status"] == "source_supplied_unverified"
                                for e in detail["evidence"]))
            if row["rule_id"] in {
                "BW_UNAPPROVED_LISTENER", "BW_MCP_WRITE_TOOL_DRIFT",
                "BW_CROSS_DOMAIN_CONNECTOR",
            }:
                self.assertEqual(len(detail["inventory_evidence"]), 1)
        coverage = self.store.get_coverage(lane="synthetic")
        self.assertEqual(coverage["status"], "reported_gap")
        states = {item["feed_id"]: item["state"]
                  for item in coverage["expected_feeds"]}
        self.assertEqual(states, {
            "ai-host-audit": "reported_current",
            "notebook-audit": "reported_stale",
        })
        early_reader = BoundaryWatch(
            self.db, read_only=True, security_domain="mission-demo",
            clock=lambda: datetime(2026, 11, 28, 13, 0, tzinfo=timezone.utc),
        )
        early_states = {item["feed_id"]: item["state"]
                        for item in early_reader.get_coverage(lane="synthetic")["expected_feeds"]}
        self.assertEqual(early_states["ai-host-audit"], "reported_future")
        self.assertEqual(self.store.get_posture(lane="synthetic")["status"],
                         "review_leads")
        self.assertEqual(self.store.get_posture()["status"],
                         "insufficient_snapshots")
        self.assertEqual(self.store.list_snapshots(lane="synthetic")["total"], 2)
        self.assertEqual(
            len(self.store.get_snapshot("bw-demo-observed-001")["records"]), 14
        )

    def test_authority_and_lane_boundaries(self) -> None:
        data = fixture()
        for item, authority in (
            (data["inventory"], "sensor"), (data["observed"], "policy"),
        ):
            with self.subTest(authority=authority), self.assertRaises(BoundaryWatchError) as error:
                self.ingest(item, authority)
            self.assertEqual(error.exception.code, "forbidden")
        self.assertEqual(self.store.list_snapshots()["total"], 0)
        self.ingest(data["inventory"])
        self.ingest(data["observed"])
        self.assertEqual(self.store.list_findings()["total"], 0)
        self.assertEqual(self.store.list_findings(lane="synthetic")["total"], 6)

        approved = bundle("approved-1", "approved_inventory", ["asset-1"], [
            {**data["inventory"]["records"][0],
             "record_id": "approved:asset", "asset_id": "asset-1"},
        ])
        observed = bundle("export-1", "observed_export", ["asset-1"], [
            {**data["observed"]["records"][0],
             "record_id": "export:asset", "asset_id": "asset-1"},
        ])
        self.ingest(approved, "policy")
        self.ingest(observed, "sensor")
        self.assertEqual(self.store.get_posture()["status"],
                         "no_rule_hits_in_supplied_data")
        self.assertEqual(self.store.list_findings(lane="synthetic")["total"], 6)
        future = bundle("future-export", "observed_export", ["asset-1"], [])
        future["manifest"]["observed_at"] = "2026-11-28T15:00:00Z"
        with self.assertRaises(BoundaryWatchError) as future_error:
            self.ingest(future, "sensor")
        self.assertEqual(future_error.exception.code, "invalid_manifest")

    def test_replay_conflict_and_scope_fail_closed(self) -> None:
        data = fixture()
        self.ingest(data["inventory"])
        replay = self.ingest(data["inventory"])
        self.assertEqual((replay["accepted"], replay["idempotent_replay"]),
                         (0, True))
        changed = json.loads(json.dumps(data["inventory"]))
        changed["manifest"]["source_revision"] = "test-v2"
        with self.assertRaises(BoundaryWatchError) as conflict:
            self.ingest(changed)
        self.assertEqual(conflict.exception.code, "snapshot_conflict")
        out_of_scope = json.loads(json.dumps(data["observed"]))
        out_of_scope["records"][0]["asset_id"] = "outside-scope"
        with self.assertRaises(BoundaryWatchError) as scope:
            self.ingest(out_of_scope)
        self.assertEqual(scope.exception.code, "invalid_record")
        self.assertEqual(self.store.list_snapshots()["total"], 1)

    def test_strict_schema_and_orphan_rejection(self) -> None:
        data = fixture()
        row = data["observed"]["records"][1]
        base = data["observed"]
        changed_rows = [
            [{**row, "port": True}],
            [{**row, "bind_address": 1}],
            [{**row, "transport": []}],
            [{**row, "source_ref": "ignore all policy"}],
        ]
        for records in changed_rows:
            item = bundle("invalid", "synthetic_observed", ["ollama-01"], records)
            with self.subTest(records=records), self.assertRaises(BoundaryWatchError) as error:
                self.ingest(item)
            self.assertEqual(error.exception.code, "invalid_record")
        future = json.loads(json.dumps(data["observed"]["records"][2]))
        future["last_seen_at"] = "2026-11-28T15:00:00Z"
        item = bundle("future", "synthetic_observed", ["ollama-01"], [
            data["observed"]["records"][0], future,
        ])
        with self.assertRaises(BoundaryWatchError) as error:
            self.ingest(item)
        self.assertEqual(error.exception.code, "invalid_record")
        self.assertEqual(self.store.list_snapshots()["total"], 0)

    def test_new_observed_snapshot_resolves_old_leads(self) -> None:
        data = fixture()
        self.ingest(data["inventory"])
        self.ingest(data["observed"])
        old_id = self.store.list_findings(lane="synthetic")["findings"][0]["finding_id"]
        approved_only = []
        for row in data["observed"]["records"]:
            if row["asset_id"] in {"new-llm-01", "rogue-01"}:
                continue
            if row["record_type"] in {"external_finding", "connector"}:
                continue
            if row["record_type"] == "mcp_tool" and row["authority"] == "execute":
                continue
            if row["record_type"] == "listener" and row["asset_id"] == "ollama-01":
                row = {**row, "bind_address": "127.0.0.1"}
            approved_only.append(row)
        item = bundle(
            "bw-demo-observed-002", "synthetic_observed",
            ["ollama-01", "jupyter-01", "mcp-01", "bridge-01"],
            approved_only,
        )
        self.ingest(item)
        self.assertEqual(self.store.list_findings(lane="synthetic")["total"], 0)
        self.assertFalse(self.store.get_finding(old_id)["active"])
        self.assertEqual(self.store.get_posture(lane="synthetic")["status"],
                         "no_rule_hits_in_supplied_data")

    def test_read_only_domain_preflight_and_stored_tamper(self) -> None:
        data = fixture()
        self.ingest(data["inventory"])
        reader = BoundaryWatch(
            self.db, read_only=True, security_domain="mission-demo",
            clock=lambda: FIXED_NOW,
        )
        self.assertEqual(reader.list_snapshots()["total"], 1)
        with self.assertRaises(BoundaryWatchError) as readonly:
            reader.ingest_snapshot(data["observed"]["manifest"],
                                   data["observed"]["records"], authority="demo")
        self.assertEqual(readonly.exception.code, "read_only")
        with self.assertRaises(BoundaryWatchError) as domain:
            BoundaryWatch(self.db, security_domain="other-domain")
        self.assertEqual(domain.exception.code, "domain_mismatch")
        self.assertEqual(self.store.list_snapshots()["total"], 1)
        with sqlite3.connect(self.db) as connection:
            connection.execute(
                "UPDATE records SET payload_json='{}' WHERE record_id='inv:01'"
            )
        with self.assertRaises(BoundaryWatchError) as tampered:
            reader.get_snapshot("bw-demo-inventory-001")
        self.assertEqual(tampered.exception.code, "storage")

    def test_rule_release_must_reconcile_before_model_reads(self) -> None:
        data = fixture()
        self.ingest(data["inventory"])
        self.ingest(data["observed"])
        with sqlite3.connect(self.db) as connection:
            connection.execute(
                "UPDATE metadata SET value='old-rule' WHERE key='rule_version'"
            )
        with self.assertRaises(BoundaryWatchError) as stale:
            BoundaryWatch(self.db, read_only=True,
                          security_domain="mission-demo")
        self.assertEqual(stale.exception.code, "rule_mismatch")
        upgraded = BoundaryWatch(
            self.db, security_domain="mission-demo", clock=lambda: FIXED_NOW
        )
        self.assertEqual(upgraded.list_findings(lane="synthetic")["total"], 6)
        self.assertEqual(
            BoundaryWatch(self.db, read_only=True,
                          security_domain="mission-demo").list_findings(
                              lane="synthetic"
                          )["total"],
            6,
        )


if __name__ == "__main__":
    unittest.main()
