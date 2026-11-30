"""Security-boundary and workflow checks for the local CounterChain reference store."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import patch

from counterchain.core import (
    CounterChain, CounterChainError, MAX_CASE_RESPONSE_BYTES, REQUIRED_RECOVERY_CHECKS,
)


PACKAGE = Path(__file__).resolve().parents[1]


def rows(name: str) -> list[dict]:
    return [json.loads(line) for line in (PACKAGE / name).read_text(encoding="utf-8").splitlines()
            if line.strip()]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class CoreBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.db = Path(self.tempdir.name) / "cases.sqlite"
        self.chain = CounterChain(self.db, security_domain="mission-test")

    def _load(self) -> list[dict]:
        self.chain.ingest_events(rows("demo_benign_events.jsonl"))
        self.chain.ingest_events(rows("demo_events.jsonl"))
        incidents = self.chain.list_incidents()["incidents"]
        self.assertEqual(len(incidents), 2)
        return incidents

    def test_many_case_reconcile_keeps_times_and_priority(self) -> None:
        """One-pass finding aggregation preserves every case's visible state."""
        start = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
        events = []
        for case_number in range(30):
            for path_number in range(10):
                events.append({
                    "event_id": f"aggregate-{case_number:02d}-{path_number:02d}",
                    "timestamp": (start + timedelta(seconds=case_number * 120 + path_number))
                    .isoformat().replace("+00:00", "Z"),
                    "event_type": "web_request", "source_ip": "192.0.2.10",
                    "target": f"aggregate-{case_number:02d}.example.test",
                    "path": f"/path/{path_number}", "source": "synthetic-test",
                    "http_status": 200,
                })
        for offset in range(0, len(events), 100):
            self.chain.ingest_events(events[offset:offset + 100])

        burst = []
        for number in range(100):
            burst.append({
                "event_id": f"aggregate-medium-{number:03d}",
                "timestamp": (start + timedelta(days=1, seconds=number / 2))
                .isoformat().replace("+00:00", "Z"),
                "event_type": "web_request", "source_ip": "192.0.2.10",
                "target": "aggregate-medium.example.test",
                "path": f"/path/{number}", "source": "synthetic-test",
                "http_status": 404 if number < 50 else 200,
            })
        self.chain.ingest_events(burst)
        listing = self.chain.list_incidents(limit=100)
        self.assertEqual(listing["total"], 31)
        self.assertEqual(
            {priority: sum(row["review_priority"] == priority
                           for row in listing["incidents"])
             for priority in ("low", "medium")},
            {"low": 30, "medium": 1},
        )
        for summary in listing["incidents"]:
            case = self.chain.get_incident(summary["incident_id"])
            parsed = lambda value: datetime.fromisoformat(value.replace("Z", "+00:00"))
            self.assertEqual(parsed(case["first_seen"]),
                             min(parsed(item["start"]) for item in case["findings"]))
            self.assertEqual(parsed(case["last_seen"]),
                             max(parsed(item["end"]) for item in case["findings"]))
            self.assertEqual(case["review_priority"], summary["review_priority"])
            if summary["review_priority"] == "medium":
                self.assertEqual({item["rule_id"] for item in case["findings"]},
                                 {"WEB_PATH_DIVERSITY", "MSFT_WEB_PATH_4XX_BURST"})

    def test_replay_conflict_and_case_scoped_evidence(self) -> None:
        self._load()
        replay = self.chain.ingest_events(rows("demo_events.jsonl"))
        self.assertEqual((replay["accepted"], replay["duplicates"]), (0, 23))

        case = self.chain.get_incident(self.chain.list_incidents()["incidents"][0]["incident_id"])
        cited_id = case["findings"][0]["evidence_event_ids"][0]
        self.assertEqual(
            self.chain.get_evidence(case["incident_id"], [cited_id])["events"][0]["event_id"],
            cited_id,
        )
        with self.assertRaises(CounterChainError) as denied:
            self.chain.get_evidence(case["incident_id"], ["benign-web-01"])
        self.assertEqual(denied.exception.code, "not_found")

        changed = dict(rows("demo_events.jsonl")[0], target="other.example.test")
        with self.assertRaises(CounterChainError) as conflict:
            self.chain.ingest_events([changed])
        self.assertEqual(conflict.exception.code, "event_conflict")

    def test_coverage_is_unknown_even_with_heartbeat(self) -> None:
        self.chain.set_expected_feeds([
            {"feed_id": "waf", "source_name": "splunk", "event_type": "web_request",
             "expected_interval_seconds": 60},
            {"feed_id": "cloud", "source_name": "cloud_audit", "event_type": "cloud_api",
             "expected_interval_seconds": 60},
        ], "manifest-owner")
        self.chain.record_feed_heartbeat("waf", utc_now(), "pipeline-waf")
        self.chain.record_feed_heartbeat(
            "cloud", (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
            "pipeline-cloud")
        coverage = self.chain.get_coverage()
        states = {feed["feed_id"]: feed["heartbeat_state"]
                  for feed in coverage["expected_feeds"]}
        self.assertEqual(coverage["status"], "unknown")
        self.assertEqual(states, {"waf": "observed", "cloud": "stale"})

    def test_response_and_recovery_remain_attested(self) -> None:
        incident_id = self._load()[0]["incident_id"]
        response_card = next(card for card in self.chain.get_incident(incident_id)["action_cards"]
                             if card["phase"] == "respond")
        with self.assertRaises(CounterChainError):
            self.chain.record_recovery_check(incident_id, REQUIRED_RECOVERY_CHECKS[0],
                                             True, "verifier", "evidence:1", utc_now())
        decision = self.chain.record_response_decision(
            incident_id, "respond_review_access", "approve", "approver", "demo",
            expected_proposal_revision=response_card["proposal_revision"],
            expected_idempotency_key=response_card["idempotency_key"])
        self.assertFalse(decision["execution_performed"])

        with self.assertRaises(CounterChainError) as same_identity:
            self.chain.record_recovery_check(incident_id, REQUIRED_RECOVERY_CHECKS[0],
                                             True, "approver", "evidence:1", utc_now())
        self.assertEqual(same_identity.exception.code, "separation_of_duties")
        with self.assertRaises(CounterChainError) as future:
            self.chain.record_recovery_check(
                incident_id, REQUIRED_RECOVERY_CHECKS[0], True, "verifier", "evidence:1",
                (datetime.now(timezone.utc) + timedelta(days=1)).isoformat())
        self.assertEqual(future.exception.code, "invalid_args")

        for check_id in REQUIRED_RECOVERY_CHECKS:
            self.chain.record_recovery_check(incident_id, check_id, True,
                                             "verifier", f"synthetic:{check_id}", utc_now())
        self.assertEqual(self.chain.get_incident(incident_id)["status"], "recovery_attested")

    def test_domain_binding_and_read_only_reader(self) -> None:
        self._load()
        reader = CounterChain(self.db, read_only=True, security_domain="mission-test")
        self.assertEqual(reader.list_incidents()["total"], 2)
        with self.assertRaises(CounterChainError) as readonly:
            reader.ingest_events(rows("demo_benign_events.jsonl"))
        self.assertEqual(readonly.exception.code, "read_only")
        with self.assertRaises(CounterChainError) as mismatch:
            CounterChain(self.db, read_only=True, security_domain="another-domain")
        self.assertEqual(mismatch.exception.code, "domain_mismatch")

    def test_live_database_swap_cannot_cross_domain(self) -> None:
        other_path = Path(self.tempdir.name) / "other.sqlite"
        other = CounterChain(other_path, security_domain="mission-b")
        other.ingest_events(rows("demo_microsoft_events.jsonl"))
        self.assertEqual(other.list_incidents()["total"], 1)
        os.replace(other_path, self.db)

        with self.assertRaises(CounterChainError) as denied_read:
            self.chain.list_incidents()
        self.assertEqual(denied_read.exception.code, "domain_mismatch")
        with self.assertRaises(CounterChainError) as denied_write:
            self.chain.ingest_events(rows("demo_microsoft_events.jsonl"))
        self.assertEqual(denied_write.exception.code, "domain_mismatch")

    def test_read_only_reader_rejects_replaced_same_domain_database(self) -> None:
        self._load()
        reader = CounterChain(self.db, read_only=True, security_domain="mission-test")
        self.assertEqual(reader.list_incidents()["total"], 2)
        replacement_path = Path(self.tempdir.name) / "replacement.sqlite"
        replacement = CounterChain(replacement_path, security_domain="mission-test")
        replacement.ingest_events(rows("demo_microsoft_events.jsonl"))
        self.assertEqual(replacement.list_incidents()["total"], 1)
        os.replace(replacement_path, self.db)

        with self.assertRaises(CounterChainError) as replaced:
            reader.list_incidents()
        self.assertEqual(replaced.exception.code, "storage")
        self.assertIn("path changed", str(replaced.exception))
        # A newly opened same-domain reader is allowed, so the journal must
        # verify its older pinned fingerprint at gateway startup.
        self.assertEqual(CounterChain(
            self.db, read_only=True, security_domain="mission-test"
        ).list_incidents()["total"], 1)

    def test_read_only_reader_detects_swap_during_open(self) -> None:
        self._load()
        reader = CounterChain(self.db, read_only=True, security_domain="mission-test")
        replacement_path = Path(self.tempdir.name) / "replacement.sqlite"
        replacement = CounterChain(replacement_path, security_domain="mission-test")
        replacement.ingest_events(rows("demo_microsoft_events.jsonl"))
        original_connect = sqlite3.connect

        def swap_then_connect(*args, **kwargs):
            os.replace(replacement_path, self.db)
            return original_connect(*args, **kwargs)

        with patch("counterchain.core.sqlite3.connect", side_effect=swap_then_connect):
            with self.assertRaises(CounterChainError) as replaced:
                reader.list_incidents()
        self.assertEqual(replaced.exception.code, "storage")
        self.assertIn("path changed", str(replaced.exception))

    def test_reader_connect_failure_has_storage_error(self) -> None:
        self._load()
        reader = CounterChain(self.db, read_only=True, security_domain="mission-test")
        with patch("counterchain.core.sqlite3.connect",
                   side_effect=sqlite3.OperationalError("unable to open")):
            with self.assertRaises(CounterChainError) as unavailable:
                reader.list_incidents()
        self.assertEqual(unavailable.exception.code, "storage")

    def test_incident_store_requires_private_directory_and_file(self) -> None:
        public = Path(self.tempdir.name) / "public"
        public.mkdir(mode=0o755)
        public.chmod(0o755)
        with self.assertRaises(CounterChainError) as denied:
            CounterChain(public / "cases.sqlite")
        self.assertEqual(denied.exception.code, "storage")
        self.assertFalse((public / "cases.sqlite").exists())

        private = Path(self.tempdir.name) / "private"
        chain = CounterChain(private / "cases.sqlite")
        self.assertEqual(chain.list_incidents()["total"], 0)
        self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((private / "cases.sqlite").stat().st_mode), 0o600)

    def test_stale_response_card_cannot_approve_revised_case(self) -> None:
        cases = self._load()
        cloud_id = next(item["incident_id"] for item in cases if "actor" in item["entity"])
        old_card = next(card for card in self.chain.get_incident(cloud_id)["action_cards"]
                        if card["phase"] == "respond")
        new_events = []
        for number, outcome in enumerate(("failure", "failure", "failure", "success"), 1):
            new_events.append({
                "event_id": f"extra-cloud-{number}",
                "timestamp": f"2026-11-28T13:05:{number * 10:02d}Z",
                "event_type": "cloud_api",
                "target": "cloud-account-001",
                "actor": "role/ops-demo",
                "action": "GetSecretValue",
                "outcome": outcome,
                "source": "cloud_audit",
            })
        self.chain.ingest_events(new_events)
        new_card = next(card for card in self.chain.get_incident(cloud_id)["action_cards"]
                        if card["phase"] == "respond")
        self.assertGreater(new_card["proposal_revision"], old_card["proposal_revision"])
        with self.assertRaises(CounterChainError) as stale:
            self.chain.record_response_decision(
                cloud_id, old_card["card_id"], "approve", "approver", "reviewed old card",
                expected_proposal_revision=old_card["proposal_revision"],
                expected_idempotency_key=old_card["idempotency_key"])
        self.assertEqual(stale.exception.code, "stale_proposal")
        self.assertEqual(self.chain.get_incident(cloud_id)["status"], "open")

    def test_policy_upgrade_invalidates_prior_approval_for_readers_and_writer(self) -> None:
        incident_id = self._load()[0]["incident_id"]
        old_card = next(card for card in self.chain.get_incident(incident_id)["action_cards"]
                        if card["phase"] == "respond")
        self.chain.record_response_decision(
            incident_id, old_card["card_id"], "approve", "approver", "reviewed",
            expected_proposal_revision=old_card["proposal_revision"],
            expected_idempotency_key=old_card["idempotency_key"],
        )
        self.assertEqual(self.chain.get_incident(incident_id)["status"],
                         "approved_for_handoff")
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE metadata SET value='older-policy' "
                "WHERE key='response_policy_version'"
            )
        reader = CounterChain(self.db, read_only=True, security_domain="mission-test")
        self.assertEqual(reader.get_incident(incident_id)["status"], "open")
        self.assertEqual(reader.list_incidents(status="approved_for_handoff")["total"], 0)
        self.assertEqual(reader.list_incidents(status="open")["total"], 2)

        upgraded = CounterChain(self.db, security_domain="mission-test")
        new_case = upgraded.get_incident(incident_id)
        new_card = next(card for card in new_case["action_cards"]
                        if card["phase"] == "respond")
        self.assertEqual(new_case["status"], "open")
        self.assertGreater(new_card["proposal_revision"], old_card["proposal_revision"])
        with self.assertRaises(CounterChainError) as stale:
            upgraded.record_response_decision(
                incident_id, old_card["card_id"], "approve", "approver", "reviewed",
                expected_proposal_revision=old_card["proposal_revision"],
                expected_idempotency_key=old_card["idempotency_key"],
            )
        self.assertEqual(stale.exception.code, "stale_proposal")

    def test_artex_lens_separates_observed_patterns_from_attribution(self) -> None:
        cases = self._load()
        cloud_id = next(item["incident_id"] for item in cases if "actor" in item["entity"])
        case = self.chain.get_incident(cloud_id)
        lens = case["artex_lens"]
        self.assertEqual(lens["attribution"], "unproven")
        stages = {stage["stage_id"]: stage for stage in lens["stages"]}
        self.assertEqual(stages["adaptive_retries"]["status"], "observed")
        self.assertTrue(stages["adaptive_retries"]["evidence_event_ids"])
        self.assertEqual(stages["vendor_cross_tenant"]["status"], "unknown")
        self.assertEqual(stages["vendor_cross_tenant"]["evidence_event_ids"], [])
        cited = {event_id for finding in case["findings"]
                 for event_id in finding["evidence_event_ids"]}
        for stage in lens["stages"]:
            self.assertTrue(set(stage["evidence_event_ids"]) <= cited)

    def test_model_playbook_is_static_read_only_defender_process(self) -> None:
        guide = self.chain.get_defense_playbook()
        self.assertEqual([phase["phase_id"] for phase in guide["phases"]],
                         ["observe", "protect", "detect", "respond", "recover"])
        allowed = set(guide["authority_rules"]["allowed_read_tools"])
        self.assertEqual(len(allowed), 22)
        self.assertIn("counterchain_get_behavior_forecast", allowed)
        self.assertIn("counterchain_get_intent_artifact_trace", allowed)
        self.assertIn("counterchain_get_real_incident_casebook", allowed)
        self.assertIn("counterchain_get_training_pack", allowed)
        self.assertIn("counterchain_get_public_iocs", allowed)
        self.assertIn("counterchain_get_bitrise_v16_indicators", allowed)
        self.assertIn("counterchain_get_artex_research_catalog", allowed)
        self.assertIn("counterchain_get_case_brief", allowed)
        self.assertIn("counterchain_get_expert_assessment", allowed)
        self.assertIn("counterchain_get_defense_playbook", allowed)
        self.assertIn("counterchain_get_artex_profile", allowed)
        self.assertIn("counterchain_get_lab_run", allowed)
        self.assertIn("counterchain_get_ai_adversary_assessment", allowed)
        self.assertIn("counterchain_get_attribution_dossier", allowed)
        self.assertNotIn("record_response_decision", allowed)
        self.assertEqual(len(guide["artex_stage_mapping"]), 7)

    def test_fbi_mirror_fixture_becomes_cited_cases_without_attribution(self) -> None:
        result = self.chain.ingest_events(rows("demo_fbi_events.jsonl"))
        self.assertEqual(result["accepted"], 12)
        incidents = self.chain.list_incidents()["incidents"]
        self.assertEqual(len(incidents), 2)
        seen_rules: set[str] = set()
        for incident in incidents:
            case = self.chain.get_incident(incident["incident_id"])
            cited = {event["event_id"] for event in case["timeline"]}
            self.assertEqual(case["artex_lens"]["attribution"], "unproven")
            for finding in case["findings"]:
                seen_rules.add(finding["rule_id"])
                self.assertTrue(set(finding["evidence_event_ids"]) <= cited)
                evidence = self.chain.get_evidence(case["incident_id"],
                                                   finding["evidence_event_ids"])
                self.assertEqual(len(evidence["events"]),
                                 len(finding["evidence_event_ids"]))
            if "source_ip" in case["entity"]:
                self.assertEqual(case["tempo"]["distinct_record_sequences"], 8)
            else:
                self.assertGreaterEqual(case["tempo"]["distinct_capability_kinds"], 2)
        self.assertEqual(seen_rules, {"FBI_API_RECORD_SEQUENCE",
                                      "FBI_CLOUD_CAPABILITY_SPREAD",
                                      "FBI_BLOB_TEST_WRITE_DELETE"})

    def test_ai_assessment_is_read_only_and_cites_case_findings(self) -> None:
        self.chain.ingest_events(rows("demo_fbi_events.jsonl"))
        incident_id = self.chain.list_incidents()["incidents"][0]["incident_id"]
        case = self.chain.get_incident(incident_id)
        assessment = self.chain.get_ai_adversary_assessment(incident_id)
        self.assertEqual(assessment["incident_id"], incident_id)
        self.assertEqual(assessment["security_domain"], "mission-test")
        self.assertEqual(assessment["attribution"]["ai_use"], "unproven")
        self.assertEqual(assessment["attribution"]["artex_use"], "unproven")
        self.assertEqual(case["ai_adversary_assessment"]["signals"],
                         assessment["signals"])
        cited = {event_id for finding in case["findings"]
                 for event_id in finding["evidence_event_ids"]}
        for signal in assessment["signals"]:
            self.assertTrue(set(signal["evidence_event_ids"]) <= cited)

    def test_microsoft_retry_fixture_reaches_case_and_assessment(self) -> None:
        accepted = self.chain.ingest_events(rows("demo_microsoft_events.jsonl"))
        self.assertEqual(accepted["accepted"], 2)
        incident_id = self.chain.list_incidents()["incidents"][0]["incident_id"]
        case = self.chain.get_incident(incident_id)
        self.assertEqual(
            {finding["rule_id"] for finding in case["findings"]},
            {"MICROSOFT_CLOUD_API_VERSION_RETRY"},
        )
        finding = case["findings"][0]
        self.assertEqual(finding["evidence_event_ids"], ["ms-arm-400", "ms-arm-200"])
        evidence = self.chain.get_evidence(incident_id, finding["evidence_event_ids"])
        self.assertEqual([row["api_version"] for row in evidence["events"]],
                         ["2020-01-01", "2023-07-01"])
        self.assertEqual([row["http_status"] for row in evidence["events"]],
                         [400, 200])
        assessment = case["ai_adversary_assessment"]
        self.assertEqual(assessment["behavioral_class"],
                         "rapid_automation_compatible_lead")
        self.assertEqual(assessment["attribution"]["ai_use"], "unproven")
        self.assertEqual(assessment["attribution"]["artex_use"], "unproven")

    def test_reported_header_is_context_after_real_ingest_not_attribution(self) -> None:
        events = rows("demo_fbi_events.jsonl")[:8]
        events[0]["user_agent"] = "artex-enrich/1.0"
        self.chain.ingest_events(events)
        incident_id = self.chain.list_incidents()["incidents"][0]["incident_id"]
        assessment = self.chain.get_ai_adversary_assessment(incident_id)
        self.assertEqual(assessment["tool_associated_headers"], [{
            "marker": "artex_enrich_default_header",
            "event_id": events[0]["event_id"],
            "status": "reported_default_header_unverified",
            "caveat": (
                "This source-supplied header can be spoofed or changed; "
                "it does not prove ARTEX or AI use."
            ),
        }])
        self.assertEqual(assessment["attribution"]["ai_use"], "unproven")

    def test_api_sessions_behind_one_ip_remain_separate_cases(self) -> None:
        first = rows("demo_fbi_events.jsonl")[:8]
        second = [
            {**event, "event_id": "other-" + event["event_id"],
             "session_id": "synthetic-session-02",
             "timestamp": (datetime.fromisoformat(
                 event["timestamp"].replace("Z", "+00:00")
             ) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")}
            for event in first
        ]
        self.chain.ingest_events(first + second)
        cases = [self.chain.get_incident(item["incident_id"])
                 for item in self.chain.list_incidents()["incidents"]]
        self.assertEqual(len(cases), 2)
        self.assertEqual(
            {case["entity"]["session_id"] for case in cases},
            {"synthetic-session-01", "synthetic-session-02"},
        )
        for case in cases:
            self.assertEqual(
                {event["session_id"] for event in case["timeline"]},
                {case["entity"]["session_id"]},
            )

    def test_large_valid_case_remains_readable_with_explicit_truncation(self) -> None:
        events = [{
            "event_id": f"large-web-{number:03d}",
            "timestamp": f"2026-11-28T16:00:{number // 10:02d}.{number % 10}00000Z",
            "event_type": "web_request", "source_ip": "192.0.2.123",
            "target": "large.example.test", "path": "/" + "p" * 1800 + str(number),
            "source": "synthetic_splunk", "raw_ref": "r" * 1900,
            "source_index": "i" * 450, "source_type": "s" * 450,
            "query_version": "q" * 450,
        } for number in range(200)]
        self.chain.ingest_events(events[:100])
        self.chain.ingest_events(events[100:])
        incident_id = self.chain.list_incidents()["incidents"][0]["incident_id"]
        case = self.chain.get_incident(incident_id)
        response_size = len(json.dumps(
            {"result": case}, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8"))
        self.assertLessEqual(response_size, MAX_CASE_RESPONSE_BYTES)
        self.assertTrue(case["timeline_truncated"])
        self.assertTrue(case["findings"])
        self.assertEqual(case["artex_lens"]["attribution"], "unproven")


if __name__ == "__main__":
    unittest.main()
