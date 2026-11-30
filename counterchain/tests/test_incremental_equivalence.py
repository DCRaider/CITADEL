"""Late, mixed-entity batches must converge to the same cited cases."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest

from counterchain.artex_defensive_twin import execute_scenario, load_scenario
from counterchain.core import CounterChain, CounterChainError, RESPONSE_CARD_ID


def _case_snapshot(chain: CounterChain) -> tuple:
    page = chain.list_incidents(limit=100)
    self_consistent = len(page["incidents"]) == page["total"]
    if not self_consistent:
        raise AssertionError("Fixture exceeded one case page")
    cases = []
    for row in page["incidents"]:
        case = chain.get_incident(row["incident_id"])
        findings = tuple(sorted((
            finding["rule_id"], finding["rule_version"],
            finding["start"], finding["end"],
            tuple(finding["evidence_event_ids"]),
        ) for finding in case["findings"]))
        cases.append((
            json.dumps(case["entity"], sort_keys=True),
            case["first_seen"], case["last_seen"],
            case["review_priority"], case["status"], case["active"],
            findings,
        ))
    return tuple(sorted(cases))


class IncrementalEquivalenceTests(unittest.TestCase):
    def test_late_cloud_bridge_merges_then_splits_cases_and_evidence_scope(self) -> None:
        base = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)

        def event(event_id: str, second: int, event_type: str,
                  action: str, outcome: str) -> dict:
            return {
                "event_id": event_id,
                "timestamp": (base + timedelta(seconds=second)).isoformat()
                             .replace("+00:00", "Z"),
                "event_type": event_type, "target": "acct.demo.invalid",
                "actor": "role-a", "action": action, "outcome": outcome,
                "source": "synthetic-cloud",
            }

        distant_pairs = [
            event("p1", 0, "sensitive_action", "CreateAccessKey", "success"),
            event("r1", 1, "cloud_api", "ListBuckets", "success"),
            event("p2", 5400, "sensitive_action", "CreateAccessKey", "success"),
            event("r2", 5401, "cloud_api", "ListBuckets", "success"),
        ]
        bridge = [
            event("f1", 2700, "cloud_api", "DescribeInstances", "failure"),
            event("f2", 2710, "cloud_api", "DescribeInstances", "failure"),
            event("f3", 2720, "cloud_api", "DescribeInstances", "failure"),
            event("s1", 2730, "cloud_api", "DescribeInstances", "success"),
        ]
        with tempfile.TemporaryDirectory(prefix="counterchain-late-split-") as directory:
            path = Path(directory) / "cases.sqlite"
            chain = CounterChain(path, security_domain="incremental-check")
            self.assertEqual(chain.ingest_events(distant_pairs)["accepted"], 4)
            initial = [row for row in chain.list_incidents()["incidents"]
                       if row["active"]]
            self.assertEqual(len(initial), 2)

            self.assertEqual(chain.ingest_events(bridge)["accepted"], 4)
            merged_rows = [row for row in chain.list_incidents()["incidents"]
                           if row["active"]]
            self.assertEqual(len(merged_rows), 1)
            merged_id = merged_rows[0]["incident_id"]
            merged = chain.get_incident(merged_id)
            self.assertEqual(
                {finding["rule_id"] for finding in merged["findings"]},
                {"PRIVILEGE_CHANGE_THEN_DISCOVERY", "CLOUD_API_FAILURE_TO_SUCCESS"},
            )
            self.assertEqual(len(merged["findings"]), 3)
            card = next(item for item in merged["action_cards"]
                        if item["card_id"] == RESPONSE_CARD_ID)
            approval = chain.record_response_decision(
                merged_id, RESPONSE_CARD_ID, "approve", "demo-approver",
                expected_proposal_revision=card["proposal_revision"],
                expected_idempotency_key=card["idempotency_key"],
            )
            self.assertEqual(approval["incident_status"], "approved_for_handoff")

            # This success arrives late in event time and breaks the run of
            # three failures, retracting the bridge finding. The two distant
            # privilege/read leads must become separate active cases again.
            self.assertEqual(chain.ingest_events([
                event("s0", 2715, "cloud_api", "DescribeInstances", "success")
            ])["accepted"], 1)
            active_rows = [row for row in chain.list_incidents()["incidents"]
                           if row["active"]]
            self.assertEqual(len(active_rows), 2)
            self.assertEqual({row["status"] for row in active_rows}, {"open"})
            active_cases = [chain.get_incident(row["incident_id"])
                            for row in active_rows]
            self.assertTrue(all(len(case["findings"]) == 1 for case in active_cases))
            self.assertTrue(all(
                case["findings"][0]["rule_id"] == "PRIVILEGE_CHANGE_THEN_DISCOVERY"
                for case in active_cases
            ))
            self.assertEqual(len(chain.get_incident(merged_id)["decisions"]), 1)
            self.assertEqual(chain.get_incident(merged_id)["decisions"][0]
                             ["decision"], "approve")
            with self.assertRaises(CounterChainError) as stale:
                chain.record_response_decision(
                    merged_id, RESPONSE_CARD_ID, "approve", "demo-approver",
                    expected_proposal_revision=card["proposal_revision"],
                    expected_idempotency_key=card["idempotency_key"],
                )
            self.assertIn(stale.exception.code, {"stale_proposal", "invalid_state"})

            citations = [case["findings"][0]["evidence_event_ids"]
                         for case in active_cases]
            self.assertEqual({frozenset(ids) for ids in citations},
                             {frozenset({"p1", "r1"}),
                              frozenset({"p2", "r2"})})
            for case, own_ids, other_ids in zip(
                active_cases, citations, reversed(citations)
            ):
                self.assertEqual(len(chain.get_evidence(case["incident_id"],
                                                        own_ids)["events"]), 2)
                for uncited_id in ("f1", other_ids[0]):
                    with self.assertRaises(CounterChainError) as uncited:
                        chain.get_evidence(case["incident_id"], [uncited_id])
                    self.assertEqual(uncited.exception.code, "not_found")

    def test_late_bridge_retracts_finding_and_stales_approval(self) -> None:
        base = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)

        def event(number: str, second: int) -> dict:
            return {
                "event_id": f"late-{number}",
                "timestamp": (base + timedelta(seconds=second)).isoformat()
                             .replace("+00:00", "Z"),
                "event_type": "web_request", "source_ip": "192.0.2.44",
                "target": "late.demo.invalid", "path": f"/item/{number}",
                "source": "synthetic-late",
            }

        two_bursts = ([event(str(number), number) for number in range(10)]
                      + [event(str(number + 10), 120 + number)
                         for number in range(10)])
        with tempfile.TemporaryDirectory(prefix="counterchain-late-approval-") as directory:
            chain = CounterChain(Path(directory) / "cases.sqlite",
                                 security_domain="incremental-check")
            self.assertEqual(chain.ingest_events(two_bursts)["accepted"], 20)
            incident_id = chain.list_incidents()["incidents"][0]["incident_id"]
            initial = chain.get_incident(incident_id)
            self.assertEqual(len(initial["findings"]), 2)
            card = next(item for item in initial["action_cards"]
                        if item["card_id"] == RESPONSE_CARD_ID)
            approved = chain.record_response_decision(
                incident_id, RESPONSE_CARD_ID, "approve", "demo-approver",
                expected_proposal_revision=card["proposal_revision"],
                expected_idempotency_key=card["idempotency_key"],
            )
            self.assertEqual(approved["incident_status"], "approved_for_handoff")

            late = chain.ingest_events([event("bridge", 69)])
            self.assertEqual(late["accepted"], 1)
            after = chain.get_incident(incident_id)
            self.assertEqual(len(after["findings"]), 1)
            self.assertEqual(after["status"], "open")
            new_card = next(item for item in after["action_cards"]
                            if item["card_id"] == RESPONSE_CARD_ID)
            self.assertGreater(new_card["proposal_revision"],
                               card["proposal_revision"])
            self.assertNotEqual(new_card["idempotency_key"],
                                card["idempotency_key"])
            with self.assertRaises(CounterChainError) as rejected:
                chain.record_response_decision(
                    incident_id, RESPONSE_CARD_ID, "approve", "demo-approver",
                    expected_proposal_revision=card["proposal_revision"],
                    expected_idempotency_key=card["idempotency_key"],
                )
            self.assertEqual(rejected.exception.code, "stale_proposal")

    def test_late_mixed_entities_and_duplicate_replay(self) -> None:
        records = execute_scenario(load_scenario())["events"]
        self.assertEqual(len(records), 117)
        expected_rules = {
            "CLOUD_CAPABILITY_PRIVILEGE_SECRET_SEQUENCE",
            "FBI_API_RECORD_SEQUENCE", "MSFT_WEB_PATH_4XX_BURST",
        }
        snapshots = []
        for name, ordered in (
            ("chronological", records),
            ("newest_first", list(reversed(records))),
            ("interleaved", records[::2] + records[1::2]),
        ):
            with self.subTest(order=name), tempfile.TemporaryDirectory(
                prefix="counterchain-order-"
            ) as directory:
                path = Path(directory) / "cases.sqlite"
                chain = CounterChain(path, security_domain="incremental-check")
                accepted = 0
                for offset in range(0, len(ordered), 23):
                    result = chain.ingest_events(ordered[offset:offset + 23])
                    accepted += result["accepted"]
                self.assertEqual(accepted, 117)
                self.assertEqual(chain.get_coverage()["events_total"], 117)
                snapshot = _case_snapshot(chain)
                self.assertEqual(len(snapshot), 3)
                found_rules = {finding[0] for case in snapshot
                               for finding in case[-1]}
                self.assertTrue(expected_rules.issubset(found_rules))

                before_ids = {row["incident_id"] for row in
                              chain.list_incidents(limit=100)["incidents"]}
                duplicate = chain.ingest_events(ordered[:23])
                self.assertEqual(duplicate["accepted"], 0)
                self.assertEqual(duplicate["duplicates"], 23)
                self.assertEqual(_case_snapshot(chain), snapshot)
                self.assertEqual(
                    {row["incident_id"] for row in
                     chain.list_incidents(limit=100)["incidents"]},
                    before_ids,
                )
                reopened = CounterChain(path, security_domain="incremental-check")
                self.assertEqual(_case_snapshot(reopened), snapshot)
                snapshots.append(snapshot)
        self.assertEqual(snapshots[0], snapshots[1])
        self.assertEqual(snapshots[0], snapshots[2])


if __name__ == "__main__":
    unittest.main()
