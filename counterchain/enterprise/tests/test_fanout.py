"""Durable partition admission and at-least-once fanout invariants."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from counterchain.core import CounterChain, CounterChainError
from counterchain.enterprise.fanout import FanoutError, FanoutJournal
from counterchain.enterprise.https_gateway import probe_readiness
from counterchain.enterprise.read_router import ShardedReadRouter
from counterchain.rapid_guard import RapidGuardStore


def _web(event_id: str, *, target: str = "portal.demo.invalid",
         path: str = "/admin") -> dict:
    return {
        "event_id": event_id, "timestamp": "2026-11-30T12:00:00Z",
        "event_type": "web_request", "target": target,
        "source_ip": "192.0.2.4", "path": path, "http_status": 404,
        "source": "synthetic-web", "source_index": "access",
        "source_type": "web",
    }


def _auth(event_id: str, *, target: str = "portal.demo.invalid") -> dict:
    return {
        "event_id": event_id, "timestamp": "2026-11-30T12:00:01Z",
        "event_type": "auth", "target": target, "source_ip": "192.0.2.4",
        "actor": "user-a", "outcome": "success", "source": "synthetic-auth",
    }


class FanoutTests(unittest.TestCase):
    def _journal(self, root: Path, **kwargs) -> FanoutJournal:
        return FanoutJournal.initialize(
            root / "journal" / "fanout.sqlite", security_domain="mission-a",
            case_dir=root / "case", rapid_dir=root / "rapid", partitions=2,
            **kwargs,
        )

    def test_pinned_domain_partition_and_global_event_id_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = self._journal(root)
            route = journal.partition_for("portal.demo.invalid")
            reopened = FanoutJournal(journal.db_path, security_domain="mission-a")
            self.assertEqual(route, reopened.partition_for("portal.demo.invalid"))
            self.assertEqual(journal.sink_path(route, "case"),
                             reopened.sink_path(route, "case"))
            with self.assertRaises(FanoutError):
                FanoutJournal(journal.db_path, security_domain="other-domain")
            first = journal.enqueue([_web("same-id")], producer_id="feed-a",
                                    batch_id="batch-1")
            self.assertEqual(first["accepted"], 1)
            same = journal.enqueue([_web("same-id")], producer_id="feed-a",
                                   batch_id="batch-1")
            self.assertTrue(same["idempotent_batch_replay"])
            self.assertEqual(same["duplicates"], 1)
            with self.assertRaisesRegex(FanoutError, "Batch ID"):
                journal.enqueue([_web("different-id")], producer_id="feed-a",
                                batch_id="batch-1")
            changed_target = _web("same-id", target="other.demo.invalid")
            with self.assertRaisesRegex(FanoutError, "Event ID"):
                journal.enqueue([changed_target], producer_id="feed-a",
                                batch_id="batch-2")
            self.assertEqual(journal.status()["events_stored"], 1)

    def test_atomic_backpressure_and_rapid_eligibility(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            journal = self._journal(Path(directory), max_pending_deliveries=3,
                                    max_events=3)
            with self.assertRaises(FanoutError) as caught:
                journal.enqueue([_web("web-1"), _web("web-2")],
                                producer_id="feed", batch_id="too-large")
            self.assertEqual(caught.exception.code, "capacity")
            self.assertEqual(journal.status()["events_stored"], 0)
            first = journal.enqueue([_web("web-1"), _auth("auth-success")],
                                    producer_id="feed", batch_id="mixed")
            self.assertEqual((first["accepted"], first["rapid_enqueued"],
                              first["rapid_skipped"]), (2, 1, 1))
            self.assertEqual(journal.status()["unfinished_deliveries"], 3)
            with self.assertRaises(FanoutError) as caught:
                journal.enqueue([_auth("third")], producer_id="feed",
                                batch_id="third")
            self.assertEqual(caught.exception.code, "capacity")
            self.assertEqual(journal.status()["events_stored"], 2)

    def test_same_batch_duplicate_and_conflict_are_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            journal = self._journal(Path(directory))
            repeated = journal.enqueue(
                [_web("repeat"), _web("repeat")], producer_id="feed",
                batch_id="repeat-batch",
            )
            self.assertEqual((repeated["accepted"], repeated["duplicates"]), (1, 1))
            self.assertEqual(journal.status()["events_stored"], 1)
            with self.assertRaises(FanoutError) as conflict:
                journal.enqueue(
                    [_web("new-id"), _web("new-id", path="/changed")],
                    producer_id="feed", batch_id="conflict-batch",
                )
            self.assertEqual(conflict.exception.code, "event_conflict")
            self.assertEqual(journal.status()["events_stored"], 1)

    def test_duplicate_only_batches_reach_visible_registry_backpressure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            journal = self._journal(Path(directory), max_events=2)
            record = _web("registry-web")
            journal.enqueue([record], producer_id="feed", batch_id="first")
            second = journal.enqueue([record], producer_id="feed", batch_id="second")
            self.assertEqual((second["accepted"], second["duplicates"]), (0, 1))
            status = journal.status()
            self.assertEqual((status["events_stored"], status["batches_stored"]), (1, 2))
            self.assertTrue(status["backpressure"])
            self.assertEqual(journal.readiness()["backpressure"], status["backpressure"])
            with self.assertRaises(FanoutError) as full:
                journal.enqueue([record], producer_id="feed", batch_id="third")
            self.assertEqual(full.exception.code, "capacity")
            self.assertEqual(journal.status()["events_stored"], 1)

    def test_fast_readiness_matches_detailed_status_for_full_blocked_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            journal = self._journal(Path(directory), max_pending_deliveries=2)

            def compare() -> tuple[dict, dict]:
                detailed = journal.status()
                fast = journal.readiness()
                for key in ("backpressure", "ready_for_delivery", "unavailable_sinks",
                            "coverage_status"):
                    self.assertEqual(fast[key], detailed[key])
                return detailed, fast

            detailed, fast = compare()
            self.assertFalse(fast["backpressure"])
            self.assertTrue(fast["ready_for_delivery"])
            with journal._connect() as connection:
                blocked_plan = " ".join(row[3] for row in connection.execute(
                    "EXPLAIN QUERY PLAN SELECT 1 FROM deliveries "
                    "WHERE state='blocked' LIMIT 1"
                ))
                cooldown_plan = " ".join(row[3] for row in connection.execute(
                    "EXPLAIN QUERY PLAN SELECT 1 FROM cooldowns "
                    "WHERE until>'2026-11-30T00:00:00Z' LIMIT 1"
                ))
            self.assertIn("blocked_delivery_exists", blocked_plan)
            self.assertIn("cooldown_until", cooldown_plan)
            record = _web("readiness-web")
            partition = journal.partition_for(record["target"])
            journal.enqueue([record], producer_id="feed", batch_id="full")
            detailed, fast = compare()
            self.assertTrue(fast["backpressure"])
            self.assertTrue(fast["ready_for_delivery"])
            lease = journal.claim(partition, "case", worker_id="worker")
            journal.fail(partition, "case", lease["lease_token"],
                         code="event_conflict", permanent=True)
            detailed, fast = compare()
            self.assertFalse(fast["ready_for_delivery"])
            self.assertTrue(fast["blocked"])
            shard = journal.sink_path(partition, "rapid")
            lost = shard.with_suffix(".lost")
            shard.rename(lost)
            try:
                detailed, fast = compare()
                self.assertIn({"partition": partition, "sink": "rapid"},
                              fast["unavailable_sinks"])
            finally:
                lost.rename(shard)

    def test_blocked_delivery_keeps_intake_distinct_from_delivery_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            journal = self._journal(Path(directory), max_pending_deliveries=3)
            router = ShardedReadRouter({
                f"case-{partition:02d}": CounterChain(
                    journal.verify_sink(partition, "case"), read_only=True,
                    security_domain="mission-a",
                ) for partition in range(journal.partitions)
            }, security_domain="mission-a")
            record = _web("blocked-lane-readiness")
            partition = journal.partition_for(record["target"])
            journal.enqueue([record], producer_id="feed", batch_id="blocked-lane")
            lease = journal.claim(partition, "case", worker_id="worker")
            journal.fail(partition, "case", lease["lease_token"],
                         code="event_conflict", permanent=True)
            code, health = probe_readiness(router, journal)
            self.assertEqual(code, 503)
            self.assertTrue(health["ingest_ready"])
            self.assertFalse(health["delivery_ready"])
            self.assertFalse(health["backpressure"])

    def test_crash_before_ack_replays_as_sink_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            journal = self._journal(Path(directory))
            record = _web("replay-web")
            partition = journal.partition_for(record["target"])
            journal.enqueue([record], producer_id="web-feed", batch_id="batch-a")
            claimed = journal.claim(partition, "case", worker_id="worker-a",
                                    lease_seconds=1)
            self.assertIsNotNone(claimed)
            case = journal.open_sink(partition, "case")
            self.assertEqual(case.ingest_events(claimed["events"])["accepted"], 1)
            self.assertIsNone(journal.claim(partition, "case", worker_id="worker-b"))
            time.sleep(1.1)
            replay = journal.deliver_once(partition, "case", worker_id="worker-b",
                                          store=case)
            self.assertEqual(replay["status"], "delivered")
            self.assertEqual((replay["accepted"], replay["duplicates"]), (0, 1))
            with self.assertRaises(FanoutError) as stale:
                journal.ack(partition, "case", claimed["lease_token"])
            self.assertEqual(stale.exception.code, "stale_lease")
            rapid = journal.open_sink(partition, "rapid")
            delivered = journal.deliver_once(partition, "rapid", worker_id="rapid-a",
                                             store=rapid)
            self.assertEqual(delivered["accepted"], 1)
            self.assertEqual(journal.status()["unfinished_deliveries"], 0)
            self.assertEqual(case.get_coverage()["events_total"], 1)
            self.assertEqual(rapid.get_snapshot()["storage_capacity"]["stored_events"], 1)

    def test_expired_lease_ack_is_safe_until_reclaimed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            journal = self._journal(Path(directory))
            record = _auth("late-ack")
            partition = journal.partition_for(record["target"])
            journal.enqueue([record], producer_id="auth-feed", batch_id="late-ack-batch")
            lease = journal.claim(partition, "case", worker_id="slow-a",
                                  lease_seconds=1)
            case = journal.open_sink(partition, "case")
            self.assertEqual(case.ingest_events(lease["events"])["accepted"], 1)
            time.sleep(1.1)
            # No replacement claim exists. ACK records the already committed
            # sink result without a second delivery; a replacement token would
            # make this old ACK stale, as tested above.
            self.assertEqual(journal.ack(partition, "case", lease["lease_token"])["acked"], 1)
            self.assertEqual(journal.status()["unfinished_deliveries"], 0)

    def test_partition_lane_order_and_independent_sinks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            journal = self._journal(Path(directory))
            journal.enqueue([_web("one"), _web("two")], producer_id="feed",
                            batch_id="ordered")
            partition = journal.partition_for("portal.demo.invalid")
            case_first = journal.claim(partition, "case", worker_id="case-a", limit=1)
            self.assertEqual(case_first["events"][0]["event_id"], "one")
            self.assertIsNone(journal.claim(partition, "case", worker_id="case-b"))
            rapid_first = journal.claim(partition, "rapid", worker_id="rapid-a", limit=1)
            self.assertEqual(rapid_first["events"][0]["event_id"], "one")
            journal.ack(partition, "case", case_first["lease_token"])
            case_second = journal.claim(partition, "case", worker_id="case-b", limit=1)
            self.assertEqual(case_second["events"][0]["event_id"], "two")

    def test_blocked_sink_requires_explicit_operator_retry(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            journal = self._journal(Path(directory))
            record = _web("blocked-web")
            partition = journal.partition_for(record["target"])
            journal.enqueue([record], producer_id="feed", batch_id="block")
            case = journal.open_sink(partition, "case")
            with patch.object(case, "ingest_events",
                              side_effect=CounterChainError("event_conflict", "conflict")):
                result = journal.deliver_once(partition, "case", worker_id="case-a",
                                              store=case)
            self.assertEqual(result["status"], "blocked")
            blocked_status = journal.status()
            self.assertEqual(blocked_status["per_partition_sink"][partition * 2]["blocked"], 1)
            self.assertFalse(blocked_status["ready_for_delivery"])
            self.assertIsNone(journal.claim(partition, "case", worker_id="case-b"))
            replay = journal.retry_blocked(partition, "case", operator_id="analyst-a")
            self.assertEqual(replay["requeued"], 1)
            action = journal.status()["recent_operator_actions"][0]
            self.assertEqual((action["action"], action["operator_id"], action["affected"]),
                             ("retry_blocked", "analyst-a", 1))
            result = journal.deliver_once(partition, "case", worker_id="case-b",
                                          store=case)
            self.assertEqual(result["status"], "delivered")

    def test_worker_refuses_wrong_store(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal = self._journal(root)
            record = _web("wrong-store")
            partition = journal.partition_for(record["target"])
            journal.enqueue([record], producer_id="feed", batch_id="wrong")
            other = CounterChain(root / "other" / "case.sqlite",
                                 security_domain="mission-a")
            with self.assertRaises(FanoutError):
                journal.deliver_once(partition, "case", worker_id="case-a",
                                     store=other)
            self.assertEqual(journal.status()["unfinished_deliveries"], 2)

    def test_missing_or_replaced_shard_never_recreates_or_acks(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            journal = self._journal(Path(directory))
            record = _web("lost-shard")
            partition = journal.partition_for(record["target"])
            journal.enqueue([record], producer_id="feed", batch_id="lost")
            case_path = journal.sink_path(partition, "case")
            prior = journal.open_sink(partition, "case")
            case_path.unlink()
            with self.assertRaises(FanoutError) as missing:
                journal.open_sink(partition, "case")
            self.assertEqual(missing.exception.code, "sink_unavailable")
            self.assertFalse(case_path.exists())
            self.assertIn({"partition": partition, "sink": "case"},
                          journal.status()["unavailable_sinks"])
            replacement = CounterChain(case_path, security_domain="mission-a")
            with self.assertRaises(FanoutError) as changed:
                journal.deliver_once(partition, "case", worker_id="worker-a",
                                     store=replacement)
            self.assertEqual(changed.exception.code, "sink_unavailable")
            with self.assertRaises(FanoutError):
                journal.deliver_once(partition, "case", worker_id="worker-a",
                                     store=prior)
            self.assertEqual(journal.status()["unfinished_deliveries"], 2)

    def test_operator_cli_init_enqueue_work_status(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            journal_path = root / "journal" / "q.sqlite"
            input_dir = root / "input"
            input_dir.mkdir(mode=0o700)
            input_path = input_dir / "events.jsonl"
            input_path.write_text(json.dumps(_web("cli-web")) + "\n",
                                  encoding="utf-8")
            input_path.chmod(0o600)
            common = ["--journal", str(journal_path),
                      "--security-domain", "mission-a"]

            def call(*args: str) -> dict:
                completed = subprocess.run(
                    [sys.executable, "-m", "counterchain.enterprise", *args],
                    check=True, text=True, capture_output=True, timeout=15,
                )
                return json.loads(completed.stdout)

            initialized = call("init", *common, "--case-dir", str(root / "case"),
                               "--rapid-dir", str(root / "rapid"), "--partitions", "2")
            self.assertEqual(initialized["partitions"], 2)
            admitted = call("enqueue-jsonl", *common, "--jsonl", str(input_path),
                            "--producer-id", "cli-feed", "--batch-prefix", "import-a")
            self.assertEqual(admitted["accepted"], 1)
            partition = FanoutJournal(journal_path,
                                      security_domain="mission-a").partition_for(
                                          "portal.demo.invalid")
            for sink in ("case", "rapid"):
                worked = call("work", *common, "--partition", str(partition),
                              "--sink", sink, "--worker-id", f"worker-{sink}")
                self.assertEqual(worked["status"], "delivered")
            self.assertEqual(call("status", *common)["unfinished_deliveries"], 0)


if __name__ == "__main__":
    unittest.main()
