"""Persistent rapid leads for concentrated, supplied security telemetry."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import tempfile
import tracemalloc
import unittest

from counterchain.rapid_guard import RapidGuardStore


START = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


def stamp(seconds: float) -> str:
    return (START + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def web(number: int, seconds: float, *, path: str | None = None,
        status: int = 200, source: str = "proxy-a") -> dict:
    return {
        "event_id": f"web-{number:06d}", "timestamp": stamp(seconds),
        "event_type": "web_request", "source_ip": "192.0.2.10",
        "target": "hot.example.test", "path": path or f"/path/{number}",
        "http_status": status, "source": source,
        "source_index": "index-a", "source_type": "proxy",
        "raw_ref": f"synthetic:web:{number}",
    }


def capability(number: int, seconds: float, *, kind: str, action: str,
               actor: str = "service-a") -> dict:
    return {
        "event_id": f"cap-{number:04d}", "timestamp": stamp(seconds),
        "event_type": "cloud_capability_check", "target": "hot.example.test",
        "actor": actor, "action": action, "outcome": "failure",
        "check_kind": kind, "source": "cloud-a", "raw_ref": f"synthetic:cap:{number}",
    }


def auth(number: int, seconds: float, *, actor: str | None = None,
         source: str = "identity-a", target: str = "hot.example.test") -> dict:
    return {
        "event_id": f"auth-{number:06d}", "timestamp": stamp(seconds),
        "event_type": "auth", "source_ip": "192.0.2.10",
        "target": target, "actor": actor or f"account-{number}",
        "outcome": "failure", "source": source,
        "source_index": "signin-a", "source_type": "identity",
        "raw_ref": f"synthetic:auth:{number}",
    }


def api_session(number: int, seconds: float, *, source_ip: str,
                session_id: str = "server-issued-session-a",
                source: str = "edge-a", status: int = 404,
                source_type: str = "server_session_audit") -> dict:
    # Synthetic collector-side surrogate; this test key never enters an event.
    surrogate = "hmac-sha256:" + hmac.new(
        b"synthetic-test-collector-key", session_id.encode(), hashlib.sha256
    ).hexdigest()
    return {
        "event_id": f"session-{number:06d}", "timestamp": stamp(seconds),
        "event_type": "api_request", "source_ip": source_ip,
        "target": "hot.example.test", "path": f"/api/path/{number}",
        "session_id": surrogate, "record_sequence": number,
        "outcome": "failure" if status >= 400 else "success",
        "http_status": status, "source": source,
        "source_index": "edge-api", "source_type": source_type,
        "raw_ref": f"synthetic:session:{number}",
        "source_record_sha256": hashlib.sha256(
            f"synthetic-raw-session-{number}".encode()
        ).hexdigest(),
    }


def cloud_api(event_id: str, seconds: float, *, status: int,
              version: str, action: str = "FirewallRulesRead") -> dict:
    return {
        "event_id": event_id, "timestamp": stamp(seconds),
        "event_type": "cloud_api", "target": "resource/sql/firewall-rules",
        "actor": "service-a", "action": action, "source": "cloud-a",
        "outcome": "failure" if status >= 400 else "success",
        "http_status": status, "api_version": version,
        "raw_ref": f"synthetic:api:{event_id}",
    }


class RapidGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "rapid.sqlite"
        self.guard = RapidGuardStore(self.path, security_domain="rapid-test")

    def test_microsoft_web_threshold_has_bounded_cited_witness(self) -> None:
        rows = [web(i, i / 2, status=404 if i < 50 else 200)
                for i in range(100)]
        result = self.guard.ingest_events(rows)
        self.assertEqual(result["accepted"], 100)
        snapshot = self.guard.get_snapshot()
        self.assertEqual(snapshot["status"], "current")
        self.assertEqual(snapshot["lead_total"], 1)
        lead, = snapshot["leads"]
        self.assertEqual(lead["rule_id"], "MSFT_WEB_PATH_4XX_BURST")
        self.assertEqual(lead["observed_window"]["distinct_path_count"], 100)
        self.assertEqual(lead["observed_window"]["http_4xx_count"], 50)
        self.assertLessEqual(len(lead["evidence_event_ids"]), 150)
        self.assertEqual(set(lead["evidence_event_ids"]),
                         {row["event_id"] for row in rows})
        self.assertEqual(lead["attribution"],
                         {"ai_use": "unproven", "artex_use": "unproven"})
        self.assertEqual(lead["status"], "early_lead")

    def test_auth_spread_threshold_is_keyed_and_cited(self) -> None:
        self.guard.ingest_events([auth(i, i, source="identity-a") for i in range(4)])
        self.guard.ingest_events([auth(4, 4, source="identity-b")])
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 0)
        self.guard.ingest_events([auth(5, 5, actor="account-3", source="identity-a")])
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 0)
        self.guard.ingest_events([auth(6, 6, actor="account-4", source="identity-a")])
        lead, = self.guard.get_snapshot()["leads"]
        self.assertEqual(lead["rule_id"], "RAPID_AUTH_ACCOUNT_SPREAD")
        self.assertEqual(lead["entity"]["source"], "identity-a")
        self.assertEqual(lead["observed_window"]["failed_auth_count"], 6)
        self.assertEqual(lead["observed_window"]["distinct_account_count"], 5)
        self.assertEqual(len(lead["evidence_event_ids"]), 5)
        self.assertEqual(len({item["actor"] for item in lead["evidence"]}), 5)
        self.assertEqual(lead["attribution"],
                         {"ai_use": "unproven", "artex_use": "unproven"})

    def test_auth_reported_rate_shape_does_not_expand_witness(self) -> None:
        # Local stress shape informed by a public ARTEX case aggregate. These
        # are synthetic records, not captured Microsoft or ARTEX telemetry.
        first_lead_batch = None
        for start in range(0, 2_900, 100):
            rows = [auth(i, i / 50, actor=f"account-{i % 327}")
                    for i in range(start, start + 100)]
            result = self.guard.ingest_events(rows)
            if result["new_lead_ids"] and first_lead_batch is None:
                first_lead_batch = start // 100 + 1
        snapshot = self.guard.get_snapshot()
        self.assertEqual(first_lead_batch, 1)
        self.assertEqual(snapshot["storage_capacity"]["stored_events"], 2_900)
        self.assertEqual(snapshot["lead_total"], 1)
        lead, = snapshot["leads"]
        self.assertEqual(lead["rule_id"], "RAPID_AUTH_ACCOUNT_SPREAD")
        self.assertEqual(len(lead["evidence_event_ids"]), 5)
        self.assertEqual(lead["observed_window"]["distinct_account_count"], 5)

    def test_server_session_across_proxy_ips_has_bounded_cited_witness(self) -> None:
        rows = [api_session(i, i, source_ip=f"192.0.2.{10 + i % 3}",
                            status=404 if i < 4 else 200)
                for i in range(8)]
        result = self.guard.ingest_events(rows)
        self.assertEqual(result["accepted"], 8)
        lead, = self.guard.get_snapshot()["leads"]
        self.assertEqual(lead["rule_id"], "RAPID_API_SESSION_IP_SPREAD")
        self.assertEqual(lead["observed_window"]["distinct_path_count"], 8)
        self.assertEqual(lead["observed_window"]["distinct_source_ip_count"], 3)
        self.assertEqual(lead["observed_window"]["http_4xx_count"], 4)
        self.assertLessEqual(len(lead["evidence_event_ids"]), 15)
        self.assertEqual(set(lead["evidence_event_ids"]),
                         {row["event_id"] for row in rows})
        self.assertEqual(len({item["source_ip"] for item in lead["evidence"]}), 3)
        self.assertNotIn("server-issued-session-a", json.dumps(lead))
        self.assertNotIn("hmac-sha256:", json.dumps(lead))
        with sqlite3.connect(self.path) as connection:
            payloads = "\n".join(row[0] for row in connection.execute(
                "SELECT payload FROM events"
            ))
        self.assertNotIn("server-issued-session-a", payloads)
        self.assertIn("hmac-sha256:", payloads)
        self.assertEqual(lead["attribution"],
                         {"ai_use": "unproven", "artex_use": "unproven"})

    def test_session_rule_does_not_join_distinct_sessions_or_feeds(self) -> None:
        rows = [api_session(i, i, source_ip=f"192.0.2.{10 + i % 3}",
                            session_id="session-a" if i < 4 else "session-b")
                for i in range(8)]
        self.guard.ingest_events(rows)
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 0)
        rows = [api_session(100 + i, 10 + i,
                            source_ip=f"192.0.2.{10 + i % 3}",
                            session_id="session-c",
                            source="edge-a" if i < 4 else "edge-b")
                for i in range(8)]
        self.guard.ingest_events(rows)
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 0)

    def test_session_rule_requires_errors_and_server_side_mapping(self) -> None:
        benign = [api_session(i, i, source_ip=f"192.0.2.{10 + i % 3}",
                              status=200) for i in range(8)]
        self.guard.ingest_events(benign)
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 0)
        untrusted = api_session(200, 20, source_ip="192.0.2.20",
                                source_type="client_header")
        with self.assertRaisesRegex(ValueError, "five rules"):
            self.guard.ingest_events([untrusted])
        missing_provenance = api_session(201, 21, source_ip="192.0.2.21")
        missing_provenance.pop("source_record_sha256")
        with self.assertRaisesRegex(ValueError, "five rules"):
            self.guard.ingest_events([missing_provenance])
        raw_session = dict(api_session(202, 22, source_ip="192.0.2.22"),
                           session_id="raw-session-or-bearer-token")
        with self.assertRaisesRegex(ValueError, "five rules"):
            self.guard.ingest_events([raw_session])
        self.assertEqual(self.guard.get_snapshot()["storage_capacity"]["stored_events"],
                         len(benign))

    def test_session_rule_window_expiry_and_nonoverlapping_witness(self) -> None:
        first = [api_session(i, i, source_ip="192.0.2.10", status=404)
                 for i in range(4)]
        self.guard.ingest_events(first)
        later = [api_session(10 + i, 65 + i,
                             source_ip=f"192.0.2.{10 + i % 3}", status=200)
                 for i in range(8)]
        self.guard.ingest_events(later)
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 0)
        errors = [api_session(20 + i, 73 + i,
                              source_ip=f"192.0.2.{10 + i % 3}", status=404)
                  for i in range(4)]
        self.guard.ingest_events(errors)
        lead, = self.guard.get_snapshot()["leads"]
        self.assertNotIn(first[0]["event_id"], lead["evidence_event_ids"])
        self.assertEqual(lead["observed_window"]["witness_distinct_path_count"], 12)
        self.assertEqual(lead["observed_window"]["witness_distinct_source_ip_count"], 3)
        self.assertEqual(lead["observed_window"]["witness_http_4xx_count"], 4)
        self.assertLessEqual(len(lead["evidence_event_ids"]), 15)

    def test_cloud_capability_spread_and_version_retry(self) -> None:
        checks = [
            capability(1, 0, kind="dry_run", action="CheckA"),
            capability(2, 1, kind="dry_run", action="CheckB"),
            capability(3, 2, kind="arm_validate", action="CheckC"),
            capability(4, 3, kind="arm_validate", action="CheckD"),
        ]
        self.guard.ingest_events(checks)
        self.guard.ingest_events([
            cloud_api("retry-fail", 4, status=400, version="old"),
            cloud_api("retry-success", 32, status=200, version="new"),
        ])
        snapshot = self.guard.get_snapshot()
        by_rule = {item["rule_id"]: item for item in snapshot["leads"]}
        self.assertEqual(set(by_rule), {
            "FBI_CLOUD_CAPABILITY_SPREAD", "MICROSOFT_CLOUD_API_VERSION_RETRY",
        })
        self.assertEqual(set(by_rule["FBI_CLOUD_CAPABILITY_SPREAD"]["evidence_event_ids"]),
                         {item["event_id"] for item in checks})
        self.assertEqual(by_rule["MICROSOFT_CLOUD_API_VERSION_RETRY"]
                         ["evidence_event_ids"], ["retry-fail", "retry-success"])
        for lead in snapshot["leads"]:
            self.assertEqual(lead["attribution"]["artex_use"], "unproven")

    def test_retry_requires_strict_later_success_and_changed_version(self) -> None:
        self.guard.ingest_events([
            cloud_api("fail-same-time", 0, status=400, version="old"),
            cloud_api("success-same-time", 0, status=200, version="new"),
            cloud_api("success-same-version", 28, status=200, version="old"),
        ])
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 0)
        self.guard.ingest_events([
            cloud_api("success-later", 120, status=200, version="new"),
        ])
        lead, = self.guard.get_snapshot()["leads"]
        self.assertEqual(lead["evidence_event_ids"],
                         ["fail-same-time", "success-later"])

    def test_retry_does_not_join_whitespace_variant_source_keys(self) -> None:
        failure = dict(cloud_api("source-fail", 0, status=400, version="old"),
                       source=" cloud-a ")
        success = cloud_api("source-success", 28, status=200, version="new")
        self.guard.ingest_events([failure, success])
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 0)

    def test_retry_cross_batch_same_time_failure_preserves_earlier_candidate(self) -> None:
        self.guard.ingest_events([
            cloud_api("retry-fail-t0", 0, status=400, version="old"),
        ])
        self.guard.ingest_events([
            cloud_api("retry-fail-t1", 1, status=400, version="old"),
        ])
        self.guard.ingest_events([
            cloud_api("retry-success-t1", 1, status=200, version="new"),
        ])
        lead, = self.guard.get_snapshot()["leads"]
        self.assertEqual(lead["rule_id"], "MICROSOFT_CLOUD_API_VERSION_RETRY")
        self.assertEqual(lead["evidence_event_ids"],
                         ["retry-fail-t0", "retry-success-t1"])

    def test_duplicate_replay_conflict_and_domain_boundary(self) -> None:
        row = web(1, 0, path="/one")
        self.assertEqual(self.guard.ingest_events([row])["accepted"], 1)
        duplicate = self.guard.ingest_events([row])
        self.assertEqual(duplicate["accepted"], 0)
        self.assertEqual(duplicate["duplicates"], 1)
        with self.assertRaises(ValueError):
            self.guard.ingest_events([web(2, 1), dict(row, path="/changed")])
        self.assertEqual(self.guard.ingest_events([web(2, 1)])["accepted"], 1)
        with self.assertRaises(ValueError):
            RapidGuardStore(self.path, security_domain="different-domain")
        reader = RapidGuardStore(self.path, security_domain="rapid-test",
                                 read_only=True)
        self.assertEqual(reader.get_snapshot()["lead_total"], 0)
        with self.assertRaises(ValueError):
            reader.ingest_events([web(2, 1)])
        with self.assertRaises(ValueError):
            reader.rebuild_pending()

    def test_mixed_eligible_and_unsupported_batch_rolls_back(self) -> None:
        eligible = web(700, 0)
        unsupported = {
            "event_id": "unsupported-auth", "timestamp": stamp(1),
            "event_type": "auth", "source_ip": "192.0.2.10",
            "target": "hot.example.test", "actor": "user-a",
            "outcome": "failure",
        }
        with self.assertRaises(ValueError):
            self.guard.ingest_events([eligible, unsupported])
        self.assertEqual(self.guard.ingest_events([eligible])["accepted"], 1)

    def test_nonempty_unbound_database_is_rejected_without_migration(self) -> None:
        unbound = self.path.with_name("unbound.sqlite")
        with sqlite3.connect(unbound) as connection:
            connection.execute("CREATE TABLE unrelated(value TEXT)")
        unbound.chmod(0o600)
        with self.assertRaises(ValueError):
            RapidGuardStore(unbound, security_domain="rapid-test")
        with sqlite3.connect(unbound) as connection:
            tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )}
        self.assertEqual(tables, {"unrelated"})

    def test_late_event_withholds_key_until_rebuild_and_survives_restart(self) -> None:
        rows = [web(i, i / 2, status=404 if i < 50 else 200)
                for i in range(99)]
        self.guard.ingest_events(rows)
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 0)
        late = web(100, 1.25, path="/late-unique", status=200)
        result = self.guard.ingest_events([late])
        self.assertEqual(result["late_events"], 1)
        pending = self.guard.get_snapshot()
        self.assertEqual(pending["status"], "repair_pending")
        self.assertGreater(pending["pending_repair_keys"], 0)
        self.assertEqual(pending["lead_total"], 0)
        reopened = RapidGuardStore(self.path, security_domain="rapid-test")
        self.assertEqual(reopened.get_snapshot()["status"], "repair_pending")
        rebuilt = reopened.rebuild_pending()
        self.assertGreater(rebuilt["repaired_keys"], 0)
        current = reopened.get_snapshot()
        self.assertEqual(current["status"], "current")
        self.assertEqual(current["lead_total"], 1)
        self.assertEqual(current["leads"][0]["rule_id"], "MSFT_WEB_PATH_4XX_BURST")
        self.assertEqual(current["leads"][0]["observed_window"]["distinct_path_count"],
                         100)

    def test_existing_lead_is_withheld_during_late_repair(self) -> None:
        rows = [web(i, i / 2, status=404 if i < 50 else 200)
                for i in range(100)]
        self.guard.ingest_events(rows)
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 1)
        self.guard.ingest_events([web(100, 1, path="/earlier-path", status=404)])
        stale = self.guard.get_snapshot()
        self.assertEqual(stale["status"], "repair_pending")
        self.assertEqual(stale["leads"], [])
        self.guard.rebuild_pending()
        self.assertEqual(self.guard.get_snapshot()["status"], "current")
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 1)

    def test_web_keys_are_not_joined_across_sources(self) -> None:
        first = [web(i, i / 4, path=f"/p/{i}", status=404, source="proxy-a")
                 for i in range(50)]
        second = [web(i + 50, (i + 50) / 4, path=f"/p/{i + 50}",
                      status=404, source="proxy-b") for i in range(50)]
        self.guard.ingest_events(first)
        self.guard.ingest_events(second)
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 0)

    def test_100k_same_target_window_produces_one_small_lead(self) -> None:
        for start in range(0, 99_900, 100):
            rows = [web(index, 0, path="/repeat")
                    for index in range(start, start + 100)]
            self.guard.ingest_events(rows)
        tail = [web(99_900 + index, 59, path=f"/new/{index}",
                    status=404 if index < 49 or index == 99 else 200)
                for index in range(100)]
        self.guard.ingest_events(tail)
        snapshot = self.guard.get_snapshot()
        self.assertEqual(snapshot["status"], "current")
        self.assertEqual(snapshot["lead_total"], 1)
        lead, = snapshot["leads"]
        self.assertEqual(lead["rule_id"], "MSFT_WEB_PATH_4XX_BURST")
        self.assertLessEqual(len(lead["evidence_event_ids"]), 150)
        self.assertLess(len(json.dumps(lead)), 50_000)
        self.assertEqual(lead["observed_window"]["request_count"], 100_000)
        self.assertEqual(lead["observed_window"]["distinct_path_count"], 101)
        self.assertEqual(lead["observed_window"]["http_4xx_count"], 50)
        reopened = RapidGuardStore(self.path, security_domain="rapid-test")
        self.assertEqual(reopened.get_snapshot()["lead_total"], 1)
        self.assertEqual(reopened.ingest_events(tail)["duplicates"], 100)
        self.assertEqual(reopened.ingest_events([
            web(100_000, 58.5, path="/late-extra", status=200)
        ])["late_events"], 1)
        self.assertEqual(reopened.get_snapshot()["status"], "repair_pending")
        tracemalloc.start()
        try:
            repaired = reopened.rebuild_pending()
            _, peak_bytes = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertEqual(repaired["repaired_keys"], 1)
        self.assertEqual(reopened.get_snapshot()["lead_total"], 1)
        self.assertLess(peak_bytes, 32 * 1024 * 1024)

    def test_100k_same_key_emits_early_then_keeps_one_lead(self) -> None:
        first = [web(index, index / 2, status=404 if index < 50 else 200)
                 for index in range(100)]
        emitted = self.guard.ingest_events(first)
        self.assertEqual(len(emitted["new_lead_ids"]), 1)
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 1)
        for start in range(100, 100_000, 100):
            self.guard.ingest_events([
                web(index, 50, path="/repeat")
                for index in range(start, start + 100)
            ])
        after = self.guard.get_snapshot()
        self.assertEqual(after["lead_total"], 1)
        self.assertEqual(after["leads"][0]["lead_id"], emitted["new_lead_ids"][0])
        self.assertEqual(after["leads"][0]["observed_window"]["request_count"], 100)

    def test_100k_hot_window_expires_without_stale_counts(self) -> None:
        for start in range(0, 99_900, 100):
            self.guard.ingest_events([
                web(index, 0, path="/repeat")
                for index in range(start, start + 100)
            ])
        self.guard.ingest_events([
            web(index, 0, path="/repeat") for index in range(99_900, 99_999)
        ] + [web(99_999, 59.5, path="/repeat")])
        self.assertEqual(self.guard.get_snapshot()["lead_total"], 0)
        tail = [web(100_000 + index, 60.5, path=f"/new/{index}",
                    status=404 if index < 50 else 200)
                for index in range(99)]
        self.guard.ingest_events(tail)
        lead, = self.guard.get_snapshot()["leads"]
        self.assertEqual(lead["observed_window"]["request_count"], 100)
        self.assertEqual(lead["observed_window"]["distinct_path_count"], 100)
        self.assertEqual(lead["observed_window"]["http_4xx_count"], 50)
        self.assertNotIn("web-000000", lead["evidence_event_ids"])


if __name__ == "__main__":
    unittest.main()
