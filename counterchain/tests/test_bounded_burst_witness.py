"""Versioned, bounded citations for the first observed burst window."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
import unittest

from counterchain.detector import Event, RULE_VERSION, _first_burst, analyze


BASE = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)
OLD_RULE_VERSION = "2026-11-28.7"


def web(index: int, second: int, path: str) -> Event:
    return Event(
        event_id=f"web-{index:06d}", timestamp=BASE + timedelta(seconds=second),
        event_type="web_request", source_ip="192.0.2.10",
        target="burst.example.test", path=path, source="synthetic-web",
    )


def cloud(index: int, second: int, action: str,
          *, event_type: str = "cloud_api", outcome: str = "failure") -> Event:
    return Event(
        event_id=f"cloud-{index:06d}", timestamp=BASE + timedelta(seconds=second),
        event_type=event_type, source_ip="", target="burst.example.test",
        actor="admin-a", action=action, outcome=outcome, source="synthetic-cloud",
    )


def legacy_first_window(episode: list[Event], interval: timedelta,
                        min_events: int, min_distinct: int,
                        key) -> list[Event] | None:
    """The previous selection algorithm, kept in tests as a threshold oracle."""
    left = 0
    counts: Counter[str] = Counter()
    for right, event in enumerate(episode):
        counts[key(event)] += 1
        while event.timestamp - episode[left].timestamp > interval:
            old_key = key(episode[left])
            counts[old_key] -= 1
            if counts[old_key] == 0:
                del counts[old_key]
            left += 1
        if right - left + 1 >= min_events and len(counts) >= min_distinct:
            return episode[left:right + 1]
    return None


class BoundedBurstWitnessTests(unittest.TestCase):
    def test_rule_profile_version_is_explicit(self) -> None:
        self.assertEqual(RULE_VERSION, "2026-11-28.10")

    def test_old_and_new_first_window_thresholds_agree(self) -> None:
        cases = (
            ([web(i, i // 3, f"/p/{i % 8}") for i in range(24)],
             timedelta(seconds=60), 10, 8, lambda event: event.path),
            ([Event(f"auth-{i}", BASE + timedelta(seconds=i), "auth",
                    "192.0.2.10", "burst.example.test", actor=f"user-{i % 5}",
                    outcome="failure") for i in range(12)],
             timedelta(minutes=5), 5, 5, lambda event: event.actor),
            ([cloud(i, i, f"DeniedAction{i % 4}") for i in range(20)],
             timedelta(minutes=10), 5, 4, lambda event: event.action),
        )
        for episode, interval, min_events, min_distinct, key in cases:
            with self.subTest(min_events=min_events, min_distinct=min_distinct):
                old = legacy_first_window(episode, interval, min_events,
                                          min_distinct, key)
                new = _first_burst(episode, interval, min_events, min_distinct, key)
                self.assertIsNotNone(old)
                self.assertIsNotNone(new)
                assert old is not None and new is not None
                self.assertEqual((new.observed_start, new.observed_end),
                                 (old[0].timestamp, old[-1].timestamp))
                self.assertEqual(new.observed_event_count, len(old))
                self.assertEqual(new.observed_distinct_count,
                                 len({key(item) for item in old}))
                self.assertEqual(new.evidence[0].event_id, old[0].event_id)
                self.assertEqual(new.evidence[-1].event_id, old[-1].event_id)
                self.assertTrue({item.event_id for item in new.evidence}
                                <= {item.event_id for item in old})
                self.assertGreaterEqual(len(new.evidence), min_events)
                self.assertGreaterEqual(len({key(item) for item in new.evidence}),
                                        min_distinct)

    def test_one_hundred_thousand_event_web_burst_has_small_cited_proof(self) -> None:
        events = [web(i, 0, "/repeated") for i in range(99_993)]
        events.extend(web(99_992 + i, 59, f"/new/{i}") for i in range(1, 8))
        self.assertEqual(len(events), 100_000)
        findings = [item for item in analyze(events)["findings"]
                    if item["rule_id"] == "WEB_PATH_DIVERSITY"]
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        window = finding["observed_window"]
        self.assertEqual(window["event_count"], 100_000)
        self.assertEqual(window["distinct_key_count"], 8)
        self.assertEqual(window["witness_event_count"], 10)
        self.assertEqual(window["window_events_omitted_from_witness"], 99_990)
        self.assertTrue(window["witness_is_subset"])
        self.assertEqual(finding["start"], window["start"])
        self.assertEqual(finding["end"], window["end"])
        self.assertEqual(finding["evidence_event_ids"][0], "web-000000")
        self.assertEqual(finding["evidence_event_ids"][-1], "web-099999")
        self.assertLess(len(json.dumps(finding)), 10_000)
        old_ids = [event.event_id for event in events]
        old_id = "sg_" + hashlib.sha256(
            (OLD_RULE_VERSION + "\0WEB_PATH_DIVERSITY\0" + "\0".join(old_ids))
            .encode("utf-8")
        ).hexdigest()[:12]
        self.assertNotEqual(RULE_VERSION, OLD_RULE_VERSION)
        self.assertNotEqual(finding["finding_id"], old_id)
        self.assertEqual(finding["rule_version"], RULE_VERSION)

    def test_recon_and_cloud_followups_keep_original_window_end(self) -> None:
        web_burst = [web(i, 0, "/repeated") for i in range(500)]
        web_burst.extend(web(499 + i, 59, f"/new/{i}") for i in range(1, 8))
        login = Event("auth-success", BASE + timedelta(seconds=60), "auth",
                      "192.0.2.10", "burst.example.test", actor="admin-a",
                      outcome="success")
        action = Event("action-success", BASE + timedelta(seconds=61),
                       "sensitive_action", "192.0.2.10", "burst.example.test",
                       actor="admin-a", action="SyntheticChange", outcome="success")
        web_findings = {item["rule_id"]: item for item in
                        analyze(web_burst + [login, action])["findings"]}
        self.assertIn("RECON_AUTH_ACTION_SEQUENCE", web_findings)
        recon = web_findings["RECON_AUTH_ACTION_SEQUENCE"]
        self.assertEqual(recon["observed_recon_window"]["end"],
                         web_findings["WEB_PATH_DIVERSITY"]["end"])
        self.assertLessEqual(len(recon["evidence_event_ids"]), 12)
        self.assertEqual(recon["evidence_event_ids"][-2:],
                         ["auth-success", "action-success"])

        denials = [cloud(i, 0, "DeniedA") for i in range(500)]
        denials.extend(cloud(499 + i, 59, f"Denied{chr(65+i)}") for i in range(1, 4))
        denials.append(cloud(600, 60, "SensitiveChange",
                             event_type="sensitive_action", outcome="success"))
        cloud_findings = {item["rule_id"]: item for item in analyze(denials)["findings"]}
        self.assertIn("CLOUD_DENIAL_ACTION_SEQUENCE", cloud_findings)
        denial = cloud_findings["CLOUD_DENIAL_ACTION_SEQUENCE"]
        self.assertEqual(denial["observed_denial_window"]["end"],
                         cloud_findings["CLOUD_API_DENIAL_SPREAD"]["end"])
        self.assertLessEqual(len(denial["evidence_event_ids"]), 6)

    def test_dense_recon_followups_are_counted_once_and_cite_one_pair(self) -> None:
        events = [web(index, index, f"/path/{index}") for index in range(10)]
        for index in range(5_000):
            login_at = BASE + timedelta(seconds=20, microseconds=index * 1_000)
            events.append(Event(
                f"login-{index:05d}", login_at, "auth", "192.0.2.10",
                "burst.example.test", actor="admin-a", outcome="success",
            ))
            events.append(Event(
                f"action-{index:05d}", login_at + timedelta(microseconds=500),
                "sensitive_action", "192.0.2.10", "burst.example.test",
                actor="admin-a", action="SyntheticChange", outcome="success",
            ))
        findings = analyze(events)["findings"]
        sequence = [item for item in findings
                    if item["rule_id"] == "RECON_AUTH_ACTION_SEQUENCE"]
        self.assertEqual(len(sequence), 1)
        finding = sequence[0]
        self.assertEqual(finding["observed_followups"]
                         ["matched_login_first_action_pairs"], 5_000)
        self.assertEqual(finding["observed_followups"]
                         ["pairs_omitted_from_witness"], 4_999)
        self.assertTrue(finding["observed_followups"]["pair_witness_is_subset"])
        self.assertEqual(finding["evidence_event_ids"][-2:],
                         ["login-04999", "action-04999"])
        self.assertLessEqual(len(finding["evidence_event_ids"]), 12)
        self.assertLess(len(json.dumps(finding)), 12_000)

    def test_equal_timestamp_action_is_excluded_and_first_later_action_wins(self) -> None:
        events = [web(index, index, f"/path/{index}") for index in range(10)]
        events.append(Event("login", BASE + timedelta(seconds=10), "auth",
                            "192.0.2.10", "burst.example.test",
                            actor="admin-a", outcome="success"))
        for event_id, second in (("action-z", 11), ("action-a", 11),
                                 ("action-same-time", 10)):
            events.append(Event(event_id, BASE + timedelta(seconds=second),
                                "sensitive_action", "192.0.2.10",
                                "burst.example.test", actor="admin-a",
                                action="SyntheticChange", outcome="success"))
        sequence = next(item for item in analyze(events)["findings"]
                        if item["rule_id"] == "RECON_AUTH_ACTION_SEQUENCE")
        self.assertEqual(sequence["evidence_event_ids"][-2:],
                         ["login", "action-a"])
        self.assertEqual(sequence["observed_followups"]
                         ["matched_login_first_action_pairs"], 1)


if __name__ == "__main__":
    unittest.main()
