"""Forecasts abstain on weak evidence and never report P(ARTEX)."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import unittest

from counterchain.prediction import (
    MAX_REFERENCE_CASES, MIN_OBSERVED_TRANSITIONS,
    build_behavior_forecast,
)


BASE = datetime(2026, 11, 20, tzinfo=timezone.utc)


def timestamp(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def case(case_id: str, at: datetime, *, successor: bool = False,
         entity: str | None = None, domain: str = "mission-a") -> dict:
    first_id = f"{case_id}-recon"
    timeline = [{
        "event_id": first_id, "timestamp": timestamp(at),
        "event_type": "web_request", "path": "/observed",
    }]
    findings = [{
        "rule_id": "WEB_PATH_DIVERSITY", "evidence_event_ids": [first_id],
    }]
    end = at
    if successor:
        end = at + timedelta(seconds=4)
        next_id = f"{case_id}-cloud"
        timeline.append({
            "event_id": next_id, "timestamp": timestamp(end),
            "event_type": "cloud_api", "outcome": "denied",
        })
        findings.append({
            "rule_id": "CLOUD_API_DENIAL_SPREAD", "evidence_event_ids": [next_id],
        })
    return {
        "incident_id": case_id,
        "security_domain": domain,
        "entity": {"source_ip": entity or case_id, "target": "app-a"},
        "first_seen": timestamp(at), "last_seen": timestamp(end),
        "timeline": timeline, "findings": findings,
        "timeline_truncated": False, "findings_truncated": False,
    }


class BehaviorForecastTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target = case("target", BASE + timedelta(days=5))

    def test_sparse_case_has_source_backed_watches_but_no_numeric_claim(self) -> None:
        actual = build_behavior_forecast(self.target)
        self.assertEqual(actual["status"], "sparse_reference")
        self.assertEqual(actual["current_stage"], "rapid_recon")
        self.assertEqual(actual["current_stage_evidence_event_ids"], ["target-recon"])
        self.assertEqual(actual["conditional_next_stage_estimates"], [])
        self.assertEqual(actual["identity_inference"]["artex_use_probability"],
                         "not_estimated")
        self.assertEqual({row["next_observable_stage"]
                          for row in actual["watch_hypotheses"]},
                         {"identity_use", "adaptive_retries"})
        self.assertTrue(all(row["source"].startswith("https://")
                            for row in actual["watch_hypotheses"]))

    def test_numeric_share_uses_earlier_distinct_entities_and_wilson_interval(self) -> None:
        references = [
            case(f"prior-{i}", BASE + timedelta(minutes=i), successor=True)
            for i in range(MIN_OBSERVED_TRANSITIONS)
        ]
        actual = build_behavior_forecast(self.target, references)
        self.assertEqual(actual["status"], "conditional_estimate")
        self.assertEqual(actual["reference_summary"]["observed_next_stage_cases"],
                         MIN_OBSERVED_TRANSITIONS)
        row = actual["conditional_next_stage_estimates"][0]
        self.assertEqual(row["next_stage"], "adaptive_retries")
        self.assertEqual(row["conditional_share"], 1.0)
        self.assertLess(row["wilson_95_interval"][0], 1.0)
        self.assertEqual(row["median_elapsed_seconds_among_observed"], 4.0)
        self.assertEqual(actual["identity_inference"]["ai_use_probability"],
                         "not_estimated")

    def test_domain_future_target_and_same_entity_do_not_inflate_cohort(self) -> None:
        references = [
            case("same-domain-1", BASE, successor=True, entity="repeat"),
            case("same-domain-2", BASE + timedelta(minutes=1), successor=True,
                 entity="repeat"),
            case("wrong-domain", BASE, successor=True, domain="mission-b"),
            case("future", BASE + timedelta(days=6), successor=True),
            case("target", BASE, successor=True),
            case("target-entity", BASE, successor=True, entity="target"),
        ]
        actual = build_behavior_forecast(self.target, references)
        self.assertEqual(actual["reference_summary"]["eligible_same_stage_cases"], 1)
        self.assertEqual(actual["reference_summary"]["observed_next_stage_cases"], 1)
        self.assertEqual(actual["conditional_next_stage_estimates"], [])

    def test_spoofed_lens_and_malformed_timeline_cannot_set_anchor(self) -> None:
        no_findings = deepcopy(self.target)
        no_findings["findings"] = []
        no_findings["artex_lens"] = {
            "stages": [{"stage_id": "sensitive_access", "status": "observed",
                        "evidence_event_ids": ["target-recon"]}]
        }
        self.assertEqual(build_behavior_forecast(no_findings)["abstention_reason"],
                         "no_cited_stage_in_timeline")
        invalid = deepcopy(self.target)
        invalid["timeline"].append({"event_id": "bad", "timestamp": "not-a-time"})
        self.assertEqual(build_behavior_forecast(invalid)["abstention_reason"],
                         "invalid_timeline_row")
        missing_citation = deepcopy(self.target)
        missing_citation["findings"][0]["evidence_event_ids"].append("absent")
        self.assertEqual(build_behavior_forecast(missing_citation)["abstention_reason"],
                         "missing_cited_timeline_event")

    def test_ambiguous_or_truncated_stage_abstains(self) -> None:
        ambiguous = deepcopy(self.target)
        ambiguous["timeline"].append({
            "event_id": "cloud", "timestamp": ambiguous["last_seen"],
            "event_type": "cloud_api", "outcome": "denied",
        })
        ambiguous["findings"].append({
            "rule_id": "CLOUD_API_DENIAL_SPREAD", "evidence_event_ids": ["cloud"],
        })
        self.assertEqual(build_behavior_forecast(ambiguous)["abstention_reason"],
                         "ambiguous_simultaneous_stages")
        truncated = deepcopy(self.target)
        truncated["timeline_truncated"] = True
        self.assertEqual(build_behavior_forecast(truncated)["abstention_reason"],
                         "truncated_case_evidence")
        many_ids = deepcopy(self.target)
        for i in range(25):
            event_id = f"extra-{i}"
            many_ids["timeline"].append({
                "event_id": event_id,
                "timestamp": timestamp(BASE + timedelta(days=5, seconds=i + 1)),
                "event_type": "web_request",
            })
            many_ids["findings"][0]["evidence_event_ids"].append(event_id)
        self.assertEqual(build_behavior_forecast(many_ids)["abstention_reason"],
                         "truncated_stage_citations")

    def test_right_censored_cases_are_disclosed_not_counted_as_nontransitions(self) -> None:
        references = [case(f"prior-{i}", BASE + timedelta(minutes=i),
                           successor=i < MIN_OBSERVED_TRANSITIONS)
                      for i in range(MIN_OBSERVED_TRANSITIONS + 4)]
        actual = build_behavior_forecast(self.target, references)
        self.assertEqual(actual["reference_summary"]["observed_next_stage_cases"],
                         MIN_OBSERVED_TRANSITIONS)
        self.assertEqual(actual["reference_summary"]["right_censored_cases"], 4)
        self.assertEqual(actual["conditional_next_stage_estimates"][0]
                         ["conditional_share"], 1.0)

    def test_missing_domain_or_trailing_uncited_event_abstains_with_watches(self) -> None:
        missing_domain = deepcopy(self.target)
        del missing_domain["security_domain"]
        actual = build_behavior_forecast(missing_domain)
        self.assertEqual(actual["status"], "abstained")
        self.assertEqual(actual["abstention_reason"], "missing_security_domain")
        self.assertTrue(actual["watch_hypotheses"])
        trailing = deepcopy(self.target)
        trailing["timeline"].append({
            "event_id": "uncited", "timestamp": timestamp(BASE + timedelta(days=5, seconds=1)),
            "event_type": "web_request",
        })
        trailing["last_seen"] = trailing["timeline"][-1]["timestamp"]
        actual = build_behavior_forecast(trailing)
        self.assertEqual(actual["status"], "abstained")
        self.assertEqual(actual["abstention_reason"], "uncited_events_after_last_stage")
        self.assertTrue(actual["watch_hypotheses"])

    def test_reference_scan_is_bounded(self) -> None:
        references = [case(f"prior-{i}", BASE + timedelta(seconds=i),
                           successor=True) for i in range(MAX_REFERENCE_CASES + 10)]
        actual = build_behavior_forecast(self.target, references)
        self.assertEqual(actual["reference_summary"]["cases_examined"],
                         MAX_REFERENCE_CASES)

    def test_public_report_does_not_imply_distribution_write_transition(self) -> None:
        sensitive = case("sensitive", BASE + timedelta(days=5))
        at = BASE + timedelta(days=5)
        sensitive["timeline"].extend([
            {"event_id": "auth", "timestamp": timestamp(at + timedelta(seconds=1)),
             "event_type": "auth", "outcome": "success"},
            {"event_id": "secret", "timestamp": timestamp(at + timedelta(seconds=2)),
             "event_type": "sensitive_action", "action": "GetSecretValue",
             "outcome": "success"},
        ])
        sensitive["last_seen"] = sensitive["timeline"][-1]["timestamp"]
        sensitive["findings"] = [{
            "rule_id": "RECON_AUTH_ACTION_SEQUENCE",
            "evidence_event_ids": ["sensitive-recon", "auth", "secret"],
        }]
        actual = build_behavior_forecast(sensitive)
        self.assertEqual(actual["current_stage"], "sensitive_access")
        self.assertNotIn("artifact_integrity", {
            card["next_observable_stage"] for card in actual["watch_hypotheses"]
        })


if __name__ == "__main__":
    unittest.main()
