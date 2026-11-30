"""Additional conservative cloud sequence rules for CounterChain.

These rules look for observable behavior, never for AI provenance. The exact
action names below are a deliberately small AWS-style starter catalog. Source
normalizers must map provider operations consistently and classify
``sensitive_action`` from a reviewed allowlist, never from model free text.
The three-stage correlation is an intelligence-informed hunt hypothesis, not
an ARTEX source-code signature or evidence that an AI operated the account.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict, deque
from datetime import timedelta

from .detector import Event, _finding


# Successful sensitive_action names eligible for the second sequence rule.
PRIVILEGE_OR_CREDENTIAL_CHANGES = frozenset({
    "CreateAccessKey",
    "UpdateAssumeRolePolicy",
    "PutRolePolicy",
    "AttachRolePolicy",
    "AddUserToGroup",
})

# Successful cloud_api names eligible as follow-up discovery or secret reads.
DISCOVERY_OR_SECRET_READS = frozenset({
    "ListBuckets",
    "DescribeInstances",
    "ListRoles",
    "GetSecretValue",
    "GetParameter",
})

# This narrower three-stage rule accepts only these explicitly reviewed
# source-operation mappings. The Synthetic* values are inert demo records;
# normalizers must not manufacture operation names from log prose or an LLM.
CAPABILITY_ACTIONS_BY_KIND = {
    "dry_run": frozenset({"DryRunInstances", "SyntheticIamValidate"}),
    "arm_validate": frozenset({
        "Microsoft.Resources/deployments/validate/action", "SyntheticDeployValidate",
    }),
    "blob_test_write": frozenset({"PutBlob", "SyntheticBlobWrite"}),
    "blob_test_delete": frozenset({"DeleteBlob", "SyntheticBlobDelete"}),
    "kudu_check": frozenset({"KuduCheck", "SyntheticKuduCheck"}),
}
SECRET_READ_OPERATIONS = frozenset({"GetSecretValue", "GetSecret"})


def _capability_witness(pair_events: dict[tuple[str, str], deque[Event]]) -> list[Event]:
    """Choose the same earliest witness from the fixed allowlisted pair set.

    The first item of each pair deque is its first event in the current
    two-minute window. Sorting those heads restores the original window order
    without walking every duplicate check in a hot window.
    """
    candidates = sorted((events[0] for events in pair_events.values()),
                        key=lambda event: (event.timestamp, event.event_id))
    first = candidates[0]
    other_kind = next(event for event in candidates
                      if event.check_kind != first.check_kind)
    chosen = [first, other_kind]
    for event in candidates:
        if event not in chosen:
            chosen.append(event)
        if len(chosen) == 4:
            break
    return sorted(chosen, key=lambda event: (event.timestamp, event.event_id))


def _capability_privilege_secret_sequence(ordered: list[Event]) -> list[dict]:
    """Correlate explicit capability, change, and read observations per feed.

    The allowed mappings are fixed above. A common actor, target, collector,
    and source index are required; control/data source types may differ. This
    is a lead for review, never proof of a single operator or framework.
    """
    grouped: dict[tuple[str, str, str, str], list[Event]] = defaultdict(list)
    for event in ordered:
        if not event.source or not event.source_index:
            continue
        eligible_capability = (
            event.event_type == "cloud_capability_check"
            and event.action in CAPABILITY_ACTIONS_BY_KIND.get(event.check_kind, ())
        )
        eligible_change = (
            event.event_type == "sensitive_action"
            and event.outcome == "success"
            and event.action in PRIVILEGE_OR_CREDENTIAL_CHANGES
        )
        eligible_read = (
            event.event_type == "cloud_api"
            and event.outcome == "success"
            and event.action in SECRET_READ_OPERATIONS
        )
        if eligible_capability or eligible_change or eligible_read:
            grouped[(event.actor, event.target, event.source,
                     event.source_index)].append(event)

    findings: list[dict] = []
    for (actor, target, source, source_index), observations in sorted(grouped.items()):
        checks: deque[Event] = deque()
        pair_events: dict[tuple[str, str], deque[Event]] = defaultdict(deque)
        kind_counts: Counter[str] = Counter()
        completed_at: Event | None = None
        pending: deque[tuple[Event, list[Event]]] = deque()
        for event in observations:  # ordered globally by timestamp and event ID
            while pending and event.timestamp - pending[0][0].timestamp > timedelta(minutes=15):
                pending.popleft()
            if event.event_type == "cloud_capability_check":
                checks.append(event)
                pair_events[(event.check_kind, event.action)].append(event)
                kind_counts[event.check_kind] += 1
                cutoff = event.timestamp - timedelta(minutes=2)
                while checks and checks[0].timestamp < cutoff:
                    old = checks.popleft()
                    pair = (old.check_kind, old.action)
                    current_pair = pair_events[pair]
                    current_pair.popleft()
                    kind_counts[old.check_kind] -= 1
                    if not current_pair:
                        del pair_events[pair]
                    if not kind_counts[old.check_kind]:
                        del kind_counts[old.check_kind]
                if len(pair_events) >= 4 and len(kind_counts) >= 2:
                    completed_at = event
                else:
                    completed_at = None
                continue
            if event.event_type == "sensitive_action":
                if (completed_at is None
                        or not timedelta(0) < event.timestamp - completed_at.timestamp
                        <= timedelta(minutes=30)):
                    continue
                cap_evidence = _capability_witness(pair_events)
                if completed_at.event_id not in {item.event_id for item in cap_evidence}:
                    cap_evidence.append(completed_at)
                pending.append((event, cap_evidence))
                continue
            if not pending:
                continue
            change, cap_evidence = pending[0]
            if not timedelta(0) < event.timestamp - change.timestamp <= timedelta(minutes=15):
                continue
            evidence = cap_evidence + [change, event]
            findings.append(_finding(
                "CLOUD_CAPABILITY_PRIVILEGE_SECRET_SEQUENCE",
                "Cloud capability checks, privilege change, then secret read", "high",
                evidence,
                {"actor": actor, "target": target, "source": source,
                 "source_index": source_index},
                "Four allowlisted capability check/action pairs spanning at least two "
                "kinds in two minutes preceded a successful allowlisted privilege or "
                "credential change within 30 minutes and a successful secret-read "
                "operation within another 15 minutes for the same actor, target, "
                "collector, and source index.",
                "An approved deployment or administrator can produce this sequence. "
                "Verify identity, authorization, operation mapping, and original "
                "audit records; the sequence does not establish ARTEX, AI use, "
                "secret contents, or exfiltration.",
            ))
            break  # At most one bounded witness for this exact feed/entity key.
    return findings


def detect_extra(events: list[Event]) -> list[dict]:
    """Return deterministic, evidence-backed findings for cloud sequences.

    Events may be in any input order. Rules join on the exact actor and target,
    and the failure-to-success rule additionally requires the exact API action.
    """
    ordered = sorted(events, key=lambda event: (event.timestamp, event.event_id))
    findings: list[dict] = []

    by_action: dict[tuple[str, str, str], list[Event]] = defaultdict(list)
    by_actor_target: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in ordered:
        if event.event_type == "cloud_api":
            by_action[(event.actor, event.target, event.action)].append(event)
            by_actor_target[(event.actor, event.target)].append(event)
        elif event.event_type == "sensitive_action":
            by_actor_target[(event.actor, event.target)].append(event)

    # Three denied calls to the same operation in five minutes, then one
    # success no more than two minutes after the most recent denial.
    for (actor, target, action), action_events in sorted(by_action.items()):
        failures: deque[Event] = deque()
        for event in action_events:
            if event.outcome == "failure":
                failures.append(event)
                earliest = event.timestamp - timedelta(minutes=5)
                while failures and failures[0].timestamp < earliest:
                    failures.popleft()
                continue
            if event.outcome != "success":
                continue
            if (len(failures) < 3 or
                    event.timestamp <= failures[-1].timestamp or
                    event.timestamp - failures[-1].timestamp > timedelta(minutes=2)):
                failures.clear()  # A success breaks a run of failed calls.
                continue
            evidence = [failures[-3], failures[-2], failures[-1], event]
            findings.append(_finding(
                "CLOUD_API_FAILURE_TO_SUCCESS",
                "Rapid cloud API failures followed by success", "medium",
                evidence, {"actor": actor, "target": target, "action": action},
                "Three failed calls to one cloud API action were followed by a success "
                "for the same actor and target within two minutes.",
                "May reflect an authorized operator correcting permissions or parameters; "
                "verify the audit trail and session identity.",
            ))
            failures.clear()  # Require three new denials before another finding.

    # Credential/privilege modification followed by discovery or secret-read
    # API activity. Aggregate nearby matched pairs so a dense stream cannot
    # create one stored finding per change against the same later read.
    # Do not infer compromise from this temporal relation.
    for (actor, target), entity_events in sorted(by_actor_target.items()):
        privileges = [event for event in entity_events
                      if event.event_type == "sensitive_action"
                      and event.outcome == "success"
                      and event.action in PRIVILEGE_OR_CREDENTIAL_CHANGES]
        reads = [event for event in entity_events
                 if event.event_type == "cloud_api"
                 and event.outcome == "success"
                 and event.action in DISCOVERY_OR_SECRET_READS]
        read_times = [event.timestamp for event in reads]
        first_pair: tuple[Event, Event] | None = None
        last_pair: tuple[Event, Event] | None = None
        pair_count = 0

        def emit_episode(first: tuple[Event, Event], last: tuple[Event, Event],
                         count: int) -> None:
            first_change, first_read = first
            last_change, last_read = last
            evidence = [first_change, first_read]
            cited_ids = {event.event_id for event in evidence}
            for event in (last_change, last_read):
                if event.event_id not in cited_ids:
                    evidence.append(event)
                    cited_ids.add(event.event_id)
            cited_pairs = min(count, 2)
            finding = _finding(
                "PRIVILEGE_CHANGE_THEN_DISCOVERY",
                "Privilege or credential change followed by cloud read", "medium",
                evidence, {"actor": actor, "target": target},
                f"{count} successful privilege or credential changes each had an "
                "allowlisted first subsequent discovery or secret-read API call "
                "within 15 minutes for the same actor and target. The first "
                "and latest matching pairs are cited.",
                "This can be a legitimate administrative workflow. The same read "
                "may match multiple changes, and omitted pairs are summarized, "
                "not individually cited. Confirm the principal, change approval, "
                "feed joins, and original source records before escalation.",
            )
            finding["observed_followups"] = {
                "scope": "supplied_normalized_events_for_actor_and_target",
                "matched_privilege_first_read_pairs": count,
                "cited_pair_count": cited_pairs,
                "pairs_omitted_from_witness": count - cited_pairs,
                "pair_witness_is_subset": count > cited_pairs,
                "pair_witness_selection": "first_and_latest_matched_pairs",
                "witness_event_order": "first_pair_then_latest_pair_not_chronological",
                "first_pair": {
                    "privilege_event_id": first_change.event_id,
                    "read_event_id": first_read.event_id,
                },
                "last_pair": {
                    "privilege_event_id": last_change.event_id,
                    "read_event_id": last_read.event_id,
                },
                "episode_start": finding["start"],
                "episode_end": finding["end"],
                "episode_join_gap_seconds": 900,
                "first_read_policy": "first_strictly_later_read_within_15_minutes",
            }
            findings.append(finding)

        for privilege in privileges:
            index = bisect_right(read_times, privilege.timestamp)
            if index >= len(reads):
                continue
            read = reads[index]
            if read.timestamp - privilege.timestamp > timedelta(minutes=15):
                continue
            if (last_pair is not None and
                    privilege.timestamp - last_pair[0].timestamp > timedelta(minutes=15)):
                emit_episode(first_pair, last_pair, pair_count)
                first_pair = None
                pair_count = 0
            if first_pair is None:
                first_pair = (privilege, read)
            last_pair = (privilege, read)
            pair_count += 1
        if first_pair is not None:
            emit_episode(first_pair, last_pair, pair_count)

    findings.extend(_capability_privilege_secret_sequence(ordered))
    findings.sort(key=lambda item: (item["start"], item["rule_id"], item["finding_id"]))
    return findings
