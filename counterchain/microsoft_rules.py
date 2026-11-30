"""Passive cloud API retry lead grounded in Microsoft Threat Intelligence.

Microsoft observed ARM HTTP 400 requests followed 28–80 seconds later by
successful requests for the same resource after the API version changed:
https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/

This rule observes only source-supplied audit events. A normalizer must give
``target`` a stable resource identity and ``action`` a stable operation name;
subscription-wide targets or generic action names can create false joins.
The sequence does not identify an AI operator, ARTEX, or an intrusion.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import timedelta
from itertools import groupby

from .detector import Event, _finding


RETRY_WINDOW = timedelta(seconds=120)
RULE_ID = "MICROSOFT_CLOUD_API_VERSION_RETRY"


def detect_microsoft(events: list[Event]) -> list[dict]:
    """Find one exact HTTP 400 → 200 version-change witness per entity key.

    Both observations must name the same actor, target, action, and source.
    Their HTTP status and outcome must be explicit and concordant. A later
    event must have a different nonblank API version within 120 seconds.
    """
    grouped: dict[tuple[str, str, str, str], list[Event]] = defaultdict(list)
    for event in events:
        if (event.event_type != "cloud_api"
                or event.http_status not in {400, 200}
                or not event.api_version.strip()
                or not all(value.strip() for value in (
                    event.actor, event.target, event.action, event.source))):
            continue
        grouped[(event.actor, event.target, event.action, event.source)].append(event)

    findings: list[dict] = []
    for (actor, target, action, source), observations in sorted(grouped.items()):
        ordered = sorted(observations, key=lambda item: (item.timestamp, item.event_id))
        failures: deque[Event] = deque()
        versions: Counter[str] = Counter()

        # Evaluate successes before adding failures at the same timestamp.
        # Event IDs cannot establish ordering inside a timestamp collision.
        for timestamp, same_time_iterator in groupby(ordered, key=lambda item: item.timestamp):
            same_time = list(same_time_iterator)
            while failures and timestamp - failures[0].timestamp > RETRY_WINDOW:
                expired = failures.popleft()
                version = expired.api_version.strip()
                versions[version] -= 1
                if versions[version] == 0:
                    del versions[version]

            witness: tuple[Event, Event] | None = None
            for success in same_time:
                if success.http_status != 200 or success.outcome != "success":
                    continue
                successful_version = success.api_version.strip()
                if not versions or (len(versions) == 1 and successful_version in versions):
                    continue
                previous = next(
                    failure for failure in reversed(failures)
                    if failure.api_version.strip() != successful_version
                )
                witness = (previous, success)
                break

            if witness is not None:
                failure, success = witness
                findings.append(_finding(
                    RULE_ID,
                    "Cloud API version corrected after HTTP 400",
                    "medium",
                    [failure, success],
                    {"actor": actor, "target": target, "action": action,
                     "source": source},
                    "A cloud API HTTP 400 failure was followed by an HTTP 200 "
                    "success with a different API version for the same actor, "
                    "target, action, and source within 120 seconds.",
                    "An authorized operator or ordinary integration may correct "
                    "an API version manually or automatically. Verify the source "
                    "records and resource identity; this does not establish AI "
                    "or ARTEX use.",
                ))
                break  # One bounded witness for this actor/target/action/source.

            for failure in same_time:
                if failure.http_status == 400 and failure.outcome == "failure":
                    failures.append(failure)
                    versions[failure.api_version.strip()] += 1

    findings.sort(key=lambda item: (item["start"], item["rule_id"], item["finding_id"]))
    return findings
