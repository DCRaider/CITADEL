"""Passive web hunt informed by Microsoft ARTEX defender guidance.

The November 25 Microsoft guidance describes a one-minute hunt for at least
100 distinct web paths together with at least 50 HTTP client errors:
https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/

This is a behavioral lead, not a signature of ARTEX or proof of AI operation.
Only normalized, supplied web telemetry is read. No request or scan is sent.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import timedelta

from .detector import Event, _finding


RULE_ID = "MSFT_WEB_PATH_4XX_BURST"
WINDOW = timedelta(seconds=60)
MIN_PATHS = 100
MIN_CLIENT_ERRORS = 50
MAX_WITNESS_EVENTS = MIN_PATHS + MIN_CLIENT_ERRORS


def _path_only(path: str) -> str:
    """Count URL paths without query or fragment variation.

    The upstream normalizer must supply a stable decoded or raw path policy;
    this function deliberately does not decode or reinterpret percent escapes.
    """
    return path.split("?", 1)[0].split("#", 1)[0]


def _client_error(event: Event) -> bool:
    return 400 <= event.http_status < 500  # type: ignore[operator]


def _witness(window: deque[Event]) -> list[Event]:
    """Select a bounded, exact proof of both thresholds from one window."""
    ordered = list(window)
    selected: dict[str, Event] = {}
    selected_paths: set[str] = set()

    # Prefer client errors as each path's representative. This minimizes the
    # witness when errors and distinct paths overlap, without using headers.
    for event in ordered:
        path = _path_only(event.path)
        if (_client_error(event) and path not in selected_paths
                and len(selected_paths) < MIN_PATHS):
            selected[event.event_id] = event
            selected_paths.add(path)

    for event in ordered:
        if len(selected_paths) == MIN_PATHS:
            break
        path = _path_only(event.path)
        if path not in selected_paths:
            selected[event.event_id] = event
            selected_paths.add(path)

    selected_errors = sum(_client_error(event) for event in selected.values())
    for event in ordered:
        if selected_errors >= MIN_CLIENT_ERRORS:
            break
        if _client_error(event) and event.event_id not in selected:
            selected[event.event_id] = event
            selected_errors += 1

    assert len(selected_paths) == MIN_PATHS
    assert selected_errors >= MIN_CLIENT_ERRORS
    assert len(selected) <= MAX_WITNESS_EVENTS
    return sorted(selected.values(), key=lambda item: (item.timestamp, item.event_id))


def detect_microsoft_web(events: list[Event]) -> list[dict]:
    """Return one cited path/error burst per source IP, target, and feed.

    Only web_request records with an explicit, valid integer HTTP status are
    eligible. The source key must be nonblank; supplied index and sourcetype
    are also part of the key so unrelated streams cannot be combined into a
    threshold crossing. All counts use one inclusive 60-second sliding window
    and a stable source IP and target.
    """
    grouped: dict[tuple[str, str, str, str, str], list[Event]] = defaultdict(list)
    for event in events:
        if (event.event_type != "web_request"
                or type(event.http_status) is not int
                or not 100 <= event.http_status <= 599
                or not all((event.source_ip.strip(), event.target.strip(),
                            event.source.strip(), event.path.startswith("/")))):
            continue
        grouped[(event.source_ip, event.target, event.source.strip(),
                 event.source_index.strip(), event.source_type.strip())].append(event)

    findings: list[dict] = []
    for (source_ip, target, source, source_index, source_type), observations in sorted(grouped.items()):
        window: deque[Event] = deque()
        paths: Counter[str] = Counter()
        client_errors = 0
        for event in sorted(observations, key=lambda item: (item.timestamp, item.event_id)):
            window.append(event)
            path = _path_only(event.path)
            paths[path] += 1
            client_errors += int(_client_error(event))

            while event.timestamp - window[0].timestamp > WINDOW:
                old = window.popleft()
                old_path = _path_only(old.path)
                paths[old_path] -= 1
                if not paths[old_path]:
                    del paths[old_path]
                client_errors -= int(_client_error(old))

            if len(paths) < MIN_PATHS or client_errors < MIN_CLIENT_ERRORS:
                continue

            witness = _witness(window)
            finding = _finding(
                RULE_ID,
                "One-minute distinct web paths and client errors",
                "medium",
                witness,
                {"source_ip": source_ip, "target": target, "source": source,
                 "source_index": source_index, "source_type": source_type},
                f"Within 60 seconds for one source IP, target, source, index, "
                f"and sourcetype, "
                f"{len(paths)} distinct URL paths and {client_errors} explicit "
                f"HTTP 4xx responses were observed across {len(window)} requests. "
                f"The cited witness contains {len(witness)} requests, "
                f"{len({_path_only(item.path) for item in witness})} distinct "
                f"paths, and {sum(_client_error(item) for item in witness)} "
                f"HTTP 4xx responses.",
                "Authorized crawling, broken integrations, vulnerability scans, "
                "and shared egress IPs can produce this pattern. Verify original "
                "web records, source IP ownership, target identity, and path "
                "normalization. User-Agent and other spoofable headers are "
                "context only. This does not establish ARTEX or AI use.",
            )
            finding["observed_window"] = {
                "request_count": len(window),
                "distinct_path_count": len(paths),
                "http_4xx_count": client_errors,
                "duration_seconds": (window[-1].timestamp - window[0].timestamp).total_seconds(),
                "path_count_excludes_query_fragment": True,
            }
            finding["witness_counts"] = {
                "request_count": len(witness),
                "distinct_path_count": len({_path_only(item.path) for item in witness}),
                "http_4xx_count": sum(_client_error(item) for item in witness),
            }
            findings.append(finding)
            break  # One deterministic lead per IP/target/source/index/type.

    findings.sort(key=lambda item: (item["start"], item["rule_id"], item["finding_id"]))
    return findings
