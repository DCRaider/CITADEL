"""Bounded, read-only view across one domain's CounterChain partitions.

This is a reference adapter, not a distributed transaction or a consistent
snapshot service. It never writes to a shard, guesses a case owner after a
shard failure, or computes numerical forecasts from a shard-local cohort.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from datetime import datetime
from heapq import nsmallest
from pathlib import Path
import re

from counterchain.core import CounterChain, CounterChainError, STATUSES


MAX_SHARDS = 32
MAX_LIST_LIMIT = 100
MAX_LIST_OFFSET = 1_000
MAX_MERGE_CANDIDATES = 10_000
MAX_COVERAGE_SOURCES = 256
SUPPORTED_TOOL_NAMES = frozenset({
    "counterchain_list_incidents", "counterchain_get_incident",
    "counterchain_get_case_brief", "counterchain_get_behavior_forecast",
    "counterchain_get_intent_artifact_trace", "counterchain_get_expert_assessment",
    "counterchain_get_evidence", "counterchain_get_coverage",
    "counterchain_get_ai_adversary_assessment",
})
_SHARD_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}\Z")


class ReadRouterError(ValueError):
    """A bounded routing, scope, or shard-availability failure."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _time(value: object) -> datetime:
    if not isinstance(value, str):
        raise ReadRouterError("invalid_state", "Shard returned an invalid case time")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ReadRouterError("invalid_state", "Shard returned an invalid case time") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ReadRouterError("invalid_state", "Shard returned a timezone-free case time")
    return parsed


def _args(value: object, allowed: set[str], required: set[str] = frozenset()) -> dict:
    if not isinstance(value, dict) or not required <= set(value) or not set(value) <= allowed:
        raise ReadRouterError("invalid_args", "Unsupported tool arguments")
    return value


def _int(value: object, field: str, lower: int, upper: int) -> int:
    if type(value) is not int or not lower <= value <= upper:
        raise ReadRouterError("invalid_args", f"{field} is outside the supported range")
    return value


def _id(value: object, field: str = "incident_id") -> str:
    if (type(value) is not str or not 1 <= len(value) <= 128
            or any(ord(char) < 32 for char in value)):
        raise ReadRouterError("invalid_args", f"{field} is invalid")
    return value


class ShardedReadRouter:
    """Fan out bounded reads to already-open, read-only, same-domain stores.

    Case resolution probes *every* configured shard. Without a committed
    cross-shard case index, a failed shard makes ownership indeterminate.
    Shard IDs and their store assignments must be pinned by an operator.
    """

    def __init__(self, shards: Mapping[str, CounterChain], *,
                 security_domain: str) -> None:
        if (type(security_domain) is not str or not 1 <= len(security_domain) <= 64
                or any(not (char.isascii() and (char.isalnum() or char in "-_."))
                       for char in security_domain)):
            raise ReadRouterError("invalid_args", "security_domain is invalid")
        if not isinstance(shards, Mapping) or not 1 <= len(shards) <= MAX_SHARDS:
            raise ReadRouterError("invalid_args", "Provide 1 to 32 read-only shards")
        checked: dict[str, CounterChain] = {}
        paths: set[Path] = set()
        inodes: set[tuple[int, int]] = set()
        for shard_id, reader in shards.items():
            if type(shard_id) is not str or _SHARD_ID.fullmatch(shard_id) is None:
                raise ReadRouterError("invalid_args", "shard_id is invalid")
            if (not isinstance(reader, CounterChain) or not reader.read_only
                    or reader.security_domain != security_domain):
                raise ReadRouterError(
                    "domain_mismatch", "Shard must be a same-domain read-only CounterChain"
                )
            try:
                path = reader.db_path.resolve()
                identity = reader.db_path.stat()
            except OSError as exc:
                raise ReadRouterError("unavailable", "Shard store is unavailable") from exc
            inode = (identity.st_dev, identity.st_ino)
            if path in paths or inode in inodes:
                raise ReadRouterError("invalid_args", "Duplicate shard store")
            paths.add(path)
            inodes.add(inode)
            checked[shard_id] = reader
        self.security_domain = security_domain
        self.shards = dict(sorted(checked.items()))

    def _locate(self, incident_id: str) -> tuple[str, CounterChain, dict]:
        incident_id = _id(incident_id)
        matches: list[tuple[str, CounterChain, dict]] = []
        failed: list[str] = []
        for shard_id, reader in self.shards.items():
            try:
                case = reader.get_incident(incident_id)
            except CounterChainError as exc:
                if exc.code != "not_found":
                    failed.append(shard_id)
                continue
            except Exception:
                failed.append(shard_id)
                continue
            if (not isinstance(case, dict) or case.get("incident_id") != incident_id
                    or case.get("security_domain") != self.security_domain):
                failed.append(shard_id)
                continue
            matches.append((shard_id, reader, case))
        if len(matches) > 1:
            raise ReadRouterError("ambiguous_case", "Case ID occurs on multiple shards")
        if failed:
            raise ReadRouterError(
                "unavailable", "Cannot establish unique case ownership while a shard is unavailable"
            )
        if not matches:
            raise ReadRouterError("not_found", "Case ID was not found on configured shards")
        return matches[0]

    def list_incidents(self, offset: int = 0, limit: int = 50,
                       status: str | None = None) -> dict:
        offset = _int(offset, "offset", 0, MAX_LIST_OFFSET)
        limit = _int(limit, "limit", 1, MAX_LIST_LIMIT)
        if status is not None and (type(status) is not str or status not in STATUSES):
            raise ReadRouterError("invalid_args", "status is invalid")
        needed = offset + limit
        if needed * len(self.shards) > MAX_MERGE_CANDIDATES:
            raise ReadRouterError("capacity", "Cross-shard offset exceeds merge budget")
        combined: list[dict] = []
        successful: list[str] = []
        failed: list[str] = []
        observed_total = 0
        for shard_id, reader in self.shards.items():
            local: list[dict] = []
            local_total: int | None = None
            try:
                while len(local) < needed:
                    page_size = min(100, needed - len(local))
                    result = reader.list_incidents(
                        offset=len(local), limit=page_size, status=status
                    )
                    rows = result["incidents"]
                    if not isinstance(rows, list) or type(result["total"]) is not int:
                        raise ValueError("invalid shard list result")
                    if local_total is None:
                        local_total = result["total"]
                    elif local_total != result["total"]:
                        # Offset pagination during concurrent writes cannot
                        # produce a reliable merged view from this shard.
                        raise ValueError("shard changed during pagination")
                    if not rows:
                        break
                    local.extend(rows)
                    if len(rows) < page_size:
                        break
                for row in local:
                    if not isinstance(row, dict) or row.get("incident_id") is None:
                        raise ValueError("invalid shard case")
                    _id(row["incident_id"])
                    _time(row.get("last_seen"))
                if local_total is None or local_total < len(local):
                    raise ValueError("inconsistent shard case count")
                combined.extend({**row, "shard_id": shard_id} for row in local)
                observed_total += local_total or 0
                successful.append(shard_id)
            except Exception:
                failed.append(shard_id)
        if not successful:
            raise ReadRouterError("unavailable", "No shard could list cases")
        if len({row["incident_id"] for row in combined}) != len(combined):
            raise ReadRouterError("ambiguous_case", "Case ID occurs on multiple shards")
        combined.sort(key=lambda row: row["incident_id"])
        combined.sort(key=lambda row: _time(row["last_seen"]), reverse=True)
        page = combined[offset:offset + limit]
        partial = bool(failed)
        return {
            "security_domain": self.security_domain,
            "total": None if partial else observed_total,
            "visible_shard_total": observed_total,
            "offset": offset, "limit": limit,
            "next_offset": (offset + len(page) if not partial
                            and offset + len(page) < observed_total else None),
            "incidents": page,
            "partial": partial, "failed_shards": failed,
            "successful_shards": successful,
            "pagination_consistency": "best_effort_no_cross_shard_snapshot",
            "warning": (
                "Cases from unavailable shards are omitted; totals and pagination are incomplete."
                if partial else
                "Concurrent shard writes can change offset pages; this is not a consistent snapshot."
            ),
        }

    def get_coverage(self) -> dict:
        counts: Counter[str] = Counter()
        sources: Counter[str] = Counter()
        source_counts_truncated = False
        visible_total = 0
        first: datetime | None = None
        last: datetime | None = None
        successful: list[str] = []
        failed: list[str] = []
        shard_summaries: list[dict] = []
        for shard_id, reader in self.shards.items():
            try:
                result = reader.get_coverage()
                if (result.get("security_domain") != self.security_domain
                        or type(result.get("events_total")) is not int):
                    raise ValueError("invalid shard coverage")
                type_counts = result["event_type_counts"]
                source_counts = result["source_counts"]
                if (not isinstance(type_counts, dict) or not isinstance(source_counts, dict)
                        or any(type(key) is not str or type(value) is not int or value < 0
                               for source in (type_counts, source_counts)
                               for key, value in source.items())):
                    raise ValueError("invalid shard counts")
                if (sum(type_counts.values()) != result["events_total"]
                        or sum(source_counts.values()) != result["events_total"]):
                    raise ValueError("inconsistent shard event count")
                first_stamp = (_time(result["first_event"])
                               if result.get("first_event") is not None else None)
                last_stamp = (_time(result["last_event"])
                              if result.get("last_event") is not None else None)
                feeds = result.get("expected_feeds", [])
                if not isinstance(feeds, list):
                    raise ValueError("invalid shard feeds")
                feed_states = Counter(
                    row.get("heartbeat_state", "unknown") for row in feeds
                    if isinstance(row, dict)
                )
                counts.update(type_counts)
                # A globally smallest source label must be among the first
                # 256 labels on every shard where it appears. Keep only that
                # bounded candidate set while retaining exact counts for it.
                candidates = nsmallest(MAX_COVERAGE_SOURCES, source_counts.items())
                sources.update(dict(candidates))
                source_counts_truncated |= len(source_counts) > MAX_COVERAGE_SOURCES
                visible_total += result["events_total"]
                if first_stamp is not None:
                    first = min(first, first_stamp) if first else first_stamp
                if last_stamp is not None:
                    last = max(last, last_stamp) if last else last_stamp
                shard_summaries.append({
                    "shard_id": shard_id, "events_total": result["events_total"],
                    "expected_feed_state_counts": dict(sorted(feed_states.items())),
                    "storage_capacity": result.get("storage_capacity"),
                })
                successful.append(shard_id)
            except Exception:
                failed.append(shard_id)
        if not successful:
            raise ReadRouterError("unavailable", "No shard could report coverage")
        all_sources = sorted(sources.items())
        source_counts_truncated |= len(all_sources) > MAX_COVERAGE_SOURCES
        warnings = [
            "Collection completeness remains unknown; supplied heartbeats are not proof of data-plane coverage.",
            "Expected-feed manifests and heartbeats are shard-local; no domain-wide feed-health assertion is made.",
        ]
        if source_counts_truncated:
            warnings.append(
                "Source count labels were truncated to the first 256; inspect shards for the rest."
            )
        if failed:
            warnings.append("One or more shards are unavailable; visible counts are incomplete.")
        return {
            "security_domain": self.security_domain,
            "status": "unknown",
            "events_total": None if failed else visible_total,
            "visible_shard_events_total": visible_total,
            "event_type_counts": dict(sorted(counts.items())),
            "source_counts": dict(all_sources[:MAX_COVERAGE_SOURCES]),
            "source_counts_truncated": source_counts_truncated,
            "first_event": first.isoformat().replace("+00:00", "Z") if first else None,
            "last_event": last.isoformat().replace("+00:00", "Z") if last else None,
            "expected_feeds": [],
            "expected_feed_scope": "per_shard_unverified_not_merged",
            "shards": shard_summaries,
            "partial": bool(failed), "failed_shards": failed,
            "successful_shards": successful,
            "warnings": warnings,
        }

    def get_incident(self, incident_id: str) -> dict:
        return self._locate(incident_id)[2]

    def get_model_case_brief(self, incident_id: str) -> dict:
        return self._locate(incident_id)[1].get_model_case_brief(incident_id)

    def get_ai_adversary_assessment(self, incident_id: str) -> dict:
        return self._locate(incident_id)[1].get_ai_adversary_assessment(incident_id)

    def get_expert_assessment(self, incident_id: str) -> dict:
        return self._locate(incident_id)[1].get_expert_assessment(incident_id)

    def get_intent_artifact_trace(self, incident_id: str) -> dict:
        return self._locate(incident_id)[1].get_intent_artifact_trace(incident_id)

    def get_evidence(self, incident_id: str, event_ids: list[str]) -> dict:
        return self._locate(incident_id)[1].get_evidence(incident_id, event_ids)

    def get_behavior_forecast(self, incident_id: str) -> dict:
        owner = self._locate(incident_id)[1]
        forecast = owner.get_behavior_forecast(
            incident_id, include_local_references=False
        )
        forecast["conditional_next_stage_estimates"] = []
        forecast["cross_shard_reference_status"] = "unavailable"
        forecast["local_reference_policy"] = "disabled_for_sharded_router"
        forecast["statistical_scope"] = (
            "Cross-shard historical case cohort is unavailable. Watch hypotheses "
            "are cited, but no numerical next-stage shares are estimated."
        )
        return forecast

    def dispatch(self, name: str, arguments: object) -> dict:
        """Route the supported existing CounterChain model-read names only."""
        if type(name) is not str:
            raise ReadRouterError("invalid_tool", "Unsupported read tool")
        if name == "counterchain_list_incidents":
            args = _args(arguments, {"offset", "limit", "status"})
            return self.list_incidents(
                offset=_int(args.get("offset", 0), "offset", 0, MAX_LIST_OFFSET),
                limit=_int(args.get("limit", 50), "limit", 1, MAX_LIST_LIMIT),
                status=args.get("status"),
            )
        if name == "counterchain_get_coverage":
            _args(arguments, set())
            return self.get_coverage()
        if name == "counterchain_get_evidence":
            args = _args(arguments, {"incident_id", "event_ids"},
                         {"incident_id", "event_ids"})
            ids = args["event_ids"]
            if not isinstance(ids, list) or not 1 <= len(ids) <= 50:
                raise ReadRouterError("invalid_args", "event_ids must contain 1 to 50 IDs")
            return self.get_evidence(_id(args["incident_id"]),
                                     [_id(item, "event_id") for item in ids])
        case_tools = {
            "counterchain_get_incident": self.get_incident,
            "counterchain_get_case_brief": self.get_model_case_brief,
            "counterchain_get_ai_adversary_assessment": self.get_ai_adversary_assessment,
            "counterchain_get_expert_assessment": self.get_expert_assessment,
            "counterchain_get_intent_artifact_trace": self.get_intent_artifact_trace,
            "counterchain_get_behavior_forecast": self.get_behavior_forecast,
        }
        method = case_tools.get(name)
        if method is None:
            raise ReadRouterError("invalid_tool", "Tool is outside the sharded router's read subset")
        args = _args(arguments, {"incident_id"}, {"incident_id"})
        return method(_id(args["incident_id"]))
