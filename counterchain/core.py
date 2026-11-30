"""Persistent CounterChain observations, incident state, and action proposals.

Only normalized telemetry is ingested. Human decisions and recovery checks have
separate methods so an LLM-facing transport can expose read methods exclusively.
No method executes a containment action or contacts an external system.
"""

from __future__ import annotations

from contextlib import closing, contextmanager, nullcontext
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from threading import RLock
from typing import Iterator
from urllib.parse import quote

from .private_storage import ensure_private_sqlite_file, PrivateStorageError
import uuid

from .detector import EVENT_TYPES, RULE_VERSION, _parse_event, analyze
from .extra_rules import detect_extra
from .fbi_rules import detect_fbi
from .microsoft_rules import detect_microsoft
from .microsoft_web_rules import detect_microsoft_web
from .artex_lens import LENS_PROFILE_VERSION, build_artex_lens
from .advisory_profile import PROFILE_VERSION as ADVISORY_PROFILE_VERSION
from .ai_assessment import ASSESSMENT_VERSION, build_ai_assessment
from .model_case_brief import build_model_case_brief
from .prediction import build_behavior_forecast
from .intent_artifacts import build_intent_artifact_trace
from .expert_system import build_expert_assessment
from .defense_playbook import PLAYBOOK_VERSION, get_defense_playbook as static_defense_playbook
from .schema import SchemaError, normalize_batch


MAX_STORED_EVENTS = 100_000
MAX_TIMELINE_EVENTS = 200
MAX_INCIDENT_FINDINGS = 50
MAX_EVIDENCE_IDS = 50
MAX_INCIDENT_IDS_IN_INGEST_RESULT = 100
MAX_CASE_RESPONSE_BYTES = 900_000
MAX_BEHAVIOR_FORECAST_BYTES = 32_768
MAX_INTENT_TRACE_BYTES = 32_768
MAX_BEHAVIOR_REFERENCE_CASES = 48
HOT_PARTITION_WARN_EVENTS = 10_000
INCIDENT_JOIN_GAP = timedelta(minutes=60)
STATUSES = {
    "open", "approved_for_handoff", "rejected", "verification_failed",
    "recovery_attested", "superseded",
}
RESPONSE_CARD_ID = "respond_review_access"
REQUIRED_RECOVERY_CHECKS = (
    "response_completed", "no_continued_abuse", "access_validated",
    "coverage_validated", "owner_signoff",
)
PRIORITY_RANK = {"low": 1, "medium": 2, "high": 3}
RESPONSE_PROPOSAL_LIFETIME = timedelta(hours=24)
RESPONSE_POLICY_VERSION = (
    "counterchain-response-2026-11-28.8:"
    + RULE_VERSION + ":" + LENS_PROFILE_VERSION + ":"
    + ADVISORY_PROFILE_VERSION + ":" + PLAYBOOK_VERSION
    + ":" + ASSESSMENT_VERSION
)


class CounterChainError(ValueError):
    """A bounded API operation could not be completed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _utc_now() -> str:
    return _iso(datetime.now(timezone.utc))


def _parse_time(value: str, field: str) -> datetime:
    if not isinstance(value, str) or len(value) > 40:
        raise CounterChainError("invalid_args", f"{field} must be an RFC 3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CounterChainError("invalid_args", f"{field} must be an RFC 3339 timestamp") from exc
    if parsed.tzinfo is None:
        raise CounterChainError("invalid_args", f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _bounded_text(value: object, name: str, limit: int, *, required: bool = True) -> str:
    if not isinstance(value, str) or len(value) > limit or (required and not value.strip()):
        raise CounterChainError("invalid_args", f"{name} must be a string of 1 to {limit} characters")
    return value


def _priority_max(values: list[str]) -> str:
    return max(values, key=lambda value: PRIORITY_RANK.get(value, 0))


def _response_key(incident_id: str, proposal_revision: int, proposal_at: str) -> str:
    return hashlib.sha256(
        f"{RESPONSE_POLICY_VERSION}:{incident_id}:{RESPONSE_CARD_ID}:"
        f"{proposal_revision}:{proposal_at}".encode("utf-8")
    ).hexdigest()[:24]


def _entity_for_finding(finding: dict) -> tuple[str, dict[str, str]]:
    entities = finding["entities"]
    target = entities["target"]
    if finding["rule_id"] == "FBI_API_RECORD_SEQUENCE":
        entity = {
            "source_ip": entities["source_ip"], "target": target,
            "session_id": entities["session_id"], "path": entities["path"],
        }
        namespace = "api_session_target_path"
    elif "actor" in entities and "source_ip" not in entities:
        entity = {"actor": entities["actor"], "target": target}
        namespace = "cloud_actor_target"
    else:
        entity = {"source_ip": entities["source_ip"], "target": target}
        namespace = "web_ip_target"
    key = namespace + ":" + json.dumps(entity, sort_keys=True, separators=(",", ":"))
    return key, entity


class CounterChain:
    """SQLite-backed reference store; safe for threaded local adapters.

    Each accepted batch re-evaluates the complete history of targets touched by
    new events. This preserves first-witness and late-event semantics, but a
    hot target can still require a large replay. An enterprise deployment needs
    bounded per-key state, durable queues, and a production storage backend.
    """

    def __init__(self, db_path: str | Path, *, read_only: bool = False,
                 security_domain: str = "local-demo") -> None:
        self.db_path = Path(db_path)
        if str(self.db_path) == ":memory:":
            raise CounterChainError("invalid_args", "A local SQLite file path is required")
        self.read_only = read_only
        self.security_domain = _bounded_text(security_domain, "security_domain", 64)
        if not all(char.isascii() and (char.isalnum() or char in "-_.")
                   for char in self.security_domain):
            raise CounterChainError("invalid_args", "security_domain contains unsupported characters")
        self._lock = RLock()
        try:
            ensure_private_sqlite_file(self.db_path, create=not read_only)
        except PrivateStorageError as exc:
            raise CounterChainError("storage", str(exc)) from exc
        if read_only:
            # A long-lived model reader must not silently follow a replaced
            # same-domain shard after its operator-selected path was opened.
            try:
                identity = self.db_path.lstat()
            except OSError as exc:
                raise CounterChainError("storage", "CounterChain database is unavailable") from exc
            self._file_identity = (identity.st_dev, identity.st_ino)
            try:
                with self._connect():
                    pass
            except sqlite3.Error as exc:
                raise CounterChainError("storage", "Read-only CounterChain database is unavailable") from exc
            return
        self._preflight_existing_domain()
        with self._connect(write=True, check_domain=False) as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT '',
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS events_target_time
                    ON events(target, timestamp);
                CREATE INDEX IF NOT EXISTS events_target_time_id
                    ON events(target, timestamp, event_id);
                CREATE INDEX IF NOT EXISTS events_time
                    ON events(timestamp, event_id);
                CREATE INDEX IF NOT EXISTS events_web_entity
                    ON events(source_ip, target, timestamp);
                CREATE INDEX IF NOT EXISTS events_cloud_entity
                    ON events(actor, target, timestamp);

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    target TEXT NOT NULL DEFAULT '',
                    entity_key TEXT NOT NULL,
                    entity_json TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    review_priority TEXT NOT NULL,
                    status TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    proposal_at TEXT NOT NULL DEFAULT '',
                    proposal_revision INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS incidents_entity
                    ON incidents(entity_key, last_seen);
                CREATE INDEX IF NOT EXISTS incidents_active_time
                    ON incidents(active, last_seen DESC, incident_id);

                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    start TEXT NOT NULL,
                    end TEXT NOT NULL,
                    review_priority TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS findings_incident
                    ON findings(incident_id, active, start);

                CREATE TABLE IF NOT EXISTS decisions (
                    decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    card_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    approver TEXT NOT NULL,
                    note TEXT NOT NULL,
                    proposal_revision INTEGER NOT NULL DEFAULT 1,
                    idempotency_key TEXT NOT NULL DEFAULT '',
                    recorded_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS decisions_incident
                    ON decisions(incident_id, decision_id);

                CREATE TABLE IF NOT EXISTS recovery_checks (
                    check_record_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL REFERENCES incidents(incident_id),
                    check_id TEXT NOT NULL,
                    passed INTEGER NOT NULL,
                    verifier TEXT NOT NULL,
                    evidence_ref TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS recovery_incident
                    ON recovery_checks(incident_id, check_record_id);

                CREATE TABLE IF NOT EXISTS expected_feeds (
                    feed_id TEXT PRIMARY KEY,
                    source_name TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    expected_interval_seconds INTEGER NOT NULL,
                    last_heartbeat TEXT,
                    heartbeat_operator TEXT,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS coverage_type_counts (
                    event_type TEXT PRIMARY KEY,
                    count INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS coverage_source_counts (
                    source TEXT PRIMARY KEY,
                    count INTEGER NOT NULL
                );
            """)
            incident_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(incidents)")
            }
            event_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(events)")
            }
            if "source" not in event_columns:
                connection.execute(
                    "ALTER TABLE events ADD COLUMN source TEXT NOT NULL DEFAULT ''"
                )
                for row in connection.execute("SELECT event_id,payload FROM events"):
                    source = json.loads(row["payload"]).get("source", "")
                    connection.execute(
                        "UPDATE events SET source=? WHERE event_id=?",
                        (source, row["event_id"]),
                    )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS events_source ON events(source)"
            )
            if "proposal_at" not in incident_columns:
                connection.execute("ALTER TABLE incidents ADD COLUMN proposal_at TEXT NOT NULL DEFAULT ''")
            if "proposal_revision" not in incident_columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN proposal_revision INTEGER NOT NULL DEFAULT 1"
                )
            if "target" not in incident_columns:
                connection.execute(
                    "ALTER TABLE incidents ADD COLUMN target TEXT NOT NULL DEFAULT ''"
                )
            for row in connection.execute(
                "SELECT incident_id,entity_json FROM incidents WHERE target=''"
            ):
                target = json.loads(row["entity_json"])["target"]
                connection.execute(
                    "UPDATE incidents SET target=? WHERE incident_id=?",
                    (target, row["incident_id"]),
                )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS incidents_target ON incidents(target)"
            )
            connection.execute(
                "UPDATE incidents SET proposal_at=created_at WHERE proposal_at=''"
            )
            decision_columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(decisions)")
            }
            if "proposal_revision" not in decision_columns:
                connection.execute(
                    "ALTER TABLE decisions ADD COLUMN proposal_revision INTEGER NOT NULL DEFAULT 1"
                )
            if "idempotency_key" not in decision_columns:
                connection.execute(
                    "ALTER TABLE decisions ADD COLUMN idempotency_key TEXT NOT NULL DEFAULT ''"
                )
            existing_domain = connection.execute(
                "SELECT value FROM metadata WHERE key='security_domain'"
            ).fetchone()
            if existing_domain is None:
                connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('security_domain',?)",
                    (self.security_domain,),
                )
            elif existing_domain["value"] != self.security_domain:
                raise CounterChainError(
                    "domain_mismatch", "Database belongs to a different security domain"
                )
            counts_version = connection.execute(
                "SELECT value FROM metadata WHERE key='coverage_counts_version'"
            ).fetchone()
            if counts_version is None or counts_version["value"] != "1":
                # One-time backfill for stores created before aggregate counters.
                connection.execute("DELETE FROM coverage_type_counts")
                connection.execute("DELETE FROM coverage_source_counts")
                connection.execute(
                    "INSERT INTO coverage_type_counts(event_type,count) "
                    "SELECT event_type,COUNT(*) FROM events GROUP BY event_type"
                )
                connection.execute(
                    "INSERT INTO coverage_source_counts(source,count) "
                    "SELECT source,COUNT(*) FROM events GROUP BY source"
                )
                connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('coverage_counts_version','1') "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value"
                )
            policy_row = connection.execute(
                "SELECT value FROM metadata WHERE key='response_policy_version'"
            ).fetchone()
            if policy_row is None or policy_row["value"] != RESPONSE_POLICY_VERSION:
                # A new rule/profile release must not inherit a prior approval
                # or recovery attestation even when the event IDs are unchanged.
                now = _utc_now()
                connection.execute(
                    "UPDATE incidents SET proposal_at=?,"
                    "proposal_revision=proposal_revision+1,status='open',updated_at=? "
                    "WHERE active=1",
                    (now, now),
                )
                connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('response_policy_version',?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (RESPONSE_POLICY_VERSION,),
                )
                if connection.execute("SELECT 1 FROM events LIMIT 1").fetchone():
                    self._reconcile(connection)

    def _preflight_existing_domain(self) -> None:
        """Check an existing DB's domain before running any schema migration."""
        if self.db_path.is_symlink():
            raise CounterChainError("storage", "CounterChain database must not be a symlink")
        if not self.db_path.is_file() or self.db_path.stat().st_size == 0:
            return
        uri = "file:" + quote(str(self.db_path.resolve()), safe="/") + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=10)) as connection:
            table = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='metadata'"
            ).fetchone()
            if table is None:
                if self.security_domain != "local-demo":
                    raise CounterChainError(
                        "domain_mismatch", "Existing unbound database cannot enter a new security domain"
                    )
                return
            row = connection.execute(
                "SELECT value FROM metadata WHERE key='security_domain'"
            ).fetchone()
            if row is None or row[0] != self.security_domain:
                raise CounterChainError(
                    "domain_mismatch", "Database belongs to a different security domain"
                )

    def _check_domain(self, connection: sqlite3.Connection) -> None:
        try:
            row = connection.execute(
                "SELECT value FROM metadata WHERE key='security_domain'"
            ).fetchone()
        except sqlite3.Error as exc:
            raise CounterChainError(
                "domain_mismatch", "Database has no valid security-domain binding"
            ) from exc
        if row is None or row["value"] != self.security_domain:
            raise CounterChainError(
                "domain_mismatch", "Database belongs to a different security domain"
            )

    def _check_read_only_file_identity(self) -> None:
        """Keep a model reader on the database file selected at startup."""
        try:
            identity = self.db_path.lstat()
        except OSError as exc:
            raise CounterChainError(
                "storage", "CounterChain database is unavailable"
            ) from exc
        if (identity.st_dev, identity.st_ino) != self._file_identity:
            raise CounterChainError("storage", "CounterChain database path changed")

    @contextmanager
    def _connect(self, *, write: bool = False,
                 check_domain: bool = True) -> Iterator[sqlite3.Connection]:
        # Each call owns a distinct SQLite connection. Serialize writers in
        # this process, but let a read transaction observe the last committed
        # snapshot while a long target reconciliation is still in progress.
        with self._lock if write else nullcontext():
            if write and self.read_only:
                raise CounterChainError("read_only", "This CounterChain instance is read-only")
            try:
                ensure_private_sqlite_file(self.db_path, create=False)
            except PrivateStorageError as exc:
                raise CounterChainError("storage", str(exc)) from exc
            if self.read_only:
                self._check_read_only_file_identity()
            mode = "ro" if self.read_only else ("rwc" if not check_domain else "rw")
            uri = "file:" + quote(str(self.db_path.resolve()), safe="/") + "?mode=" + mode
            try:
                connection = sqlite3.connect(uri, uri=True, timeout=10)
            except sqlite3.Error as exc:
                raise CounterChainError(
                    "storage", "CounterChain database is unavailable"
                ) from exc
            connection.row_factory = sqlite3.Row
            try:
                # A path can be exchanged between the pre-open check and
                # sqlite3.connect. Check again before reading any content.
                if self.read_only:
                    self._check_read_only_file_identity()
                connection.execute("PRAGMA foreign_keys=ON")
                connection.execute("PRAGMA busy_timeout=10000")
                if not write:
                    connection.execute("PRAGMA query_only=ON")
                connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
                if check_domain:
                    self._check_domain(connection)
                yield connection
                connection.commit()
            except Exception:
                connection.rollback()
                raise
            finally:
                connection.close()

    def ingest_events(self, rows: list[dict]) -> dict:
        """Append 1–100 normalized observations and reconcile incident state.

        Identical repeated event IDs are counted as duplicates. A repeated ID
        with different normalized content aborts the entire batch.
        """
        try:
            normalized = normalize_batch(rows)
        except SchemaError as exc:
            raise CounterChainError("invalid_event", str(exc)) from exc
        accepted = 0
        duplicates = 0
        affected_targets: set[str] = set()
        type_deltas: Counter[str] = Counter()
        source_deltas: Counter[str] = Counter()
        with self._connect(write=True) as connection:
            current_count = connection.execute(
                "SELECT COALESCE(SUM(count),0) FROM coverage_type_counts"
            ).fetchone()[0]
            for event in normalized:
                encoded = json.dumps(event, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False)
                existing = connection.execute(
                    "SELECT payload FROM events WHERE event_id=?", (event["event_id"],)
                ).fetchone()
                if existing is not None:
                    if existing["payload"] != encoded:
                        raise CounterChainError(
                            "event_conflict", "Event ID already exists with different content"
                        )
                    duplicates += 1
                    continue
                if current_count + accepted >= MAX_STORED_EVENTS:
                    raise CounterChainError(
                        "capacity", f"Store reached {MAX_STORED_EVENTS} events; archive before ingest"
                    )
                connection.execute(
                    "INSERT INTO events(event_id,timestamp,event_type,target,source_ip,actor,source,payload) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (event["event_id"], event["timestamp"], event["event_type"],
                     event["target"], event["source_ip"], event["actor"],
                     event["source"], encoded),
                )
                accepted += 1
                affected_targets.add(event["target"])
                type_deltas[event["event_type"]] += 1
                source_deltas[event["source"]] += 1
            if accepted:
                for event_type, count in type_deltas.items():
                    connection.execute(
                        "INSERT INTO coverage_type_counts(event_type,count) VALUES(?,?) "
                        "ON CONFLICT(event_type) DO UPDATE SET count=count+excluded.count",
                        (event_type, count),
                    )
                for source, count in source_deltas.items():
                    connection.execute(
                        "INSERT INTO coverage_source_counts(source,count) VALUES(?,?) "
                        "ON CONFLICT(source) DO UPDATE SET count=count+excluded.count",
                        (source, count),
                    )
                reconciliation = self._reconcile_targets(connection, affected_targets)
            else:
                reconciliation = {
                    "mode": "target_partition", "event_rows_loaded": 0,
                    "partitions_recomputed": 0, "largest_partition_events": 0,
                    "hot_partition_warning": False,
                    "hot_partition_threshold_events": HOT_PARTITION_WARN_EVENTS,
                }
            incident_rows = connection.execute(
                "SELECT incident_id FROM incidents WHERE active=1 "
                "ORDER BY last_seen DESC, incident_id LIMIT ?",
                (MAX_INCIDENT_IDS_IN_INGEST_RESULT + 1,),
            ).fetchall()
            coverage = self._coverage(connection, cached=True)
            coverage["security_domain"] = self.security_domain
        return {
            "accepted": accepted,
            "duplicates": duplicates,
            "incident_ids": [row["incident_id"] for row in incident_rows[:MAX_INCIDENT_IDS_IN_INGEST_RESULT]],
            "incident_ids_truncated": len(incident_rows) > MAX_INCIDENT_IDS_IN_INGEST_RESULT,
            "coverage": coverage,
            "reconciliation": reconciliation,
        }

    def _reconcile(self, connection: sqlite3.Connection) -> None:
        """One-time whole-store rebuild after a rule or response-policy upgrade."""
        self._reconcile_scope(connection, None)

    def _reconcile_targets(self, connection: sqlite3.Connection,
                           targets: set[str]) -> dict:
        """Recompute complete histories only for targets touched by new events.

        Every current rule joins on target. Complete target history is necessary
        because late events can replace the first witness or bridge episodes.
        """
        rows_loaded = 0
        largest = 0
        for target in sorted(targets):
            count = self._reconcile_scope(connection, target)
            rows_loaded += count
            largest = max(largest, count)
        return {
            "mode": "target_partition",
            "event_rows_loaded": rows_loaded,
            "partitions_recomputed": len(targets),
            "largest_partition_events": largest,
            "hot_partition_warning": largest >= HOT_PARTITION_WARN_EVENTS,
            "hot_partition_threshold_events": HOT_PARTITION_WARN_EVENTS,
        }

    def _reconcile_scope(self, connection: sqlite3.Connection,
                         target: str | None) -> int:
        if target is None:
            event_rows = connection.execute(
                "SELECT payload FROM events ORDER BY timestamp, event_id"
            ).fetchall()
            finding_rows = connection.execute(
                "SELECT finding_id,incident_id,payload,active FROM findings"
            ).fetchall()
            connection.execute("UPDATE findings SET active=0")
            connection.execute("UPDATE incidents SET active=0")
        else:
            event_rows = connection.execute(
                "SELECT payload FROM events WHERE target=? ORDER BY timestamp,event_id",
                (target,),
            ).fetchall()
            finding_rows = connection.execute(
                "SELECT f.finding_id,f.incident_id,f.payload,f.active FROM findings f "
                "JOIN incidents i ON i.incident_id=f.incident_id WHERE i.target=?",
                (target,),
            ).fetchall()
            connection.execute(
                "UPDATE findings SET active=0 WHERE incident_id IN "
                "(SELECT incident_id FROM incidents WHERE target=?)", (target,)
            )
            connection.execute("UPDATE incidents SET active=0 WHERE target=?", (target,))
        events = [_parse_event(json.loads(row["payload"]), index)
                  for index, row in enumerate(event_rows, 1)]
        report = analyze(events)
        report["findings"].extend(detect_extra(events))
        report["findings"].extend(detect_fbi(events))
        report["findings"].extend(detect_microsoft(events))
        report["findings"].extend(detect_microsoft_web(events))
        report["findings"].sort(
            key=lambda finding: (
                finding["start"], finding["rule_id"], finding["finding_id"]
            )
        )
        existing_findings = {
            row["finding_id"]: (row["incident_id"], row["payload"])
            for row in finding_rows
        }
        old_active: dict[str, dict[str, str]] = {}
        for row in finding_rows:
            if row["active"]:
                old_active.setdefault(row["incident_id"], {})[row["finding_id"]] = row["payload"]
        created_incidents: set[str] = set()
        assigned_records: list[tuple[str, str, str, str, str]] = []
        entities_by_key: dict[str, dict[str, str]] = {}
        for finding in report["findings"]:
            entity_key, entity = _entity_for_finding(finding)
            if target is not None and entity["target"] != target:
                raise CounterChainError(
                    "rule_scope", "Detector emitted a finding outside the target partition"
                )
            start_db = _iso(_parse_time(finding["start"], "finding start"))
            end_db = _iso(_parse_time(finding["end"], "finding end"))
            finding_payload = json.dumps(
                finding, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            )
            previous = existing_findings.get(finding["finding_id"])
            incident_id = previous[0] if previous else None
            if incident_id is None:
                incident_id = self._nearby_incident(
                    connection, entity_key, start_db, end_db
                )
            if incident_id is None:
                incident_id = "cc_" + uuid.uuid4().hex[:20]
                now = _utc_now()
                connection.execute(
                    "INSERT INTO incidents(incident_id,target,entity_key,entity_json,first_seen,last_seen,"
                    "review_priority,status,active,created_at,proposal_at,proposal_revision,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (incident_id, entity["target"], entity_key, json.dumps(entity, sort_keys=True),
                     start_db, end_db, finding["review_priority"],
                     "open", 1, now, now, 1, now),
                )
                created_incidents.add(incident_id)
            connection.execute(
                "INSERT INTO findings(finding_id,incident_id,start,end,review_priority,active,payload) "
                "VALUES(?,?,?,?,?,1,?) ON CONFLICT(finding_id) DO UPDATE SET "
                "incident_id=excluded.incident_id,start=excluded.start,end=excluded.end,"
                "review_priority=excluded.review_priority,active=1,payload=excluded.payload",
                (finding["finding_id"], incident_id, start_db, end_db,
                 finding["review_priority"], finding_payload),
            )
            connection.execute(
                "UPDATE incidents SET active=1,"
                "first_seen=MIN(first_seen,?),last_seen=MAX(last_seen,?),"
                "updated_at=? WHERE incident_id=?",
                (start_db, end_db, _utc_now(), incident_id),
            )
            assigned_records.append((finding["finding_id"], incident_id,
                                     entity_key, start_db, end_db))
            entities_by_key[entity_key] = entity

        self._regroup_active_findings(
            connection, assigned_records, entities_by_key,
            set(old_active), created_incidents
        )

        # Compare complete active finding sets after reassignment. A finding
        # disappearing after a late event must invalidate an earlier approval
        # just as a newly added or changed finding does.
        active_summary: dict[str, tuple[str, str, str]] = {}
        new_active: dict[str, dict[str, str]] = {}
        if target is None:
            summary_rows = connection.execute(
                "SELECT incident_id,finding_id,start,end,review_priority,payload "
                "FROM findings WHERE active=1 ORDER BY incident_id"
            )
        else:
            summary_rows = connection.execute(
                "SELECT f.incident_id,f.finding_id,f.start,f.end,f.review_priority,f.payload "
                "FROM findings f JOIN incidents i ON i.incident_id=f.incident_id "
                "WHERE f.active=1 AND i.target=? ORDER BY f.incident_id", (target,)
            )
        for row in summary_rows:
            incident_id = row["incident_id"]
            new_active.setdefault(incident_id, {})[row["finding_id"]] = row["payload"]
            current = active_summary.get(incident_id)
            if current is None:
                active_summary[incident_id] = (
                    row["start"], row["end"], row["review_priority"]
                )
            else:
                first_seen, last_seen, priority = current
                candidate_priority = row["review_priority"]
                if PRIORITY_RANK.get(candidate_priority, 0) > PRIORITY_RANK.get(priority, 0):
                    priority = candidate_priority
                active_summary[incident_id] = (
                    min(first_seen, row["start"]),
                    max(last_seen, row["end"]),
                    priority,
                )

        if target is None:
            incident_rows = connection.execute(
                "SELECT incident_id,active FROM incidents"
            ).fetchall()
        else:
            incident_rows = connection.execute(
                "SELECT incident_id,active FROM incidents WHERE target=?", (target,)
            ).fetchall()
        for incident in incident_rows:
            incident_id = incident["incident_id"]
            if not incident["active"]:
                connection.execute(
                    "UPDATE incidents SET status='superseded',updated_at=? WHERE incident_id=?",
                    (_utc_now(), incident_id),
                )
                continue
            first_seen, last_seen, priority = active_summary[incident_id]
            if (incident_id not in created_incidents and
                    old_active.get(incident_id, {}) != new_active.get(incident_id, {})):
                connection.execute(
                    "UPDATE incidents SET proposal_at=?,proposal_revision=proposal_revision+1 "
                    "WHERE incident_id=?", (_utc_now(), incident_id)
                )
            status = self._derive_status(connection, incident_id, last_seen)
            connection.execute(
                "UPDATE incidents SET first_seen=?,last_seen=?,review_priority=?,"
                "status=?,updated_at=? WHERE incident_id=?",
                (first_seen, last_seen, priority, status, _utc_now(), incident_id),
            )
        return len(event_rows)

    @staticmethod
    def _regroup_active_findings(
            connection: sqlite3.Connection,
            records: list[tuple[str, str, str, str, str]],
            entities_by_key: dict[str, dict[str, str]],
            previously_active: set[str],
            created_incidents: set[str]) -> None:
        """Assign one case to each connected component of current findings.

        This corrects both a late bridge joining cases and a retracted bridge
        splitting them. Prior case IDs are reused where possible; decisions
        remain on their original case and are never transferred.
        """
        by_entity: dict[str, list[tuple[str, str, str, str, str]]] = {}
        for record in records:
            by_entity.setdefault(record[2], []).append(record)

        provisional_ids = {record[1] for record in records}
        survivors: set[str] = set()
        for entity_key, members in sorted(by_entity.items()):
            members.sort(key=lambda item: (item[3], item[4], item[0]))
            components: list[list[tuple[str, str, str, str, str]]] = []
            component: list[tuple[str, str, str, str, str]] = []
            component_end: datetime | None = None
            for item in members:
                start_time = _parse_time(item[3], "finding start")
                end_time = _parse_time(item[4], "finding end")
                if (component and component_end is not None
                        and start_time > component_end + INCIDENT_JOIN_GAP):
                    components.append(component)
                    component = []
                    component_end = None
                component.append(item)
                component_end = max(component_end, end_time) if component_end else end_time
            if component:
                components.append(component)

            frequency: Counter[str] = Counter()
            for group in components:
                frequency.update({item[1] for item in group})
            for group in components:
                candidate_ids = {item[1] for item in group} - survivors
                if candidate_ids:
                    survivor = min(candidate_ids, key=lambda incident_id: (
                        frequency[incident_id] > 1,
                        incident_id not in previously_active,
                        incident_id in created_incidents,
                        incident_id,
                    ))
                else:
                    survivor = "cc_" + uuid.uuid4().hex[:20]
                    entity = entities_by_key[entity_key]
                    now = _utc_now()
                    connection.execute(
                        "INSERT INTO incidents(incident_id,target,entity_key,entity_json,"
                        "first_seen,last_seen,review_priority,status,active,created_at,"
                        "proposal_at,proposal_revision,updated_at) "
                        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (survivor, entity["target"], entity_key,
                         json.dumps(entity, sort_keys=True),
                         min(item[3] for item in group), max(item[4] for item in group),
                         "low", "open", 1, now, now, 1, now),
                    )
                    created_incidents.add(survivor)
                survivors.add(survivor)
                for finding_id, incident_id, _, _, _ in group:
                    if incident_id != survivor:
                        connection.execute(
                            "UPDATE findings SET incident_id=? WHERE finding_id=? AND active=1",
                            (survivor, finding_id),
                        )

        for incident_id in provisional_ids - survivors:
            connection.execute(
                "UPDATE incidents SET active=0 WHERE incident_id=?", (incident_id,)
            )

    def _nearby_incident(self, connection: sqlite3.Connection, entity_key: str,
                         start: str, end: str) -> str | None:
        start_time = _parse_time(start, "start")
        end_time = _parse_time(end, "end")
        try:
            lower_end = _iso(start_time - INCIDENT_JOIN_GAP)
        except OverflowError:
            lower_end = _iso(datetime.min.replace(tzinfo=timezone.utc))
        try:
            upper_start = _iso(end_time + INCIDENT_JOIN_GAP)
        except OverflowError:
            upper_start = _iso(datetime.max.replace(tzinfo=timezone.utc))
        candidates = connection.execute(
            "SELECT incident_id,first_seen,last_seen FROM incidents "
            "WHERE entity_key=? AND last_seen>=? AND first_seen<=?",
            (entity_key, lower_end, upper_start),
        ).fetchall()
        best: tuple[float, str] | None = None
        for candidate in candidates:
            candidate_start = _parse_time(candidate["first_seen"], "first_seen")
            candidate_end = _parse_time(candidate["last_seen"], "last_seen")
            if start_time > candidate_end:
                gap = start_time - candidate_end
            elif candidate_start > end_time:
                gap = candidate_start - end_time
            else:
                gap = timedelta(0)
            if gap <= INCIDENT_JOIN_GAP:
                score = (gap.total_seconds(), candidate["incident_id"])
                if best is None or score < best:
                    best = score
        return best[1] if best else None

    @staticmethod
    def _latest_decision(connection: sqlite3.Connection, incident_id: str) -> sqlite3.Row | None:
        return connection.execute(
            "SELECT * FROM decisions WHERE incident_id=? ORDER BY decision_id DESC LIMIT 1",
            (incident_id,),
        ).fetchone()

    def _derive_status(self, connection: sqlite3.Connection, incident_id: str,
                       last_seen: str) -> str:
        decision = self._latest_decision(connection, incident_id)
        if decision is None:
            return "open"
        proposal = connection.execute(
            "SELECT proposal_at,proposal_revision FROM incidents WHERE incident_id=?",
            (incident_id,),
        ).fetchone()
        proposal_at = proposal["proposal_at"]
        if decision["proposal_revision"] != proposal["proposal_revision"]:
            return "open"
        if decision["idempotency_key"] != _response_key(
            incident_id, proposal["proposal_revision"], proposal_at
        ):
            return "open"
        if _parse_time(decision["recorded_at"], "decision time") < _parse_time(
            proposal_at, "proposal time"
        ):
            return "open"
        if decision["decision"] == "reject":
            return "rejected"
        checks = connection.execute(
            "SELECT * FROM recovery_checks WHERE incident_id=? ORDER BY check_record_id DESC",
            (incident_id,),
        ).fetchall()
        decision_time = _parse_time(decision["recorded_at"], "decision time")
        last_detection_time = _parse_time(last_seen, "last detection")
        latest: dict[str, sqlite3.Row] = {}
        for check in checks:
            if _parse_time(check["observed_at"], "check time") > decision_time:
                latest.setdefault(check["check_id"], check)
        if any(not check["passed"] for check in latest.values()):
            return "verification_failed"
        if all(check_id in latest and latest[check_id]["passed"]
               and _parse_time(latest[check_id]["observed_at"], "check time") > last_detection_time
               for check_id in REQUIRED_RECOVERY_CHECKS):
            return "recovery_attested"
        return "approved_for_handoff"

    def list_incidents(self, offset: int = 0, limit: int = 50,
                       status: str | None = None) -> dict:
        if type(offset) is not int or not 0 <= offset <= 1_000_000:
            raise CounterChainError("invalid_args", "offset must be 0 to 1,000,000")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise CounterChainError("invalid_args", "limit must be 1 to 100")
        if status is not None and (not isinstance(status, str) or status not in STATUSES):
            raise CounterChainError("invalid_args", "Unsupported incident status")
        where = "WHERE status=?" if status else ""
        params = (status,) if status else ()
        with self._connect() as connection:
            policy_row = connection.execute(
                "SELECT value FROM metadata WHERE key='response_policy_version'"
            ).fetchone()
            if policy_row is None or policy_row["value"] != RESPONSE_POLICY_VERSION:
                # A read-only adapter may inspect an unmigrated DB. Its active
                # cases must not show approval under a different policy build.
                status_expr = "CASE WHEN active=1 THEN 'open' ELSE status END"
            else:
                status_expr = "status"
            where = f"WHERE {status_expr}=?" if status else ""
            total = connection.execute(
                f"SELECT COUNT(*) FROM incidents {where}", params
            ).fetchone()[0]
            rows = connection.execute(
                "SELECT incident_id,entity_json,first_seen,last_seen,"
                f"review_priority,{status_expr} AS status,active "
                f"FROM incidents {where} ORDER BY last_seen DESC,incident_id LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
        return {
            "total": total, "offset": offset, "limit": limit,
            "next_offset": offset + limit if offset + limit < total else None,
            "incidents": [
                {
                    "incident_id": row["incident_id"],
                    "entity": json.loads(row["entity_json"]),
                    "first_seen": row["first_seen"], "last_seen": row["last_seen"],
                    "review_priority": row["review_priority"],
                    "status": row["status"], "active": bool(row["active"]),
                    "label": "Behavioral lead for review; automated origin unproven",
                }
                for row in rows
            ],
        }

    def get_incident(self, incident_id: str) -> dict:
        incident_id = _bounded_text(incident_id, "incident_id", 128)
        with self._connect() as connection:
            incident = connection.execute(
                "SELECT * FROM incidents WHERE incident_id=?", (incident_id,)
            ).fetchone()
            if incident is None:
                raise CounterChainError("not_found", "Incident ID not found")
            policy_row = connection.execute(
                "SELECT value FROM metadata WHERE key='response_policy_version'"
            ).fetchone()
            if not incident["active"]:
                effective_status = "superseded"
            elif policy_row is None or policy_row["value"] != RESPONSE_POLICY_VERSION:
                effective_status = "open"
            else:
                effective_status = self._derive_status(
                    connection, incident_id, incident["last_seen"]
                )
            finding_rows = connection.execute(
                "SELECT payload FROM findings WHERE incident_id=? AND active=1 "
                "ORDER BY start,finding_id LIMIT ?",
                (incident_id, MAX_INCIDENT_FINDINGS + 1),
            ).fetchall()
            findings = [json.loads(row["payload"]) for row in finding_rows[:MAX_INCIDENT_FINDINGS]]
            for finding in findings:
                for evidence in finding["evidence"]:
                    evidence["provenance_status"] = "source_supplied_unverified"
            entity = json.loads(incident["entity_json"])
            timeline, timeline_truncated = self._timeline(connection, entity,
                                                          incident["first_seen"],
                                                          incident["last_seen"])
            decisions = [dict(row) for row in connection.execute(
                "SELECT decision_id,card_id,decision,approver,note,proposal_revision,"
                "idempotency_key,recorded_at "
                "FROM decisions WHERE incident_id=? ORDER BY decision_id",
                (incident_id,),
            )]
            checks = [dict(row) for row in connection.execute(
                "SELECT check_record_id,check_id,passed,verifier,evidence_ref,observed_at,recorded_at "
                "FROM recovery_checks WHERE incident_id=? ORDER BY check_record_id",
                (incident_id,),
            )]
        for check in checks:
            check["passed"] = bool(check["passed"])
            check["evidence_provenance"] = "operator_attested_unverified"
        evidence_ids = list(dict.fromkeys(
            event_id for finding in findings for event_id in finding["evidence_event_ids"]
        ))
        evidence_truncated = len(evidence_ids) > MAX_EVIDENCE_IDS
        evidence_ids = evidence_ids[:MAX_EVIDENCE_IDS]
        incident_payload = {
            "incident_id": incident_id,
            "entity": entity,
            "first_seen": incident["first_seen"], "last_seen": incident["last_seen"],
            "review_priority": incident["review_priority"],
            "status": effective_status, "active": bool(incident["active"]),
            "summary": "Behavioral lead for review; ARTEX, AI use, and malicious intent unproven.",
            "recovery_basis": "operator_attestation_not_independent_validation",
            "security_domain": self.security_domain,
            "findings": findings,
            "findings_truncated": len(finding_rows) > MAX_INCIDENT_FINDINGS,
            "timeline": timeline, "timeline_truncated": timeline_truncated,
            "tempo": self._tempo_metrics(
                timeline, findings,
                timeline_truncated or len(finding_rows) > MAX_INCIDENT_FINDINGS,
            ),
            "action_cards": self._action_cards(
                incident_id, effective_status, evidence_ids,
                evidence_truncated, entity, incident["proposal_at"],
                incident["proposal_revision"]
            ),
            "decisions": decisions,
            "decisions_truncated": False,
            "recovery_checks": checks,
            "recovery_checks_truncated": False,
            "required_recovery_checks": list(REQUIRED_RECOVERY_CHECKS),
            "recovery_requirements": self._recovery_requirements(entity),
            "coverage": self.get_coverage(),
        }
        incident_payload["artex_lens"] = build_artex_lens(incident_payload)
        incident_payload["ai_adversary_assessment"] = build_ai_assessment(
            incident_payload
        )
        # Valid source events can carry long bounded paths/references. Fit the
        # transport response before returning it, preserving cited events
        # before uncited context and marking every omitted section.
        def response_size() -> int:
            return len(json.dumps(
                {"result": incident_payload}, ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8"))

        while response_size() > MAX_CASE_RESPONSE_BYTES:
            cited_now = {
                event_id for finding in incident_payload["findings"]
                for event_id in finding["evidence_event_ids"]
            }
            context_index = next((
                index for index in range(len(incident_payload["timeline"]) - 1, -1, -1)
                if incident_payload["timeline"][index]["event_id"] not in cited_now
            ), None)
            if context_index is not None:
                incident_payload["timeline"].pop(context_index)
                incident_payload["timeline_truncated"] = True
            elif incident_payload["timeline"]:
                incident_payload["timeline"].pop()
                incident_payload["timeline_truncated"] = True
            elif len(incident_payload["decisions"]) > 1:
                incident_payload["decisions"].pop(0)
                incident_payload["decisions_truncated"] = True
            elif len(incident_payload["recovery_checks"]) > 1:
                incident_payload["recovery_checks"].pop(0)
                incident_payload["recovery_checks_truncated"] = True
            elif len(incident_payload["findings"]) > 1:
                incident_payload["findings"].pop()
                incident_payload["findings_truncated"] = True
                retained_ids = list(dict.fromkeys(
                    event_id for finding in incident_payload["findings"]
                    for event_id in finding["evidence_event_ids"]
                ))
                incident_payload["action_cards"] = self._action_cards(
                    incident_id, effective_status, retained_ids[:MAX_EVIDENCE_IDS],
                    True, entity, incident["proposal_at"], incident["proposal_revision"]
                )
            else:
                raise CounterChainError(
                    "capacity", "Incident exceeds the bounded read response"
                )
            incident_payload["tempo"] = self._tempo_metrics(
                incident_payload["timeline"], incident_payload["findings"],
                incident_payload["timeline_truncated"] or incident_payload["findings_truncated"],
            )
            incident_payload["artex_lens"] = build_artex_lens(incident_payload)
            incident_payload["ai_adversary_assessment"] = build_ai_assessment(
                incident_payload
            )
        return incident_payload

    def get_ai_adversary_assessment(self, incident_id: str) -> dict:
        """Read the bounded case-local interpretation; never infer tool identity."""
        case = self.get_incident(incident_id)
        return {
            **case["ai_adversary_assessment"],
            "security_domain": self.security_domain,
        }

    def get_model_case_brief(self, incident_id: str) -> dict:
        """Return compact, cited context for an LLM's first case read."""
        case = self.get_incident(incident_id)
        try:
            return build_model_case_brief(case)
        except ValueError as exc:
            raise CounterChainError(
                "capacity", "Case brief exceeds the model context budget"
            ) from exc

    def get_behavior_forecast(self, incident_id: str, *,
                              include_local_references: bool = True) -> dict:
        """Read cited next-stage watches and a bounded earlier-case comparison.

        No case can supply its own future to its reference cohort. The
        synthetic console marker disables empirical reference use even when
        an MCP/HTTPS reader calls this method with its default arguments.
        Neither a watch nor a conditional observed transition share is an
        ARTEX identity probability or response authorization.
        """
        if type(include_local_references) is not bool:
            raise CounterChainError("invalid_args", "Reference selection must be boolean")
        case = self.get_incident(incident_id)
        reference_ids: list[str] = []
        policy = "local_references_disabled_by_caller"
        if include_local_references and case["active"]:
            with self._connect() as connection:
                marker = connection.execute(
                    "SELECT value FROM metadata WHERE key='citadel_corpus_mode'"
                ).fetchone()
                if marker is not None and marker["value"] == "synthetic_demo":
                    policy = "synthetic_console_references_excluded"
                else:
                    # Strictly earlier completed cases avoid using a target
                    # case's future or a concurrent case as reference data.
                    rows = connection.execute(
                        "SELECT incident_id FROM incidents WHERE active=1 "
                        "AND incident_id<>? AND last_seen<? "
                        "ORDER BY last_seen DESC,incident_id DESC LIMIT ?",
                        (incident_id, case["first_seen"], MAX_BEHAVIOR_REFERENCE_CASES),
                    ).fetchall()
                    reference_ids = [row["incident_id"] for row in rows]
                    policy = "same_domain_cases_completed_before_target_start"
        references = []
        for reference_id in reference_ids:
            reference = self.get_incident(reference_id)
            # A case may change after the candidate-ID query. Recheck the
            # loaded snapshot so newly observed activity cannot leak a
            # target case's future into its historical reference cohort.
            if (reference["active"] and reference["security_domain"] == self.security_domain
                    and reference["last_seen"] < case["first_seen"]):
                references.append(reference)
        result = build_behavior_forecast(case, references)
        if not case["active"]:
            result["status"] = "abstained"
            result["abstention_reason"] = "inactive_case"
            result["watch_hypotheses"] = []
            result["conditional_next_stage_estimates"] = []
            policy = "inactive_case_no_forward_watch"
        result["local_reference_policy"] = policy
        result["local_reference_case_limit"] = MAX_BEHAVIOR_REFERENCE_CASES
        if len(json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8")) > MAX_BEHAVIOR_FORECAST_BYTES:
            raise CounterChainError("capacity", "Forecast exceeds the model context budget")
        return result

    def get_intent_artifact_trace(self, incident_id: str) -> dict:
        """Read cited, case-local contextual intent-ID artifacts for review."""
        result = build_intent_artifact_trace(self.get_incident(incident_id))
        result["security_domain"] = self.security_domain
        if len(json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8")) > MAX_INTENT_TRACE_BYTES:
            raise CounterChainError("capacity", "Intent artifact trace exceeds the model context budget")
        return result

    def get_expert_assessment(self, incident_id: str) -> dict:
        """Return bounded, case-local defensive hypotheses with cited witnesses."""
        case = self.get_incident(incident_id)
        try:
            return build_expert_assessment(case)
        except ValueError as exc:
            raise CounterChainError(
                "capacity", "Expert assessment exceeds the model context budget"
            ) from exc

    @staticmethod
    def _timeline(connection: sqlite3.Connection, entity: dict[str, str],
                  start: str, end: str) -> tuple[list[dict], bool]:
        start_time = _iso(_parse_time(start, "start") - timedelta(minutes=5))
        end_time = _iso(_parse_time(end, "end") + timedelta(minutes=5))
        if "session_id" in entity:
            # The reference store has a global 100k-event cap. Filter the
            # bounded IP/target range by session and path before truncating,
            # so unrelated users behind the same NAT cannot occupy this case.
            rows = connection.execute(
                "SELECT payload FROM events WHERE source_ip=? AND target=? "
                "AND timestamp BETWEEN ? AND ? ORDER BY timestamp,event_id",
                (entity["source_ip"], entity["target"], start_time, end_time),
            ).fetchall()
            events = []
            for row in rows:
                payload = json.loads(row["payload"])
                if (payload.get("event_type") == "api_request"
                        and payload.get("session_id") == entity["session_id"]
                        and payload.get("path") == entity["path"]):
                    events.append(payload)
            return ([{**event, "provenance_status": "source_supplied_unverified"}
                     for event in events[:MAX_TIMELINE_EVENTS]],
                    len(events) > MAX_TIMELINE_EVENTS)
        if "source_ip" in entity:
            rows = connection.execute(
                "SELECT payload FROM events WHERE source_ip=? AND target=? "
                "AND timestamp BETWEEN ? AND ? ORDER BY timestamp,event_id LIMIT ?",
                (entity["source_ip"], entity["target"], start_time, end_time,
                 MAX_TIMELINE_EVENTS + 1),
            ).fetchall()
        else:
            rows = connection.execute(
                "SELECT payload FROM events WHERE actor=? AND target=? "
                "AND timestamp BETWEEN ? AND ? ORDER BY timestamp,event_id LIMIT ?",
                (entity["actor"], entity["target"], start_time, end_time,
                 MAX_TIMELINE_EVENTS + 1),
            ).fetchall()
        return ([{
                    **json.loads(row["payload"]),
                    "provenance_status": "source_supplied_unverified",
                } for row in rows[:MAX_TIMELINE_EVENTS]],
                len(rows) > MAX_TIMELINE_EVENTS)

    @staticmethod
    def _tempo_metrics(timeline: list[dict], findings: list[dict],
                       truncated: bool) -> dict:
        """Explain observed speed using only cited events present in the case view."""
        cited_ids = {
            event_id for finding in findings
            for event_id in finding["evidence_event_ids"]
        }
        cited = sorted(
            (event for event in timeline if event["event_id"] in cited_ids),
            key=lambda event: (event["timestamp"], event["event_id"]),
        )
        if not cited:
            return {"scope": "cited_events_in_returned_timeline", "truncated": truncated,
                    "event_count": 0, "note": "No cited events in the returned timeline."}
        first, last = cited[0], cited[-1]
        span = (_parse_time(last["timestamp"], "event time")
                - _parse_time(first["timestamp"], "event time")).total_seconds()
        paths = [event for event in cited
                 if event["event_type"] in {"web_request", "api_request"}]
        actions = [event for event in cited
                   if event["event_type"] in {
                       "cloud_api", "sensitive_action", "cloud_capability_check"
                   }]
        record_events = [event for event in cited
                         if event["event_type"] == "api_request"
                         and event.get("record_sequence") is not None]
        capability_events = [event for event in cited
                             if event["event_type"] == "cloud_capability_check"]

        shortest_gap: dict | None = None
        for previous, current in zip(cited, cited[1:]):
            gap = (_parse_time(current["timestamp"], "event time")
                   - _parse_time(previous["timestamp"], "event time")).total_seconds()
            candidate = {"seconds": gap,
                         "event_ids": [previous["event_id"], current["event_id"]]}
            if shortest_gap is None or gap < shortest_gap["seconds"]:
                shortest_gap = candidate

        left = 0
        burst = {"event_count": 1, "event_ids": [first["event_id"]]}
        for right, event in enumerate(cited):
            while (_parse_time(event["timestamp"], "event time")
                   - _parse_time(cited[left]["timestamp"], "event time")).total_seconds() > 60:
                left += 1
            if right - left + 1 > burst["event_count"]:
                burst = {"event_count": right - left + 1,
                         "event_ids": [item["event_id"] for item in cited[left:right + 1]]}

        transitions = []
        by_id = {event["event_id"]: event for event in cited}
        for finding in findings:
            ids = finding["evidence_event_ids"]
            if finding["rule_id"] == "RECON_AUTH_ACTION_SEQUENCE" and len(ids) >= 3:
                pairs = [(ids[-3], ids[-2], "web_recon_to_login"),
                         (ids[-2], ids[-1], "login_to_sensitive_action")]
            elif finding["rule_id"] == "CLOUD_DENIAL_ACTION_SEQUENCE" and len(ids) >= 2:
                pairs = [(ids[-2], ids[-1], "cloud_denial_to_sensitive_action")]
            else:
                pairs = []
            for source_id, target_id, stage in pairs:
                if source_id in by_id and target_id in by_id:
                    seconds = (
                        _parse_time(by_id[target_id]["timestamp"], "event time")
                        - _parse_time(by_id[source_id]["timestamp"], "event time")
                    ).total_seconds()
                    transitions.append({"stage": stage, "seconds": seconds,
                                        "event_ids": [source_id, target_id]})

        return {
            "scope": "cited_events_in_returned_timeline",
            "truncated": truncated,
            "event_count": len(cited),
            "case_span_seconds": span,
            "case_span_event_ids": [first["event_id"], last["event_id"]],
            "distinct_paths": len({event["path"] for event in paths}),
            "path_event_ids": [event["event_id"] for event in paths],
            "distinct_actions": len({event["action"] for event in actions}),
            "action_event_ids": [event["event_id"] for event in actions],
            "distinct_record_sequences": len({event["record_sequence"] for event in record_events}),
            "record_sequence_event_ids": [event["event_id"] for event in record_events],
            "distinct_capability_kinds": len({event["check_kind"] for event in capability_events}),
            "capability_event_ids": [event["event_id"] for event in capability_events],
            "shortest_inter_event_gap": shortest_gap,
            "max_60_second_window": burst,
            "stage_transitions": transitions,
            "note": "Observed timing only; speed does not establish AI use or malicious intent.",
        }

    @staticmethod
    def _action_cards(incident_id: str, status: str, evidence_ids: list[str],
                      truncated: bool, entity: dict[str, str],
                      proposal_at: str, proposal_revision: int) -> list[dict]:
        cloud = "actor" in entity
        scoped_proposal = (
            "Review this cloud principal's access and active sessions; "
            "hand any scoped response proposal to an authorized operator. No action is taken."
            if cloud else
            "Review this source and affected account's access; "
            "hand any scoped response proposal to an authorized operator. No action is taken."
        )
        common = {"evidence_event_ids": evidence_ids,
                  "evidence_truncated": truncated}
        response_expires_at = _iso(
            _parse_time(proposal_at, "proposal time") + RESPONSE_PROPOSAL_LIFETIME
        )
        response_key = _response_key(incident_id, proposal_revision, proposal_at)
        return [
            {"card_id": "observe_timeline", "phase": "observe",
             "title": "Review observation timeline and coverage",
             "proposal": "Inspect cited source events and note missing pipeline coverage.",
             "approval_required": False, "status": "available", "required_checks": [], **common},
            {"card_id": "protect_controls", "phase": "protect",
             "title": "Review protective controls",
             "proposal": "Confirm MFA, rate limits, least privilege, and relevant logging from trusted posture records; unknown until checked.",
             "approval_required": False, "status": "review_needed", "required_checks": [], **common},
            {"card_id": "detect_correlate", "phase": "detect",
             "title": "Correlate the behavioral sequence",
             "proposal": "Validate chronology, identity links, and benign explanations against raw audit records.",
             "approval_required": False, "status": "available", "required_checks": [], **common},
            {"card_id": RESPONSE_CARD_ID, "phase": "respond",
             "title": "Review scoped access response",
             "proposal": scoped_proposal, "approval_required": True,
             "requires_human_approval": True, "execution_performed": False,
             "action_type": "review_access", "target": entity["target"],
             "scope": entity, "expires_at": response_expires_at,
             "proposal_revision": proposal_revision,
             "idempotency_key": response_key,
             "idempotency_scope": "prototype_proposal_metadata_only",
             "status": ("rejected" if status == "rejected" else
                        "approved_for_handoff" if status in {
                        "approved_for_handoff", "verification_failed", "recovery_attested"
                        } else "pending_approval"),
             "required_checks": [], **common},
            {"card_id": "recover_verify", "phase": "recover",
             "title": "Verify recovery with positive follow-up evidence",
             "proposal": "Record response completion, renewed access checks, coverage, no continued abuse, and owner sign-off; quiet logs alone are insufficient.",
             "approval_required": False,
             "status": ("operator_attested" if status == "recovery_attested" else
                        "verification_failed" if status == "verification_failed" else
                        "verification_required"),
             "required_checks": list(REQUIRED_RECOVERY_CHECKS), **common},
        ]

    @staticmethod
    def _recovery_requirements(entity: dict[str, str]) -> list[dict]:
        access_scope = (
            "Review this cloud principal's effective permissions and sessions."
            if "actor" in entity else
            "Review the affected account's access and the source's continued activity."
        )
        descriptions = {
            "response_completed": "Provide an external record that the approved response was actually completed.",
            "no_continued_abuse": "Run a positive post-response query across relevant telemetry; quiet logs alone are insufficient.",
            "access_validated": access_scope,
            "coverage_validated": "Confirm relevant expected feeds have fresh heartbeats and source audit is available.",
            "owner_signoff": "Obtain case-owner sign-off from a verifier distinct from the approver.",
        }
        return [
            {"check_id": check_id, "incident_scope": entity,
             "requirement": descriptions[check_id],
             "evidence_basis": "operator_attested_external_reference"}
            for check_id in REQUIRED_RECOVERY_CHECKS
        ]

    def get_evidence(self, incident_id: str, event_ids: list[str]) -> dict:
        incident_id = _bounded_text(incident_id, "incident_id", 128)
        if not isinstance(event_ids, list) or not 1 <= len(event_ids) <= MAX_EVIDENCE_IDS:
            raise CounterChainError("invalid_args", "event_ids must contain 1 to 50 IDs")
        checked = list(dict.fromkeys(
            _bounded_text(event_id, "event_id", 128) for event_id in event_ids
        ))
        with self._connect() as connection:
            incident = connection.execute(
                "SELECT active FROM incidents WHERE incident_id=?", (incident_id,)
            ).fetchone()
            if incident is None or not incident["active"]:
                raise CounterChainError("not_found", "Active incident ID not found")
            finding_rows = connection.execute(
                "SELECT payload FROM findings WHERE incident_id=? AND active=1",
                (incident_id,),
            ).fetchall()
            cited_ids = {
                event_id for finding in (json.loads(row["payload"]) for row in finding_rows)
                for event_id in finding["evidence_event_ids"]
            }
            if any(event_id not in cited_ids for event_id in checked):
                raise CounterChainError(
                    "not_found", "Event ID is not cited by the active incident"
                )
            placeholders = ",".join("?" for _ in checked)
            rows = connection.execute(
                f"SELECT payload FROM events WHERE event_id IN ({placeholders})", checked
            ).fetchall()
        by_id = {event["event_id"]: event for event in
                 (json.loads(row["payload"]) for row in rows)}
        missing = [event_id for event_id in checked if event_id not in by_id]
        if missing:
            raise CounterChainError("not_found", "Event ID not found in the loaded store")
        reference_fields = (
            "event_id", "timestamp", "event_type", "source", "source_index",
            "source_type", "query_version", "raw_ref", "target", "source_ip",
            "actor", "path", "action", "outcome", "session_id",
            "record_sequence", "check_kind", "object_id", "source_record_sha256",
            "user_agent",
            "api_version", "http_status",
        )
        return {"incident_id": incident_id, "events": [
            {**{field: by_id[event_id].get(
                field, None if field == "record_sequence" else ""
            ) for field in reference_fields},
             "provenance_status": "source_supplied_unverified"}
            for event_id in checked
        ]}

    def get_coverage(self) -> dict:
        with self._connect() as connection:
            result = self._coverage(connection, cached=True)
        result["security_domain"] = self.security_domain
        return result

    def is_ready(self) -> dict:
        """Cheap storage/domain probe for a readiness endpoint."""
        with self._connect() as connection:
            connection.execute("SELECT 1").fetchone()
            self._check_domain(connection)
        return {"ready": True, "security_domain": self.security_domain,
                "store": "sqlite_reference"}

    def get_defense_playbook(self) -> dict:
        """Return the versioned static defender sequence (no case or DB content)."""
        return static_defense_playbook()

    @staticmethod
    def _coverage(connection: sqlite3.Connection, *, cached: bool = False) -> dict:
        if cached:
            try:
                version = connection.execute(
                    "SELECT value FROM metadata WHERE key='coverage_counts_version'"
                ).fetchone()
                if version is None or version["value"] != "1":
                    cached = False
            except sqlite3.OperationalError as exc:
                if "no such table" not in str(exc):
                    raise
                cached = False
        if cached:
            try:
                type_rows = connection.execute(
                    "SELECT event_type,count FROM coverage_type_counts ORDER BY event_type"
                ).fetchall()
                source_rows = connection.execute(
                    "SELECT source,count FROM coverage_source_counts ORDER BY source"
                ).fetchall()
                first = connection.execute(
                    "SELECT timestamp FROM events ORDER BY timestamp,event_id LIMIT 1"
                ).fetchone()
                last = connection.execute(
                    "SELECT timestamp FROM events ORDER BY timestamp DESC,event_id DESC LIMIT 1"
                ).fetchone()
                times = (first[0] if first else None, last[0] if last else None)
            except sqlite3.OperationalError as exc:
                # An older read-only database may not have been migrated yet.
                if "no such table" not in str(exc):
                    raise
                cached = False
        if not cached:
            type_rows = connection.execute(
                "SELECT event_type,COUNT(*) AS count FROM events GROUP BY event_type"
            ).fetchall()
            source_rows = connection.execute(
                "SELECT source,COUNT(*) AS count FROM events GROUP BY source"
            ).fetchall()
            times = connection.execute(
                "SELECT MIN(timestamp),MAX(timestamp) FROM events"
            ).fetchone()
        counts = {row["event_type"]: row["count"] for row in type_rows}
        events_total = sum(counts.values())
        remaining_events = max(0, MAX_STORED_EVENTS - events_total)
        capacity_state = (
            "full" if remaining_events == 0 else
            "near_limit" if events_total >= MAX_STORED_EVENTS * 9 // 10
            else "normal"
        )
        source_counts: dict[str, int] = {}
        for row in source_rows:
            label = row["source"] or "unspecified"
            source_counts[label] = source_counts.get(label, 0) + row["count"]
        required = ("web_request", "auth", "cloud_api", "sensitive_action")
        warnings = [
            f"No {event_type} events supplied; rules requiring them could not be evaluated."
            for event_type in required if counts.get(event_type, 0) == 0
        ]
        warnings.append(
            "Collection completeness is unknown; absent or quiet logs do not prove safety."
        )
        if capacity_state == "full":
            warnings.append(
                "Event store is full; new events will be rejected until an approved retention or migration action."
            )
        elif capacity_state == "near_limit":
            warnings.append(
                f"Event store is near its {MAX_STORED_EVENTS:,}-event limit; "
                "plan approved retention or migration before ingest stops."
            )
        feed_rows = connection.execute(
            "SELECT feed_id,source_name,event_type,expected_interval_seconds,"
            "last_heartbeat,heartbeat_operator FROM expected_feeds ORDER BY feed_id"
        ).fetchall()
        now = datetime.now(timezone.utc)
        expected_feeds = []
        if not feed_rows:
            warnings.append("No expected-feed manifest supplied; feed health is unknown.")
        for feed in feed_rows:
            heartbeat = feed["last_heartbeat"]
            if heartbeat is None:
                state = "unknown"
            elif now - _parse_time(heartbeat, "heartbeat") > timedelta(
                seconds=2 * feed["expected_interval_seconds"]
            ):
                state = "stale"
            else:
                state = "observed"
            if state != "observed":
                warnings.append(f"Expected feed {feed['feed_id']} heartbeat is {state}.")
            expected_feeds.append({
                "feed_id": feed["feed_id"],
                "source_name": feed["source_name"],
                "event_type": feed["event_type"],
                "expected_interval_seconds": feed["expected_interval_seconds"],
                "last_heartbeat": heartbeat,
                "heartbeat_state": state,
                "provenance_status": "operator_or_pipeline_supplied_unverified",
            })
        return {
            "status": "unknown",
            "events_total": events_total,
            "storage_capacity": {
                "limit_events": MAX_STORED_EVENTS,
                "remaining_events": remaining_events,
                "state": capacity_state,
            },
            "event_type_counts": counts,
            "source_counts": source_counts,
            "first_event": times[0], "last_event": times[1],
            "expected_feeds": expected_feeds,
            "warnings": warnings,
        }

    def set_expected_feeds(self, feeds: list[dict], operator: str) -> dict:
        """Replace one domain's expected-feed manifest (trusted operator path)."""
        operator = _bounded_text(operator, "operator", 128)
        if not isinstance(feeds, list) or len(feeds) > 50:
            raise CounterChainError("invalid_args", "feeds must be an array of at most 50 entries")
        checked = []
        seen: set[str] = set()
        for feed in feeds:
            if not isinstance(feed, dict) or set(feed) != {
                "feed_id", "source_name", "event_type", "expected_interval_seconds"
            }:
                raise CounterChainError("invalid_args", "Feed fields must be feed_id, source_name, event_type, expected_interval_seconds")
            feed_id = _bounded_text(feed["feed_id"], "feed_id", 128)
            source_name = _bounded_text(feed["source_name"], "source_name", 128)
            event_type = feed["event_type"]
            if not isinstance(event_type, str) or event_type not in EVENT_TYPES:
                raise CounterChainError("invalid_args", "Unsupported expected feed event_type")
            interval = feed["expected_interval_seconds"]
            if type(interval) is not int or not 60 <= interval <= 86400:
                raise CounterChainError("invalid_args", "expected_interval_seconds must be 60 to 86400")
            if feed_id in seen:
                raise CounterChainError("invalid_args", "Duplicate feed_id in manifest")
            seen.add(feed_id)
            checked.append((feed_id, source_name, event_type, interval))
        with self._connect(write=True) as connection:
            current = [tuple(row) for row in connection.execute(
                "SELECT feed_id,source_name,event_type,expected_interval_seconds "
                "FROM expected_feeds ORDER BY feed_id"
            )]
            if current != sorted(checked):
                connection.execute("DELETE FROM expected_feeds")
                now = _utc_now()
                for feed_id, source_name, event_type, interval in checked:
                    connection.execute(
                        "INSERT INTO expected_feeds(feed_id,source_name,event_type,"
                        "expected_interval_seconds,updated_at) VALUES(?,?,?,?,?)",
                        (feed_id, source_name, event_type, interval, now),
                    )
            coverage = self._coverage(connection, cached=True)
        coverage["security_domain"] = self.security_domain
        return {"operator": operator, "expected_feeds": coverage["expected_feeds"],
                "coverage": coverage}

    def record_feed_heartbeat(self, feed_id: str, observed_at: str,
                              operator: str) -> dict:
        """Record a producer/operator-supplied heartbeat, without claiming completeness."""
        feed_id = _bounded_text(feed_id, "feed_id", 128)
        operator = _bounded_text(operator, "operator", 128)
        observed_time = _parse_time(observed_at, "observed_at")
        if observed_time > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise CounterChainError("invalid_args", "Heartbeat time is too far in the future")
        observed = _iso(observed_time)
        with self._connect(write=True) as connection:
            row = connection.execute(
                "SELECT last_heartbeat FROM expected_feeds WHERE feed_id=?", (feed_id,)
            ).fetchone()
            if row is None:
                raise CounterChainError("not_found", "Expected feed not found")
            if row["last_heartbeat"] is None or observed > row["last_heartbeat"]:
                connection.execute(
                    "UPDATE expected_feeds SET last_heartbeat=?,heartbeat_operator=?,"
                    "updated_at=? WHERE feed_id=?",
                    (observed, operator, _utc_now(), feed_id),
                )
            coverage = self._coverage(connection, cached=True)
        coverage["security_domain"] = self.security_domain
        return {"feed_id": feed_id, "observed_at": observed,
                "operator": operator, "coverage": coverage}

    def record_response_decision(self, incident_id: str, card_id: str,
                                 decision: str, approver: str, note: str = "", *,
                                 expected_proposal_revision: int,
                                 expected_idempotency_key: str) -> dict:
        incident_id = _bounded_text(incident_id, "incident_id", 128)
        if card_id != RESPONSE_CARD_ID:
            raise CounterChainError("invalid_args", "Only the predefined response card can be decided")
        if not isinstance(decision, str) or decision not in {"approve", "reject"}:
            raise CounterChainError("invalid_args", "decision must be approve or reject")
        approver = _bounded_text(approver, "approver", 128)
        note = _bounded_text(note, "note", 1024, required=False)
        if type(expected_proposal_revision) is not int or expected_proposal_revision < 1:
            raise CounterChainError(
                "invalid_args", "expected_proposal_revision must be a positive integer"
            )
        expected_idempotency_key = _bounded_text(
            expected_idempotency_key, "expected_idempotency_key", 64
        )
        with self._connect(write=True) as connection:
            incident = connection.execute(
                "SELECT active,last_seen,proposal_at,proposal_revision FROM incidents "
                "WHERE incident_id=?",
                (incident_id,)
            ).fetchone()
            if incident is None:
                raise CounterChainError("not_found", "Incident ID not found")
            if not incident["active"]:
                raise CounterChainError("invalid_state", "Superseded incident cannot be decided")
            now = _utc_now()
            proposal_key = _response_key(
                incident_id, incident["proposal_revision"], incident["proposal_at"]
            )
            if (expected_proposal_revision != incident["proposal_revision"] or
                    expected_idempotency_key != proposal_key):
                raise CounterChainError(
                    "stale_proposal", "Response card changed; reload and review the current proposal"
                )
            latest = self._latest_decision(connection, incident_id)
            if (latest is not None and latest["card_id"] == card_id
                    and latest["decision"] == decision
                    and latest["approver"] == approver and latest["note"] == note
                    and latest["proposal_revision"] == incident["proposal_revision"]
                    and latest["idempotency_key"] == proposal_key
                    and _parse_time(latest["recorded_at"], "decision time") >=
                    _parse_time(incident["proposal_at"], "proposal time")):
                return {
                    "decision_id": latest["decision_id"], "incident_id": incident_id,
                    "card_id": card_id, "decision": decision, "approver": approver,
                    "note": note, "recorded_at": latest["recorded_at"],
                    "proposal_revision": incident["proposal_revision"],
                    "idempotency_key": proposal_key,
                    "incident_status": self._derive_status(connection, incident_id,
                                                            incident["last_seen"]),
                    "execution_performed": False,
                    "idempotent_replay": True,
                }
            expires_at = _iso(
                _parse_time(incident["proposal_at"], "proposal time")
                + RESPONSE_PROPOSAL_LIFETIME
            )
            if decision == "approve" and _parse_time(now, "decision time") > _parse_time(
                expires_at, "expiry"
            ):
                raise CounterChainError("expired", "Response proposal expired; review a new incident")
            cursor = connection.execute(
                "INSERT INTO decisions(incident_id,card_id,decision,approver,note,"
                "proposal_revision,idempotency_key,recorded_at) VALUES(?,?,?,?,?,?,?,?)",
                (incident_id, card_id, decision, approver, note,
                 incident["proposal_revision"], proposal_key, now),
            )
            status = self._derive_status(connection, incident_id, incident["last_seen"])
            connection.execute(
                "UPDATE incidents SET status=?,updated_at=? WHERE incident_id=?",
                (status, now, incident_id),
            )
            decision_id = cursor.lastrowid
        return {
            "decision_id": decision_id, "incident_id": incident_id,
            "card_id": card_id, "decision": decision, "approver": approver,
            "note": note, "recorded_at": now, "incident_status": status,
            "proposal_revision": incident["proposal_revision"],
            "idempotency_key": proposal_key,
            "execution_performed": False,
            "idempotent_replay": False,
        }

    def record_recovery_check(self, incident_id: str, check_id: str, passed: bool,
                              verifier: str, evidence_ref: str, observed_at: str) -> dict:
        incident_id = _bounded_text(incident_id, "incident_id", 128)
        if not isinstance(check_id, str) or check_id not in REQUIRED_RECOVERY_CHECKS:
            raise CounterChainError("invalid_args", "Unknown recovery check")
        if type(passed) is not bool:
            raise CounterChainError("invalid_args", "passed must be a boolean")
        verifier = _bounded_text(verifier, "verifier", 128)
        evidence_ref = _bounded_text(evidence_ref, "evidence_ref", 512)
        observed_time = _parse_time(observed_at, "observed_at")
        if observed_time > datetime.now(timezone.utc) + timedelta(minutes=5):
            raise CounterChainError(
                "invalid_args", "Recovery evidence time is too far in the future"
            )
        observed = _iso(observed_time)
        with self._connect(write=True) as connection:
            incident = connection.execute(
                "SELECT active,last_seen,proposal_at,proposal_revision FROM incidents "
                "WHERE incident_id=?",
                (incident_id,),
            ).fetchone()
            if incident is None:
                raise CounterChainError("not_found", "Incident ID not found")
            if not incident["active"]:
                raise CounterChainError(
                    "invalid_state", "Superseded incident cannot receive a recovery check"
                )
            decision = self._latest_decision(connection, incident_id)
            if (decision is None or decision["decision"] != "approve" or
                    decision["proposal_revision"] != incident["proposal_revision"] or
                    _parse_time(decision["recorded_at"], "decision time") <
                    _parse_time(incident["proposal_at"], "proposal time")):
                raise CounterChainError("invalid_state", "Approved response handoff required first")
            if verifier.casefold() == decision["approver"].casefold():
                raise CounterChainError(
                    "separation_of_duties", "Verifier must differ from the approving operator"
                )
            if (observed_time <= _parse_time(decision["recorded_at"], "decision time")
                    or observed_time <= _parse_time(incident["last_seen"], "last detection")):
                raise CounterChainError(
                    "invalid_state", "Recovery evidence must be observed after approval and last detection"
                )
            now = _utc_now()
            cursor = connection.execute(
                "INSERT INTO recovery_checks(incident_id,check_id,passed,verifier,evidence_ref,"
                "observed_at,recorded_at) VALUES(?,?,?,?,?,?,?)",
                (incident_id, check_id, int(passed), verifier, evidence_ref, observed, now),
            )
            status = self._derive_status(connection, incident_id, incident["last_seen"])
            connection.execute(
                "UPDATE incidents SET status=?,updated_at=? WHERE incident_id=?",
                (status, now, incident_id),
            )
            check_record_id = cursor.lastrowid
        return {
            "check_record_id": check_record_id, "incident_id": incident_id,
            "check_id": check_id, "passed": passed, "verifier": verifier,
            "evidence_ref": evidence_ref, "observed_at": observed,
            "evidence_provenance": "operator_attested_unverified",
            "recorded_at": now, "incident_status": status,
        }
