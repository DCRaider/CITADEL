"""Passive, local store for bounded defensive lab observations.

The capture digest checks internal consistency of supplied JSON. It does not
authenticate the collector, source system, lab authorization, or ARTEX use.
No value in a manifest or observation is treated as a path, command, or query.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from threading import RLock
from typing import Iterator
from urllib.parse import quote

from .private_storage import ensure_private_sqlite_file, PrivateStorageError


MAX_OBSERVATIONS = 256
MAX_MANIFEST_BYTES = 16_384
MAX_OBSERVATION_BYTES = 4_096
# A valid capture must remain readable after adding manifest, summary, and
# per-observation provenance to the HTTPS result (1 MiB transport limit).
MAX_CAPTURE_BYTES = 900_000
MAX_READ_RESULT_BYTES = 950_000
CATEGORIES = (
    "surface_probe", "permission_check", "identity_access",
    "credential_change", "sensitive_read", "egress_connection",
    "artifact_write", "vendor_tenant_access",
)
SOURCE_KINDS = frozenset({"synthetic", "lab_sensor_supplied"})
OUTCOMES = frozenset({"success", "failure", "blocked"})
PROVENANCE = "source_supplied_unverified"
ATTRIBUTION = "not_inferred"
MANIFEST_FIELDS = frozenset({
    "run_id", "scenario_id", "source_kind", "source_revision", "collector_id",
    "authorization_ref", "started_at", "ended_at", "scope_targets",
    "capture_sha256", "expected_event_count",
})
OBSERVATION_FIELDS = frozenset({
    "event_id", "timestamp", "category", "actor", "target", "outcome",
    "source_ref", "source_record_sha256",
})
_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]*\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_UTC_TIME = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)\Z"
)


class LabStoreError(ValueError):
    """A lab-store request failed without exposing a local filesystem path."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _plain_text(value: object, field: str, maximum: int, *, empty: bool = False,
                code: str = "invalid_args") -> str:
    if (type(value) is not str or len(value) > maximum or
            (not empty and not value.strip()) or
            any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        raise LabStoreError(code, f"{field} must be bounded plain text")
    return value


def _identifier(value: object, field: str, *, code: str) -> str:
    value = _plain_text(value, field, 128, code=code)
    if _IDENTIFIER.fullmatch(value) is None:
        raise LabStoreError(code, f"{field} must be an opaque identifier")
    return value


def _digest(value: object, field: str, *, code: str) -> str:
    if type(value) is not str or _SHA256.fullmatch(value) is None:
        raise LabStoreError(code, f"{field} must be a lowercase SHA-256 digest")
    return value


def _utc(value: object, field: str, *, code: str) -> tuple[str, datetime]:
    if type(value) is not str or _UTC_TIME.fullmatch(value) is None:
        raise LabStoreError(code, f"{field} must be a UTC RFC 3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise LabStoreError(code, f"{field} is not a valid UTC timestamp") from exc
    parsed = parsed.astimezone(timezone.utc)
    return parsed.isoformat(timespec="microseconds").replace("+00:00", "Z"), parsed


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def _validate_manifest(manifest: object, observation_count: int) -> tuple[str, str, datetime, datetime]:
    if type(manifest) is not dict or set(manifest) != MANIFEST_FIELDS:
        raise LabStoreError("invalid_manifest", "Manifest fields do not match the lab contract")
    _identifier(manifest["run_id"], "run_id", code="invalid_manifest")
    _identifier(manifest["scenario_id"], "scenario_id", code="invalid_manifest")
    if type(manifest["source_kind"]) is not str or manifest["source_kind"] not in SOURCE_KINDS:
        raise LabStoreError("invalid_manifest", "Unsupported source_kind")
    _plain_text(manifest["source_revision"], "source_revision", 128, code="invalid_manifest")
    _identifier(manifest["collector_id"], "collector_id", code="invalid_manifest")
    _plain_text(manifest["authorization_ref"], "authorization_ref", 256,
                code="invalid_manifest")
    started, start_time = _utc(manifest["started_at"], "started_at", code="invalid_manifest")
    ended, end_time = _utc(manifest["ended_at"], "ended_at", code="invalid_manifest")
    if end_time < start_time:
        raise LabStoreError("invalid_manifest", "ended_at precedes started_at")
    targets = manifest["scope_targets"]
    if type(targets) is not list or not 1 <= len(targets) <= 32:
        raise LabStoreError("invalid_manifest", "scope_targets must contain 1 to 32 targets")
    checked_targets = [_plain_text(item, "scope target", 256, code="invalid_manifest")
                       for item in targets]
    if len(set(checked_targets)) != len(checked_targets):
        raise LabStoreError("invalid_manifest", "scope_targets contains duplicates")
    _digest(manifest["capture_sha256"], "capture_sha256", code="invalid_manifest")
    expected = manifest["expected_event_count"]
    if type(expected) is not int or expected != observation_count:
        raise LabStoreError("invalid_manifest", "expected_event_count does not match observations")
    encoded = _json(manifest)
    if len(encoded.encode("utf-8")) > MAX_MANIFEST_BYTES:
        raise LabStoreError("invalid_manifest", "Manifest exceeds size limit")
    return encoded, started, start_time, end_time


def _validate_observations(observations: object, start_time: datetime,
                           end_time: datetime, scope_targets: set[str]
                           ) -> tuple[str, list[tuple[str, str, str, str, int]]]:
    if type(observations) is not list or len(observations) > MAX_OBSERVATIONS:
        raise LabStoreError("invalid_observation", "Expected at most 256 observations")
    checked: list[tuple[str, str, str, str, int]] = []
    seen: set[str] = set()
    for position, row in enumerate(observations):
        if type(row) is not dict or set(row) != OBSERVATION_FIELDS:
            raise LabStoreError("invalid_observation", f"Observation {position} has unexpected fields")
        event_id = _identifier(row["event_id"], "event_id", code="invalid_observation")
        if event_id in seen:
            raise LabStoreError("invalid_observation", "Duplicate event_id within run")
        seen.add(event_id)
        stamp, observed = _utc(row["timestamp"], "timestamp", code="invalid_observation")
        if not start_time <= observed <= end_time:
            raise LabStoreError("invalid_observation", "Observation timestamp is outside run window")
        category = row["category"]
        if type(category) is not str or category not in CATEGORIES:
            raise LabStoreError("invalid_observation", "Unsupported observation category")
        _plain_text(row["actor"], "actor", 256, empty=True, code="invalid_observation")
        target = _plain_text(row["target"], "target", 256, code="invalid_observation")
        if target not in scope_targets:
            raise LabStoreError("invalid_observation", "Observation target is outside declared lab scope")
        if type(row["outcome"]) is not str or row["outcome"] not in OUTCOMES:
            raise LabStoreError("invalid_observation", "Unsupported observation outcome")
        _plain_text(row["source_ref"], "source_ref", 512, code="invalid_observation")
        _digest(row["source_record_sha256"], "source_record_sha256",
                code="invalid_observation")
        encoded = _json(row)
        if len(encoded.encode("utf-8")) > MAX_OBSERVATION_BYTES:
            raise LabStoreError("invalid_observation", "Observation exceeds size limit")
        checked.append((event_id, stamp, category, encoded, position))
    capture_json = _json(observations)
    if len(capture_json.encode("utf-8")) > MAX_CAPTURE_BYTES:
        raise LabStoreError("invalid_observation", "Capture exceeds size limit")
    return capture_json, checked


def _summary(checked: list[tuple[str, str, str, str, int]]) -> dict:
    counts = {category: 0 for category in CATEGORIES}
    for _, _, category, _, _ in checked:
        counts[category] += 1
    return {
        "category_counts": counts,
        "stages": [
            {"stage_id": category, "status": "observed" if counts[category] else "unknown",
             "count": counts[category], "basis": PROVENANCE}
            for category in CATEGORIES
        ],
        "note": "Observed means present in the supplied trace; origin and ARTEX attribution are unverified.",
    }


class LabStore:
    """SQLite-backed lab-only evidence store with no execution capability."""

    def __init__(self, db_path: str | Path, security_domain: str = "lab-demo",
                 read_only: bool = False) -> None:
        if not isinstance(db_path, (str, Path)) or not str(db_path).strip() or str(db_path) == ":memory:":
            raise LabStoreError("invalid_args", "A local lab database path is required")
        self.db_path = Path(db_path)
        if self.db_path.is_symlink():
            raise LabStoreError("invalid_args", "Lab database must not be a symlink")
        if (type(security_domain) is not str or not 5 <= len(security_domain) <= 64 or
                not security_domain.startswith("lab-") or
                _IDENTIFIER.fullmatch(security_domain) is None):
            raise LabStoreError("invalid_args", "security_domain must be a bounded lab- identifier")
        if type(read_only) is not bool:
            raise LabStoreError("invalid_args", "read_only must be a boolean")
        self.security_domain = security_domain
        self.read_only = read_only
        self._lock = RLock()
        try:
            ensure_private_sqlite_file(self.db_path, create=not read_only)
            if read_only:
                with self._connect() as connection:
                    connection.execute("SELECT 1 FROM runs LIMIT 1")
            else:
                self._initialize()
        except PrivateStorageError as exc:
            raise LabStoreError("storage", str(exc)) from exc
        except (sqlite3.Error, OSError) as exc:
            raise LabStoreError("storage", "Lab database is unavailable") from exc

    def _uri(self, mode: str) -> str:
        return "file:" + quote(str(self.db_path.resolve()), safe="/") + "?mode=" + mode

    def _initialize(self) -> None:
        connection = sqlite3.connect(self.db_path, timeout=10)
        try:
            connection.execute("BEGIN IMMEDIATE")
            existing_tables = {row[0] for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            )}
            if "metadata" in existing_tables:
                row = connection.execute(
                    "SELECT value FROM metadata WHERE key='security_domain'"
                ).fetchone()
                if row is None or row[0] != self.security_domain:
                    raise LabStoreError("domain_mismatch", "Database belongs to another security domain")
                schema = connection.execute(
                    "SELECT value FROM metadata WHERE key='schema_version'"
                ).fetchone()
                if schema is None or schema[0] != "1":
                    raise LabStoreError("storage", "Unsupported lab database schema")
            elif existing_tables:
                raise LabStoreError("domain_mismatch", "Existing database has no lab domain binding")
            else:
                connection.execute("CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)")
                connection.executemany("INSERT INTO metadata(key,value) VALUES(?,?)", [
                    ("security_domain", self.security_domain), ("schema_version", "1")
                ])
                connection.execute(
                    "CREATE TABLE runs(run_id TEXT PRIMARY KEY,manifest_json TEXT NOT NULL,"
                    "capture_json TEXT NOT NULL,summary_json TEXT NOT NULL,"
                    "started_at TEXT NOT NULL,ended_at TEXT NOT NULL,"
                    "observation_count INTEGER NOT NULL,created_at TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE observations(event_id TEXT PRIMARY KEY,run_id TEXT NOT NULL "
                    "REFERENCES runs(run_id),position INTEGER NOT NULL,timestamp TEXT NOT NULL,"
                    "category TEXT NOT NULL,payload_json TEXT NOT NULL)"
                )
                connection.execute("CREATE INDEX observations_run ON observations(run_id,position)")
                connection.execute("CREATE INDEX runs_started ON runs(started_at,run_id)")
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _check_domain(self, connection: sqlite3.Connection) -> None:
        row = connection.execute(
            "SELECT value FROM metadata WHERE key='security_domain'"
        ).fetchone()
        if row is None or row[0] != self.security_domain:
            raise LabStoreError("domain_mismatch", "Database belongs to another security domain")

    def _run_view(self, run_id: str, manifest: dict, observations: list[dict],
                  summary: dict) -> dict:
        return {
            "run_id": run_id, "manifest": manifest,
            "observations": [
                {**observation, "provenance_status": PROVENANCE}
                for observation in observations
            ],
            "summary": summary,
            "provenance_status": PROVENANCE, "attribution": ATTRIBUTION,
            "capture_validation": "internal_consistency_only",
            "security_domain": self.security_domain,
        }

    @contextmanager
    def _connect(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if write and self.read_only:
                raise LabStoreError("read_only", "Lab store is read-only")
            if self.db_path.is_symlink():
                raise LabStoreError("storage", "Lab database path changed")
            try:
                ensure_private_sqlite_file(self.db_path, create=False)
            except PrivateStorageError as exc:
                raise LabStoreError("storage", str(exc)) from exc
            try:
                connection = sqlite3.connect(self._uri("ro" if self.read_only else "rw"),
                                             uri=True, timeout=10)
            except sqlite3.Error as exc:
                raise LabStoreError("storage", "Lab database is unavailable") from exc
            try:
                connection.execute("PRAGMA foreign_keys=ON")
                connection.execute("PRAGMA busy_timeout=10000")
                if self.read_only:
                    connection.execute("PRAGMA query_only=ON")
                if write:
                    connection.execute("BEGIN IMMEDIATE")
                self._check_domain(connection)
                yield connection
                if write:
                    connection.commit()
            except Exception:
                if write:
                    connection.rollback()
                raise
            finally:
                connection.close()

    def ingest_run(self, manifest: dict, observations: list[dict]) -> dict:
        """Validate the entire capture, then atomically store it or replay it."""
        if self.read_only:
            raise LabStoreError("read_only", "Lab store is read-only")
        if type(observations) is not list or len(observations) > MAX_OBSERVATIONS:
            raise LabStoreError("invalid_observation", "Expected at most 256 observations")
        manifest_json, started, start_time, end_time = _validate_manifest(
            manifest, len(observations)
        )
        capture_json, checked = _validate_observations(
            observations, start_time, end_time, set(manifest["scope_targets"])
        )
        capture_hash = hashlib.sha256(capture_json.encode("utf-8")).hexdigest()
        if capture_hash != manifest["capture_sha256"]:
            raise LabStoreError("capture_mismatch", "Capture digest does not match observations")
        summary = _summary(checked)
        summary_json = _json(summary)
        run_id = manifest["run_id"]
        view = self._run_view(run_id, manifest, observations, summary)
        if len(_json({"result": view}).encode("utf-8")) > MAX_READ_RESULT_BYTES:
            raise LabStoreError("invalid_observation", "Lab run would exceed read result size limit")
        with self._connect(write=True) as connection:
            existing = connection.execute(
                "SELECT manifest_json,capture_json FROM runs WHERE run_id=?", (run_id,)
            ).fetchone()
            if existing is not None:
                if existing[0] != manifest_json or existing[1] != capture_json:
                    raise LabStoreError("run_conflict", "Run ID exists with different content")
                return {"run_id": run_id, "accepted": 0,
                        "observation_count": len(checked), "idempotent_replay": True,
                        "summary": summary, "provenance_status": PROVENANCE,
                        "attribution": ATTRIBUTION}
            ids = [row[0] for row in checked]
            if ids:
                placeholders = ",".join("?" for _ in ids)
                conflict = connection.execute(
                    f"SELECT 1 FROM observations WHERE event_id IN ({placeholders}) LIMIT 1", ids
                ).fetchone()
                if conflict is not None:
                    raise LabStoreError("event_conflict", "Event ID already belongs to another run")
            now = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
            connection.execute(
                "INSERT INTO runs(run_id,manifest_json,capture_json,summary_json,started_at,"
                "ended_at,observation_count,created_at) VALUES(?,?,?,?,?,?,?,?)",
                (run_id, manifest_json, capture_json, summary_json, started,
                 end_time.isoformat(timespec="microseconds").replace("+00:00", "Z"),
                 len(checked), now),
            )
            connection.executemany(
                "INSERT INTO observations(event_id,run_id,position,timestamp,category,payload_json) "
                "VALUES(?,?,?,?,?,?)",
                [(event_id, run_id, position, stamp, category, payload)
                 for event_id, stamp, category, payload, position in checked],
            )
        return {"run_id": run_id, "accepted": len(checked),
                "observation_count": len(checked), "idempotent_replay": False,
                "summary": summary, "provenance_status": PROVENANCE,
                "attribution": ATTRIBUTION}

    def list_runs(self, offset: int = 0, limit: int = 50) -> dict:
        if type(offset) is not int or not 0 <= offset <= 1_000_000:
            raise LabStoreError("invalid_args", "offset must be 0 to 1,000,000")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise LabStoreError("invalid_args", "limit must be 1 to 100")
        with self._connect() as connection:
            total = connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            rows = connection.execute(
                "SELECT run_id,manifest_json,summary_json,started_at,ended_at,observation_count "
                "FROM runs ORDER BY started_at DESC,run_id LIMIT ? OFFSET ?", (limit, offset)
            ).fetchall()
        return {
            "total": total, "offset": offset, "limit": limit,
            "next_offset": offset + limit if offset + limit < total else None,
            "runs": [
                {"run_id": row[0], "scenario_id": json.loads(row[1])["scenario_id"],
                 "source_kind": json.loads(row[1])["source_kind"],
                 "started_at": row[3], "ended_at": row[4], "observation_count": row[5],
                 "summary": json.loads(row[2]), "provenance_status": PROVENANCE,
                 "attribution": ATTRIBUTION}
                for row in rows
            ],
        }

    def get_run(self, run_id: str) -> dict:
        run_id = _identifier(run_id, "run_id", code="invalid_args")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT manifest_json,capture_json,summary_json,observation_count "
                "FROM runs WHERE run_id=?",
                (run_id,),
            ).fetchone()
            if row is None:
                raise LabStoreError("not_found", "Lab run was not found")
            records = connection.execute(
                "SELECT payload_json FROM observations WHERE run_id=? ORDER BY position LIMIT ?",
                (run_id, MAX_OBSERVATIONS + 1),
            ).fetchall()
        if len(records) != row[3] or len(records) > MAX_OBSERVATIONS:
            raise LabStoreError("storage", "Lab run observation count is inconsistent")
        stored_observations = [json.loads(record[0]) for record in records]
        if _json(stored_observations) != row[1]:
            raise LabStoreError("storage", "Lab run observations differ from captured content")
        return self._run_view(run_id, json.loads(row[0]), stored_observations,
                              json.loads(row[2]))
