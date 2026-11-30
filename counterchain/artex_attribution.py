"""Passive forensic attribution dossier for one CounterChain security domain.

The store accepts bounded metadata, digests, and opaque source/custody IDs. It
never accepts an artifact body, command, URL, executable, model prompt, or
ARTEX distribution. Review checks are human attestations recorded by a
separate identity; this service does not fetch raw records or verify signatures.
"""

from __future__ import annotations

from copy import deepcopy
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
from threading import RLock
from typing import Iterator
from urllib.parse import quote

from .private_storage import ensure_private_sqlite_file, PrivateStorageError


MAX_OBSERVATION_BYTES = 4_096
MAX_CASE_OBSERVATIONS = 128
MAX_STORED_OBSERVATIONS = 10_000
ARTIFACT_KINDS = frozenset({
    "http_header", "endpoint_artifact", "agent_run_log",
    "model_api_audit", "build_attestation", "filesystem_marker",
    "account_marker", "vendor_detection", "version_tag",
})
PUBLISHED_CONTEXT = (
    {
        "artifact_kind": "http_header",
        "reported_examples": ["artex-enrich/*", "norma/*"],
        "source": "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/",
        "interpretation": "Mutable and spoofable reported user-agent context only",
    },
    {
        "artifact_kind": "filesystem_marker",
        "reported_examples": ["artex-probe-*"],
        "source": "https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks",
        "interpretation": "Mutable and spoofable reported file-name context only",
    },
    {
        "artifact_kind": "account_marker",
        "reported_examples": ["ArtexProbe"],
        "source": "https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks",
        "interpretation": "Mutable and spoofable reported account-name context only",
    },
    {
        "artifact_kind": "vendor_detection",
        "reported_examples": ["Behavior:Win64/ArtexAI"],
        "source": "https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/",
        "interpretation": "Vendor-reported family hint only; authenticate sensor provenance",
    },
    {
        "artifact_kind": "version_tag",
        "reported_examples": ["dev", "git-derived version tag"],
        "source": "https://research.checkpoint.com/2026/hacking-on-autopilot-inside-artex-cybercrime-campaigns/",
        "interpretation": "Mutable and spoofable clustering context only",
    },
)
CLAIMED_FAMILIES = frozenset({
    "original_artex", "baarai_fork", "other_ai_tool", "unknown",
})
REVIEW_CHECKS = frozenset({
    "record_hash_matched", "custody_checked", "supplier_attestation_verified",
})
OBSERVATION_FIELDS = frozenset({
    "evidence_id", "case_id", "observed_at", "collected_at",
    "artifact_kind", "claimed_family", "source_system_id", "source_record_id",
    "source_record_sha256", "custody_ref", "artifact_sha256", "run_id",
})
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]*\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_UTC_TIME = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)\Z"
)


class AttributionError(ValueError):
    """An attribution operation failed without exposing local file paths."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _identifier(value: object, field: str, *, maximum: int = 128,
                code: str = "invalid_args") -> str:
    if (type(value) is not str or len(value) > maximum or
            _ID.fullmatch(value) is None):
        raise AttributionError(code, f"{field} must be an opaque bounded identifier")
    return value


def _digest(value: object, field: str, *, code: str = "invalid_observation") -> str:
    if type(value) is not str or _DIGEST.fullmatch(value) is None:
        raise AttributionError(code, f"{field} must be lowercase SHA-256")
    return value


def _utc(value: object, field: str, *, code: str) -> tuple[str, datetime]:
    if type(value) is not str or _UTC_TIME.fullmatch(value) is None:
        raise AttributionError(code, f"{field} must be a UTC RFC 3339 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError as exc:
        raise AttributionError(code, f"{field} is not a valid timestamp") from exc
    return parsed.isoformat(timespec="microseconds").replace("+00:00", "Z"), parsed


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def _validate_record(record: object) -> tuple[str, str, str, str, str]:
    if type(record) is not dict or set(record) != OBSERVATION_FIELDS:
        raise AttributionError("invalid_observation", "Observation fields do not match the contract")
    evidence_id = _identifier(record["evidence_id"], "evidence_id",
                              code="invalid_observation")
    case_id = _identifier(record["case_id"], "case_id", code="invalid_observation")
    observed_at, observed = _utc(record["observed_at"], "observed_at",
                                 code="invalid_observation")
    collected_at, collected = _utc(record["collected_at"], "collected_at",
                                   code="invalid_observation")
    if collected < observed:
        raise AttributionError("invalid_observation", "collected_at precedes observed_at")
    kind = record["artifact_kind"]
    family = record["claimed_family"]
    if type(kind) is not str or kind not in ARTIFACT_KINDS:
        raise AttributionError("invalid_observation", "Unsupported artifact_kind")
    if type(family) is not str or family not in CLAIMED_FAMILIES:
        raise AttributionError("invalid_observation", "Unsupported claimed_family")
    _identifier(record["source_system_id"], "source_system_id",
                code="invalid_observation")
    _identifier(record["source_record_id"], "source_record_id",
                code="invalid_observation")
    _digest(record["source_record_sha256"], "source_record_sha256")
    _identifier(record["custody_ref"], "custody_ref", code="invalid_observation")
    artifact_digest = record["artifact_sha256"]
    if kind in {"endpoint_artifact", "build_attestation"}:
        _digest(artifact_digest, "artifact_sha256")
    elif artifact_digest is not None:
        raise AttributionError(
            "invalid_observation",
            "artifact_sha256 is reserved for endpoint and build artifacts",
        )
    run_id = record["run_id"]
    if kind in {"agent_run_log", "model_api_audit"}:
        _identifier(run_id, "run_id", code="invalid_observation")
    elif run_id is not None:
        raise AttributionError(
            "invalid_observation", "run_id requires agent_run_log or model_api_audit"
        )
    encoded = _json(record)
    if len(encoded.encode("utf-8")) > MAX_OBSERVATION_BYTES:
        raise AttributionError("invalid_observation", "Observation exceeds size limit")
    return evidence_id, case_id, observed_at, collected_at, encoded


def _independent(left: dict, right: dict) -> bool:
    """Require different custody chains, sources, collectors, and reviewers."""
    return (
        left["source_system_id"] != right["source_system_id"]
        and left["custody_ref"] != right["custody_ref"]
        and left["collector_id"] != right["collector_id"]
        and left["review"]["reviewer_id"] != right["review"]["reviewer_id"]
    )


def _evaluate(observations: list[dict]) -> tuple[dict, dict]:
    accepted = [
        item for item in observations
        if item["review"] is not None and item["review"]["decision"] == "accept"
    ]
    ai_pair: list[str] = []
    baarai_pair: list[str] = []
    for first in accepted:
        for second in accepted:
            if first["evidence_id"] == second["evidence_id"] or not _independent(first, second):
                continue
            if (first["artifact_kind"] == "agent_run_log"
                    and second["artifact_kind"] == "model_api_audit"
                    and first["run_id"] == second["run_id"] and not ai_pair):
                ai_pair = [first["evidence_id"], second["evidence_id"]]
            if (first["artifact_kind"] == "endpoint_artifact"
                    and second["artifact_kind"] == "build_attestation"
                    and first["claimed_family"] == second["claimed_family"] == "baarai_fork"
                    and first["artifact_sha256"] == second["artifact_sha256"]
                    and not baarai_pair):
                baarai_pair = [first["evidence_id"], second["evidence_id"]]
    attribution = {
        "ai_use": "reviewer_attested_tool_use" if ai_pair else "unproven",
        "original_artex": "unproven",
        "baarai_fork": "reviewer_attested_lineage" if baarai_pair else "unproven",
        "malicious_intent": "unproven",
        "framework_caveat": (
            "The withdrawn original ARTEX has no authenticated reference in this "
            "store. A BaaRai fork lineage is distinct from original ARTEX, and "
            "tool use does not establish unauthorized activity."
        ),
    }
    basis = {
        "ai_use_evidence_ids": ai_pair,
        "baarai_fork_evidence_ids": baarai_pair,
        "original_artex_evidence_ids": [],
        "status": "reviewer_attestation_not_service_verified",
        "explanation": (
            "Pairs require separate source systems, custody references, "
            "collector identities, and reviewer identities. The service "
            "validates metadata and pair consistency; reviewers attest raw "
            "record hashes, custody, and any supplier signature checks."
        ),
    }
    return attribution, basis


class AttributionDossierStore:
    """SQLite reference store with immutable passive evidence and review records."""

    def __init__(self, db_path: str | Path, *, security_domain: str = "local-demo",
                 read_only: bool = False) -> None:
        self.db_path = Path(db_path)
        self.security_domain = _identifier(security_domain, "security_domain", maximum=64)
        self.read_only = read_only
        self._lock = RLock()
        if self.db_path.is_symlink():
            raise AttributionError("storage", "Attribution database must not be a symlink")
        try:
            ensure_private_sqlite_file(self.db_path, create=not read_only)
        except PrivateStorageError as exc:
            raise AttributionError("storage", str(exc)) from exc
        if read_only:
            if not self.db_path.is_file():
                raise AttributionError("storage", "Attribution database is unavailable")
            with self._connect() as connection:
                self._check_domain(connection)
            return
        self._preflight_existing_domain()
        with self._connect(write=True, check_domain=False) as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS metadata(
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS observations(
                    evidence_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    collected_at TEXT NOT NULL,
                    collector_id TEXT NOT NULL,
                    record_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS observations_case_time
                    ON observations(case_id, observed_at, evidence_id);
                CREATE TABLE IF NOT EXISTS reviews(
                    evidence_id TEXT PRIMARY KEY REFERENCES observations(evidence_id),
                    reviewer_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    checks_json TEXT NOT NULL,
                    review_ref TEXT NOT NULL,
                    reviewed_at TEXT NOT NULL
                );
            """)
            domain = connection.execute(
                "SELECT value FROM metadata WHERE key='security_domain'"
            ).fetchone()
            if domain is None:
                connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('security_domain',?)",
                    (self.security_domain,),
                )
            elif domain["value"] != self.security_domain:
                raise AttributionError("domain_mismatch", "Database belongs to another domain")

    def _uri(self, mode: str) -> str:
        return "file:" + quote(str(self.db_path.resolve()), safe="/") + "?mode=" + mode

    def _preflight_existing_domain(self) -> None:
        if not self.db_path.exists() or self.db_path.stat().st_size == 0:
            return
        try:
            with closing(sqlite3.connect(self._uri("ro"), uri=True, timeout=10)) as connection:
                row = connection.execute(
                    "SELECT value FROM metadata WHERE key='security_domain'"
                ).fetchone()
        except sqlite3.Error as exc:
            raise AttributionError(
                "domain_mismatch", "Existing attribution database is not bound to this domain"
            ) from exc
        if row is None or row[0] != self.security_domain:
            raise AttributionError("domain_mismatch", "Database belongs to another domain")

    def _check_domain(self, connection: sqlite3.Connection) -> None:
        try:
            row = connection.execute(
                "SELECT value FROM metadata WHERE key='security_domain'"
            ).fetchone()
        except sqlite3.Error as exc:
            raise AttributionError("storage", "Attribution database is unavailable") from exc
        if row is None or row["value"] != self.security_domain:
            raise AttributionError("domain_mismatch", "Database belongs to another domain")

    @contextmanager
    def _connect(self, *, write: bool = False,
                 check_domain: bool = True) -> Iterator[sqlite3.Connection]:
        with self._lock:
            if write and self.read_only:
                raise AttributionError("read_only", "Attribution store is read-only")
            if self.db_path.is_symlink():
                raise AttributionError("storage", "Attribution database path changed")
            try:
                ensure_private_sqlite_file(self.db_path, create=False)
            except PrivateStorageError as exc:
                raise AttributionError("storage", str(exc)) from exc
            try:
                connection = sqlite3.connect(
                    self._uri("ro" if self.read_only else "rwc"), uri=True, timeout=10
                )
            except sqlite3.Error as exc:
                raise AttributionError("storage", "Attribution database is unavailable") from exc
            connection.row_factory = sqlite3.Row
            try:
                connection.execute("PRAGMA foreign_keys=ON")
                connection.execute("PRAGMA busy_timeout=10000")
                if self.read_only:
                    connection.execute("PRAGMA query_only=ON")
                if write:
                    connection.execute("BEGIN IMMEDIATE")
                if check_domain:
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

    def ingest_observation(self, record: dict, collector_id: str) -> dict:
        """Append one metadata-only observation; identical replay is idempotent."""
        if self.read_only:
            raise AttributionError("read_only", "Attribution store is read-only")
        collector_id = _identifier(collector_id, "collector_id")
        evidence_id, case_id, observed_at, collected_at, encoded = _validate_record(record)
        with self._connect(write=True) as connection:
            existing = connection.execute(
                "SELECT record_json,collector_id FROM observations WHERE evidence_id=?",
                (evidence_id,),
            ).fetchone()
            if existing is not None:
                if existing["record_json"] != encoded or existing["collector_id"] != collector_id:
                    raise AttributionError(
                        "evidence_conflict", "Evidence ID exists with different content"
                    )
                return {"evidence_id": evidence_id, "case_id": case_id,
                        "accepted": False, "idempotent_replay": True}
            case_count = connection.execute(
                "SELECT COUNT(*) FROM observations WHERE case_id=?", (case_id,)
            ).fetchone()[0]
            total = connection.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
            if case_count >= MAX_CASE_OBSERVATIONS or total >= MAX_STORED_OBSERVATIONS:
                raise AttributionError("capacity", "Attribution observation limit reached")
            connection.execute(
                "INSERT INTO observations(evidence_id,case_id,observed_at,collected_at,"
                "collector_id,record_json) VALUES(?,?,?,?,?,?)",
                (evidence_id, case_id, observed_at, collected_at, collector_id, encoded),
            )
        return {"evidence_id": evidence_id, "case_id": case_id,
                "accepted": True, "idempotent_replay": False}

    def review_observation(self, evidence_id: str, reviewer_id: str, decision: str,
                           checks: list[str], review_ref: str, reviewed_at: str) -> dict:
        """Record immutable, separate-person source and custody attestation."""
        if self.read_only:
            raise AttributionError("read_only", "Attribution store is read-only")
        evidence_id = _identifier(evidence_id, "evidence_id")
        reviewer_id = _identifier(reviewer_id, "reviewer_id")
        review_ref = _identifier(review_ref, "review_ref")
        checked_time, review_time = _utc(reviewed_at, "reviewed_at", code="invalid_review")
        if type(decision) is not str or decision not in {"accept", "reject"}:
            raise AttributionError("invalid_review", "decision must be accept or reject")
        if (type(checks) is not list or len(checks) > len(REVIEW_CHECKS)
                or any(type(item) is not str or item not in REVIEW_CHECKS for item in checks)
                or len(checks) != len(set(checks))):
            raise AttributionError("invalid_review", "checks must be unique reviewed check IDs")
        normalized_checks = sorted(checks)
        with self._connect(write=True) as connection:
            observed = connection.execute(
                "SELECT collector_id,collected_at,record_json FROM observations "
                "WHERE evidence_id=?",
                (evidence_id,),
            ).fetchone()
            if observed is None:
                raise AttributionError("not_found", "Evidence ID was not found")
            if reviewer_id == observed["collector_id"]:
                raise AttributionError(
                    "separation_of_duties", "Reviewer must differ from collector"
                )
            if review_time < _utc(observed["collected_at"], "collected_at",
                                  code="storage")[1]:
                raise AttributionError("invalid_review", "reviewed_at precedes collection")
            record = json.loads(observed["record_json"])
            required = {"record_hash_matched", "custody_checked"}
            if record["artifact_kind"] == "build_attestation":
                required.add("supplier_attestation_verified")
            if decision == "accept" and not required <= set(normalized_checks):
                raise AttributionError(
                    "invalid_review", "Accepted review lacks required source/custody checks"
                )
            existing = connection.execute(
                "SELECT reviewer_id,decision,checks_json,review_ref,reviewed_at "
                "FROM reviews WHERE evidence_id=?",
                (evidence_id,),
            ).fetchone()
            if existing is not None:
                if (existing["reviewer_id"] != reviewer_id
                        or existing["decision"] != decision
                        or existing["checks_json"] != _json(normalized_checks)
                        or existing["review_ref"] != review_ref
                        or existing["reviewed_at"] != checked_time):
                    raise AttributionError(
                        "review_conflict", "Review is immutable; append new evidence instead"
                    )
                return {"evidence_id": evidence_id, "accepted": False,
                        "idempotent_replay": True}
            connection.execute(
                "INSERT INTO reviews(evidence_id,reviewer_id,decision,checks_json,"
                "review_ref,reviewed_at) VALUES(?,?,?,?,?,?)",
                (evidence_id, reviewer_id, decision, _json(normalized_checks),
                 review_ref, checked_time),
            )
        return {"evidence_id": evidence_id, "accepted": True,
                "idempotent_replay": False}

    def get_dossier(self, case_id: str) -> dict:
        case_id = _identifier(case_id, "case_id")
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT o.record_json,o.collector_id,r.reviewer_id,r.decision,"
                "r.checks_json,r.review_ref,r.reviewed_at "
                "FROM observations o LEFT JOIN reviews r ON r.evidence_id=o.evidence_id "
                "WHERE o.case_id=? ORDER BY o.observed_at,o.evidence_id LIMIT ?",
                (case_id, MAX_CASE_OBSERVATIONS + 1),
            ).fetchall()
        if len(rows) > MAX_CASE_OBSERVATIONS:
            raise AttributionError("storage", "Stored dossier exceeds case limit")
        observations = []
        for row in rows:
            record = json.loads(row["record_json"])
            review = None if row["reviewer_id"] is None else {
                "reviewer_id": row["reviewer_id"],
                "decision": row["decision"],
                "checks": json.loads(row["checks_json"]),
                "review_ref": row["review_ref"],
                "reviewed_at": row["reviewed_at"],
                "basis": "reviewer_attestation_not_service_verified",
            }
            observations.append({
                **record, "collector_id": row["collector_id"],
                "record_provenance": "source_supplied_unverified",
                "review": review,
            })
        attribution, basis = _evaluate(observations)
        return {
            "case_id": case_id,
            "security_domain": self.security_domain,
            "observation_count": len(observations),
            "observations": observations,
            "attribution": attribution,
            "basis": basis,
            "case_binding": "case_id_supplied_by_collector_not_verified_against_incident_store",
            "authority": "passive_read_only_dossier_no_artifact_execution",
            "published_context": deepcopy(list(PUBLISHED_CONTEXT)),
        }

    def list_dossiers(self, offset: int = 0, limit: int = 50) -> dict:
        if type(offset) is not int or not 0 <= offset <= 1_000_000:
            raise AttributionError("invalid_args", "offset must be 0 to 1,000,000")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise AttributionError("invalid_args", "limit must be 1 to 100")
        with self._connect() as connection:
            total = connection.execute(
                "SELECT COUNT(DISTINCT case_id) FROM observations"
            ).fetchone()[0]
            rows = connection.execute(
                "SELECT case_id,COUNT(*) AS observation_count,"
                "MAX(observed_at) AS last_observed_at FROM observations "
                "GROUP BY case_id ORDER BY last_observed_at DESC,case_id "
                "LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
        return {
            "security_domain": self.security_domain,
            "total": total, "offset": offset, "limit": limit,
            "next_offset": offset + limit if offset + limit < total else None,
            "dossiers": [dict(row) for row in rows],
        }
