"""Persistent, passive early leads for concentrated normalized cyber telemetry.

Rapid Guard is independent from CounterChain cases. Its on-time path updates
indexed window deltas instead of replaying a target's history. A record older
than a key's processed event-time cursor is retained and marks that key stale;
an explicit repair then replays that key in one transaction. No source is
contacted and no AI or ARTEX identity is inferred.
"""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from threading import RLock
from typing import Iterator
from urllib.parse import quote

from .private_storage import PrivateStorageError, ensure_private_sqlite_file
from .schema import SchemaError, normalize_batch


RULE_VERSION = "rapid-2026-11-30.1"
WEB_RULE = "MSFT_WEB_PATH_4XX_BURST"
AUTH_RULE = "RAPID_AUTH_ACCOUNT_SPREAD"
SESSION_RULE = "RAPID_API_SESSION_IP_SPREAD"
CAPABILITY_RULE = "FBI_CLOUD_CAPABILITY_SPREAD"
RETRY_RULE = "MICROSOFT_CLOUD_API_VERSION_RETRY"
WINDOW_SECONDS = {WEB_RULE: 60, AUTH_RULE: 300, SESSION_RULE: 60,
                  CAPABILITY_RULE: 120, RETRY_RULE: 120}
MAX_STORED_EVENTS = 500_000
MAX_SNAPSHOT_BYTES = 900_000
MAX_PAGE_LIMIT = 50
MAX_RETURNED_LEAD_IDS = 100
SESSION_SURROGATE = re.compile(r"hmac-sha256:[0-9a-f]{64}\Z")


class RapidGuardError(ValueError):
    """A bounded Rapid Guard operation failed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False)


def _time(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _iso(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _path_only(path: str) -> str:
    return path.split("?", 1)[0].split("#", 1)[0]


def _key_for(row: dict) -> tuple[str, str, dict] | None:
    kind = row["event_type"]
    if (kind == "web_request" and type(row.get("http_status")) is int
            and row.get("source", "").strip()):
        rule = WEB_RULE
        entity = {
            "source_ip": row["source_ip"], "target": row["target"],
            "source": row["source"].strip(),
            "source_index": row["source_index"].strip(),
            "source_type": row["source_type"].strip(),
        }
    elif (kind == "auth" and row["outcome"] == "failure"
          and row.get("source", "").strip()):
        rule = AUTH_RULE
        entity = {
            "source_ip": row["source_ip"], "target": row["target"],
            "source": row["source"].strip(),
            "source_index": row["source_index"].strip(),
            "source_type": row["source_type"].strip(),
        }
    elif (kind == "api_request" and type(row.get("http_status")) is int
          and row.get("source", "").strip()
          and row.get("source_index", "").strip()
          and row.get("source_type") == "server_session_audit"
          and SESSION_SURROGATE.fullmatch(row.get("session_id", "")) is not None
          and row.get("raw_ref", "").strip()
          and row.get("source_record_sha256", "").strip()):
        # Only an explicitly mapped server-side session audit with a
        # collector-generated HMAC surrogate is admitted. The HMAC key must
        # remain outside events and this process. Raw bearer cookies/tokens
        # and client-supplied IDs must never be stored in the event journal.
        # A client-supplied cookie, X-Forwarded-For, or user agent is not a
        # trustworthy join key. The mapping itself remains unverified here.
        rule = SESSION_RULE
        entity = {
            "target": row["target"], "source": row["source"].strip(),
            "source_index": row["source_index"].strip(),
            "source_type": "server_session_audit",
            "session_link": "operator_supplied_server_session_hmac_sha256",
        }
        # The surrogate is stable for this feed but is still excluded from the lead.
        key_id = hashlib.sha256((
            rule + "\0" + _json(entity) + "\0" + row["session_id"]
        ).encode()).hexdigest()[:32]
        return rule, key_id, entity
    elif kind == "cloud_capability_check":
        rule = CAPABILITY_RULE
        entity = {"actor": row["actor"], "target": row["target"]}
    elif (kind == "cloud_api" and row.get("http_status") in {400, 200}
          and row.get("api_version", "").strip()
          and row.get("source", "").strip()):
        rule = RETRY_RULE
        entity = {
            "actor": row["actor"], "target": row["target"],
            "action": row["action"], "source": row["source"],
        }
    else:
        return None
    key_id = hashlib.sha256((rule + "\0" + _json(entity)).encode()).hexdigest()[:32]
    return rule, key_id, entity


def _evidence(row: dict) -> dict:
    """Return exact, bounded source references needed to inspect a witness."""
    result = {
        "event_id": row["event_id"], "timestamp": row["timestamp"],
        "raw_ref": row["raw_ref"],
        "source_record_sha256": row.get("source_record_sha256", ""),
        "provenance_status": "source_supplied_unverified",
    }
    if row["event_type"] == "web_request":
        result.update(path=row["path"], http_status=row["http_status"])
    elif row["event_type"] == "api_request":
        result.update(path=row["path"], http_status=row["http_status"],
                      source_ip=row["source_ip"])
    elif row["event_type"] == "auth":
        result.update(actor=row["actor"], outcome=row["outcome"])
    elif row["event_type"] == "cloud_capability_check":
        result.update(check_kind=row["check_kind"], action=row["action"],
                      outcome=row["outcome"])
    elif row["event_type"] == "cloud_api":
        result.update(action=row["action"], outcome=row["outcome"],
                      api_version=row["api_version"], http_status=row["http_status"])
    return result


class RapidGuardStore:
    """Domain-bound reference implementation with transactional keyed state."""

    def __init__(self, db_path: str | Path, *, security_domain: str = "local-demo",
                 read_only: bool = False) -> None:
        if (type(security_domain) is not str or not 1 <= len(security_domain) <= 64
                or any(not (char.isascii() and (char.isalnum() or char in "-_."))
                       for char in security_domain)):
            raise RapidGuardError("invalid_args", "security_domain is invalid")
        self.db_path = Path(db_path)
        self.security_domain = security_domain
        self.read_only = read_only
        self._lock = RLock()
        preexisting = self.db_path.exists() or self.db_path.is_symlink()
        try:
            ensure_private_sqlite_file(self.db_path, create=not read_only)
        except PrivateStorageError as exc:
            raise RapidGuardError("storage", str(exc)) from exc
        if preexisting:
            self._preflight_existing_domain()
        if read_only:
            with self._connect():
                pass
            stat_result = self.db_path.lstat()
            self._file_identity = (stat_result.st_dev, stat_result.st_ino)
            return
        with self._connect(write=True, check_domain=False) as connection:
            # Execute DDL inside the same explicit transaction as domain and
            # version binding. sqlite3.executescript would commit it first.
            ddl = """
                CREATE TABLE IF NOT EXISTS metadata(
                    key TEXT PRIMARY KEY, value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS events(
                    event_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS rule_events(
                    rule_id TEXT NOT NULL, key_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL, event_id TEXT NOT NULL,
                    PRIMARY KEY(rule_id,event_id),
                    FOREIGN KEY(event_id) REFERENCES events(event_id)
                );
                CREATE INDEX IF NOT EXISTS rule_events_key_time
                    ON rule_events(rule_id,key_id,timestamp,event_id);
                CREATE TABLE IF NOT EXISTS key_state(
                    rule_id TEXT NOT NULL, key_id TEXT NOT NULL,
                    entity_json TEXT NOT NULL,
                    latest_timestamp TEXT NOT NULL, latest_event_id TEXT NOT NULL,
                    episode_start_id TEXT NOT NULL,
                    episode_start_timestamp TEXT NOT NULL,
                    emitted INTEGER NOT NULL DEFAULT 0,
                    late_pending INTEGER NOT NULL DEFAULT 0,
                    window_event_count INTEGER NOT NULL DEFAULT 0,
                    error_count INTEGER NOT NULL DEFAULT 0,
                    distinct_count INTEGER NOT NULL DEFAULT 0,
                    distinct_aux_count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(rule_id,key_id)
                );
                CREATE INDEX IF NOT EXISTS key_state_pending
                    ON key_state(late_pending,rule_id,key_id);
                CREATE TABLE IF NOT EXISTS window_events(
                    rule_id TEXT NOT NULL, key_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL, event_id TEXT NOT NULL,
                    value TEXT NOT NULL, aux TEXT NOT NULL, is_error INTEGER NOT NULL,
                    PRIMARY KEY(rule_id,key_id,event_id)
                );
                CREATE INDEX IF NOT EXISTS window_events_expiry
                    ON window_events(rule_id,key_id,timestamp,event_id);
                CREATE TABLE IF NOT EXISTS window_counts(
                    rule_id TEXT NOT NULL, key_id TEXT NOT NULL,
                    kind TEXT NOT NULL, value TEXT NOT NULL, count INTEGER NOT NULL,
                    PRIMARY KEY(rule_id,key_id,kind,value)
                );
                CREATE TABLE IF NOT EXISTS retry_failures(
                    key_id TEXT NOT NULL, version TEXT NOT NULL,
                    timestamp TEXT NOT NULL, event_id TEXT NOT NULL,
                    PRIMARY KEY(key_id,version)
                );
                CREATE INDEX IF NOT EXISTS retry_failures_latest
                    ON retry_failures(key_id,timestamp DESC,event_id DESC);
                CREATE TABLE IF NOT EXISTS retry_pending(
                    key_id TEXT NOT NULL, version TEXT NOT NULL,
                    timestamp TEXT NOT NULL, event_id TEXT NOT NULL,
                    PRIMARY KEY(key_id,version)
                );
                CREATE TABLE IF NOT EXISTS leads(
                    lead_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL,
                    key_id TEXT NOT NULL, first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL, payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS leads_page
                    ON leads(last_seen DESC,lead_id);
                CREATE INDEX IF NOT EXISTS leads_key
                    ON leads(rule_id,key_id);
            """
            for statement in ddl.split(";"):
                if statement.strip():
                    connection.execute(statement)
            domain = connection.execute(
                "SELECT value FROM metadata WHERE key='security_domain'"
            ).fetchone()
            if domain is None:
                connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('security_domain',?)",
                    (security_domain,),
                )
            elif domain["value"] != security_domain:
                raise RapidGuardError("domain_mismatch", "Store belongs to another domain")
            current_version = connection.execute(
                "SELECT value FROM metadata WHERE key='rule_version'"
            ).fetchone()
            if current_version is None:
                connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('rule_version',?)",
                    (RULE_VERSION,),
                )
            elif current_version["value"] != RULE_VERSION:
                connection.execute("UPDATE key_state SET late_pending=1")
                connection.execute(
                    "UPDATE metadata SET value=? WHERE key='rule_version'",
                    (RULE_VERSION,),
                )
            if connection.execute(
                "SELECT 1 FROM metadata WHERE key='events_total'"
            ).fetchone() is None:
                total = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                connection.execute(
                    "INSERT INTO metadata(key,value) VALUES('events_total',?)",
                    (str(total),),
                )
        stat_result = self.db_path.lstat()
        self._file_identity = (stat_result.st_dev, stat_result.st_ino)

    def _preflight_existing_domain(self) -> None:
        try:
            with sqlite3.connect(self._uri("ro"), uri=True, timeout=10) as connection:
                tables = connection.execute(
                    "SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1"
                ).fetchone()
                if tables is None:
                    # A rolled-back bootstrap contains no schema or data.
                    return
                row = connection.execute(
                    "SELECT value FROM metadata WHERE key='security_domain'"
                ).fetchone()
        except sqlite3.Error as exc:
            raise RapidGuardError(
                "domain_mismatch", "Existing Rapid Guard store is unbound"
            ) from exc
        if row is None or row[0] != self.security_domain:
            raise RapidGuardError("domain_mismatch", "Store belongs to another domain")

    def _uri(self, mode: str) -> str:
        return "file:" + quote(str(self.db_path.resolve()), safe="/") + "?mode=" + mode

    def _check_domain(self, connection: sqlite3.Connection) -> None:
        try:
            row = connection.execute(
                "SELECT value FROM metadata WHERE key='security_domain'"
            ).fetchone()
            version = connection.execute(
                "SELECT value FROM metadata WHERE key='rule_version'"
            ).fetchone()
        except sqlite3.Error as exc:
            raise RapidGuardError("storage", "Rapid Guard store is unavailable") from exc
        if row is None or row["value"] != self.security_domain:
            raise RapidGuardError("domain_mismatch", "Store belongs to another domain")
        if version is None or version["value"] != RULE_VERSION:
            raise RapidGuardError("version_mismatch", "Rapid Guard rule rebuild is required")

    @staticmethod
    def _events_total(connection: sqlite3.Connection) -> int:
        row = connection.execute(
            "SELECT value FROM metadata WHERE key='events_total'"
        ).fetchone()
        if row is None:
            # Older stores without the counter remain truthful in read-only mode.
            return connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        value = row["value"]
        if not value.isdigit() or int(value) > MAX_STORED_EVENTS:
            raise RapidGuardError("storage", "Rapid Guard event counter is invalid")
        return int(value)

    @contextmanager
    def _connect(self, *, write: bool = False,
                 check_domain: bool = True) -> Iterator[sqlite3.Connection]:
        with self._lock if write else nullcontext():
            if write and self.read_only:
                raise RapidGuardError("read_only", "Rapid Guard store is read-only")
            try:
                ensure_private_sqlite_file(self.db_path, create=False)
                if hasattr(self, "_file_identity"):
                    stat_result = self.db_path.lstat()
                    if (stat_result.st_dev, stat_result.st_ino) != self._file_identity:
                        raise RapidGuardError("storage", "Rapid Guard store path changed")
                connection = sqlite3.connect(
                    self._uri("ro" if self.read_only else "rw"), uri=True, timeout=10
                )
            except (PrivateStorageError, sqlite3.Error) as exc:
                raise RapidGuardError("storage", "Rapid Guard store is unavailable") from exc
            connection.row_factory = sqlite3.Row
            try:
                connection.execute("PRAGMA foreign_keys=ON")
                connection.execute("PRAGMA busy_timeout=10000")
                if self.read_only:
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

    @staticmethod
    def _state(connection: sqlite3.Connection, rule: str, key_id: str) -> dict | None:
        row = connection.execute(
            "SELECT * FROM key_state WHERE rule_id=? AND key_id=?", (rule, key_id)
        ).fetchone()
        return dict(row) if row is not None else None

    @staticmethod
    def _save_state(connection: sqlite3.Connection, state: dict) -> None:
        columns = (
            "rule_id", "key_id", "entity_json", "latest_timestamp", "latest_event_id",
            "episode_start_id", "episode_start_timestamp", "emitted", "late_pending",
            "window_event_count", "error_count", "distinct_count",
            "distinct_aux_count",
        )
        connection.execute(
            "INSERT INTO key_state(" + ",".join(columns) + ") VALUES(" +
            ",".join("?" for _ in columns) + ") ON CONFLICT(rule_id,key_id) DO UPDATE SET " +
            ",".join(f"{name}=excluded.{name}" for name in columns[2:]),
            tuple(state[name] for name in columns),
        )

    @staticmethod
    def _count_delta(connection: sqlite3.Connection, rule: str, key_id: str,
                     kind: str, value: str, delta: int) -> int:
        """Return the change in distinct values after a single insert/removal."""
        row = connection.execute(
            "SELECT count FROM window_counts WHERE rule_id=? AND key_id=? "
            "AND kind=? AND value=?", (rule, key_id, kind, value)
        ).fetchone()
        if row is None:
            if delta != 1:
                raise RapidGuardError("storage", "Window count is inconsistent")
            connection.execute(
                "INSERT INTO window_counts(rule_id,key_id,kind,value,count) "
                "VALUES(?,?,?,?,1)", (rule, key_id, kind, value),
            )
            return 1
        updated = row["count"] + delta
        if updated < 0:
            raise RapidGuardError("storage", "Window count is inconsistent")
        if updated == 0:
            connection.execute(
                "DELETE FROM window_counts WHERE rule_id=? AND key_id=? "
                "AND kind=? AND value=?", (rule, key_id, kind, value),
            )
            return -1
        connection.execute(
            "UPDATE window_counts SET count=? WHERE rule_id=? AND key_id=? "
            "AND kind=? AND value=?", (updated, rule, key_id, kind, value),
        )
        return 0

    @staticmethod
    def _clear_window(connection: sqlite3.Connection, rule: str, key_id: str) -> None:
        connection.execute(
            "DELETE FROM window_events WHERE rule_id=? AND key_id=?", (rule, key_id)
        )
        connection.execute(
            "DELETE FROM window_counts WHERE rule_id=? AND key_id=?", (rule, key_id)
        )
        connection.execute("DELETE FROM retry_failures WHERE key_id=?", (key_id,))
        connection.execute("DELETE FROM retry_pending WHERE key_id=?", (key_id,))

    @staticmethod
    def _flush_retry_pending(connection: sqlite3.Connection, key_id: str) -> None:
        connection.execute(
            "INSERT INTO retry_failures(key_id,version,timestamp,event_id) "
            "SELECT key_id,version,timestamp,event_id FROM retry_pending "
            "WHERE key_id=? ON CONFLICT(key_id,version) DO UPDATE SET "
            "timestamp=excluded.timestamp,event_id=excluded.event_id",
            (key_id,),
        )
        connection.execute("DELETE FROM retry_pending WHERE key_id=?", (key_id,))

    def _expire_window(self, connection: sqlite3.Connection, state: dict,
                       cutoff: str) -> None:
        rule, key_id = state["rule_id"], state["key_id"]
        totals = connection.execute(
            "SELECT COUNT(*) AS n,COALESCE(SUM(is_error),0) AS errors "
            "FROM window_events WHERE rule_id=? AND key_id=? AND timestamp<?",
            (rule, key_id, cutoff),
        ).fetchone()
        if totals["n"] == 0:
            return
        connection.execute(
            "CREATE TEMP TABLE IF NOT EXISTS rapid_expired_counts("
            "kind TEXT NOT NULL,value TEXT NOT NULL,n INTEGER NOT NULL,"
            "PRIMARY KEY(kind,value))"
        )
        connection.execute("DELETE FROM rapid_expired_counts")
        if rule in {WEB_RULE, AUTH_RULE, SESSION_RULE}:
            connection.execute(
                "INSERT INTO rapid_expired_counts(kind,value,n) "
                "SELECT ?,value,COUNT(*) FROM window_events "
                "WHERE rule_id=? AND key_id=? AND timestamp<? GROUP BY value",
                ("actor" if rule == AUTH_RULE else "path", rule, key_id, cutoff),
            )
            if rule == SESSION_RULE:
                connection.execute(
                    "INSERT INTO rapid_expired_counts(kind,value,n) "
                    "SELECT 'ip',aux,COUNT(*) FROM window_events "
                    "WHERE rule_id=? AND key_id=? AND timestamp<? GROUP BY aux",
                    (rule, key_id, cutoff),
                )
        else:
            connection.execute(
                "INSERT INTO rapid_expired_counts(kind,value,n) "
                "SELECT 'pair',value,COUNT(*) FROM window_events "
                "WHERE rule_id=? AND key_id=? AND timestamp<? GROUP BY value",
                (rule, key_id, cutoff),
            )
            connection.execute(
                "INSERT INTO rapid_expired_counts(kind,value,n) "
                "SELECT 'kind',aux,COUNT(*) FROM window_events "
                "WHERE rule_id=? AND key_id=? AND timestamp<? GROUP BY aux",
                (rule, key_id, cutoff),
            )
        vanished = {
            item["kind"]: item["n"] for item in connection.execute(
                "SELECT x.kind,COUNT(*) AS n FROM rapid_expired_counts x "
                "JOIN window_counts c ON c.rule_id=? AND c.key_id=? "
                "AND c.kind=x.kind AND c.value=x.value "
                "WHERE c.count=x.n GROUP BY x.kind", (rule, key_id),
            )
        }
        connection.execute(
            "UPDATE window_counts SET count=count-("
            "SELECT x.n FROM rapid_expired_counts x "
            "WHERE x.kind=window_counts.kind AND x.value=window_counts.value) "
            "WHERE rule_id=? AND key_id=? AND (kind,value) IN "
            "(SELECT kind,value FROM rapid_expired_counts)",
            (rule, key_id),
        )
        connection.execute(
            "DELETE FROM window_counts WHERE rule_id=? AND key_id=? AND count=0 "
            "AND (kind,value) IN (SELECT kind,value FROM rapid_expired_counts)",
            (rule, key_id),
        )
        connection.execute(
            "DELETE FROM window_events WHERE rule_id=? AND key_id=? AND timestamp<?",
            (rule, key_id, cutoff),
        )
        state["window_event_count"] -= totals["n"]
        state["error_count"] -= totals["errors"]
        count_kind = "actor" if rule == AUTH_RULE else (
            "path" if rule in {WEB_RULE, SESSION_RULE} else "pair"
        )
        state["distinct_count"] -= vanished.get(count_kind, 0)
        state["distinct_aux_count"] -= vanished.get(
            "ip" if rule == SESSION_RULE else "kind", 0
        )

    @staticmethod
    def _load_evidence(connection: sqlite3.Connection,
                       event_ids: list[str]) -> list[dict]:
        result = []
        for event_id in event_ids:
            row = connection.execute(
                "SELECT payload FROM events WHERE event_id=?", (event_id,)
            ).fetchone()
            if row is None:
                raise RapidGuardError("storage", "Cited event is unavailable")
            result.append(_evidence(json.loads(row["payload"])))
        return result

    def _write_lead(self, connection: sqlite3.Connection, state: dict,
                    evidence_ids: list[str], observed_window: dict,
                    summary: str, caveat: str) -> str:
        evidence = self._load_evidence(connection, evidence_ids)
        first_seen = min(item["timestamp"] for item in evidence)
        last_seen = max(item["timestamp"] for item in evidence)
        identity = (RULE_VERSION + "\0" + state["rule_id"] + "\0" + state["key_id"]
                    + "\0" + state["episode_start_id"] + "\0" + "\0".join(evidence_ids))
        lead_id = "rg_" + hashlib.sha256(identity.encode()).hexdigest()[:32]
        lead = {
            "lead_id": lead_id, "rule_id": state["rule_id"],
            "rule_version": RULE_VERSION,
            "entity": json.loads(state["entity_json"]),
            "first_seen": first_seen, "last_seen": last_seen,
            "evidence_event_ids": evidence_ids, "evidence": evidence,
            "observed_window": observed_window,
            "summary": summary, "caveat": caveat,
            "attribution": {"ai_use": "unproven", "artex_use": "unproven"},
            "status": "early_lead",
        }
        encoded = _json(lead)
        if len(encoded.encode("utf-8")) > MAX_SNAPSHOT_BYTES - 50_000:
            raise RapidGuardError("capacity", "Lead exceeds bounded read budget")
        connection.execute(
            "INSERT INTO leads(lead_id,rule_id,key_id,first_seen,last_seen,payload) "
            "VALUES(?,?,?,?,?,?)",
            (lead_id, state["rule_id"], state["key_id"],
             first_seen, last_seen, encoded),
        )
        return lead_id

    @staticmethod
    def _window_rows(connection: sqlite3.Connection, rule: str,
                     key_id: str) -> Iterator[sqlite3.Row]:
        return iter(connection.execute(
            "SELECT timestamp,event_id,value,aux,is_error FROM window_events "
            "WHERE rule_id=? AND key_id=? ORDER BY timestamp,event_id",
            (rule, key_id),
        ))

    def _emit_web(self, connection: sqlite3.Connection, state: dict,
                  timestamp: str) -> str:
        rule, key_id = state["rule_id"], state["key_id"]
        selected: dict[str, sqlite3.Row] = {}
        paths: set[str] = set()
        for item in self._window_rows(connection, rule, key_id):
            if item["is_error"] and item["value"] not in paths and len(paths) < 100:
                selected[item["event_id"]] = item
                paths.add(item["value"])
        if len(paths) < 100:
            for item in self._window_rows(connection, rule, key_id):
                if item["value"] not in paths:
                    selected[item["event_id"]] = item
                    paths.add(item["value"])
                    if len(paths) == 100:
                        break
        selected_errors = sum(item["is_error"] for item in selected.values())
        if selected_errors < 50:
            for item in self._window_rows(connection, rule, key_id):
                if item["is_error"] and item["event_id"] not in selected:
                    selected[item["event_id"]] = item
                    selected_errors += 1
                    if selected_errors == 50:
                        break
        if len(paths) != 100 or selected_errors < 50 or len(selected) > 150:
            raise RapidGuardError("storage", "Web witness threshold is inconsistent")
        ordered = sorted(selected.values(),
                         key=lambda item: (item["timestamp"], item["event_id"]))
        first = connection.execute(
            "SELECT timestamp FROM window_events WHERE rule_id=? AND key_id=? "
            "ORDER BY timestamp,event_id LIMIT 1", (rule, key_id),
        ).fetchone()
        if first is None:
            raise RapidGuardError("storage", "Web window is unavailable")
        context = {
            "request_count": state["window_event_count"],
            "distinct_path_count": state["distinct_count"],
            "http_4xx_count": state["error_count"],
            "start": first["timestamp"], "end": timestamp,
            "duration_seconds": (_time(timestamp) - _time(first["timestamp"])).total_seconds(),
            "witness_request_count": len(ordered),
            "witness_distinct_path_count": len(paths),
            "witness_http_4xx_count": selected_errors,
            "window_events_omitted_from_witness": state["window_event_count"] - len(ordered),
            "path_count_excludes_query_fragment": True,
        }
        return self._write_lead(
            connection, state, [item["event_id"] for item in ordered], context,
            "At least 100 distinct web paths and 50 HTTP client errors occurred "
            "within one minute for one source IP, target, and feed key.",
            "Authorized crawling or scanning and shared egress can match. "
            "Path and status are source supplied; this early lead is not a "
            "correlated case or evidence of AI or ARTEX use.",
        )

    def _emit_capability(self, connection: sqlite3.Connection, state: dict,
                         timestamp: str) -> str:
        rule, key_id = state["rule_id"], state["key_id"]
        first_pairs: list[sqlite3.Row] = []
        seen_pairs: set[str] = set()
        first_kind = ""
        other_kind: sqlite3.Row | None = None
        for item in self._window_rows(connection, rule, key_id):
            if not first_kind:
                first_kind = item["aux"]
            if other_kind is None and item["aux"] != first_kind:
                other_kind = item
            if item["value"] not in seen_pairs and len(first_pairs) < 4:
                first_pairs.append(item)
                seen_pairs.add(item["value"])
            if len(first_pairs) == 4 and other_kind is not None:
                break
        if not first_pairs or other_kind is None:
            raise RapidGuardError("storage", "Capability witness is unavailable")
        selected: dict[str, sqlite3.Row] = {
            first_pairs[0]["event_id"]: first_pairs[0],
            other_kind["event_id"]: other_kind,
        }
        selected_pairs = {item["value"] for item in selected.values()}
        for item in first_pairs:
            if len(selected) == 4:
                break
            if item["value"] not in selected_pairs:
                selected[item["event_id"]] = item
                selected_pairs.add(item["value"])
        if len(selected) < 4:
            for item in self._window_rows(connection, rule, key_id):
                if item["value"] not in selected_pairs:
                    selected[item["event_id"]] = item
                    selected_pairs.add(item["value"])
                    if len(selected) == 4:
                        break
        ordered = sorted(selected.values(),
                         key=lambda item: (item["timestamp"], item["event_id"]))
        if len(ordered) != 4 or len({item["aux"] for item in ordered}) < 2:
            raise RapidGuardError("storage", "Capability witness threshold is inconsistent")
        first = connection.execute(
            "SELECT timestamp FROM window_events WHERE rule_id=? AND key_id=? "
            "ORDER BY timestamp,event_id LIMIT 1", (rule, key_id),
        ).fetchone()
        if first is None:
            raise RapidGuardError("storage", "Capability window is unavailable")
        context = {
            "check_count": state["window_event_count"],
            "distinct_check_action_pairs": state["distinct_count"],
            "distinct_check_kinds": state["distinct_aux_count"],
            "start": first["timestamp"], "end": timestamp,
            "duration_seconds": (_time(timestamp) - _time(first["timestamp"])).total_seconds(),
            "witness_check_count": 4,
            "window_events_omitted_from_witness": state["window_event_count"] - 4,
        }
        return self._write_lead(
            connection, state, [item["event_id"] for item in ordered], context,
            "At least four distinct cloud capability check/action pairs across "
            "two check kinds occurred within two minutes for one actor and target.",
            "Authorized deployment validation can match. The actor, operations, "
            "and check kinds are source supplied; this early lead does not prove "
            "AI use, ARTEX, or unauthorized activity.",
        )

    def _emit_auth(self, connection: sqlite3.Connection, state: dict,
                   timestamp: str) -> str:
        rule, key_id = state["rule_id"], state["key_id"]
        witness: list[sqlite3.Row] = []
        actors: set[str] = set()
        for item in self._window_rows(connection, rule, key_id):
            if item["value"] not in actors:
                witness.append(item)
                actors.add(item["value"])
                if len(witness) == 5:
                    break
        if len(witness) != 5:
            raise RapidGuardError("storage", "Authentication witness threshold is inconsistent")
        first = connection.execute(
            "SELECT timestamp FROM window_events WHERE rule_id=? AND key_id=? "
            "ORDER BY timestamp,event_id LIMIT 1", (rule, key_id),
        ).fetchone()
        if first is None:
            raise RapidGuardError("storage", "Authentication window is unavailable")
        context = {
            "failed_auth_count": state["window_event_count"],
            "distinct_account_count": state["distinct_count"],
            "start": first["timestamp"], "end": timestamp,
            "duration_seconds": (_time(timestamp) - _time(first["timestamp"])).total_seconds(),
            "witness_failed_auth_count": len(witness),
            "window_events_omitted_from_witness": state["window_event_count"] - len(witness),
        }
        return self._write_lead(
            connection, state, [item["event_id"] for item in witness], context,
            "Failed authentications reached five distinct supplied accounts within "
            "five minutes for one source IP, target, and feed key.",
            "This is a local defensive threshold, not a Microsoft or ARTEX "
            "signature. Authorized testing, shared egress, and account naming "
            "errors can match; verify original identity records and source ownership.",
        )

    def _emit_session(self, connection: sqlite3.Connection, state: dict,
                      timestamp: str) -> str:
        """Select a small proof of path, IP, and HTTP-error diversity."""
        rule, key_id = state["rule_id"], state["key_id"]
        selected: dict[str, sqlite3.Row] = {}
        paths: set[str] = set()
        ips: set[str] = set()
        errors = 0

        def include(item: sqlite3.Row) -> None:
            nonlocal errors
            if item["event_id"] not in selected:
                selected[item["event_id"]] = item
                paths.add(item["value"])
                ips.add(item["aux"])
                errors += int(item["is_error"])

        for item in self._window_rows(connection, rule, key_id):
            if item["value"] not in paths:
                include(item)
                if len(paths) == 8:
                    break
        for item in self._window_rows(connection, rule, key_id):
            if len(ips) >= 3:
                break
            if item["aux"] not in ips:
                include(item)
        for item in self._window_rows(connection, rule, key_id):
            if errors >= 4:
                break
            if item["is_error"]:
                include(item)
        if len(paths) < 8 or len(ips) < 3 or errors < 4 or len(selected) > 15:
            raise RapidGuardError("storage", "Session witness threshold is inconsistent")
        first = connection.execute(
            "SELECT timestamp FROM window_events WHERE rule_id=? AND key_id=? "
            "ORDER BY timestamp,event_id LIMIT 1", (rule, key_id),
        ).fetchone()
        if first is None:
            raise RapidGuardError("storage", "Session window is unavailable")
        ordered = sorted(selected.values(),
                         key=lambda item: (item["timestamp"], item["event_id"]))
        context = {
            "request_count": state["window_event_count"],
            "distinct_path_count": state["distinct_count"],
            "distinct_source_ip_count": state["distinct_aux_count"],
            "http_4xx_count": state["error_count"],
            "start": first["timestamp"], "end": timestamp,
            "duration_seconds": (_time(timestamp) - _time(first["timestamp"])).total_seconds(),
            "witness_request_count": len(ordered),
            "witness_distinct_path_count": len(paths),
            "witness_distinct_source_ip_count": len(ips),
            "witness_http_4xx_count": errors,
            "window_events_omitted_from_witness": state["window_event_count"] - len(ordered),
            "path_count_excludes_query_fragment": True,
        }
        return self._write_lead(
            connection, state, [item["event_id"] for item in ordered], context,
            "One supplied server session reached at least eight distinct API "
            "paths from three source IPs with four HTTP client errors within "
            "one minute for one target and feed.",
            "This is a local defensive hypothesis motivated by reported proxy "
            "rotation, not an ARTEX signature. Verify that the session ID was "
            "server-issued and each IP came from trusted edge telemetry, not "
            "client headers. Shared sessions, authorized tests, and feed mapping "
            "errors can match. AI use and intent remain unproven.",
        )

    def _process_event(self, connection: sqlite3.Connection, row: dict,
                       rule: str, key_id: str, entity: dict) -> tuple[str | None, bool]:
        state = self._state(connection, rule, key_id)
        timestamp, event_id = row["timestamp"], row["event_id"]
        if state is None:
            state = {
                "rule_id": rule, "key_id": key_id, "entity_json": _json(entity),
                "latest_timestamp": timestamp, "latest_event_id": event_id,
                "episode_start_id": event_id, "episode_start_timestamp": timestamp,
                "emitted": 0, "late_pending": 0, "window_event_count": 0,
                "error_count": 0, "distinct_count": 0, "distinct_aux_count": 0,
            }
        elif state["entity_json"] != _json(entity):
            raise RapidGuardError("storage", "Rule key collision or state mismatch")
        else:
            previous = (state["latest_timestamp"], state["latest_event_id"])
            current = (timestamp, event_id)
            if current < previous:
                state["late_pending"] = 1
                self._save_state(connection, state)
                return None, True
            if state["late_pending"]:
                state["latest_timestamp"], state["latest_event_id"] = current
                self._save_state(connection, state)
                return None, False
            gap = _time(timestamp) - _time(state["latest_timestamp"])
            if (gap
                    > timedelta(seconds=WINDOW_SECONDS[rule])):
                self._clear_window(connection, rule, key_id)
                state.update(
                    episode_start_id=event_id, episode_start_timestamp=timestamp,
                    emitted=0, window_event_count=0, error_count=0,
                    distinct_count=0, distinct_aux_count=0,
                )
            elif rule == RETRY_RULE and gap > timedelta(0) and not state["emitted"]:
                # Same-time failures are not eligible for same-time successes.
                # Persist them separately across batches/restarts until time advances.
                self._flush_retry_pending(connection, key_id)
            state["latest_timestamp"], state["latest_event_id"] = current
        if state["emitted"]:
            self._save_state(connection, state)
            return None, False

        now = _time(timestamp)
        cutoff = _iso(now - timedelta(seconds=WINDOW_SECONDS[rule]))
        lead_id: str | None = None
        if rule in {WEB_RULE, AUTH_RULE, SESSION_RULE, CAPABILITY_RULE}:
            self._expire_window(connection, state, cutoff)
            if rule == WEB_RULE:
                value, aux = _path_only(row["path"]), ""
                is_error = int(400 <= row["http_status"] < 500)
                state["distinct_count"] += self._count_delta(
                    connection, rule, key_id, "path", value, 1
                )
                state["error_count"] += is_error
            elif rule == AUTH_RULE:
                value, aux, is_error = row["actor"], "", 0
                state["distinct_count"] += self._count_delta(
                    connection, rule, key_id, "actor", value, 1
                )
            elif rule == SESSION_RULE:
                value, aux = _path_only(row["path"]), row["source_ip"]
                is_error = int(400 <= row["http_status"] < 500)
                state["distinct_count"] += self._count_delta(
                    connection, rule, key_id, "path", value, 1
                )
                state["distinct_aux_count"] += self._count_delta(
                    connection, rule, key_id, "ip", aux, 1
                )
                state["error_count"] += is_error
            else:
                value, aux = _json([row["check_kind"], row["action"]]), row["check_kind"]
                is_error = 0
                state["distinct_count"] += self._count_delta(
                    connection, rule, key_id, "pair", value, 1
                )
                state["distinct_aux_count"] += self._count_delta(
                    connection, rule, key_id, "kind", aux, 1
                )
            state["window_event_count"] += 1
            connection.execute(
                "INSERT INTO window_events(rule_id,key_id,timestamp,event_id,value,aux,is_error) "
                "VALUES(?,?,?,?,?,?,?)",
                (rule, key_id, timestamp, event_id, value, aux, is_error),
            )
            if (rule == WEB_RULE and state["distinct_count"] >= 100
                    and state["error_count"] >= 50):
                lead_id = self._emit_web(connection, state, timestamp)
            elif rule == AUTH_RULE and state["distinct_count"] >= 5:
                lead_id = self._emit_auth(connection, state, timestamp)
            elif (rule == SESSION_RULE and state["distinct_count"] >= 8
                  and state["distinct_aux_count"] >= 3
                  and state["error_count"] >= 4):
                lead_id = self._emit_session(connection, state, timestamp)
            elif (rule == CAPABILITY_RULE and state["distinct_count"] >= 4
                  and state["distinct_aux_count"] >= 2):
                lead_id = self._emit_capability(connection, state, timestamp)
        else:
            connection.execute(
                "DELETE FROM retry_failures WHERE key_id=? AND timestamp<?",
                (key_id, cutoff),
            )
            version = row["api_version"].strip()
            if row["http_status"] == 400 and row["outcome"] == "failure":
                connection.execute(
                    "INSERT INTO retry_pending(key_id,version,timestamp,event_id) "
                    "VALUES(?,?,?,?) ON CONFLICT(key_id,version) DO UPDATE SET "
                    "timestamp=excluded.timestamp,event_id=excluded.event_id",
                    (key_id, version, timestamp, event_id),
                )
            elif row["http_status"] == 200 and row["outcome"] == "success":
                candidates = connection.execute(
                    "SELECT version,timestamp,event_id FROM retry_failures "
                    "WHERE key_id=? AND timestamp<? ORDER BY timestamp DESC,event_id DESC LIMIT 2",
                    (key_id, timestamp),
                ).fetchall()
                prior = next((item for item in candidates if item["version"] != version), None)
                if prior is not None:
                    context = {
                        "failure_at": prior["timestamp"], "success_at": timestamp,
                        "elapsed_seconds": (_time(timestamp) - _time(prior["timestamp"])).total_seconds(),
                        "failed_api_version": prior["version"],
                        "successful_api_version": version,
                        "same_timestamp_ordering_inferred": False,
                    }
                    lead_id = self._write_lead(
                        connection, state, [prior["event_id"], event_id], context,
                        "A cloud API HTTP 400 failure was followed within 120 seconds "
                        "by HTTP 200 success with a changed API version for one actor, "
                        "target, operation, and source.",
                        "An authorized integration can correct an API version. "
                        "Versions and resource identity are source supplied; this early "
                        "lead does not prove AI use or ARTEX.",
                    )
        if lead_id is not None:
            state["emitted"] = 1
            self._clear_window(connection, rule, key_id)
            state.update(window_event_count=0, error_count=0,
                         distinct_count=0, distinct_aux_count=0)
        self._save_state(connection, state)
        return lead_id, False

    def ingest_events(self, rows: list[dict]) -> dict:
        """Atomically retain 1–100 normalized events and advance on-time keys."""
        if self.read_only:
            raise RapidGuardError("read_only", "Rapid Guard store is read-only")
        try:
            normalized = normalize_batch(rows)
        except SchemaError as exc:
            raise RapidGuardError("invalid_event", str(exc)) from exc
        keys = [_key_for(row) for row in normalized]
        if any(key is None for key in keys):
            raise RapidGuardError(
                "invalid_event",
                "Rapid Guard accepts only complete web, failed-auth, server "
                "session API, cloud capability, or HTTP 400/200 API-version "
                "observations for its five rules",
            )
        accepted = duplicates = late_events = 0
        new_lead_ids: list[str] = []
        try:
            with self._connect(write=True) as connection:
                stored = self._events_total(connection)
                eligible: list[tuple[dict, str, str, dict]] = []
                for row, key in zip(normalized, keys):
                    encoded = _json(row)
                    existing = connection.execute(
                        "SELECT payload FROM events WHERE event_id=?", (row["event_id"],)
                    ).fetchone()
                    if existing is not None:
                        if existing["payload"] != encoded:
                            raise RapidGuardError(
                                "event_conflict", "Event ID exists with different content"
                            )
                        duplicates += 1
                        continue
                    if stored + accepted >= MAX_STORED_EVENTS:
                        raise RapidGuardError(
                            "capacity", "Rapid Guard event limit reached; archive before ingest"
                        )
                    connection.execute(
                        "INSERT INTO events(event_id,timestamp,payload) VALUES(?,?,?)",
                        (row["event_id"], row["timestamp"], encoded),
                    )
                    accepted += 1
                    assert key is not None  # Validated before opening the transaction.
                    rule, key_id, entity = key
                    connection.execute(
                        "INSERT INTO rule_events(rule_id,key_id,timestamp,event_id) "
                        "VALUES(?,?,?,?)",
                        (rule, key_id, row["timestamp"], row["event_id"]),
                    )
                    eligible.append((row, rule, key_id, entity))
                for row, rule, key_id, entity in sorted(
                    eligible,
                    key=lambda item: (item[1], item[2], item[0]["timestamp"],
                                      item[0]["event_id"]),
                ):
                    lead_id, late = self._process_event(connection, row, rule,
                                                        key_id, entity)
                    late_events += int(late)
                    if lead_id is not None:
                        new_lead_ids.append(lead_id)
                pending = connection.execute(
                    "SELECT COUNT(*) FROM key_state WHERE late_pending=1"
                ).fetchone()[0]
                if accepted:
                    connection.execute(
                        "UPDATE metadata SET value=? WHERE key='events_total'",
                        (str(stored + accepted),),
                    )
        except sqlite3.Error as exc:
            raise RapidGuardError("storage", "Rapid Guard storage operation failed") from exc
        return {
            "accepted": accepted, "duplicates": duplicates,
            "late_events": late_events, "new_lead_ids": new_lead_ids,
            "pending_repair_keys": pending, "security_domain": self.security_domain,
        }

    def get_snapshot(self, offset: int = 0, limit: int = 50) -> dict:
        """Read bounded current early leads; suppress every pending key's leads."""
        if type(offset) is not int or not 0 <= offset <= 1_000_000:
            raise RapidGuardError("invalid_args", "offset must be 0 to 1,000,000")
        if type(limit) is not int or not 1 <= limit <= MAX_PAGE_LIMIT:
            raise RapidGuardError("invalid_args", f"limit must be 1 to {MAX_PAGE_LIMIT}")
        try:
            with self._connect() as connection:
                event_total = self._events_total(connection)
                pending = connection.execute(
                    "SELECT COUNT(*) FROM key_state WHERE late_pending=1"
                ).fetchone()[0]
                lead_total = connection.execute(
                    "SELECT COUNT(*) FROM leads l JOIN key_state k "
                    "ON k.rule_id=l.rule_id AND k.key_id=l.key_id "
                    "WHERE k.late_pending=0"
                ).fetchone()[0]
                rows = connection.execute(
                    "SELECT l.payload FROM leads l JOIN key_state k "
                    "ON k.rule_id=l.rule_id AND k.key_id=l.key_id "
                    "WHERE k.late_pending=0 ORDER BY l.last_seen DESC,l.lead_id "
                    "LIMIT ? OFFSET ?", (limit + 1, offset),
                ).fetchall()
        except sqlite3.Error as exc:
            raise RapidGuardError("storage", "Rapid Guard snapshot is unavailable") from exc
        remaining = max(0, MAX_STORED_EVENTS - event_total)
        capacity_state = (
            "full" if remaining == 0 else
            "near_limit" if event_total >= MAX_STORED_EVENTS * 9 // 10
            else "normal"
        )
        snapshot = {
            "security_domain": self.security_domain, "rule_version": RULE_VERSION,
            "status": "repair_pending" if pending else "current",
            "scope": "rapid_passive_leads_not_cases", "coverage_status": "unknown",
            "lead_total": lead_total, "pending_repair_keys": pending,
            "offset": offset, "limit": limit, "next_offset": None,
            "response_truncated": False, "leads": [],
            "storage_capacity": {
                "max_events": MAX_STORED_EVENTS, "stored_events": event_total,
                "remaining_events": remaining, "state": capacity_state,
            },
            "note": (
                "Early passive leads are not correlated incidents. Missing or late feeds "
                "leave coverage unknown; AI use, ARTEX use, and intent are unproven. "
                "Leads from keys pending late-event repair are withheld."
            ),
        }
        for item in rows[:limit]:
            candidate = json.loads(item["payload"])
            snapshot["leads"].append(candidate)
            if len(_json(snapshot).encode("utf-8")) > MAX_SNAPSHOT_BYTES:
                snapshot["leads"].pop()
                if not snapshot["leads"]:
                    raise RapidGuardError("capacity", "One lead exceeds read response budget")
                snapshot["response_truncated"] = True
                break
        next_offset = offset + len(snapshot["leads"])
        snapshot["next_offset"] = next_offset if next_offset < lead_total else None
        return snapshot

    def rebuild_pending(self, limit_keys: int = 10) -> dict:
        """Repair bounded stale rule keys by ordered journal replay in one transaction."""
        if self.read_only:
            raise RapidGuardError("read_only", "Rapid Guard store is read-only")
        if type(limit_keys) is not int or not 1 <= limit_keys <= 10:
            raise RapidGuardError("invalid_args", "limit_keys must be 1 to 10")
        repaired = 0
        new_ids: list[str] = []
        retracted_ids: list[str] = []
        new_total = 0
        retracted_total = 0
        try:
            with self._connect(write=True) as connection:
                connection.execute(
                    "CREATE TEMP TABLE IF NOT EXISTS rapid_old_lead_ids("
                    "lead_id TEXT PRIMARY KEY)"
                )
                pending_keys = connection.execute(
                    "SELECT rule_id,key_id FROM key_state WHERE late_pending=1 "
                    "ORDER BY rule_id,key_id LIMIT ?", (limit_keys,),
                ).fetchall()
                for item in pending_keys:
                    rule, key_id = item["rule_id"], item["key_id"]
                    connection.execute("DELETE FROM rapid_old_lead_ids")
                    connection.execute(
                        "INSERT INTO rapid_old_lead_ids(lead_id) "
                        "SELECT lead_id FROM leads WHERE rule_id=? AND key_id=?",
                        (rule, key_id),
                    )
                    connection.execute(
                        "DELETE FROM leads WHERE rule_id=? AND key_id=?", (rule, key_id)
                    )
                    self._clear_window(connection, rule, key_id)
                    connection.execute(
                        "DELETE FROM key_state WHERE rule_id=? AND key_id=?", (rule, key_id)
                    )
                    replay_count = 0
                    # Stream one key's journal; do not materialize up to the
                    # store limit in process memory during an operator repair.
                    for event_row in connection.execute(
                        "SELECT e.payload FROM rule_events r JOIN events e "
                        "ON e.event_id=r.event_id WHERE r.rule_id=? AND r.key_id=? "
                        "ORDER BY r.timestamp,r.event_id", (rule, key_id),
                    ):
                        replay_count += 1
                        row = json.loads(event_row["payload"])
                        derived = _key_for(row)
                        if derived is None or derived[0] != rule or derived[1] != key_id:
                            raise RapidGuardError("storage", "Journal key is inconsistent")
                        lead_id, late = self._process_event(
                            connection, row, rule, key_id, derived[2]
                        )
                        if late:
                            raise RapidGuardError("storage", "Ordered replay became late")
                    if replay_count == 0:
                        raise RapidGuardError("storage", "Pending key has no event journal")
                    new_where = (
                        "l.rule_id=? AND l.key_id=? AND NOT EXISTS "
                        "(SELECT 1 FROM rapid_old_lead_ids o WHERE o.lead_id=l.lead_id)"
                    )
                    removed_where = (
                        "NOT EXISTS (SELECT 1 FROM leads l WHERE l.lead_id=o.lead_id)"
                    )
                    new_total += connection.execute(
                        "SELECT COUNT(*) FROM leads l WHERE " + new_where,
                        (rule, key_id),
                    ).fetchone()[0]
                    retracted_total += connection.execute(
                        "SELECT COUNT(*) FROM rapid_old_lead_ids o WHERE " + removed_where
                    ).fetchone()[0]
                    new_remaining = MAX_RETURNED_LEAD_IDS - len(new_ids)
                    if new_remaining:
                        new_ids.extend(row["lead_id"] for row in connection.execute(
                            "SELECT l.lead_id FROM leads l WHERE " + new_where +
                            " ORDER BY l.lead_id LIMIT ?",
                            (rule, key_id, new_remaining),
                        ))
                    removed_remaining = MAX_RETURNED_LEAD_IDS - len(retracted_ids)
                    if removed_remaining:
                        retracted_ids.extend(row["lead_id"] for row in connection.execute(
                            "SELECT o.lead_id FROM rapid_old_lead_ids o WHERE " +
                            removed_where + " ORDER BY o.lead_id LIMIT ?",
                            (removed_remaining,),
                        ))
                    repaired += 1
                pending = connection.execute(
                    "SELECT COUNT(*) FROM key_state WHERE late_pending=1"
                ).fetchone()[0]
        except sqlite3.Error as exc:
            raise RapidGuardError("storage", "Rapid Guard repair failed") from exc
        return {
            "repaired_keys": repaired, "pending_repair_keys": pending,
            "new_lead_ids": new_ids, "retracted_lead_ids": retracted_ids,
            "new_lead_count": new_total,
            "retracted_lead_count": retracted_total,
            "new_lead_ids_truncated": new_total > len(new_ids),
            "retracted_lead_ids_truncated": retracted_total > len(retracted_ids),
            "security_domain": self.security_domain,
        }
