"""Pinned, bounded read projection of an offline field-parity report.

The report is operator generated data, not model instructions or proof that
ARTEX produced the captured activity. Neither a log path nor log text is
returned to a model. A separate SHA-256 pin is required at service startup.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat


MAX_REPORT_BYTES = 256 * 1024
MAX_MODEL_RESPONSE_BYTES = 32 * 1024
MAX_MISSES = 64
MAX_MODEL_MISSES = 32
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
METRIC_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,63}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class FieldReportError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise FieldReportError("invalid_report", "Duplicate report key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise FieldReportError("invalid_report", "Non-finite report number")


def _private_read(path: Path) -> bytes:
    if (not path.is_absolute() or ".." in path.parts or not path.name
            or len(str(path)) > 4096):
        raise FieldReportError("invalid_args", "Report path must be absolute")
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise FieldReportError("storage", "Private no-follow file open is unavailable")
    parent_fd: int | None = None
    report_fd: int | None = None
    try:
        parent_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        parent = os.fstat(parent_fd)
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
                or stat.S_IMODE(parent.st_mode) & 0o077):
            raise FieldReportError("storage", "Report parent must be service-owned and private")
        report_fd = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=parent_fd,
        )
        info = os.fstat(report_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) & 0o077
                or info.st_size > MAX_REPORT_BYTES):
            raise FieldReportError("storage", "Report must be a bounded private regular file")
        with os.fdopen(report_fd, "rb", closefd=False) as stream:
            raw = stream.read(MAX_REPORT_BYTES + 1)
        after = os.fstat(report_fd)
        if (len(raw) > MAX_REPORT_BYTES or len(raw) != info.st_size
                or (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
                != (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)):
            raise FieldReportError("storage", "Report changed during read or exceeds limit")
        return raw
    except OSError as exc:
        raise FieldReportError("storage", "Pinned report is unavailable or symlinked") from exc
    finally:
        if report_fd is not None:
            os.close(report_fd)
        if parent_fd is not None:
            os.close(parent_fd)


def _id(value: object, label: str) -> str:
    if type(value) is not str or not IDENTIFIER.fullmatch(value):
        raise FieldReportError("invalid_report", f"Invalid {label}")
    return value


def _hash(value: object, label: str) -> str:
    if type(value) is not str or not SHA256.fullmatch(value):
        raise FieldReportError("invalid_report", f"Invalid {label}")
    return value


def _count(value: object, label: str, maximum: int = 1_000_000) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise FieldReportError("invalid_report", f"Invalid {label}")
    return value


def _metric_projection(value: object, *, depth: int = 0,
                       budget: list[int] | None = None,
                       path: tuple[str, ...] = ()) -> object:
    """Keep numeric/boolean metrics only; report strings may be log prose."""
    if budget is None:
        budget = [128]
    if budget[0] <= 0 or depth > 4:
        raise FieldReportError("invalid_report", "Metric report is too complex")
    budget[0] -= 1
    if isinstance(value, dict):
        if len(value) > 64:
            raise FieldReportError("invalid_report", "Metric object is too wide")
        result = {}
        for key, item in value.items():
            if type(key) is not str or not METRIC_KEY.fullmatch(key):
                raise FieldReportError("invalid_report", "Invalid metric key")
            if key in {"status", "timing_status"} and type(item) is str:
                projected = _id(item, "metric status")
            else:
                projected = _metric_projection(item, depth=depth + 1,
                                               budget=budget, path=(*path, key))
            if projected is not None:
                result[key] = projected
        return result
    if type(value) is bool:
        return value
    signed_lag = (len(path) >= 2
                  and path[-2] == "source_to_collector_observed_lag_seconds"
                  and path[-1] in {"min", "p50", "p95", "max"})
    lower = -1_000_000_000_000 if signed_lag else 0
    if type(value) is int:
        if not lower <= value <= 1_000_000_000_000:
            raise FieldReportError("invalid_report", "Invalid numeric metric")
        return value
    if type(value) is float:
        if not math.isfinite(value) or not lower <= value <= 1_000_000_000_000:
            raise FieldReportError("invalid_report", "Invalid numeric metric")
        return value
    # Source-derived strings and arrays are deliberately omitted.
    return None


def _model_projection(report: dict, file_sha256: str) -> dict:
    if report.get("schema_version") != "field-parity/1.0":
        raise FieldReportError("invalid_report", "Unsupported field report schema")
    capture = report.get("capture")
    if not isinstance(capture, dict):
        raise FieldReportError("invalid_report", "Capture metadata is missing")
    if capture.get("provenance_status") != "digest_pinned_operator_claim":
        raise FieldReportError("invalid_report", "Capture provenance status is unsupported")
    if capture.get("artex_identity_status") != "unverified":
        raise FieldReportError("invalid_report", "ARTEX identity cannot be asserted")
    parity = report.get("parity")
    if not isinstance(parity, dict) or parity.get("status") != "not_established":
        raise FieldReportError("invalid_report", "Real ARTEX parity is not established")
    def project_gaps(value: object, label: str) -> list[dict]:
        if not isinstance(value, list) or len(value) > MAX_MISSES:
            raise FieldReportError("invalid_report", f"{label} list is invalid")
        projected = []
        for gap in value[:MAX_MODEL_MISSES]:
            if not isinstance(gap, dict):
                raise FieldReportError("invalid_report", f"Invalid {label} entry")
            projected.append({
                "label_id": _id(gap.get("label_id"), "label ID"),
                "engine": _id(gap.get("engine"), "engine"),
                "rule_id": _id(gap.get("rule_id"), "rule ID"),
                "reason_code": _id(gap.get("reason"), "gap reason"),
            })
        return projected

    misses = report.get("misses")
    unscored = report.get("unscored", [])
    projected_misses = project_gaps(misses, "miss")
    projected_unscored = project_gaps(unscored, "unscored")
    miss_total = _count(parity.get("misses_total", len(misses)), "total misses")
    unscored_total = _count(parity.get("unscored_total", len(unscored)),
                            "total unscored gaps")
    if miss_total < len(misses) or unscored_total < len(unscored):
        raise FieldReportError("invalid_report", "Gap totals disagree with examples")
    metrics = report.get("metrics")
    if not isinstance(metrics, dict):
        raise FieldReportError("invalid_report", "Metrics are missing")
    result = {
        "status": "pinned_field_report",
        "schema_version": "field-parity-model/1.0",
        "security_domain": _id(report.get("security_domain"), "security domain"),
        "report_file_sha256": file_sha256,
        "report_integrity": "verified_against_independent_operator_pin",
        "capture": {
            "capture_id": _id(capture.get("capture_id"), "capture ID"),
            "manifest_sha256": _hash(capture.get("manifest_sha256"), "manifest digest"),
            "telemetry_sha256": _hash(capture.get("telemetry_sha256"), "telemetry digest"),
            "event_count": _count(capture.get("event_count"), "event count"),
            "label_count": _count(capture.get("label_count"), "label count", 64),
            "provenance_status": "digest_pinned_operator_claim",
            "artex_identity_status": "unverified",
        },
        "metrics": _metric_projection(metrics),
        "claimed_activity_engine_rule_metrics": _metric_projection({
            key: parity[key] for key in (
                "claimed_activity_engine_rule_pair_detection_ratio",
                "claimed_activity_engine_rule_pairs_scored",
                "claimed_activity_engine_rule_pairs_detected",
                "authorized_control_rule_hits",
                "misses_total", "unscored_total", "misses_truncated",
                "unscored_truncated",
            ) if key in parity
        }),
        "misses": projected_misses,
        "misses_total": miss_total,
        "misses_truncated": miss_total > len(projected_misses),
        "unscored": projected_unscored,
        "unscored_total": unscored_total,
        "unscored_truncated": unscored_total > len(projected_unscored),
        "real_artex_parity_status": "not_established",
        "caveat": (
            "Digest pins and operator labels do not independently prove an ARTEX "
            "operator or attack. This report contains offline processing measurements, "
            "not field source-to-lead latency or live adversary speed parity."
        ),
    }
    if "late_event_count" in capture:
        result["capture"]["late_event_count"] = _count(
            capture["late_event_count"], "late event count"
        )
    if len(json.dumps(result, sort_keys=True, separators=(",", ":")).encode()) > MAX_MODEL_RESPONSE_BYTES:
        raise FieldReportError("capacity", "Projected report exceeds model response budget")
    return result


class PinnedFieldReport:
    """Read-only projection with per-read pin and domain revalidation."""

    def __init__(self, path: str | Path, expected_sha256: str, *,
                 security_domain: str) -> None:
        self.path = Path(path)
        self.expected_sha256 = _hash(expected_sha256, "operator report digest")
        self.security_domain = _id(security_domain, "security domain")
        self.read()

    def read(self) -> dict:
        raw = _private_read(self.path)
        actual = hashlib.sha256(raw).hexdigest()
        if actual != self.expected_sha256:
            raise FieldReportError("integrity", "Pinned field report digest differs")
        try:
            report = json.loads(
                raw.decode("utf-8"), object_pairs_hook=_unique_keys,
                parse_constant=_reject_constant,
            )
        except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
            raise FieldReportError("invalid_report", "Field report is not strict JSON") from exc
        if not isinstance(report, dict):
            raise FieldReportError("invalid_report", "Field report must be an object")
        if report.get("security_domain") != self.security_domain:
            raise FieldReportError("domain_mismatch", "Field report belongs to another domain")
        inner = _hash(report.get("report_sha256"), "internal report digest")
        canonical = dict(report)
        canonical.pop("report_sha256", None)
        digest = hashlib.sha256(json.dumps(
            canonical, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")).hexdigest()
        if inner != digest:
            raise FieldReportError("integrity", "Field report internal digest differs")
        return _model_projection(report, actual)
