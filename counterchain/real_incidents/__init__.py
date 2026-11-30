"""Bounded, read-only public incident evidence for defender reasoning.

The casebook contains paraphrased facts from named first-party publications.
It contains no captured requests, executable artifacts, credentials, or field
ground truth. It cannot establish ARTEX attribution or detection parity.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any
from urllib.parse import urlparse


SCHEMA_VERSION = "real-incident-casebook/1.0"
CASEBOOK_FILE = Path(__file__).with_name("casebook.json")
CASEBOOK_SHA256 = "7802700e71b469cee7fac625621daf5ef922ae2d1a4a78a44537ac6e31ea95f6"
MAX_CASEBOOK_BYTES = 32 * 1024
CASE_IDS = frozenset({
    "divd_2026", "bitrise_2026", "previdian_monai_2026",
    "eye_security_2026",
})
ALLOWED_SOURCE_HOSTS = frozenset({
    "www.divd.nl", "csirt.divd.nl", "bitrise.io",
    "blog.previdian.com", "eye.security",
})
ROOT_FIELDS = frozenset({
    "schema_version", "curated_as_of", "real_artex_parity_status", "cases",
})
CASE_FIELDS = frozenset({
    "case_id", "title", "incident_type", "observed_period_utc",
    "public_record_grade", "attribution", "sources", "observations",
    "validation_uses", "gaps", "direct_replay_eligible",
})
ATTRIBUTION_FIELDS = frozenset({"assessment", "evidence", "limit"})
SOURCE_REQUIRED_FIELDS = frozenset({
    "publisher", "title", "url", "publication_date", "artifact_type",
})
OBSERVATION_FIELDS = frozenset({
    "observation_id", "statement", "evidence_kind", "source_url",
})


class CasebookError(ValueError):
    """A public evidence lookup or integrity check failed."""


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CasebookError("Duplicate casebook JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise CasebookError("Non-finite casebook value")


def _text(value: Any, name: str, maximum: int = 1_200) -> str:
    if (type(value) is not str or not value or len(value) > maximum
            or any(ord(char) < 32 or 127 <= ord(char) <= 159
                   for char in value)):
        raise CasebookError(f"Invalid casebook {name}")
    return value


def _url(value: Any) -> str:
    url = _text(value, "source URL", 300)
    parsed = urlparse(url)
    if (parsed.scheme != "https" or parsed.hostname not in ALLOWED_SOURCE_HOSTS
            or parsed.username or parsed.password or parsed.port
            or parsed.fragment):
        raise CasebookError("Casebook source URL is outside the reviewed set")
    return url


def _read_asset() -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(CASEBOOK_FILE, flags)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_CASEBOOK_BYTES:
                raise CasebookError("Casebook asset has an invalid file type or size")
            raw = os.read(descriptor, MAX_CASEBOOK_BYTES + 1)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise CasebookError("Casebook asset is unavailable") from exc
    if (len(raw) > MAX_CASEBOOK_BYTES
            or hashlib.sha256(raw).hexdigest() != CASEBOOK_SHA256):
        raise CasebookError("Casebook asset does not match its pinned digest")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_pairs,
                          parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise CasebookError("Casebook asset is not strict UTF-8 JSON") from exc
    _validate(data)
    return data


def _validate(data: Any) -> None:
    if type(data) is not dict or set(data) != ROOT_FIELDS:
        raise CasebookError("Casebook root fields do not match the contract")
    if (data["schema_version"] != SCHEMA_VERSION
            or data["real_artex_parity_status"] != "not_established"):
        raise CasebookError("Casebook cannot assert real ARTEX parity")
    _text(data["curated_as_of"], "curation date", 10)
    cases = data["cases"]
    if type(cases) is not list or len(cases) != len(CASE_IDS):
        raise CasebookError("Casebook case count is invalid")
    seen: set[str] = set()
    for case in cases:
        if type(case) is not dict or set(case) != CASE_FIELDS:
            raise CasebookError("Casebook case fields do not match the contract")
        case_id = _text(case["case_id"], "case ID", 40)
        if case_id not in CASE_IDS or case_id in seen:
            raise CasebookError("Casebook has an unknown or duplicate case ID")
        seen.add(case_id)
        for key in ("title", "incident_type", "observed_period_utc",
                    "public_record_grade"):
            _text(case[key], key)
        if case["direct_replay_eligible"] is not False:
            raise CasebookError("Public cases are not direct telemetry replays")
        attribution = case["attribution"]
        if type(attribution) is not dict or set(attribution) != ATTRIBUTION_FIELDS:
            raise CasebookError("Casebook attribution fields are invalid")
        for key in ATTRIBUTION_FIELDS:
            _text(attribution[key], f"attribution {key}")
        sources = case["sources"]
        if type(sources) is not list or not 1 <= len(sources) <= 3:
            raise CasebookError("Casebook source count is invalid")
        source_urls: set[str] = set()
        for source in sources:
            if (type(source) is not dict or not SOURCE_REQUIRED_FIELDS <= set(source)
                    or set(source) - SOURCE_REQUIRED_FIELDS - {"sha256"}):
                raise CasebookError("Casebook source fields are invalid")
            for key in SOURCE_REQUIRED_FIELDS - {"url"}:
                _text(source[key], f"source {key}")
            source_urls.add(_url(source["url"]))
            if "sha256" in source:
                digest = _text(source["sha256"], "source digest", 64)
                if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
                    raise CasebookError("Casebook source digest is invalid")
        observations = case["observations"]
        if type(observations) is not list or not 1 <= len(observations) <= 8:
            raise CasebookError("Casebook observation count is invalid")
        observation_ids: set[str] = set()
        for item in observations:
            if type(item) is not dict or set(item) != OBSERVATION_FIELDS:
                raise CasebookError("Casebook observation fields are invalid")
            item_id = _text(item["observation_id"], "observation ID", 64)
            if item_id in observation_ids:
                raise CasebookError("Casebook observation ID is repeated")
            observation_ids.add(item_id)
            _text(item["statement"], "observation statement")
            _text(item["evidence_kind"], "evidence kind", 80)
            if _url(item["source_url"]) not in source_urls:
                raise CasebookError("Casebook observation lacks a case source")
        for key in ("validation_uses", "gaps"):
            values = case[key]
            if type(values) is not list or not 1 <= len(values) <= 5:
                raise CasebookError(f"Casebook {key} count is invalid")
            for value in values:
                _text(value, key)


def get_casebook(case_id: str | None = None) -> dict[str, Any]:
    """Return a cited public case or the fixed case index, never raw telemetry.

    The asset is opened, digest-pinned, and validated on each call. The caller
    cannot choose a path or URL. Unknown IDs fail closed with CasebookError.
    """
    if case_id is not None and (type(case_id) is not str or case_id not in CASE_IDS):
        raise CasebookError("Unknown real-incident case ID")
    data = _read_asset()
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": "public_derived_evidence_only",
        "real_artex_parity_status": "not_established",
    }
    if case_id is None:
        result["case_count"] = len(data["cases"])
        result["cases"] = [{
            "case_id": case["case_id"], "title": case["title"],
            "attribution_assessment": case["attribution"]["assessment"],
            "public_record_grade": case["public_record_grade"],
            "direct_replay_eligible": False,
        } for case in data["cases"]]
        return result
    result["case"] = next(case for case in data["cases"]
                          if case["case_id"] == case_id)
    return result


__all__ = ["CASE_IDS", "CasebookError", "get_casebook"]
