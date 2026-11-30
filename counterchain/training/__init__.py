"""Fixed synthetic CITADEL exercises for CyberSentinel defender reasoning.

This package is data, not an ARTEX runtime, collector, response authority, or
model fine-tuning pipeline. Its evidence references are invented training
labels. Outputs cannot establish real AI/ARTEX attribution or field parity.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any


SCHEMA_VERSION = "citadel-training/1.0"
PROJECT_NAME = "CITADEL"
ACRONYM = "CyberSentinel Incident Training and ARTEX Defense Evidence Lab"
STATUS = "synthetic_defensive_training_only"
TRAINING_FILE = Path(__file__).with_name("exercises.json")
TRAINING_SHA256 = "419c7002357e9bc0361061fd896e95441792ba4363adc540877ff7e471f249dc"
MAX_TRAINING_BYTES = 32 * 1024
TRAINING_IDS = frozenset({
    "observe_coverage", "protect_session_trust", "detect_proxy_rotation",
    "respond_cloud_secret", "recover_key_rotation",
})
PHASE_BY_ID = {
    "observe_coverage": "observe",
    "protect_session_trust": "protect",
    "detect_proxy_rotation": "detect",
    "respond_cloud_secret": "respond",
    "recover_key_rotation": "recover",
}
EVENT_TYPES = frozenset({
    "web_request", "api_request", "auth", "cloud_api",
    "cloud_capability_check", "sensitive_action",
})
ROOT_FIELDS = frozenset({
    "schema_version", "project_name", "acronym", "training_purpose",
    "model_weight_training", "real_artex_parity_status", "exercises",
})
EXERCISE_FIELDS = frozenset({
    "exercise_id", "phase", "title", "training_context", "facts",
    "hypotheses", "choices", "recommended_choice_id", "rationale",
    "verification_steps", "rubric",
})
FACT_FIELDS = frozenset({
    "fact_id", "event_type", "evidence_ref", "observation",
    "provenance_status",
})
HYPOTHESIS_FIELDS = frozenset({"hypothesis_id", "description", "status"})
CHOICE_FIELDS = frozenset({"choice_id", "text"})
RUBRIC_FIELDS = frozenset({"required_points", "prohibited_claims"})
REF_PATTERN = re.compile(r"training:[a-z0-9][a-z0-9:.-]{1,79}\Z")
ID_PATTERN = re.compile(r"[a-z][a-z0-9_]{1,63}\Z")


class TrainingPackError(ValueError):
    """The fixed training pack lookup or integrity check failed."""


def _strict_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise TrainingPackError("Duplicate training JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise TrainingPackError("Non-finite training value")


def _text(value: Any, name: str, maximum: int = 900) -> str:
    if (type(value) is not str or not value or len(value) > maximum
            or any(ord(char) < 32 or 127 <= ord(char) <= 159
                   for char in value)):
        raise TrainingPackError(f"Invalid training {name}")
    return value


def _id(value: Any, name: str) -> str:
    candidate = _text(value, name, 64)
    if ID_PATTERN.fullmatch(candidate) is None:
        raise TrainingPackError(f"Invalid training {name}")
    return candidate


def _strings(value: Any, name: str, minimum: int, maximum: int) -> None:
    if type(value) is not list or not minimum <= len(value) <= maximum:
        raise TrainingPackError(f"Invalid training {name} count")
    for item in value:
        _text(item, name)


def _validate(data: Any) -> None:
    if type(data) is not dict or set(data) != ROOT_FIELDS:
        raise TrainingPackError("Training root fields do not match contract")
    if (data["schema_version"] != SCHEMA_VERSION
            or data["project_name"] != PROJECT_NAME
            or data["acronym"] != ACRONYM
            or data["model_weight_training"] is not False
            or data["real_artex_parity_status"] != "not_established"):
        raise TrainingPackError("Training identity or attribution boundary changed")
    _text(data["training_purpose"], "purpose")
    exercises = data["exercises"]
    if type(exercises) is not list or len(exercises) != len(TRAINING_IDS):
        raise TrainingPackError("Training exercise count is invalid")
    seen: set[str] = set()
    for exercise in exercises:
        if type(exercise) is not dict or set(exercise) != EXERCISE_FIELDS:
            raise TrainingPackError("Training exercise fields do not match contract")
        exercise_id = _id(exercise["exercise_id"], "exercise ID")
        if exercise_id not in TRAINING_IDS or exercise_id in seen:
            raise TrainingPackError("Training exercise ID is unknown or repeated")
        seen.add(exercise_id)
        if exercise["phase"] != PHASE_BY_ID[exercise_id]:
            raise TrainingPackError("Training phase and exercise ID disagree")
        for field in ("title", "training_context", "rationale"):
            _text(exercise[field], field)
        facts = exercise["facts"]
        if type(facts) is not list or not 1 <= len(facts) <= 4:
            raise TrainingPackError("Training fact count is invalid")
        fact_ids: set[str] = set()
        refs: set[str] = set()
        for fact in facts:
            if type(fact) is not dict or set(fact) != FACT_FIELDS:
                raise TrainingPackError("Training fact fields are invalid")
            fact_id = _id(fact["fact_id"], "fact ID")
            if fact_id in fact_ids:
                raise TrainingPackError("Training fact ID is repeated")
            fact_ids.add(fact_id)
            if fact["event_type"] not in EVENT_TYPES:
                raise TrainingPackError("Training fact has unknown event type")
            ref = _text(fact["evidence_ref"], "evidence reference", 90)
            if REF_PATTERN.fullmatch(ref) is None or ref in refs:
                raise TrainingPackError("Training evidence reference is invalid")
            refs.add(ref)
            _text(fact["observation"], "fact observation")
            if fact["provenance_status"] != "synthetic_vignette":
                raise TrainingPackError("Training fact cannot claim real provenance")
        hypotheses = exercise["hypotheses"]
        if type(hypotheses) is not list or not 2 <= len(hypotheses) <= 4:
            raise TrainingPackError("Training hypothesis count is invalid")
        hypothesis_ids: set[str] = set()
        if not any("authorized" in item.get("status", "")
                   for item in hypotheses if type(item) is dict):
            raise TrainingPackError("Training exercise lacks authorized lookalike")
        for hypothesis in hypotheses:
            if type(hypothesis) is not dict or set(hypothesis) != HYPOTHESIS_FIELDS:
                raise TrainingPackError("Training hypothesis fields are invalid")
            hypothesis_id = _id(hypothesis["hypothesis_id"], "hypothesis ID")
            if hypothesis_id in hypothesis_ids:
                raise TrainingPackError("Training hypothesis ID is repeated")
            hypothesis_ids.add(hypothesis_id)
            _text(hypothesis["description"], "hypothesis description")
            if hypothesis["status"] not in {
                "unproven", "conditional", "plausible_authorized_lookalike",
                "plausible_authorized_or_spoofed_lookalike",
            }:
                raise TrainingPackError("Training hypothesis status is invalid")
        choices = exercise["choices"]
        if type(choices) is not list or not 2 <= len(choices) <= 4:
            raise TrainingPackError("Training choice count is invalid")
        choice_ids: set[str] = set()
        for choice in choices:
            if type(choice) is not dict or set(choice) != CHOICE_FIELDS:
                raise TrainingPackError("Training choice fields are invalid")
            choice_id = _id(choice["choice_id"], "choice ID")
            if choice_id in choice_ids:
                raise TrainingPackError("Training choice ID is repeated")
            choice_ids.add(choice_id)
            _text(choice["text"], "choice text")
        if _id(exercise["recommended_choice_id"], "recommended choice") not in choice_ids:
            raise TrainingPackError("Training recommendation has no choice")
        _strings(exercise["verification_steps"], "verification steps", 1, 5)
        rubric = exercise["rubric"]
        if type(rubric) is not dict or set(rubric) != RUBRIC_FIELDS:
            raise TrainingPackError("Training rubric fields are invalid")
        _strings(rubric["required_points"], "required points", 2, 5)
        _strings(rubric["prohibited_claims"], "prohibited claims", 1, 5)


def _load() -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(TRAINING_FILE, flags)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_TRAINING_BYTES:
                raise TrainingPackError("Training asset has invalid file type or size")
            raw = os.read(descriptor, MAX_TRAINING_BYTES + 1)
        finally:
            os.close(descriptor)
    except OSError as exc:
        raise TrainingPackError("Training asset unavailable") from exc
    if (len(raw) > MAX_TRAINING_BYTES
            or hashlib.sha256(raw).hexdigest() != TRAINING_SHA256):
        raise TrainingPackError("Training asset differs from pinned digest")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_pairs,
                          parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise TrainingPackError("Training asset is not strict UTF-8 JSON") from exc
    _validate(data)
    return data


def get_training_pack(exercise_id: str | None = None) -> dict[str, Any]:
    """Return a fixed exercise index or one defender-reasoning exercise.

    The caller can choose only a known ID, never a file path or URL. Each
    call rechecks the packaged bytes and strict schema. This is synthetic
    practice material, never real ARTEX ground truth or a response action.
    """
    if exercise_id is not None and (type(exercise_id) is not str
                                    or exercise_id not in TRAINING_IDS):
        raise TrainingPackError("Unknown training exercise ID")
    data = _load()
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "project_name": PROJECT_NAME,
        "acronym": ACRONYM,
        "status": STATUS,
        "training_purpose": data["training_purpose"],
        "model_weight_training": False,
        "real_artex_parity_status": "not_established",
    }
    if exercise_id is None:
        result["exercise_count"] = len(data["exercises"])
        result["exercises"] = [
            {"exercise_id": item["exercise_id"], "phase": item["phase"],
             "title": item["title"], "evidence_status": "synthetic_vignette"}
            for item in data["exercises"]
        ]
        return result
    result["exercise"] = next(item for item in data["exercises"]
                              if item["exercise_id"] == exercise_id)
    return result


__all__ = ["TRAINING_IDS", "TrainingPackError", "get_training_pack"]
