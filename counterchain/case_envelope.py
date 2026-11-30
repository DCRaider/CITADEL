"""Read-only case envelope for CounterChain and BoundaryWatch read results.

This optional integration helper imports neither product and never joins cases.
Callers must obtain records through each product's domain-bound read API.
An asset mapping is caller-supplied from a separately approved inventory;
source event targets and display names never become a trusted asset reference.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


SCHEMA_VERSION = "1.0"
MAX_EVIDENCE_REFS = 256
MAX_FINDINGS = 50
MAX_EVIDENCE_ROWS_PER_FINDING = 512
MAX_TEXT = 2_048
PRODUCTS = {"counterchain", "boundarywatch"}


class CaseEnvelopeError(ValueError):
    """A case read result or trusted mapping violates the envelope contract."""


def _text(value: Any, field: str, maximum: int = 128, *,
          empty: bool = False) -> str:
    if (type(value) is not str or len(value) > maximum
            or (not empty and not value.strip())
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)):
        raise CaseEnvelopeError(f"{field} must be bounded plain text")
    return value


def _object(value: Any, field: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise CaseEnvelopeError(f"{field} must be an object")
    return value


def _asset_mapping(value: Mapping[str, Any] | None, *, product: str,
                   security_domain: str, case_id: str) -> tuple[str | None, str | None]:
    if value is None:
        return None, None
    mapping = _object(value, "trusted_asset_mapping")
    if set(mapping) != {"product", "security_domain", "case_id",
                        "asset_ref", "mapping_ref"}:
        raise CaseEnvelopeError("trusted_asset_mapping has unexpected fields")
    if (mapping["product"] != product
            or mapping["security_domain"] != security_domain
            or mapping["case_id"] != case_id):
        raise CaseEnvelopeError("trusted_asset_mapping is not bound to this case")
    return (_text(mapping["asset_ref"], "asset_ref", 256),
            _text(mapping["mapping_ref"], "mapping_ref", 256))


def _source_entity(value: Any) -> dict[str, str]:
    source = _object(value, "entity")
    if len(source) > 8:
        raise CaseEnvelopeError("entity contains too many fields")
    return {
        _text(key, "entity key", 64): _text(item, "entity value", 512)
        for key, item in source.items()
    }


def _counterchain_refs(record: Mapping[str, Any]) -> tuple[list[dict], bool]:
    findings = record.get("findings")
    if type(findings) is not list:
        raise CaseEnvelopeError("CounterChain findings must be a list")
    refs: list[dict] = []
    truncated = bool(record.get("findings_truncated") or record.get("timeline_truncated"))
    if len(findings) > MAX_FINDINGS:
        truncated = True
    for raw_finding in findings[:MAX_FINDINGS]:
        finding = _object(raw_finding, "finding")
        finding_id = _text(finding.get("finding_id"), "finding_id")
        rule_id = _text(finding.get("rule_id"), "rule_id")
        rule_version = _text(finding.get("rule_version", ""), "rule_version", 128,
                             empty=True)
        ids = finding.get("evidence_event_ids")
        evidence = finding.get("evidence")
        if type(ids) is not list or type(evidence) is not list:
            raise CaseEnvelopeError("CounterChain finding citations must be lists")
        by_id = {}
        if len(evidence) > MAX_EVIDENCE_ROWS_PER_FINDING:
            truncated = True
        for item in evidence[:MAX_EVIDENCE_ROWS_PER_FINDING]:
            row = _object(item, "finding evidence")
            event_id = _text(row.get("event_id"), "event_id")
            by_id.setdefault(event_id, row)
        for raw_id in ids:
            if len(refs) >= MAX_EVIDENCE_REFS:
                return refs, True
            event_id = _text(raw_id, "event_id")
            row = by_id.get(event_id)
            refs.append({
                "ref_kind": "event",
                "finding_id": finding_id,
                "rule_id": rule_id,
                "rule_version": rule_version,
                "event_id": event_id,
                "timestamp": (_text(row.get("timestamp", ""), "timestamp", 40,
                                    empty=True) if row is not None else None),
                "source": (_text(row.get("source", ""), "source", 512,
                                 empty=True) if row is not None else None),
                "source_index": (_text(row.get("source_index", ""), "source_index", 512,
                                       empty=True) if row is not None else None),
                "source_type": (_text(row.get("source_type", ""), "source_type", 512,
                                      empty=True) if row is not None else None),
                "query_version": (_text(row.get("query_version", ""), "query_version", 512,
                                        empty=True) if row is not None else None),
                "raw_ref": (_text(row.get("raw_ref", ""), "raw_ref", MAX_TEXT,
                                  empty=True) if row is not None else None),
                "source_record_sha256": (
                    _text(row.get("source_record_sha256", ""),
                          "source_record_sha256", 64, empty=True)
                    if row is not None else None
                ),
                "citation_status": "source_reference_supplied" if row is not None else "id_only",
                "provenance_status": "source_supplied_unverified",
            })
            if row is None:
                truncated = True
    return refs, truncated


def _boundarywatch_refs(record: Mapping[str, Any]) -> tuple[list[dict], bool]:
    refs: list[dict] = []
    for field, role in (("evidence", "observed"), ("inventory_evidence", "inventory")):
        rows = record.get(field)
        if type(rows) is not list:
            raise CaseEnvelopeError(f"BoundaryWatch {field} must be a list")
        for raw_row in rows:
            if len(refs) >= MAX_EVIDENCE_REFS:
                return refs, True
            row = _object(raw_row, "BoundaryWatch evidence")
            refs.append({
                "ref_kind": "snapshot_record",
                "evidence_role": role,
                "snapshot_id": _text(row.get("snapshot_id"), "snapshot_id"),
                "record_id": _text(row.get("record_id"), "record_id"),
                "asset_id": _text(row.get("asset_id"), "asset_id", 256),
                "record_type": _text(row.get("record_type"), "record_type", 64),
                "source_ref": _text(row.get("source_ref"), "source_ref", MAX_TEXT),
                "source_record_sha256": _text(
                    row.get("source_record_sha256"), "source_record_sha256", 64
                ),
                "provenance_status": "source_supplied_unverified",
            })
    return refs, False


def build_case_envelope(product: str, record: Mapping[str, Any], *,
                        security_domain: str,
                        trusted_asset_mapping: Mapping[str, Any] | None = None) -> dict:
    """Build one bounded envelope from a full product read result.

    A trusted mapping is an exact dict with product, security_domain, case_id,
    asset_ref, and mapping_ref. Its authenticity is the caller's responsibility.
    This function validates its binding but never derives it from source data.
    """
    if type(product) is not str or product not in PRODUCTS:
        raise CaseEnvelopeError("Unsupported product")
    result = _object(record, "record")
    domain = _text(security_domain, "security_domain", 64)
    if result.get("security_domain") != domain:
        raise CaseEnvelopeError("record security_domain does not match caller domain")

    if product == "counterchain":
        case_id = _text(result.get("incident_id"), "incident_id")
        refs, truncated = _counterchain_refs(result)
        source_entity = _source_entity(result.get("entity"))
        coverage = result.get("coverage")
        coverage_status = (
            _text(coverage.get("status"), "coverage status", 32)
            if isinstance(coverage, Mapping) and coverage.get("status") is not None
            else None
        )
        status = _text(result.get("status"), "status", 64)
        first_seen = _text(result.get("first_seen"), "first_seen", 40)
        last_seen = _text(result.get("last_seen"), "last_seen", 40)
        kind = "behavioral_incident"
        attribution_status = "unproven"
    else:
        case_id = _text(result.get("finding_id"), "finding_id")
        refs, truncated = _boundarywatch_refs(result)
        source_entity = {"asset_id": _text(result.get("asset_id"), "asset_id", 256)}
        status = "active" if result.get("active") is True else "inactive"
        first_seen = last_seen = _text(result.get("observed_at"), "observed_at", 40)
        coverage_status = None
        kind = "posture_finding"
        attribution_status = "not_inferred"
    if type(result.get("active")) is not bool:
        raise CaseEnvelopeError("active must be a boolean")
    priority = _text(result.get("review_priority"), "review_priority", 16)
    if priority not in {"low", "medium", "high"}:
        raise CaseEnvelopeError("Unsupported review_priority")
    asset_ref, mapping_ref = _asset_mapping(
        trusted_asset_mapping, product=product,
        security_domain=domain, case_id=case_id
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "contract": "cybersentinel.case_envelope",
        "case_ref": {
            "security_domain": domain, "product": product, "case_id": case_id,
        },
        "case_kind": kind,
        "asset_ref": asset_ref,
        "asset_mapping_ref": mapping_ref,
        "source_entity": source_entity,
        "status": status,
        "active": result["active"],
        "review_priority": priority,
        "first_observed_at": first_seen,
        "last_observed_at": last_seen,
        "coverage_status": coverage_status,
        "evidence_refs": refs,
        "evidence_refs_truncated": truncated,
        "provenance_status": "source_supplied_unverified",
        "attribution_status": attribution_status,
        "authority": "read_only_no_case_merge",
    }


def counterchain_case_envelope(incident: Mapping[str, Any], *,
                               security_domain: str,
                               trusted_asset_mapping: Mapping[str, Any] | None = None) -> dict:
    """Adapt one CounterChain get_incident result."""
    return build_case_envelope(
        "counterchain", incident, security_domain=security_domain,
        trusted_asset_mapping=trusted_asset_mapping
    )


def boundarywatch_case_envelope(finding: Mapping[str, Any], *,
                                security_domain: str,
                                trusted_asset_mapping: Mapping[str, Any] | None = None) -> dict:
    """Adapt one BoundaryWatch get_finding result."""
    return build_case_envelope(
        "boundarywatch", finding, security_domain=security_domain,
        trusted_asset_mapping=trusted_asset_mapping
    )
