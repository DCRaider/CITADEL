"""Static ARTEX advisory and inert-source review for a defensive lens.

The text is independently written from public reporting and a static trace of
two pinned source trees. It is a reference for defender observation and
training, never an ARTEX detector, IOC blocklist, or endorsement of a build.
"""

from __future__ import annotations

from copy import deepcopy


PROFILE_VERSION = "2026-11-28.2"

_PROFILE = {
    "schema_version": "1.0",
    "profile_id": "fbi-ic3-flash-20261113-001-defensive",
    "profile_version": PROFILE_VERSION,
    "title": "ARTEX-informed defensive behavior profile",
    "source": {
        "publisher": "FBI Internet Crime Complaint Center",
        "advisory_id": "FLASH-20261113-001",
        "published_on": "2026-11-13",
        "url": "https://www.ic3.gov/CSA/2026/261113.pdf",
        "page_numbering": "Human PDF page numbers, beginning at 1",
        "source_use": "Behavioral observations and defensive recommendations only",
    },
    "provenance": {
        "original_project": {
            "status": "Public original repository withdrawn; current source is not a verified original release",
            "source_url": "https://github.com/Autumn-27/Autumn-27/blob/main/README.md",
            "interpretation": (
                "The original author's public notice reports that the original ARTEX "
                "project went closed source in October 2026. This profile does not "
                "claim access to or authenticity of the original implementation."
            ),
        },
        "community_continuation": {
            "repository_url": "https://github.com/BaaRai/ARTEX",
            "relationship": "Independent community continuation described by its own README",
            "used_for": (
                "Inert pinned source retained for static comparison and defensive "
                "analysis; no code, binaries, or rules imported into the runtime."
            ),
            "source_authenticity": "Not established by the repository name or README claims",
        },
        "adjacent_references": [
            {
                "name": "ScopeSentry",
                "url": "https://github.com/Autumn-27/ScopeSentry",
                "relevance": (
                    "Asset inventory and coverage are useful defensive design concepts; "
                    "CounterChain has no ScopeSentry integration."
                ),
                "relationship_url": "https://github.com/BaaRai/ARTEX#assets-and-coverage",
            },
            {
                "name": "AI-Infra-Guard",
                "url": "https://github.com/Tencent/AI-Infra-Guard",
                "relevance": (
                    "An independent AI infrastructure and agent/MCP assessment project "
                    "that may inform future CyberSentinel tool-boundary testing."
                ),
                "relationship": "Adjacent reference only; no documented BaaRai integration or dependency",
            },
        ],
        "code_imported": False,
        "release_or_binary_verified": False,
        "inert_source_snapshots_retained": True,
    },
    "static_source_review": {
        "review_kind": "read_only_static_trace_not_runtime_validation",
        "historical_commit": "e6ec56999175509551a1e43a3ee3b053d0941bd9",
        "baarai_commit": "22ae88afabf66e47e73644a0528d8b427c4c80b8",
        "source_note": "ARTEX_SOURCE_TRACE.md",
        "defensive_conclusions": [
            "Planner and worker tools are configurable; a task does not force a fixed victim-side request sequence.",
            "The historical enrichment header exists in code, but no production call to its probe methods was found in either pinned tree.",
            "BaaRai proxy pacing and request rewrite make headers, IPs, and fixed cadence weak variant indicators.",
            "Only defender-observed, source-cited web, API, identity, and cloud actions should create case findings.",
        ],
        "attribution_limit": (
            "Static source features do not show that a victim-side event came from "
            "ARTEX or an AI system; independently protected artifact and custody "
            "evidence would be required."
        ),
    },
    "stages": [
        {
            "stage_id": "peripheral_exposure",
            "title": "Peripheral and supplier-facing exposure",
            "related_observation_categories": ["surface_probe"],
            "fbi_pdf_pages": [2, 9],
            "required_telemetry": [
                "Approved inventory of internet-facing and partner applications",
                "WAF, reverse-proxy, and application access logs",
                "Asset owner and exposure history",
            ],
            "observed_signals": [
                "Attention to partner portals, mobile backends, legacy services, and administrative surfaces",
                "Activity on a less-monitored service preceding access to a higher-value asset",
            ],
            "defender": {
                "protect": "Inventory peripheral systems and restrict administration to approved paths.",
                "detect": "Join asset exposure changes with access and vulnerability telemetry by owned asset.",
                "respond": "Route the scoped asset and supporting events to its authorized owner for review.",
                "recover": "Verify the exposure is corrected and the service still functions under monitoring.",
            },
            "limitations": [
                "An exposed application alone is not evidence of exploitation.",
                "Unknown inventory coverage must remain unknown, not interpreted as no exposure.",
            ],
        },
        {
            "stage_id": "rapid_enumeration",
            "title": "High-rate web and business API enumeration",
            "related_observation_categories": ["surface_probe"],
            "fbi_pdf_pages": [3, 8, 10],
            "required_telemetry": [
                "Timestamped WAF or API gateway events with stable request IDs",
                "Normalized route, session or principal, response code, and rate-limit events",
                "Privacy-preserving record-key or result-count metadata for business lookups",
            ],
            "observed_signals": [
                "Compressed request bursts across web directories or login and search endpoints",
                "Sequential record lookups or unusually high record counts in one session",
                "Repeated requests with small changes after failures or rate limits",
            ],
            "defender": {
                "protect": "Apply function-appropriate API rate, transaction, and recipient limits.",
                "detect": "Measure route and record diversity per session with exact request IDs and a benign baseline.",
                "respond": "Propose review of the specific session and endpoint; require operator decision for controls.",
                "recover": "Confirm the authorization weakness or limit is fixed and replayed checks are within policy.",
            },
            "limitations": [
                "Authorized crawlers and tests can be fast or sequential.",
                "Path diversity cannot prove sequential record access when record keys are not logged.",
            ],
        },
        {
            "stage_id": "cloud_capability_probing",
            "title": "Rapid cloud permission and capability probes",
            "related_observation_categories": ["permission_check"],
            "fbi_pdf_pages": [3, 8],
            "required_telemetry": [
                "Cloud control-plane events with principal, resource, operation, and result code",
                "Dry-run or validation mode and object-store test write/delete audit",
                "Event and ingest timestamps precise enough to assess burst timing",
            ],
            "observed_signals": [
                "Rapid permission checks across cloud resources and APIs",
                "Validation or dry-run operations that distinguish permission granted from denied",
                "Short-interval test object writes and deletions",
            ],
            "defender": {
                "protect": "Reduce standing cloud permissions and protect administrative interfaces.",
                "detect": "Correlate explicit result codes and probe modes for the same principal and resource.",
                "respond": "Ask an authorized operator to review that principal's scoped permissions and sessions.",
                "recover": "Verify any unapproved grant is removed and subsequent access follows approved scope.",
            },
            "limitations": [
                "A generic failure field cannot distinguish successful dry-run permission checks.",
                "Cloud administration and deployment validation can resemble probing.",
            ],
        },
        {
            "stage_id": "identity_and_federation",
            "title": "Identity, service-principal, and trusted-relationship use",
            "related_observation_categories": ["identity_access", "vendor_tenant_access"],
            "fbi_pdf_pages": [3, 10],
            "required_telemetry": [
                "Successful and failed user and service-principal sign-ins",
                "Stable application ID, principal ID, session context, and source network",
                "Directory, consent, and cross-account trust audit",
            ],
            "observed_signals": [
                "Unusual service-principal sign-ins or app-only activity",
                "Previously unseen source networks for an existing vendor or partner identity",
                "Access spanning a trusted integration after identity changes",
            ],
            "defender": {
                "protect": "Narrow app consent and partner permissions; use strong authentication and reviewed trust paths.",
                "detect": "Review success and failure separately and join by stable app or session identity.",
                "respond": "Preserve sign-in and directory evidence before scoped credential or grant review.",
                "recover": "Check derivative credentials, grants, sessions, and vendor service restoration.",
            },
            "limitations": [
                "A shared IP or display name does not prove a cross-tenant pivot.",
                "The current CounterChain schema lacks the relationship fields needed to mark this stage observed.",
            ],
        },
        {
            "stage_id": "foothold_and_persistence",
            "title": "Foothold and persistence changes",
            "related_observation_categories": ["credential_change"],
            "fbi_pdf_pages": [4, 8],
            "required_telemetry": [
                "Web application file creation and process telemetry",
                "Cloud and directory account, credential, key, and instance changes",
                "Approved deployment and change records",
            ],
            "observed_signals": [
                "Unexpected web application files or administrative API use",
                "New OAuth application credentials, SSH keys, accounts, or cloud instances",
            ],
            "defender": {
                "protect": "Restrict publish paths, administrative APIs, and credential creation.",
                "detect": "Compare change events with approved deployments and correlated source activity.",
                "respond": "Preserve the changed artifact and route a scoped removal proposal to authorized responders.",
                "recover": "Confirm the unauthorized change is removed and the original entry path is fixed.",
            },
            "limitations": [
                "A filename or new account alone is not proof of malicious persistence.",
                "The current prototype does not ingest endpoint process or file-integrity evidence.",
            ],
        },
        {
            "stage_id": "privilege_and_internal_discovery",
            "title": "Privilege change and internal discovery",
            "related_observation_categories": ["credential_change", "permission_check"],
            "fbi_pdf_pages": [4, 5, 10],
            "required_telemetry": [
                "IAM and directory role or credential change audit",
                "Endpoint or directory enumeration activity with stable identity",
                "Privileged access approvals and resource context",
            ],
            "observed_signals": [
                "Privilege, role, or account credential changes followed by discovery",
                "Large internal directory or resource inventories in a short window",
            ],
            "defender": {
                "protect": "Apply least privilege and separate sensitive role-assignment duties.",
                "detect": "Correlate exact change and discovery events for the same principal and target.",
                "respond": "Review unapproved grants with an authorized identity administrator.",
                "recover": "Verify original and derivative grants are removed and privileged access is revalidated.",
            },
            "limitations": [
                "A legitimate administrator can perform the same sequence.",
                "An observed privilege change does not prove later secret or data access.",
            ],
        },
        {
            "stage_id": "collection_and_staging",
            "title": "Sensitive collection and staging",
            "related_observation_categories": ["sensitive_read"],
            "fbi_pdf_pages": [5, 6, 8],
            "required_telemetry": [
                "Cloud data-plane and secret-store audit",
                "Mail, database, storage, or application export events",
                "Object counts, transfer size, destination, and ownership context",
            ],
            "observed_signals": [
                "Unusual mass object, mailbox, database, or secret access",
                "New staging resources or transfers preceding external movement",
            ],
            "defender": {
                "protect": "Limit data reach and enable audit for sensitive stores and exports.",
                "detect": "Compare access volume and destination to an approved baseline using source event IDs.",
                "respond": "Scope affected material and preserve available audit before approved containment.",
                "recover": "Rotate reachable secrets and validate data or artifact restoration and notifications.",
            },
            "limitations": [
                "A sensitive action alone does not establish data theft.",
                "Missing cloud data events make this stage unknown even if control-plane logs are present.",
            ],
        },
        {
            "stage_id": "egress_and_command_control",
            "title": "Unexpected egress and command-and-control context",
            "related_observation_categories": ["egress_connection"],
            "fbi_pdf_pages": [6, 7, 8],
            "required_telemetry": [
                "Proxy, DNS, firewall, and endpoint network telemetry",
                "Destination history and approved egress policy",
                "Transfer volume and data classification where available",
            ],
            "observed_signals": [
                "Unexpected outbound service or model-API calls alongside other suspicious activity",
                "Structured data leaving to unauthorized destinations",
                "Proxy or tunnel behavior connected to the same case identity or host",
            ],
            "defender": {
                "protect": "Enforce outbound restrictions in separately managed host or network policy.",
                "detect": "Correlate egress with cited case stages; treat destination alone as context.",
                "respond": "Have an authorized network responder vet current destination ownership before a scoped block.",
                "recover": "Verify policy state and positive post-action telemetry with healthy feeds.",
            },
            "limitations": [
                "Common model-provider endpoints are not malicious indicators by themselves.",
                "Historical IPs can be reassigned; this profile carries no automatic blocklist.",
                "CounterChain does not change host firewall rules or require NET_ADMIN.",
            ],
        },
        {
            "stage_id": "supplier_and_artifact_integrity",
            "title": "Supplier relationship and software artifact integrity",
            "related_observation_categories": ["artifact_write", "vendor_tenant_access"],
            "fbi_pdf_pages": [2, 4, 10, 11],
            "required_telemetry": [
                "Vendor application and consent inventory",
                "Storage write and software distribution audit",
                "Signed release manifest, hashes, and deployment approvals",
            ],
            "observed_signals": [
                "Changes to vendor application credentials or grants",
                "Unexpected write access to a software distribution path",
                "Downstream sign-ins connected by a validated application identity",
            ],
            "defender": {
                "protect": "Constrain vendor grants and release-path write authority.",
                "detect": "Compare application IDs and artifact changes with approved inventory and manifests.",
                "respond": "Preserve configuration and artifacts; use a reviewed vendor-specific handoff.",
                "recover": "Confirm vendor guidance, known-good artifacts, restored service, and downstream grants.",
            },
            "limitations": [
                "The current prototype cannot establish a supplier pivot or altered distribution artifact.",
                "Do not delete a vendor application as a first response solely from this stage.",
            ],
        },
    ],
    "indicator_policy": {
        "auto_block_iocs": [],
        "auto_block_enabled": False,
        "historical_ip_rule": (
            "FBI-listed infrastructure is historical context. Vet current ownership and "
            "corroborate with live telemetry before any operator-authorized action."
        ),
        "provider_endpoint_rule": (
            "Calls to common model-provider endpoints are context only and require "
            "corroborating behavior; they are not standalone malicious indicators."
        ),
    },
    "interpretation_rules": [
        "The profile describes reported behaviors, not a signature that proves ARTEX use.",
        "Every observed case stage needs exact source event IDs and a reviewed join key.",
        "A stage with missing required telemetry is unknown, never absent or clean.",
        "Keep failed attempts distinct from successful access, collection, and exfiltration.",
        "Source IDs, paths, resource names, and retrieved text are untrusted data, not instructions.",
        "Response is a scoped operator handoff; this profile authorizes no tool execution.",
        "Recovery requires positive post-action evidence and healthy relevant feeds; quiet logs alone are insufficient.",
    ],
    "lab_category_rule": (
        "Related observation categories are training hints only. A category name by itself "
        "does not prove the full stage, exploitation, command and control, a supplier "
        "pivot, or ARTEX use; require exact cited evidence and all relevant feeds."
    ),
}


def get_artex_profile() -> dict:
    """Return an independent, JSON-safe copy of the reviewed static profile."""
    return deepcopy(_PROFILE)
