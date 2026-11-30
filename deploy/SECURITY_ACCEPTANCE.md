# CITADEL security and mission acceptance

This checklist is for an **airgapped, single-security-domain pilot** and for a
later **mission production** decision. CITADEL is a passive defensive add-on
to CyberSentinel. Rapid Guard returns early behavior leads, CounterChain
returns cited cases, and BoundaryWatch returns supplied posture observations.
The CyberSentinel model may read bounded MCP or HTTPS results; it has no
ingest, review, approval, repair, or containment authority. None of these
outputs proves ARTEX use, AI operation, or malicious intent.

Record each gate's owner, date, exact artifact digest, target image, result,
exception, and reviewer in the enclave change record. A local test pass is
implementation evidence only. A production claim requires the **field
evidence** in the right column and resolution of every blocking item below.
The mission owner must set numerical latency, recovery, retention, and
availability objectives before testing; this repository does not supply
credible field SLOs.

## Priority risks at handoff

| Priority | Current boundary | Required disposition |
| --- | --- | --- |
| Blocker | The incident SQLite engine reprocesses the full history of each touched target; one hot target can stall case writes. Same-instance readers now observe the last committed snapshot, but SQLite, CPU, and storage contention still need field timing. Rapid Guard avoids ordinary replay but a 100,001-event late-key repair took 11.47 seconds on one development host. Partitioning keeps each target on one shard, so it does not remove a hot target. | Test representative hot targets, expired windows, late arrivals, repair backlog, and concurrent reads against declared source-to-lead and source-to-case objectives. Prove priority isolation and bounded latency under skew before a mission throughput claim. |
| Blocker | The existing combined HTTPS 8443 ingest lanes do not synchronize or forward events to each other. The experimental `counterchain.enterprise` journal provides bounded, at-least-once dual fanout to local case and Rapid shards, with a **separate** producer-bound HTTPS 8443 journal intake route. It remains a single-host SQLite reference with no live Splunk/cloud collector or multi-host broker. | For a pilot, reconcile journal admission, per-sink ACKs, duplicates, skipped Rapid records, blocked lanes, and source checkpoints. For mission use, provide authenticated producer identities and source records, durable partition ownership and offset fencing, backpressure, dead-letter review, independent sink reconciliation, and divergence alarms. No silent loss after `503`, `507`, or connection closure. |
| Blocker | Separate sharded MCP and HTTPS gateways each offer nine read-only case/coverage tools over journal-pinned shards. They do not merge Rapid, lab, dossier, BoundaryWatch, or static reads; cross-shard lists are not a consistent snapshot. The existing 22-tool combined HTTPS listener remains a single-store view. | Define and test a complete domain-wide model read contract, partial-shard handling, pagination/snapshot consistency, independent Rapid reads, and coverage semantics. Never label one shard or a partial merge as complete domain coverage. |
| Blocker | Source IDs, record hashes, HMAC-signed batch contents, dossier assertions, and expected-feed heartbeats are supplied claims; they do not independently authenticate the original Splunk, cloud, WAF, identity, or endpoint record or prove complete collection. | Bind each feed to an approved collector and raw-record retention system. Reconcile source offsets/counts, mapping versions, original-record hashes, clocks, and gaps independently. Mark missing or stale coverage unknown. |
| Blocker | HTTPS roles use distinct static tokens, but the service does not bind each action to a named person or managed workload identity. Its configured dossier collector and reviewer IDs are fixed per server. | Place an organization identity gateway in front, enforce per-person/service RBAC and separation of duties, rotate/revoke credentials, and preserve the authenticated principal in an external audit trail. Do not weaken the dossier independence rule. |
| Claim blocker | No verified, complete ARTEX field capture with independently authenticated tool lineage and ground-truth labels is bundled. Public incidents, indicators, and synthetic exercises are not that capture. | Run a separately authorized, independently labeled and held-out field or isolated-range study with approved raw-record custody, benign controls, and stage timings. Until then, report ARTEX attribution and real parity as unverified/not established; this does not bar a separately scoped generic behavioral service from pilot evaluation. |
| Blocker | `deploy/render.py` creates a separate single-pod, single-store HTTPS baseline. The experimental fanout journal and its shards remain single-host SQLite files, with no replicated broker, automatic multi-host failover, or tested mission restore. `/ready` checks store reachability, not producer health. | Prove coordinated journal-plus-shard backup/restore, queue replay, failover fencing, split-brain prevention, RPO/RTO, and bounded rejection behavior on the target enclave; keep rapid and case workers independently supervised. |

## Acceptance gates

| Gate | Pass evidence for an airgapped pilot | Additional pass evidence for mission production |
| --- | --- | --- |
| **Release and airgap supply chain** | Independently retain the release manifest digest outside the bundle; verify bytes with a trusted verifier **before** running bundled Python. Record exact Python/SQLite/OpenSSL/Tkinter versions and file inventory. Use internal PKI, trusted DNS/NTP, approved offline package/advisory sources, encrypted private scratch, and host-enforced egress deny. Run the offline package and source-copy checks below; keep ARTEX archives inert. | Signed and reproducible release provenance, approved SBOM and offline dependency/advisory review, two-person promotion, immutable artifact storage, license review for included third-party research tars, host/network egress test, and tested rollback against an independently retained old digest. A Git hash or unsigned public archive alone is not supplier authentication or malware clearance. |
| **Isolation and data handling** | One non-demo security domain per process set, credentials, databases, collector policy, and model connection. Separate incident, Rapid Guard, lab, dossier, and BoundaryWatch files as configured. Service-owned `0700` parents and `0600` regular DB/token files; no symlinked or shared mutable paths. Keep real telemetry outside demo data and use approved encrypted storage/retention. | Demonstrated cross-domain denial through gateway, service, backup, restore, and model harness. Data classification, encryption at rest, key rotation, retention/deletion holds, and no sensitive log or source-vault data in model context without a reviewed need. |
| **Trusted collection and mapping** | Approve each feed owner, target/actor/source mapping, source index/type, `query_version`, expected interval, original-record pointer and SHA-256, event ID namespace, clock policy, and collector checkpoint. Test duplicate replay, conflicting IDs, missing feeds, delayed batches, source-key collisions, and 4xx/path normalization with retained raw records. A signed-feed HMAC authenticates the submitted JSON/key holder only. | Independently attested producer identity and source export; reconciled raw counts and offsets across Splunk/cloud/WAF/identity/endpoint, data-plane logging where required, tamper-evident custody, collector receipt timestamps, and continuously monitored completeness/lag. For the Rapid multi-IP session rule, only a trusted edge may issue source IP and a verified server session; the collector emits a domain-specific HMAC surrogate and keeps its secret outside CITADEL and the model. |
| **Authentication and authorization** | Internal CA-verified TLS on 8443 through the approved access path. Distinct role secrets for `llm`, incident ingest, Rapid ingest/repair, lab, dossier collector/reviewer, approver, verifier, and configured BoundaryWatch writes. Run negative route tests: model token cannot call any writer; each writer can call only its own route; wrong domain or permissive secret/DB path fails closed. MCP remains read-only. | Gateway-authenticated individual/workload identities, least-privilege RBAC and network policy, two-person review for sensitive evidence or response, credential rotation/revocation test, managed secret lifecycle, and session-level audit binding. No model, prompt, notebook, or KB text may supply an operator identity or tool authority. |
| **Audit and model trust** | Keep case findings, cited IDs, decisions, recovery attestations, rule/profile versions, accepted/duplicate counts, Rapid pending/retraction state, and source references. Log request outcomes and rejected/overloaded ingest without secrets or raw sensitive payloads. Test prompt-injection strings in source/KB/notebook fields: model treats them as data and cannot reach writer paths. | Central append-only, time-synchronized, independently retained audit for authenticated principal, feed offset, event digest, role decision, repair, proposal revision, source retrieval, and external action receipt. Demonstrate audit completeness under restart/overload and independent review of prompt-injection and tool-boundary tests. Current stdout request-IP logs and SQLite decision rows are insufficient for this gate. |
| **Rapid, case, and fanout correctness** | Run the full source suites, enterprise module tests, two-partition offline exercise, and 100,000-event Rapid probe below. Verify exact cited witness IDs and source references; benign controls do not turn into ARTEX verdicts. For the journal, confirm stable target routing, independent case/Rapid delivery ACKs, duplicate replay, whole-batch conflict rejection, blocked-lane visibility, and bounded admission. Rapid reads must show `coverage_status: unknown` and `case_engine_sync: not_tracked`; a late key must show `repair_pending` with its prior lead withheld until operator repair. Confirm same-timestamp retry and source-key separation. | Shadow-run against independently retained source records with dual-fanout checkpoints. Publish per-rule eligible events/episodes, misses, authorized lookalikes, false positives, retractions, and evidence review outcomes. Test target skew well beyond the pilot, 500,000 Rapid and 100,000 case per-shard capacity boundaries, journal bounds, window expiry, equal-time records, late bridges and case merges, rule upgrades, and operator-review invalidation. Define separate p50/p95/p99 budgets for collector-to-rapid lead, collector-to-case, and late-event-to-repair. |
| **Availability, backup, and recovery** | Establish an approved backup point for every enabled SQLite DB and its configuration/custody material; for the fanout pilot, capture the journal and **all** case/Rapid shards as one quiesced or coordinated recovery point. Do not copy only a live main `.sqlite` file. Restore to an isolated private directory under the reviewed shard-rebinding procedure, run integrity/domain/preflight checks, compare known case/lead IDs and journal ACKs, replay a known accepted batch idempotently, and record observed RPO/RTO. Exercise restart with pending/blocked leases, a missing/replaced shard, a corrupt optional asset, and a full store. | Replicated priority queue and separately supervised rapid/case workers, independently monitored stores and repair worker, tested producer retry/backoff and poison-message quarantine, leader/failover fencing, restore from protected backup plus queue replay, overload and host/process/network failure injection, and no acknowledged data loss. `/health` and `/ready` must be monitored alongside feed health, queue depth, capacity, rejection count, and pending-repair age; readiness alone is not a coverage assertion. |
| **Response and recovery authority** | Model result is a review recommendation. A separate human approves a bounded handoff; no containment is executed by CITADEL. Recovery checks are operator attestations and stay labeled that way. | If an external SOAR executor is added, require a separately reviewed scope/approval contract, idempotent action receipt, rollback, independent post-action source observations, and separate verifier identity. Test stale proposal, expired approval, wrong target, missing receipt, and failed recovery before any automatic action claim. |
| **ARTEX ground truth and attribution** | Show `ai_use`, original ARTEX, and intent as unproven when only speed, user-agent, `artex-probe-*`, `ArtexProbe`, vendor label, version tag, or public IOC matches. Preserve original ARTEX versus BaaRai fork as distinct claims. The inert public source archives never enter runtime imports or tools. | Independently authenticate claimed build lineage and operator/exercise authorization, acquire protected raw capture and clocked stage labels, include clean and authorized-tool lookalikes, hold out acceptance data from rule tuning, and blind-review positives/misses. Report precision/recall only over eligible, observable, independently labeled episodes; separately measure whether a cited lead preceded the next harmful stage. A digest-pinned operator claim or local replay time cannot prove real ARTEX parity or deployed detection latency. |

## Runnable checks from this repository

Run the source checks from the repository root on the exact candidate image.
They use bundled synthetic inputs and local temporary stores; they make no
live Splunk, cloud, target, Ollama, or ARTEX call. Save exit codes, versions,
test counts, and output in the change record. A pass does not close the field
gates above.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s counterchain/tests -q
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s counterchain/enterprise/tests -q
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s boundarywatch/tests -q
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -q
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s deploy -p 'test_*.py' -q
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.rapid_capacity_probe --events 100000
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.reported_tempo_probe --events 2900
PYTHONDONTWRITEBYTECODE=1 python3 reference_artifacts/verify_copies_offline.py
```

The probe results describe this host's local synthetic SQLite path only. In
particular, a first-batch lead is not measured source-to-lead latency, and a
successful read during a held repair is not high availability.

Run the [single-host two-partition exercise](SHARDED_REFERENCE.md) on an
approved private local volume and retain the `status` output and both sink
delivery counts. Its bundled 23-row example is a functional check, not a
throughput or field-detection result. The sharded MCP and separate HTTPS
gateways each expose nine case/coverage reads. The sharded HTTPS gateway also
offers producer-bound journal intake on 8443; neither gateway is wired into
the existing 22-tool combined HTTPS listener. The
[rendered Kubernetes deployment](README.md) is a single-pod HTTPS baseline
and does not deploy the fanout topology.

After independently verifying a **packaged release** and obtaining the
out-of-band manifest digest, use a private operator configuration based on
`counterchain/operator_config.example.json`. From that package root, the
following commands exercise implemented admission and read surfaces. Replace
the placeholders; `init-stores` creates only absent stores and is a deliberate
one-time write. `smoke` sends no write request and verifies the configured CA.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.release_inventory --manifest-sha256 DIGEST
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.operator_deploy init-stores --config /private/operator.json --manifest-sha256 DIGEST
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.operator_deploy preflight --config /private/operator.json --manifest-sha256 DIGEST
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.operator_deploy mcp-smoke --config /private/operator.json --manifest-sha256 DIGEST
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.operator_deploy smoke --config /private/operator.json --manifest-sha256 DIGEST
```

Run `operator_deploy start` under the approved service manager before the
HTTPS smoke. Keep the expected digest outside the package. A packaged
verifier is a post-install tamper check, not a trustworthy first verifier of
its own bytes. For an independently reviewed **real** capture only, follow
[the field parity contract](../counterchain/FIELD_PARITY.md) and run the
operator-only `counterchain.field_parity` CLI in encrypted private scratch.
Its current output must remain `digest_pinned_operator_claim`, ARTEX identity
`unverified`, and real parity `not_established` absent an external ground-truth
review.

## Decision record

Record one of: **synthetic demo**, **bounded airgapped pilot**, or **mission
production**. Attach the gate table with pass/fail and evidence links. An
unresolved service blocker keeps the decision at the lower tier; a claim
blocker prevents the named ARTEX claim until its evidence exists. The existing
[operator deployment runbook](../counterchain/OPERATOR_DEPLOYMENT.md),
[security SDLC review](../counterchain/SECURITY_SDLC_REVIEW.md),
[Rapid Guard limitations](../counterchain/RAPID_GUARD.md), and
[field parity boundary](../counterchain/FIELD_PARITY.md) supply the detailed
contracts; this document is the acceptance record, not a certification.
