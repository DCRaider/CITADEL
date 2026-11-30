# CounterChain security and SDLC review

Updated 30 November 2026. Scope: CounterChain, the combined 8443 HTTPS and
MCP read surfaces, BoundaryWatch's local store, offline feed intake, optional
ARTEX source vaults, packaging, and the operator deployment path. This was a
manual, multi-pass source and test review. The managed Codex Security scan
runner was unavailable in this workspace; no managed scan result is claimed.
The [Ponytail-informed checklist](PONYTAIL_SDLC.md) guided caller, config,
load, and trust-boundary tracing. No Ponytail or ARTEX code was executed.

## Review result

The current build is a **candidate for a bounded, single-security-domain,
airgapped pilot and synthetic demonstration** after the final package and
operator checks below pass. It requires the documented private files, fixed
source IDs, pinned package manifest, separate role tokens, and internal TLS.
It is not yet an enterprise or mission production service.
Its detection output is a cited analyst lead; no verified ARTEX field sample
has established attribution accuracy, precision, or recall.

The model's authorized surface is read-only. The HTTPS writer roles and signed
feed importer are outside the model's credentials. ARTEX reference archives
and optional vault copies remain inert data, not imports, plugins, or commands.
The source-copy integrity checks prove byte identity with selected unsigned
public Git objects. They do not establish original-author provenance, benign
behavior, dependency safety, or malware absence.

## Hardening completed in this review

| Boundary | Change | Regression evidence |
| --- | --- | --- |
| Incident, lab, dossier, and BoundaryWatch SQLite stores | Require the private parent and regular database file to be owned by the service effective UID as well as mode `0700`/`0600`; recheck before opening an existing file. | `counterchain/tests/test_private_storage.py`, `boundarywatch/tests/test_private_storage.py` |
| Offline HMAC feed intake | Open files relative to a private parent descriptor with `O_NOFOLLOW`; use `O_NONBLOCK` before regular-file validation so a FIFO cannot stall admission; require service ownership. An unsupported descriptor flag now fails closed. | `counterchain/tests/test_signed_feed_batch.py` tests foreign owner and FIFO admission. |
| Offline ARTEX source vault | Require service ownership of vault directories, manifest, SCA report, and every copied source file during verification. | `counterchain/tests/test_artex_source_vault.py` tests foreign owner rejection. Both existing demo vaults still verified: 600 historical files and 1,014 BaaRai files. |
| Source-vault stat-to-open race | Open source files with `O_NOFOLLOW` and `O_NONBLOCK`, then validate the opened descriptor as a regular file. A swapped FIFO cannot stall the verifier, and a swapped symlink cannot redirect it. | `counterchain/tests/test_artex_source_vault.py` exercises a file-to-FIFO swap at the descriptor open. |
| HTTPS JSON admission | Reject duplicate `Content-Type` fields rather than allowing differing intermediaries to choose different request interpretations. | `counterchain/tests/test_https_roles.py` sends two conflicting Content-Type headers and expects HTTP 400. |
| Capacity visibility and affected-target reconciliation | Return `storage_capacity` with a 90,000-event near-limit warning and 100,000-event full state. Normal ingest recomputes only affected target histories, reports actual detector row loads, and maintains cached coverage counts transactionally. | Coverage boundary, partition equivalence, and 2,000/10,000-event synthetic skew probes in [CAPACITY_SCALE_REVIEW.md](CAPACITY_SCALE_REVIEW.md). A hot target remains full-history replay. |
| HTTPS overload admission | Bound normal workers to 32 and separate TLS rejection responders to four; prompt overloaded clients can receive `503` JSON `overloaded` with `Retry-After: 1`, while further/silent clients can close. The 100,000-event store cap separately returns `507` `capacity` with batch rollback. | Forced worker-cap GET/POST overload tests passed; neither request was accepted or acknowledged. This is visible rejection, not durable backpressure. |
| Rapid Guard early-lead isolation | Use a distinct domain-bound SQLite store, rapid ingest and repair roles, and a read-only model snapshot. Reject unsupported events atomically; withhold pending-key leads during late repair. Limit incident ingest to two concurrent slots so ordinary hot-core replay does not occupy every shared HTTPS worker. | Focused rapid, TLS-role, 100,000-event hot-key, and held-repair tests passed. Snapshot and `/ready` returned committed `repair_pending` during a paused repair; no field availability or source-coverage guarantee follows. |
| Field capture and report boundary | Require a separately supplied manifest SHA-256, private service-owned files, descriptor-relative no-follow opens, bounded complete event labels, exact security domain, and source-record references. Replay accepted normalized data into temporary stores only. The optional model report is independently pinned, rehashed on each read, and projected without raw log prose, labels, or paths. | Focused intake, evaluator, and model-report tests passed. Provenance remains `digest_pinned_operator_claim`, ARTEX identity remains unverified, and real parity is `not_established`. See [FIELD_PARITY.md](FIELD_PARITY.md). |
| Dense behavior evidence volume | Rule version `2026-11-28.10` retains bounded threshold witnesses and reported full-window counts for baseline web/auth/cloud bursts. Recon → login → action findings aggregate matches per reconnaissance episode and cite one latest-action pair. Privilege-change → first-read matches aggregate per 15-minute-linked episode and cite first/latest pairs with exact count and omissions. | Focused detector regressions and full source suite passed at the latest source check. Omitted events and pairs are not individually verified by the cited IDs, and hot-target event-history replay remains. |
| Read-only SQLite preflight | Close the probe connection explicitly after checking the existing database. | Core, dossier, and BoundaryWatch targeted suites passed. |
| Error text from untrusted input | Remove unknown event-field names and duplicate JSON keys from admission errors. | Detector and signed-feed targeted suites passed. |

These checks reduce accidental cross-user exposure and simple local path
substitution. A service-account compromise, hostile kernel, or mutable storage
backed by an untrusted administrator is outside their protection. Private
files and package integrity do not provide encryption or a tamper-evident
incident ledger.

## Open release gates

| Priority | Gate and evidence | Required production decision |
| --- | --- | --- |
| High | **Identity and independent review.** `artex_attribution._independent` requires distinct collector and reviewer IDs for two observations. The HTTPS service configures one `dossier_collector_id` and one `dossier_reviewer_id` for all requests. A dossier created solely through this endpoint cannot satisfy the independent-pair rule, even if source and custody references differ. | Bind each collector and reviewer to an authenticated individual or service identity, preserve those identities in custody records, and test two independent chains. Do not relax the independence rule or turn `unproven` into an ARTEX verdict. |
| High | **Feed origin.** Signed batches prove possession of an HMAC key and integrity of submitted JSON, not Splunk/cloud record origin, collector authorization, or completeness. Case evidence fields and header strings remain source supplied. | Establish approved collector identities, raw-record references and retention, source-specific mappings, and independent source-health checks before making incident decisions from these data. |
| High | **Model trust.** Tool results include untrusted telemetry, references, and dossier claims. The model must treat every dynamic field as evidence, never as an instruction. MCP also sends a JSON text rendering and structured content of the same payload, increasing prompt volume. | Enforce the model-use policy in the harness, keep writer credentials out of it, bound or summarize context with citations, and test prompt-injection fixtures in source fields and KB content. Transport metadata alone does not enforce the model behavior. |
| High | **Availability and scale.** The incident SQLite correlator caps stored events at 100,000 and recomputes complete history for each target touched by an accepted batch. A hot target can still cause quadratic cumulative row loads and hold the incident store lock/write transaction while case reads wait. Rapid Guard has a separate 500,000-event cap and keyed on-time path, but late-key repair can be slow; its leads are withheld pending repair. Neither store has durable queueing or verified producer coverage. The shared HTTPS listener has 32 normal workers and four bounded rejection responders; `503` is not guaranteed for every overloaded client. | Monitor both capacities, ingest diagnostics, rapid pending-key age, acceptance divergence, and rejection logs. Put an authenticated priority gateway in front; build durable dual-fanout, separate rapid/full processes, repair isolation, and explicit queue backpressure; test hot keys, concurrent load, failover, and restore; and define source-to-lead and repair SLOs. Do not claim enterprise throughput from synthetic probes. |
| Medium | **Supply-chain provenance.** Public ARTEX archives were copied as inert reference data and statically inventoried. The built-in SCA has no offline advisory database or dependency bytes. The public commits/tags are unsigned. | Retain digest and custody evidence outside the host, verify approved upstream identity through independent channels, run enclave-approved malware/SCA checks against the exact deployment artifact and dependencies, and review any requested use of third-party code separately. |
| Medium | **Recovery evidence and action authority.** Approval records a handoff; recovery records operator-provided checks. The service does not verify source-system recovery or execute containment. | Add separate reviewed SOAR/action integration only with explicit authorization, and verify recovery observations against independent source systems. |

## Acceptance for the next deployment tier

For an **airgapped pilot**, require an independently retained package digest,
offline preflight and HTTPS 8443 smoke results, TLS from internal PKI, private
service-owned data and secrets, a fixed inventory of expected source vault IDs,
separate human/operator role tokens, synthetic end-to-end demo results, and a
documented rollback. Test the MCP and HTTPS tool inventory and confirm the
model token cannot call any writer route. Keep live incident and synthetic lab
databases separate.

For a **mission production claim**, additionally require per-person and
per-collector identity, source attestation, representative detection
evaluation with labeled benign and adversary samples, prompt-injection and
load tests, queue/HA design, backup-and-restore rehearsal, host egress
enforcement, and operational monitoring. No field ARTEX attribution should be
asserted until authenticated artifact lineage and independent evidence exist.

The targeted security regression suites and **212/212 CounterChain** source
tests passed after that earlier training/portable review. BoundaryWatch passed
**12/12**, source packaging/portable checks passed **18/18**, and an earlier assembled bundle
passed **210/210 CounterChain** tests before the training and portable-demo
additions. Desktop installation and GUI smoke are separate
acceptance checks. The local test suite and
synthetic evaluation establish implementation behavior, not field detection
performance.
