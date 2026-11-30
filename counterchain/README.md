# CITADEL

**CITADEL** means **CyberSentinel Incident Training and ARTEX Defense Evidence
Lab**. CounterChain is the defensive service; ARTEX Mirror is the analysis
workflow used by its local presentation and analyst exercises.

**CounterChain is an add-on for the existing CyberSentinel defensive LLM.** It turns normalized web, identity, API, cloud, and sensitive-action telemetry into evidence-backed cases. CyberSentinel reads them through MCP stdio or the custom HTTPS tool API on port 8443; the model can explain a case and propose a review step, but cannot approve or execute containment.

**ARTEX Mirror** adds a versioned FBI-advisory-informed defensive profile, three passive behavioral rules, and a separate store for supplied lab observations. Two more passive rules follow [Microsoft's reported cloud API adjustments](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/) and [one-minute web path/error hunt](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/). A sixth rule correlates capability checks, a successful privilege or credential change, and a subsequent secret read for the same cloud actor and target. That sequence is an intelligence-informed defensive hypothesis, not a program forced by ARTEX source. The case-level **ARTEX Defense Lens** shows observed and unknown stages with cited event IDs. A separate **AI Adversary Assessment** summarizes automation-compatible signals, benign alternatives, and coverage gaps. An optional **ARTEX identity dossier** records bounded forensic metadata and independent reviewer attestations. None of these views identifies original ARTEX from victim telemetry alone.

The **ARTEX Expert System** interprets one case through fixed, reviewable
inference cards tied to detector rules and source categories. It distinguishes
source-implemented capability, intelligence-reported behavior, and local
CounterChain thresholds. It lists plausible authorized explanations and
verification questions. Its guidance cannot prove AI, ARTEX, or intent.

The interactive build is a **single-security-domain reference prototype**. [DESIGN.md](DESIGN.md) describes the enterprise mission architecture and what must change for production. The profile needs provider-specific operation mappings; a privilege change alone does not prove secret or data access.

[OPERATOR_DEPLOYMENT.md](OPERATOR_DEPLOYMENT.md) provides a private, airgapped
pilot preflight for the combined HTTPS 8443 service and MCP read surface.
[SECURITY_SDLC_REVIEW.md](SECURITY_SDLC_REVIEW.md) records the completed hardening
and open mission release gates. [PONYTAIL_SDLC.md](PONYTAIL_SDLC.md) describes
how a pinned, read-only Ponytail review informed development; Ponytail is not
part of the detector, tool service, or runtime package dependencies.
[DEVELOPMENT_WORKFLOW.md](DEVELOPMENT_WORKFLOW.md) records the independently
adapted development loop after a read-only review of a pinned REA revision;
REA code is not copied into or run by CITADEL.

## Data console for imported telemetry

The primary interactive entry point is now the **CITADEL local data console**.
After extracting the combined package on tested Linux, run
`START_CITADEL.sh` from its top directory. The console opens a browser on a
loopback address and uses the actual CounterChain detector and case store.
It accepts bounded local JSONL, JSON, or CSV exports through explicit
`normalized`, `splunk_web`, `splunk_auth`, and `aws_cloudtrail` profiles. It
shows imported event and source totals, unknown coverage, behavioral cases,
cited evidence, expert alternatives, and the exact bounded case brief shape
used by CyberSentinel's model read tool. Each case also has a
**Next-action forecast** tab with cited current-stage evidence, source-backed
next-observable-stage watches, required feeds, and an explicit abstention or
numeric-estimate status. The temporary console store is not
automatically connected to CyberSentinel. The console also compares the
latest imported batch against the pinned preliminary 48-row Bitrise IOC
catalog using only exact
fields and publisher time windows; overlap is research context, not a case or
an ARTEX verdict. An imported source
is operator-supplied; neither the mapping nor a behavioral match authenticates
ARTEX, AI use, collector completeness, or intent. The synthetic scenario is
loaded into a separate console mode and never represents field data.

The console is a local **operator** surface. Its import permission is not a
CyberSentinel model tool. The existing MCP stdio and HTTPS 8443 read tools
remain the model integration path with separate operator ingest credentials.
An approved persistent case DB can be opened by the console with
`python3 -m counterchain.console_server --db /approved/private/cases.sqlite --security-domain YOUR_DOMAIN`;
this view is read-only and disables browser import/demo. Configure the model
read process for that same DB and domain so its tool results refer to the
same cases. Default console imports use a temporary store and do not
automatically appear in a running model service.
See [CONSOLE.md](CONSOLE.md) for import field mappings, local storage lifetime,
published Bitrise IOC context, and deployment limits. The Linux backend is
tested. The macOS launcher is supplied but untested; Windows live analysis
requires a separately validated ACL-based private storage port.

The separate first-party Bitrise report v1.6 JSON contains 77 published
indicators with a pinned digest and read-only model/console catalog; it is a
research artifact, not a 77-row victim telemetry replay. The console's
automatic exact/time-window overlap uses only the preliminary v1.0 catalog.
The expandable, digest-pinned 14-source research ledger labels each source's
evidence plane and raw-export limits. Check Point's selected operator
database excerpts, Amazon MadPot's submitted prompts/tool context, Unit 42's
request pattern narrative, and Wiz's paired but unpublished logs inform
defensive watches without providing a verified raw event corpus. The public
ThreatDefence GitHub PCAP is synthetic test traffic. See
[PUBLIC_ARTEX_DATA_REVIEW.md](PUBLIC_ARTEX_DATA_REVIEW.md).

**The running defender does not load or execute ARTEX.** CounterChain uses [FBI IC3 FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf) as a behavioral and defensive reference. [SOURCE_REGISTER.md](SOURCE_REGISTER.md) records source and provenance boundaries; [SECURITY_VALIDATION.md](SECURITY_VALIDATION.md) records local checks and package-check status. A **separate optional static-source archive** carries two inert pinned ARTEX-family source tars for review; they are not runtime dependencies. An optional offline source vault can preserve an operator-supplied tree as data. Byte identity with an unsigned mirror does not authenticate the original author or certify safety.

[ARTEX_VALIDATION_REPORT.md](ARTEX_VALIDATION_REPORT.md) records the source
review, test scope, and package-validation limits.
[ARTEX_SOURCE_TRACE.md](ARTEX_SOURCE_TRACE.md) follows the pinned planner,
worker, tool, and sensor paths. The historical source implements an
`artex-enrich/1.0` GET probe, but neither pinned tree has a production call
site for that probe; BaaRai does not explicitly set the same header there.
Header strings and timing are weak detection inputs.
[ARTEX_FRAMEWORK_IDENTITY.md](ARTEX_FRAMEWORK_IDENTITY.md) explains precisely
what the pinned Git-tree checks establish: complete Git-tracked snapshots of
two unsigned revisions, not an authenticated original release or a verified
offensive executable. The expert system uses fixed source-knowledge labels;
it does not import either archive into the running defender.

## Static presentation and older GUI

For an optional click-only presentation on Windows, macOS, or Linux, extract the full
package and double-click `OPEN_DEMO.html` in the package's top directory.
This self-contained browser simulator lets a presenter switch between
**Suspicious activity** and an **Authorized lookalike**, walk Observe through
Recover, inspect Rapid Guard example leads, and select cited public incident
summaries. It makes no network request and needs no Python or local server.
Its fixed examples are not live telemetry, persisted case decisions, an
MCP/HTTPS service, or a verified ARTEX replay. The Python GUI and backend
remain the Linux-tested operational reference.

The browser **Training mode** offers five multiple-choice defender exercises
with immediate feedback, a session-only score, and **Reset**; it saves or
sends no answers. It is for human analysts and CyberSentinel reasoning
practice. The separate [CITADEL training pack](TRAINING.md) has five
digest-pinned synthetic exercises across Observe, Protect, Detect, Respond,
and Recover. `counterchain_get_training_pack` exposes its fixed index or one
exercise as read-only instructional data; neither the browser nor this tool
fine-tunes model weights or establishes field ARTEX detection parity.

The Linux Python GUI requires Python 3.12 or later with Tkinter and uses only the Python standard library and bundled synthetic records. Optional HTTPS certificate setup uses OpenSSL. The desktop app does not contact Splunk, Ollama, cloud systems, ARTEX, or a public service. Incident, lab, and dossier SQLite files require a private parent directory (mode `0700`) and regular database files (mode `0600`); the service rejects broader permissions or symlinked paths. Secure an older demo `data/` directory and its existing DB files before relaunching.

1. On the original shared Linux Desktop, double-click **CITADEL**, or launch `counterchain/run_demo.sh` on a Linux host. Downloaded `.desktop` launchers contain the original shared Desktop's absolute paths and are not portable. The primary package also contains `boundarywatch/` and its **CyberSentinel BoundaryWatch** launcher; each Python GUI keeps separate data.
2. Click **Load benign baseline** (five routine events, no case in a fresh database), **Load attack-like scenario** (two case leads), **Load FBI telemetry scenario** (12 events, two additional case leads), **Load adaptive retry** (two cloud API events with a 400 → 200 version change), and **Load web path hunt** (100 distinct paths and 50 HTTP 404 responses in one minute). These are separate synthetic case leads in a fresh database. The web button replays `demo_microsoft_web_events.jsonl`; it does not use a captured ARTEX trace.
3. Click **Load synthetic coverage manifest**, then inspect **Observe**, **Protect**, **Detect**, **Expert System**, **ARTEX Identity**, and **ARTEX Defender Kill Chain**. The Identity tab includes a cited AI Adversary Assessment with benign alternatives and unproven AI/ARTEX use. The kill-chain tab shows CyberSentinel's five-phase procedure and seven case-lens stages. Coverage distinguishes an observed demo heartbeat from a stale one while keeping collection completeness unknown. Protect cards are synthetic posture examples.
4. In **ARTEX Identity**, click **Load synthetic identity dossier** for the selected case. It shows invented evidence and simulated reviewer attestations in a separate `synthetic-lab` database; it is not a verified ARTEX artifact.
5. Click **Start guided mission** for the one-click defensive exercise. Its fixed twin generates 117 synthetic incident events and seven synthetic lab observations, finds a cited cloud case, and walks through Observe → Protect → Detect → Respond → Recover with a compact model brief and operator authority reminders. You can also click **Run ARTEX defensive twin** and open **ARTEX Mirror Lab** for the same local scenario and a separate small lab fixture. Neither path contacts a target, runs ARTEX, or establishes attribution.
6. In **Respond**, click **Approve simulation** or **Reject simulation**. In **Recover**, record evidence references for the listed checks under a different demo verifier name. These controls change only the local SQLite ledger. A missing or failed check blocks `recovery_attested`; the demo does not validate the references against source systems.

The incident database is `counterchain/data/demo.sqlite`; the GUI Rapid Guard demo uses `counterchain/data/rapid_guard_demo.sqlite`, and the separate lab database is `counterchain/data/artex_lab.sqlite`. The GUI's synthetic identity dossier, when loaded, uses `counterchain/data/artex_identity_demo.sqlite` under its own `synthetic-lab` domain and is not the operational model dossier. Stop the app and any MCP/HTTPS process using these files before removing them to reset synthetic cases, runs, and decisions. See [DEMO_SCRIPT.md](DEMO_SCRIPT.md) for the guided walkthrough.

## CyberSentinel connection

CounterChain exposes the same twenty-two **read-only** tools over MCP stdio and HTTPS:

| Tool | Result |
| --- | --- |
| `counterchain_list_incidents` | Bounded, paged case summaries. |
| `counterchain_get_incident` | Findings, timeline, cited IDs, coverage, tempo, action cards, decisions/checks, ARTEX Defense Lens, and AI Adversary Assessment. |
| `counterchain_get_case_brief` | At most 32 KiB of model-ready case context with cited findings, coverage gaps, benign alternatives, and explicit truncation flags. |
| `counterchain_get_evidence` | Supplied source references for up to 50 event IDs cited by the specified case. |
| `counterchain_get_coverage` | Supplied event counts and expected-feed heartbeat state; no claim of complete collection. |
| `counterchain_get_defense_playbook` | Versioned ARTEX-to-defender kill-chain procedure, artifact map, model output contract, and authority boundaries. |
| `counterchain_get_artex_profile` | Static FBI behavior profile, defensive guidance, and source/provenance boundaries. |
| `counterchain_get_artex_source_inventory` | Optional fixed-ID, startup-verified source-copy metadata and SCA review flags only; no source bytes, paths, or execution. |
| `counterchain_get_ai_adversary_assessment` | Case-local cited signals, benign alternatives, unknown stages, coverage gaps, and unproven AI/ARTEX attribution. |
| `counterchain_get_expert_assessment` | Bounded deterministic expert cards for one case, with cited rule witnesses, source basis, competing explanations, verification questions, and defensive phase guidance. No ARTEX identity verdict. |
| `counterchain_get_rapid_guard` | Optional paged early behavior leads and repair status from a separate Rapid Guard DB; these are not incident cases and have unknown feed coverage. |
| `counterchain_get_field_parity` | Optional operator-pinned, bounded capture evaluation report; the model cannot select a capture or run replay. Unavailable until a report is configured. |
| `counterchain_get_real_incident_casebook` | Fixed, cited public real-incident summaries and case detail; derived research context, not a verified event stream or ARTEX parity result. |
| `counterchain_get_training_pack` | Fixed, digest-pinned synthetic exercises for Observe through Recover; read-only practice and review data, not fine-tuning or verified ARTEX telemetry. |
| `counterchain_get_public_iocs` | Fixed, digest-pinned Bitrise TLP:CLEAR incident indicators for bounded analyst enrichment; no raw victim logs, automatic blocking, or ARTEX attribution from a match. |
| `counterchain_get_behavior_forecast` | Cited next-observable-stage watches for one case; optional local conditional shares only after 20 eligible earlier observed transitions. No ARTEX/AI probability, ETA, or response authority. |
| `counterchain_get_bitrise_v16_indicators` | Separate digest-pinned Bitrise detailed-report v1.6 indicator index or one ID; 77 research rows, not raw events or automatic blocking input. |
| `counterchain_get_artex_research_catalog` | Digest-pinned 14-source defensive research index or one source, including evidence plane and missing raw-export limits; no remote fetch or raw trace. |
| `counterchain_get_intent_artifact_trace` | Cited, case-local review of contextual `i<N>` markers and observed sequence gaps; source-supplied fields cannot establish ARTEX, an operator, or intent. |
| `counterchain_get_attribution_dossier` | Bounded, case-bound forensic metadata, review history, evidence basis, and separate AI/original ARTEX/BaaRai/intent statuses; unavailable without an operational dossier DB. |
| `counterchain_list_lab_runs` | Bounded list of supplied ARTEX Mirror lab runs when a lab DB is configured. |
| `counterchain_get_lab_run` | One lab manifest, supplied observations, and category summary when configured. |

**MCP stdio:** configure the CyberSentinel harness to launch `counterchain/run_mcp_demo.sh` with the demo incident database already created. It opens that database, an existing lab database, and an existing operational dossier database if present, read-only. MCP offers no ingest or operator method. The model cannot pass a database path, file path, SPL, SQL, or rule through tool arguments.

**HTTPS:** run `counterchain/setup_demo_tls.sh` once, then `counterchain/run_https_demo.sh`. The primary combined package serves CounterChain and optional namespaced BoundaryWatch tools on one custom API at `https://127.0.0.1:8443`: twenty-two CounterChain reads plus six BoundaryWatch reads when its sibling DB is configured, **28 total**. `GET /v1/tools/list` and `POST /v1/tools/call` require the LLM role token; distinct incident, Rapid Guard ingest/repair, lab, dossier, BoundaryWatch policy/sensor/demo ingest, dossier reviewer, approver, and verifier credentials gate writes. HTTPS is a custom REST tool transport; the two MCP processes remain separate stdio read surfaces. Standalone BoundaryWatch can use 8443 instead of the combined service, never at the same time on the same address. See [HTTPS.md](HTTPS.md) for route bodies, limits, and deployment boundaries. The generated certificate is for a localhost demo; use internal PKI in an enclave.

Use either transport or both. Grant the model only read tools: twenty-two CounterChain tools, plus six namespaced BoundaryWatch tools when enabled on combined HTTPS. The expert result is at most 32 KiB and uses fixed inference text with cited IDs; it does not copy log prose into new instructions. The forecast uses cited observations and source-backed watches; any local numeric share is conditional on an observed later stage, not a calibrated ARTEX probability. The intent-artifact trace inspects only contextual marker shapes in cited case fields; a marker or numeric order is not a framework fingerprint. MCP and HTTPS tool responses carry a fixed model-use policy that marks source text and expert cards as review data; this is harness guidance rather than a guarantee of model behavior. Keep all ingest, review, approver, and verifier credentials outside its harness. CounterChain does not call Ollama; CyberSentinel remains the reasoning layer. [MODEL_TOOL_CONTRACT.md](MODEL_TOOL_CONTRACT.md) gives the recommended tool sequence and trust boundary, and [CYBERSENTINEL_PLAYBOOK.md](CYBERSENTINEL_PLAYBOOK.md) is the training procedure.

## Rapid Guard early leads

The optional [Rapid Guard](RAPID_GUARD.md) uses a separate, domain-bound SQLite DB and five fixed early-lead rules for concentrated web, identity, and cloud telemetry. Three original rules are informed by FBI/Microsoft reporting; the five-account auth and session-bound multi-IP thresholds are local defensive hypotheses, not vendor or ARTEX signatures. Its on-time keyed windows do not replay a target's full history per accepted batch. The GUI's **Run synthetic Rapid Guard** button combines the fixed 117-event twin with five invented auth failures: 112 of 122 records qualify and 10 are excluded; it shows four early leads, and replay reports 112 duplicates. Rapid leads are not incident cases, do not prove AI/ARTEX use, and carry `coverage_status: unknown` and `case_engine_sync: not_tracked`. CyberSentinel can read them through `counterchain_get_rapid_guard`; its token has no ingest or repair authority.

The multi-IP session rule requires the approved collector to turn a verified
server-issued session ID into a domain-specific
`hmac-sha256:<64 lowercase hex>` surrogate before Rapid ingest, while keeping
the HMAC secret outside telemetry, CounterChain, and the model. Its source IP
must come from a trusted edge. Rapid Guard rejects raw session IDs by syntax;
the collector must reject client-asserted joins before it produces a
surrogate. See the exact [Rapid Guard intake](RAPID_GUARD.md).

Rapid HTTPS ingest uses a distinct `rapid_ingest` role on `POST /v1/ingest/rapid-events`, accepting only records eligible for those five rules. An unsupported event rejects the entire batch. A late event marks its key `repair_pending` and withholds its leads until a separate `rapid_repair` operator repairs up to ten keys per request. The `rapid-2026-11-30.1` rule-version upgrade marks older keys pending until repaired. The reference has a separate 500,000-event rapid cap and no automatic forwarding to the case engine; a production collector needs approved dual-fanout, durable checkpoints, source health, and divergence monitoring. An earlier rule-version synthetic 100,000-event hot-key probe emitted its first lead in the first 100-event batch (7.04 ms local ingest), with 5.31 ms p95 over 1,000 batches. An earlier exceptional one-key late repair took 11.47 seconds; a held-repair TLS test kept committed `repair_pending` reads responsive, but repair write throughput and shared-worker availability still need mission validation. Neither result is field source-to-lead latency or an enterprise SLO.

The optional `python3 -m counterchain.reported_tempo_probe --events 2900`
generates invented authentication failures at a rate and account count
shaped by a [Microsoft ARTEX incident aggregate](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/).
It is a local first-lead stress probe, not captured ARTEX telemetry, a
continuous campaign-volume view, or a prediction benchmark. The fourth
rapid rule emits one lead per continuous key episode; mission deployment
needs rolling volume/escalation summaries and real feed-to-lead measurements.

## Real-capture parity workflow

[FIELD_PARITY.md](FIELD_PARITY.md) defines how an operator can pin and validate
an inert, labeled field capture and measure Rapid Guard leads and full cases
against its observed stages. The intake accepts normalized telemetry and
provenance metadata only; it does not execute ARTEX or connect to a target.
Capture labels remain operator claims until independently attested. The
current package contains **no verified ARTEX activity capture**, so actual
ARTEX detection parity and source-to-lead latency remain **unmeasured**.
Public incident summaries and the pinned source archives can guide coverage
tests but cannot substitute for event-level, protected sensor records. A
model-facing report, when configured by an operator, must expose bounded
results and misses without giving the LLM a capture path or write authority.
The current private intake allows at most 500,000 events in 512 MiB telemetry
plus a 64 MiB manifest, spooling validated normalized events within 768 MiB
for streamed offline Rapid Guard replay. The complete case engine is marked
unscored above 10,000 events or its one-million-row worst-case budget. This
larger offline ceiling is neither a field throughput measurement nor an
increase to the separate production incident store's 100,000-event cap.
The report's claimed activity ratio scores one operator label × engine ×
expected rule pair at a time; the same rule can count in both engines. It
does not measure field recall or precision without independently verified
ARTEX labels and source coverage.

## Real incident casebook

`counterchain_get_real_incident_casebook` lists four fixed first-party public
accounts and reads cited detail for a supplied `case_id`. The Desktop **Real
Incidents** tab presents the same curated facts. The offline
`python3 -m counterchain.real_incidents` command offers an operator view.
DIVD's forensics support a likely ARTEX assessment; Bitrise provides a
victim-assessed family link; Previdian calls its link moderate confidence;
Eye reports a responder assessment. Each has record gaps and no complete
protected event stream. The packaged asset is digest checked on every read;
these reports guide hypotheses and cannot validate detector recall, a
current incident's attribution, or field speed. See
[real_incidents/README.md](real_incidents/README.md).

## Event contract and source mapping

The incident ingest endpoint accepts batches of 1–100 normalized JSON objects. Each needs a globally unique `event_id` within the DB, RFC 3339 `timestamp`, `event_type`, and `target`; producers should prefix IDs with a source namespace. The original types are `web_request`, `auth`, `cloud_api`, and `sensitive_action`. ARTEX Mirror adds `api_request` and `cloud_capability_check`:

| Type | Additional required fields | Intended source mapping |
| --- | --- | --- |
| `api_request` | `source_ip`, `path`, `session_id`, non-negative integer `record_sequence`, `outcome` | API gateway or Splunk access audit with an approved record sequence mapping. |
| `cloud_capability_check` | `actor`, `action`, `outcome`, `check_kind`; `object_id` for blob test write/delete | Cloud audit operation explicitly mapped to `dry_run`, `arm_validate`, `blob_test_write`, `blob_test_delete`, or `kudu_check`. |

Web, auth, and API-request events require `source_ip`; auth, cloud API, sensitive-action, and capability-check events require `actor`; all types except web requests require `outcome` (`success` or `failure`). Web and API requests need `path`; cloud and sensitive actions need `action`. Optional `user_agent` applies only to web/API requests, `api_version` only to cloud API events, and integer `http_status` (100–599) only to web/API/cloud requests. Where an outcome is supplied, HTTP success/failure must agree with it. These values are source-supplied and do not identify the client software or planning model. Optional provenance fields include `source`, `source_index`, `source_type`, `query_version`, `raw_ref`, and `source_record_sha256`. An approved normalizer must assign types and check kinds from controlled operation mappings, never LLM interpretation of free text. The service validates size and schema, deduplicates equal IDs, and rejects conflicting reuse of an ID.

The FBI-informed rules, two Microsoft-informed hunts, and one cloud progression rule are **analyst leads**, not AI or ARTEX signatures:

| Rule | Fixed witness and join | Important caveat |
| --- | --- | --- |
| `FBI_API_RECORD_SEQUENCE` | Eight consecutive record-sequence values within 60 seconds for the same source IP, session, target, and path. | Normal pagination or authorized export can match; confirm returned records and access policy. |
| `FBI_CLOUD_CAPABILITY_SPREAD` | Four distinct check/action pairs across at least two check kinds within two minutes for one actor and target. | Provisioning or approved testing can match. |
| `FBI_BLOB_TEST_WRITE_DELETE` | Successful `blob_test_write` followed at a strictly later timestamp by successful `blob_test_delete` for the same actor, target, and supplied `object_id` in under one second. | Integration tests can match; verify the supplied object ID in original audit records. |
| `MICROSOFT_CLOUD_API_VERSION_RETRY` | Cloud API HTTP 400 failure followed by HTTP 200 success with a different nonblank API version within 120 seconds for the same actor, target, action, and source. | An approved administrator or integration can correct a version; verify stable resource identity and source records. |
| `MSFT_WEB_PATH_4XX_BURST` | At least 100 distinct web paths and at least 50 explicit HTTP 4xx responses within an inclusive 60 seconds for the same source IP, target, nonblank source, supplied index, and supplied sourcetype. Query strings and fragments do not create distinct paths. | Approved scanning can match; confirm WAF, change, and source context. |
| `CLOUD_CAPABILITY_PRIVILEGE_SECRET_SEQUENCE` | Four allowlisted capability check/action pairs from at least two kinds within two minutes, followed by a successful allowlisted privilege or credential change within 30 minutes, then a successful secret read within 15 minutes. The actor, target, nonblank source, and source index must match. | A legitimate deployment can match. The high-priority lead does not prove AI, ARTEX, access to secret contents, or exfiltration. Confirm the provider audit records and authorization. |

The bundled `demo_fbi_events.jsonl` exercises the three FBI rules, `demo_microsoft_events.jsonl` exercises the API-version rule, and `demo_microsoft_web_events.jsonl` exercises the web hunt. The cloud progression rule is exercised by the fixed defensive twin, offline evaluator, and focused tests. All findings cite supplied event IDs; unobserved stages remain unknown. [Microsoft reported](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/) version changes after ARM HTTP 400 responses in specific investigations. CounterChain's 120-second retry window and exact join are local engineering choices. No rule identifies an AI operator or establishes malicious intent.

Rule version `2026-11-28.10` keeps bounded threshold witnesses for the baseline web, authentication, and cloud bursts: cited first/triggering events and the minimum events needed to prove the local threshold, plus counts of all supplied events and omitted witness events in that first window. The weakly joined `RECON_AUTH_ACTION_SEQUENCE` emits one finding per qualifying reconnaissance episode. It counts matching successful login → first sensitive-action pairs and cites one pair whose matching action is latest. `PRIVILEGE_CHANGE_THEN_DISCOVERY` aggregates 15-minute-linked matching change episodes, counts change → first subsequent read pairs, and cites the first and latest pair. Other pairs are **not individually cited**; the same read may match multiple changes. Those witness IDs are pair-ordered, so use timestamps or the case timeline for chronology. An analyst or model must verify omitted pairs in original audit records before describing them. A rule-version change reopens prior approvals for review. These bounds reduce evidence volume; they do not solve hot-target replay or prove source completeness.

The [offline evaluation](DETECTION_EVALUATION.md) runs **24 synthetic scenarios** in fresh temporary databases, covering the FBI, Microsoft, and cloud progression rules, matched authorized lookalikes, timing and entity controls, and unchanged-version/header-only controls. Authorized lookalikes reuse the same event bytes with only external context labels changed, exposing the limits of telemetry-only interpretation. A separate dossier falsification suite probes false attribution. These tests do **not** measure live performance. Verified original ARTEX samples: **zero**; real-world precision, recall, and AI/ARTEX attribution accuracy are **not measured**. Run the evaluator from the package's parent directory with `PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.evaluation`.

For a bounded local multi-case exercise, run `PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.capacity_probe --cases 20 --batch-size 100` from the package's parent directory. It uses 200 synthetic web events, two ingest batches, a private temporary SQLite DB, and expects 20 distinct cases. The JSON output includes per-batch latency, actual target-history rows loaded, and an exact case-count check on **this host only**. The probe also accepts `--partition-workload independent_targets` or `hot_target` for cloud audit shapes. It has no network traffic, concurrency, production feed, model call, ARTEX specimen, or enterprise throughput claim.

Normal ingestion recomputes complete histories only for targets touched by new events, scopes finding/case reconciliation to those targets, and reads transactionally cached coverage counts. A one-time rule/policy rebuild remains global. This helps feeds spread across targets; one hot target still replays its whole history per batch. [CAPACITY_SCALE_REVIEW.md](CAPACITY_SCALE_REVIEW.md) gives measured 2,000- and 10,000-event distributed/hot comparisons and the production keyed-state gate. The HTTPS adapter accepts at most 32 active connections, with a five-second TLS handshake and 15-second socket I/O timeout. At overload, up to four bounded TLS responders can return `503` `overloaded` with `Retry-After: 1` to prompt clients; extra or silent connections may close. The independent 100,000-event store cap returns `507` `capacity` and rolls back the batch. This is neither durable backpressure nor a high-availability correlator.

The existing CyberSentinel pipelines or an approved adapter should map Splunk access/auth/application-audit searches and cloud audit exports into that contract. Prefix provider IDs with a source namespace, retain the provider event ID and durable source pointer, and version the mapping. Tableau views and notebooks can use sanitized case exports for analysis; they do not establish raw-event provenance or operational approval. KB text and source fields remain untrusted data when supplied to an LLM.

An optional versioned helper, `counterchain.case_envelope` (`schema_version: 1.0`), builds one bounded, read-only `cybersentinel.case_envelope` from a full CounterChain case read or a BoundaryWatch finding read. It imports neither product and creates no API endpoint, cross-service query, case merge, or response action. The caller obtains each record through its domain-bound read API and supplies an independently approved asset mapping bound to that exact product, domain, and case ID. Without that mapping, `asset_ref` stays `null`; source-supplied targets and display names are never treated as trusted asset identity. Evidence references stay source-supplied and unverified, with explicit truncation flags. This gives CyberSentinel a common presentation contract while keeping the two services and their domains separate.

For the web hunt, the supplied nonblank `source` must uniquely identify one collection feed. `source_index` and `source_type` further partition records when present; they do not authenticate a feed. If an adapter reuses the same source/index/type across independent streams, unrelated requests could cross the threshold together. Normalize paths consistently and retain source records for analyst confirmation.

For an offline export, run `python3 -m counterchain.import_events --db /approved/path/cases.sqlite --jsonl /approved/path/events.jsonl --security-domain YOUR_DOMAIN` from the directory containing the `counterchain` package. The importer streams 100-record batches, supports idempotent replay, and reports accepted/duplicate counts. Earlier batches remain committed if a later line fails; correct the export and replay it. File paths and domain are selected by an operator, not by the model.

This prototype does not include a native Splunk/cloud connector or verified producer heartbeat. Operators can configure an expected-feed manifest, and ingesters can supply heartbeats; the coverage tool distinguishes `observed`, `stale`, and `unknown` rather than treating event counts as health. Its separate `storage_capacity` field reports a 100,000-event limit, remaining slots, and a warning from 90,000 events; it does not establish collection completeness. Those records do not authenticate a source or prove complete data-plane logging. Unknown or missing telemetry must not be interpreted as safety.

## Passive ARTEX Mirror lab

The optional `LabStore` is a **separate, lab-only SQLite database**. An ingest identity supplies a manifest with run/scenario IDs, `source_kind` (`synthetic` or `lab_sensor_supplied`), source revision, collector and authorization references, UTC start/end, 1–32 declared scope targets, observation count, and SHA-256 of the canonical supplied observation list. It accepts 0–256 observations per run. Each observation has an ID, UTC time, one of eight fixed categories, actor, in-scope target, outcome, source reference, and source-record digest. Unknown categories, out-of-window times, and out-of-scope targets are rejected. An equal run ID replays only with identical content.

The capture digest checks **internal consistency of the supplied JSON**, not collector identity, capture authority, or source authenticity. `authorization_ref`, `collector_id`, `source_ref`, and source-record digests are supplied assertions. “Observed” means a category appears in that run; “unknown” means it does not appear in the supplied trace. Profile stage/category links are training hints, not completed-stage verdicts. Lab runs cannot write production incident events or confer response authority.

The static nine-stage profile cites [FBI IC3 FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf) by human PDF page. It carries no automatic IOC blocklist. Historical IPs and common model endpoints need current corroboration before any human-approved response. The [original author's public notice](https://github.com/Autumn-27/Autumn-27/blob/main/README.md) and [BaaRai's community continuation](https://github.com/BaaRai/ARTEX) are provenance references, not verified software inputs. ScopeSentry and AI-Infra-Guard are adjacent design references, not runtime integrations. No offensive framework code is loaded or executed by the defender.

## Offline signed feed intake

`counterchain.signed_feed_batch` is an **operator-side importer**, separate from the model tools. It verifies a bounded batch (1–100 events) using HMAC-SHA-256 and a private, approved per-feed policy and key **before opening the case DB**. The policy fixes security domain, feed ID, `source`, index, sourcetype, and mapping version. Each event ID must start with its feed ID and include matching source fields, query version, raw reference, and source-record digest. Files must be regular and private under mode `0700` directories; duplicate JSON keys are rejected. A failed MAC or mapping rejects the entire batch. Successful output reports counts only, without another feed's case IDs. Run `python3 -m counterchain.signed_feed_batch --db /approved/private/cases.sqlite --feed-policy /approved/private/feed-policy.json --key-file /approved/private/feed.key --batch /approved/private/batch.json` from the package parent after provisioning the collector, key, and policy through an approved offline channel. The HMAC proves possession of the feed key and binding of the submitted JSON, **not** the underlying Splunk/cloud record origin, collector authorization, or data completeness.

## Optional inert source vault

`counterchain.artex_source_vault` can copy an **operator-supplied local source tree** into a new private, byte-preserving vault without importing or executing it. `copy-local` requires a claimed family, revision claim, source reference, and security domain; its output and manifest retain those as **unverified claims**. It rejects symlinks and special files, bounds paths/files/total bytes, and records file SHA-256 values. `verify` rehashes the copy and rejects added or altered files. A built-in offline SCA inventory parses selected Go, npm, Python, Dockerfile, and Compose manifests and flags dependency or build patterns for human review. It uses no CVE database and cannot certify safety. `summary` exposes metadata only; `plan-lab-handoff` emits an inert record, not approval or an execution token. Run `python3 -m counterchain.artex_source_vault --help` for the exact local command contract. A copied source tree remains outside the running defender and must never be granted model execution authority.

For read-only CyberSentinel context, an operator may repeat `--artex-source-vault SOURCE_ID PATH MANIFEST_SHA256` at MCP or HTTPS startup for up to eight private vaults in the configured domain. The SHA-256 must be retained independently of the vault. Startup rehashes the copy; the model tool with no arguments lists fixed IDs, and with `{"source_id":"..."}` returns a **cached** bounded summary of counts, hashes, extension counts, static SCA flags, and unverified family/revision claims. It returns no source bytes, file paths, URLs, or executable. A configured copy is limited to 10,000 files and 256 MiB for this shared model view. Changes require an operator reverify/restart; model reads never rehash the tree. Startup integrity and dependency inventory do not authenticate the original author or certify a safe artifact.

The optional `CITADEL-ARTEX-static-sources/` archive is a **separate sibling** of the main program bundle. It carries the inert historical ARTEX and BaaRai source tars, copy/SCA reports, tree-comparison record, and offline verifier at its root with its own `SHA256SUMS` manifest. The main program bundle contains **none of these files** and needs none to run. Verify the two packages independently; never overlay the source archive onto the verified program tree. From the optional archive root, run `python3 verify_copies_offline.py` to rebuild both pinned Git tree IDs without network access, extracting the inner tars, or executing source code. The independent tree check found all 600 historical and 1,014 BaaRai source paths and Git blob hashes matched fresh public tree APIs, with no missing or extra source files or truncated tree. These checks did **not** verify Git history, dependency closure, built images, original-author identity, or malware absence. The inner tars' members are root-relative, so any authorized inspection must extract into a **new empty isolated directory**, never over CounterChain or mission host files. The optional demo vaults live under `counterchain/data/artex_sources/historical_e6ec` and `counterchain/data/artex_sources/baarai_v0_7_0`; the launch scripts enable metadata reads only when those private directories exist and their fixed expected manifest digests match. These **mutable vaults are excluded** from the immutable program-package allowlist. No source code bytes are returned to the model.

## Evidence-gated ARTEX identity dossier

The optional `AttributionDossierStore` accepts only bounded metadata: an existing case ID, observation and collection times, a fixed artifact kind and claimed family, opaque source/custody references, source-record SHA-256, and an artifact digest or run ID where applicable. It never accepts source code, an executable, payload, command, URL, or model prompt. HTTPS has separate `dossier_ingest` and `dossier_reviewer` roles; the model has only `counterchain_get_attribution_dossier`. Case existence and security-domain binding are checked before each write or read. Keep the dossier file separate from the incident and lab files.

Published default headers (`artex-enrich/*`, `norma/*`), `artex-probe-*` files, `ArtexProbe` accounts, vendor names, and version tags are **context hints** that an adversary can rename or imitate. They never elevate attribution. A pair of independently collected and separately reviewed agent-run and model-API records with a matching run ID can yield only `reviewer_attested_tool_use`; a matching endpoint artifact and supplier build attestation for the **BaaRai fork** can yield only `reviewer_attested_lineage`. The service records the reviewers' claims and consistency, not raw-record verification, signatures, collector trust, or authorization. **Original ARTEX and malicious intent remain `unproven` in every dossier** because no authenticated original reference artifact is available here. The GUI's separate synthetic dossier illustrates these gates; its simulated attestations must not be presented as verified field evidence. See [ARTEX_VALIDATION_REPORT.md](ARTEX_VALIDATION_REPORT.md) and [DETECTION_EVALUATION.md](DETECTION_EVALUATION.md).

## Authority and deployment boundary

- **Observe/Detect:** deterministic rules create review leads with supplied event IDs and caveats. The case lens and lab summary keep unobserved stages or categories unknown. Findings do not establish ARTEX or AI attribution, compromise, or data theft.
- **Protect:** case cards identify controls to check. They require trusted posture evidence before becoming factual control-gap findings.
- **Respond:** the operator route records approve/reject on a predefined card. It never blocks an IP, revokes a token, runs a playbook, or reaches an external system.
- **Review binding:** a decision must include the displayed card's proposal revision and key. A changed case rejects a stale approval and requires a fresh review.
- **Recover:** a separate verifier records five positive or failed post-decision checks. `recovery_attested` means the checks were recorded by an operator, not independently verified by a telemetry connector.

Isolate **each security domain with its own process set, incident database, lab database, dossier database, and credentials**. The lab DB has its own `lab-` domain binding; the operational dossier binds to the case domain. The GUI synthetic dossier instead binds to `synthetic-lab` and is excluded from the model read path. No database should be shared across mission/classification boundaries. This SQLite correlator replays affected target histories after each accepted batch, so a hot target remains costly. The combined Python HTTPS server has a 32-connection worker cap and timeouts, but 32 slow clients can still exhaust its slots; a `503` response is not guaranteed for every overloaded client. These are bounded pilot components, not high-availability enterprise services. Production work includes trusted feed provenance and health, per-person collector and reviewer identity, verified artifact custody, durable keyed processing and backpressure, a rate-limiting front gateway, independently checked recovery evidence, reviewed SOAR execution, and resilience tests. [DESIGN.md](DESIGN.md) gives the target service topology and pilot sequence.

The Desktop demo keeps SQLite databases and demo TLS material under its application `data/` directory. Use synthetic data there. Mission deployments need approved private storage outside a user-visible Desktop tree, restrictive ownership and ACLs, encrypted backups and retention, and an enclave secret manager for credentials. The package's integrity manifest excludes mutable data; it does not protect case records or token files from local tampering.

An airgapped deployment requires host-level egress controls and internal PKI, DNS/NTP, package, and update services. The code makes no public network calls, but the host's network policy establishes isolation.

Run the local boundary checks from the package's parent directory with `python3 -m unittest discover -s counterchain/tests -v`. See the validation report for the final source and installed counts. These tests establish local contracts, not field detection accuracy.
