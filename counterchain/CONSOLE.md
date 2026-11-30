# CITADEL data console

CITADEL's data console is a local operator interface to the existing
CounterChain detector. It accepts an **operator-selected, authorized export**,
normalizes its records through fixed mappings, runs the existing behavioral
rules, and displays the resulting case and coverage reads. It does not
connect to Splunk, Tableau, a cloud tenant, an LLM, or ARTEX on its own.

## Start and analyze

1. Extract the combined archive. On tested Linux, run `START_CITADEL.sh` from
   its `CyberSentinel-CounterChain` folder. It starts a loopback server and
   opens the console in your browser. Keep its process running while using
   the console. The equivalent operator command is
   `python3 -m counterchain.console_server` from the package folder.
2. Click **Choose export** for a local JSONL, JSON, or CSV file. Choose the
   **format** and one explicit **profile**: `normalized`, `splunk_web`, `splunk_auth`, or
   `aws_cloudtrail`. Assign a short feed ID that you can recognize in the
   source-count display. The console bounds one upload to 8 MiB and 10,000
   rows when you click **Import and analyze**. If mapping fails, it returns
   row numbers and fixed error codes without displaying rejected raw text.
3. Inspect the imported corpus count, event types, sources, time range, and
   coverage warnings. Open a behavioral case for its rule findings, cited
   event IDs, source-supplied evidence references, expert hypotheses,
   authorized lookalikes, model brief, and **Next-action forecast** tab. That
   tab gives evidence-linked next-observable-stage watches with public source
   links and required feeds. The **AI/ARTEX assessment** tab also has an
   **Intent artifact trace** section for cited contextual `i<N>` fields,
   observed order/gaps, and explicit unproven attribution. Its synthetic demo
   reports no contextual marker in cited events. A quiet or missing feed remains
   **unknown coverage**, never evidence that an attack stopped.
4. Open **ARTEX research desk** for the published Bitrise incident summary,
   its pinned preliminary TLP:CLEAR IOC catalog, the separate 77-indicator
   detailed-report v1.6 JSON catalog, and an expandable 14-source provenance
   ledger. The ledger distinguishes source code, victim reports, operator
   context, model-endpoint submissions, and defensive tests, including raw
   export availability. Neither Bitrise catalog is a raw event dataset. For
   the latest imported batch, the
   console also shows bounded **exact-field, publisher-time-window overlap**
   for fixed IP, actor, and user-agent indicator types. It never executes
   published regex, substring, path, or log-text patterns. These entries are
   external research context. An overlap is not a behavioral case, imported
   victim telemetry, detector ground truth, or an automatic block decision.
   **Load synthetic dataset** is a separately labeled
   invented scenario for illustrating rules when no export is available.

The default console stages a fully mapped import in a fresh private SQLite
store and promotes it only after the complete ingest succeeds. An import after
the synthetic demo starts an imported-data corpus instead of mixing the two.
Source labels and raw-reference digests come from the submitted export; the
console does not authenticate the collector or prove full sensor coverage.

The forecast abstains when cited case evidence cannot establish an ordered
current stage. Its synthetic demo shows source-backed watch hypotheses and
**no numerical next-stage estimate**. For imported cases, numerical
conditional shares and Wilson intervals require at least 20 prior observed
later-stage transitions from distinct stable entities in the same domain;
the service considers at most 48 earlier completed cases. These shares
describe *which cited stage followed, among cases where another stage was
observed*. They do not estimate whether a transition will occur, when it will
occur, AI/ARTEX identity, or a response decision. [MODEL_TOOL_CONTRACT.md](MODEL_TOOL_CONTRACT.md)
defines the model-facing read and abstention boundary.

## Mapping profiles

| Profile | Required source fields and output | Important limit |
| --- | --- | --- |
| `normalized` | CounterChain's six-type event contract: `event_id`, RFC 3339 `timestamp`, `event_type`, `target`, and the type-specific fields in [README.md](README.md#event-contract-and-source-mapping). | `source` is bound to the selected feed ID: an absent source is filled; a different one is rejected. The operator remains responsible for provenance. |
| `splunk_web` | `_time`/`timestamp`, client IP, target host, URL path, HTTP status, index and sourcetype become `web_request` records. | HTTP path/error behavior is a lead; the mapping does not identify the client or ARTEX. |
| `splunk_auth` | Time, client IP, target, user, and a fixed success/failure result become `auth` records. | Unknown result words fail mapping; source labels remain supplied. |
| `aws_cloudtrail` | `eventID`, `eventTime`, `userIdentity`, `eventName`, and a single resource ARN or `recipientAccountId` become `cloud_api` records. | Without one resource ARN the adapter assigns a record-specific unresolved target, so those rows cannot form a multi-event resource sequence. Service labels in `sourceIPAddress` do not become IPs. Free-text operations do not become `sensitive_action` or `cloud_capability_check` without an approved provider mapping. |

The adapter handles a Splunk JSON `results` array and common JSONL/CSV export
forms. It rejects ambiguous aliases, duplicate JSON keys, invalid timestamps,
oversized rows, and unsupported schema values. It does not execute searches,
queries, scripts, indicators, or source-supplied instructions. A fixed mapping
can miss or misclassify provider-specific activity; inspect the original
records and approve production mappings outside the model.

## CyberSentinel tool boundary

The browser console is a local **operator ingest surface** on a random
localhost port. The CyberSentinel harness instead uses CounterChain's
separate, read-only MCP stdio tools or the authenticated HTTPS tool API on
port **8443**. The console's model-brief panel uses the same case-brief
builder, but its default temporary store is **not automatically connected**
to the harness. The overview exposes the current store path, security domain,
and lifetime so an operator can understand that boundary. Each successful
default-mode import can swap the temporary DB path; an already running model
read process would need an operator restart/reconfiguration before seeing it.

For an approved persistent case store, start a **read-only console view**:

```sh
python3 -m counterchain.console_server \
  --db /approved/private/cases.sqlite --security-domain YOUR_DOMAIN
```

In this mode, **Import and analyze** and **Load synthetic dataset** are disabled.
The separately authenticated operator pipeline ingests that approved DB;
the CyberSentinel MCP or HTTPS read process can be configured for the **same
DB and security domain**. The console then presents the exact cases those
read tools can expose. Never give the model browser import permission or
operator ingest, approver, verifier, or response credentials.

CyberSentinel can separately call `counterchain_get_public_iocs` through
MCP or HTTPS 8443. That read tool returns only a fixed, digest-pinned index
or one Bitrise indicator; it does not run a query, perform matching, or
change a rule. The console's overlap result stays on the operator side.
`counterchain_get_bitrise_v16_indicators` reads the separate pinned 77-row
research catalog; it does not expand the console's automatic v1.0 overlap.
`counterchain_get_artex_research_catalog` reads the pinned 14-source index or
one source with provenance and limits. Neither tool fetches a URL, returns
raw incident logs, or provides response authority.
CyberSentinel can also call `counterchain_get_behavior_forecast` for the same
case through MCP/HTTPS. It returns cited current-stage evidence, public-source
watch hypotheses, cohort counts, and an explicit abstention or statistical
scope. The model cannot choose its reference cohort or invoke response actions.
`counterchain_get_intent_artifact_trace` returns a bounded, cited review of
contextual `i<N>` marker shapes in one case. It reports observed sequence
gaps and ambiguity without joining cases or claiming the marker is an ARTEX
fingerprint. Names and paths are source-supplied; rising numbers do not count
unseen tasks or prove the framework, operator, AI model, or intent.

The console binds only to `127.0.0.1` with a per-process browser session
token and does not enable CORS. Its default private temporary SQLite corpus
is removed when the process stops. This is a local analysis reference, not a
multi-user SIEM, durable queue, high-availability service, or production
authorization gateway. The live Python/SQLite path is tested on Linux.
The separately downloadable ARTEX static-source archive is optional research
material and is not needed by the console, detector, or model tools.
The supplied macOS `.command` launcher has not been tested on macOS. Windows
live analysis awaits tested ACL-based private storage; `OPEN_DEMO.html`
remains a static presentation on Windows.

## Published ARTEX data boundary

Bitrise's [first-party incident report](https://bitrise.io/artex-incident-report)
and [public security advisory](https://bitrise.io/security-advisory-november-2026)
describe dated observations. The preliminary 48-row IOC CSV used for the
bounded console overlap is digest pinned, read-only, and labeled TLP:CLEAR.
The separate detailed-report v1.6 JSON contains 77 indicators, not 77 events.
The advisory is preliminary;
its 8,725 cloud audit entry count is an aggregate, and the full records were
not published for replay here. Indicator matches, shared headers, or rates
cannot by themselves establish that an imported case used AI or ARTEX.
Check Point's selected operator database excerpts, Amazon MadPot's submitted
inference requests, Unit 42's request-pattern narrative, and Wiz's paired
but unpublished logs add context without a reusable raw defender trace. The
ThreatDefence GitHub PCAP is explicitly synthetic test traffic. See
[PUBLIC_ARTEX_DATA_REVIEW.md](PUBLIC_ARTEX_DATA_REVIEW.md) for citations and
the exact replay-eligibility boundary.
