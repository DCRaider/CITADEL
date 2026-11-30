# ARTEX Mirror detection evaluation

Run from the directory containing `counterchain/`:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.evaluation
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.evaluation --json
```

The evaluator creates a new temporary CounterChain database for each of 24
synthetic scenarios. It does not connect to Splunk, cloud services, ARTEX, or
an LLM. It checks the case count, exact behavior rule IDs, cited event IDs,
rule version, unknown feed coverage, unproven ARTEX attribution, and that
unsupported identity, vendor, and artifact stages stay
unknown.

| Scenario group | Result on 28 Nov 2026 | What it establishes |
| --- | --- | --- |
| Routine baseline | No FBI finding; no case | The supplied routine fixture did not meet local thresholds. |
| Rapid sequential API requests | One cited API rule finding | The local sequence rule responds to an FBI-described behavior. |
| Same bytes labeled authorized pagination | The *same* API rule finding | Event shape cannot reveal the missing authorization context. |
| Eight failed API lookups | API rule finding | Request enumeration does not prove any record was returned. |
| Slow or split-session API controls | No FBI finding | Time and session joins matter to the local rule. |
| Cloud capability probes and same-object blob pair | Two cited FBI rule findings | Cloud check diversity and a source-supplied same-object write/delete pair meet the local windows. |
| Same bytes labeled approved deployment | The *same* two findings | An approved integration test can be indistinguishable in this normalized telemetry. |
| Different-object blob and one-kind cloud controls | No FBI finding | Object identity and check-kind diversity prevent those two false joins. |
| Capability checks, privilege change, then secret read | One cited cloud progression finding plus the capability-spread finding | A fixed operation allowlist and exact actor, target, collector, and source-index join find an observed three-stage sequence. The sensitive change and read must succeed at strictly later times. |
| Same multi-stage bytes labeled approved deployment | The *same* cloud progression findings | Authorization cannot be inferred from the supplied event shape. |
| Three-check, split-collector, or split-actor progression controls | No cloud progression finding | The four-pair threshold and source and actor joins block unsupported multi-stage correlation; other narrower findings may still appear. |
| Cloud API version correction after HTTP 400 | One cited Microsoft-informed retry finding | A source-grounded adaptive-retry shape is recognized without an AI verdict. |
| Same bytes labeled authorized integration | The *same* retry finding | Outcome and speed cannot reveal approval context. |
| Unchanged API version and reported header alone | No corresponding finding or case | A version change is required; a spoofable header alone does not open a case. |
| One-minute web burst with 100 distinct paths and 50 HTTP 4xx | One cited Microsoft hunt finding | The source/index/sourcetype/IP/target/time-bound hunt responds to the published path/error pattern. |
| Same web bytes labeled approved scanner | The *same* web hunt finding | A sanctioned scan can be indistinguishable from adversary probing in these fields. |
| 99 paths, 49 errors, or split WAF source | No Microsoft web hunt finding | Each required count and source grouping matters; the generic web-path rule may still open a case. |

All 24 scenario contracts passed. The five authorized lookalikes use **identical
event bytes** to their suspicious-pattern counterparts; only the evaluator's
external context label differs. This is a deliberate falsification test for
overclaiming: CounterChain correctly emits a behavior lead in both situations
and does not claim malicious intent, AI use, or ARTEX attribution.

The current baseline burst rules cite a bounded threshold proof and report
full first-window counts from supplied normalized events, including the
number omitted from the witness. `RECON_AUTH_ACTION_SEQUENCE` emits one
finding per recon episode, counts every matching successful login → first
sensitive-action pair under its weak source-IP/target join, and cites one pair
with the latest matching action. `PRIVILEGE_CHANGE_THEN_DISCOVERY` emits one
finding per 15-minute-linked matched-change episode, counts every matching
change → first subsequent read pair, and cites the first and latest pairs;
one read may match multiple changes. Omitted pairs are not individually proved
by the returned evidence IDs; verify them against original records. The
privilege witness is ordered by pair, which need not be timestamp order;
use the case timeline for chronology. Rule
version `2026-11-28.10` forces a policy rebuild and invalidates stale approvals.
This change bounds model-facing evidence, not hot-target replay or field
detection accuracy.

The separate deterministic expert system reads those cited findings and
returns bounded `inference_cards` with fixed source-basis labels, a competing
authorized explanation, and verification questions. Its `attribution` fields
remain unproven. Focused tests check missing citations, truncated evidence,
untrusted log text, and the bounded output; they do not turn synthetic rule
matches into a measured ARTEX detection rate. The current 24-scenario
evaluator remains a detector contract test, not an expert or field-accuracy
benchmark.

The [FBI advisory](https://www.ic3.gov/CSA/2026/261113.pdf) motivates the
first three behavior families. The
[Microsoft exposed-secrets investigation](https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/)
documents API-version corrections after HTTP 400 responses. The eight-request,
four-check, 60/120-second, and under-one-second thresholds are CounterChain
engineering choices; they are not FBI thresholds or ARTEX signatures. The
cloud progression rule adds four allowlisted check/action pairs across two
kinds within two minutes, followed within 30 minutes by an allowlisted
successful privilege or credential change and within another 15 minutes by
an allowlisted successful secret-read operation. It requires the exact actor,
target, nonempty collector, and source index across those records; control and
data audit source types may differ. A `GetParameter` call alone is deliberately
excluded because this schema does not establish that it returned a secret.
These windows and mappings are local review choices, not a source-defined
ARTEX sequence. The [static source trace](ARTEX_SOURCE_TRACE.md) found no
hard-coded cloud probe-to-secret-read program in either retained tree.
The
100-path/50-client-error one-minute web hunt comes from
[Microsoft's 25 November defender guidance](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/);
our source/index/sourcetype/IP/target and explicit HTTP status requirements limit unsupported
joins. The
fixtures are synthetic, not captured ARTEX
traffic. **Verified original ARTEX samples: zero. Real-world precision, recall,
and ARTEX/AI attribution accuracy: not measured.**

An earlier rule-only capacity check processed 100,002 in-memory synthetic
cloud events and emitted one bounded witness in 0.095 seconds on this host;
this was an algorithm smoke check, not the service's sustained ingest rate.
Normal SQLite ingest now recomputes full history only for targets touched by
new events and maintains cached coverage counts. In a separate 10,000-event
synthetic cloud probe, 1,000 targets loaded 10,000 detector rows while one
hot target loaded 505,000; the store still caps retained events at 100,000.
See [CAPACITY_SCALE_REVIEW.md](CAPACITY_SCALE_REVIEW.md) for host-local timing,
overload behavior, and limits. Durable keyed state, queues, and labeled field
evaluation remain prerequisites for enterprise throughput and accuracy
claims.

The dense cloud privilege-follow-up rule was also microbenchmarked directly
on 10,001 synthetic events: its indexed version took 0.022 seconds versus
0.624 seconds for the prior direct rule run, with the same evidence IDs.
This is **rule function time**, not SQLite ingest, HTTPS latency, model
analysis, or a field detection rate. Separately, optional Rapid Guard has
five fixed keyed early-lead rules and a repeatable 100,000-event hot-key
probe. Its first local lead appeared in batch one after 7.04 ms of ingest;
p95 batch was 5.31 ms on this host for the earlier rule version `.2`. Rapid leads have unknown feed coverage,
remain separate from cases, and can be withheld for late-key repair. See
[RAPID_GUARD.md](RAPID_GUARD.md) for the exact narrow input, repair, and
benchmark limits.

Before mission deployment, evaluate approved real logs with labeled
authorization/change context, source-side object and session identity,
representative benign activity, healthy feed coverage, and analyst review.
Keep case detection, malicious-intent assessment, and tool attribution as
separate judgments. A model may explain the evidence and propose validation
queries, but cannot turn tempo or a rule ID into proof of an AI adversary.

The optional [field parity workflow](FIELD_PARITY.md) accepts a bounded,
digest-pinned, operator-labeled JSONL capture and replays it through temporary
Rapid Guard and incident stores. Its report separates observed lead/case
matches, expected-rule misses, controls, unknown labels, provenance claims,
and local replay time. It does not measure field precision, recall, or
source-to-lead latency without independent ARTEX ground truth, source
coverage, and trusted collector clocks. Public ARTEX articles and the bundled
source trees do not contain a complete, authenticated event-level capture.
**Real ARTEX parity status remains `not_established`.**

## Forensic attribution falsification

Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest counterchain.tests.test_attribution_evaluation -v` to exercise nine additional
synthetic dossier tests. A spoofed HTTP header, unreviewed run/model records,
missing custody checks, one shared reviewer, mismatched fork digests, or
cross-case records cannot support tool-use or original ARTEX attribution.
Two independently collected and separately reviewed run/model records with
the same run ID yield only `reviewer_attested_tool_use` for AI use. A matching
reviewed BaaRai build and endpoint digest yields only
`reviewer_attested_lineage` for that fork. An `original_artex` claim remains
`unproven` even when a synthetic artifact pair is reviewed; there is no
authenticated original reference build in this package. Malicious intent
remains unproven even for an attested tool-use pair, because approval and
operator context are separate evidence.

These tests validate the code's claim boundaries. The service records reviewer
attestations but does not fetch raw artifacts, verify signatures, prove chain
of custody, or identify a real operator. Production analysts must perform
those checks outside the model-facing read path.
