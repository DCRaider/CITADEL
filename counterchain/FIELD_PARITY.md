# ARTEX field parity validation

**Status: no verified ARTEX capture is bundled.** This workflow tests
CounterChain and Rapid Guard against an operator-supplied, labeled telemetry
capture. It does not run ARTEX, contact a target, identify an unknown actor,
or establish parity from the bundled synthetic demo. Public reporting and
source-code inspection shape hypotheses; neither supplies the event-level
ground truth needed to measure field detection.

## What parity means

An ARTEX-enabled adversary may move faster than a full incident-correlation
cycle. Measure the defender's **first actionable, cited lead**, the later
correlated case, and the adversary's next independently observed stage on
the same authorized capture. Keep these clocks distinct:

| Clock | Meaning | Required evidence |
| --- | --- | --- |
| Event time | When the source says an action occurred. | Original WAF, API, identity, cloud, or endpoint record and a documented clock policy. |
| Sensor receipt | When a trusted collector first received that record. | Protected collector timestamp, producer identity, queue checkpoint, and clock-skew bound. |
| Defender lead | When Rapid Guard committed a cited early lead. | Ingest receipt and lead ID/rule version in the defender audit. |
| Case availability | When full CounterChain correlation exposed a reviewed case. | Case revision and associated cited records. |
| Next adversary stage | When an independently labeled harmful step occurred. | Authorized exercise controller record or corroborated incident evidence. |

The operational question is whether a useful lead arrives **before** the next
stage in each representative scenario. A ratio of local replay time to a
published model speed is not a parity measurement. Source event times alone
cannot measure sensor, queue, network, model, or analyst delay. Local replay
timings belong in a separate `local_replay` category and must not be labeled
end-to-end detection latency. Prospective prediction requires held-out,
independently labeled sequences and a declared next-stage horizon; the current
rules produce behavioral leads, not a validated forecast of ARTEX intent.

## Evidence needed for a real assessment

An operator should preserve a capture in approved private storage, outside
the Desktop demo's mutable `data/` directory:

1. A scoped authorization or incident collection record, plus the claimed
   ARTEX build/revision and an independently reviewable basis for the label.
   An unsigned fork name, user-agent string, README, or analyst hunch is a
   claim. A hash binds bytes but does not authenticate an operator or prove
   which program generated activity.
2. Raw protected source records and stable pointers for WAF/web, API gateway,
   identity, cloud control and data-plane, and relevant endpoint feeds. Record
   each feed's owner, mapping/query version, coverage interval, missing-data
   period, and collection lag. Export only the bounded normalized fields
   needed by CounterChain, with source references and original-record hashes.
   For the session-bound Rapid rule, the approved adapter must replace a
   verified server-issued session ID with a domain-specific
   `hmac-sha256:<64 lowercase hex>` surrogate and derive source IP at a
   trusted edge. Keep its HMAC key outside the capture and this service.
3. An event-level timeline with source event time, trusted collector receipt
   time if available, producer sequence/checkpoint, and explicit duplicate or
   late-arrival markers. Document clock skew; do not infer sub-second ordering
   from sources that lack that precision.
4. Ground-truth episode labels and expected observables, including at least
   one authorized lookalike and clean control. Label the ARTEX basis, known
   stage boundaries, uncertainty, and any source gaps independently of
   detector output. Hold out captures used for threshold tuning from those
   used for acceptance.

Only inert JSON/JSONL and attestations cross this intake boundary. Never
include an executable, Docker image, credential, exploit payload, live target
address, or model prompt in a capture. Any original ARTEX source remains in
the separate inert reference archive and is not imported by the defender.

### Bounded capture contract

`counterchain.field_trace.load_field_trace(manifest_path,
expected_manifest_sha256=..., security_domain=...)` accepts one private
manifest and its sibling JSONL file. The operator supplies the 64-character
manifest digest independently. The files must be regular `0600` files in a
`0700` directory; symlinks and path traversal are refused. The manifest may
be at most 64 MiB, telemetry at most 512 MiB, and each line at most 16,384
bytes. Intake is limited to 1–500,000 events and 1–64 labels. Validated
normalized events spool to a private temporary file with a 768 MiB ceiling;
the evaluator reads that spool in batches. Admission and replay still need
adequate local disk, SQLite capacity, and mission-specific load testing.
The programmatic `FieldTrace.events` convenience view rejects captures above
10,000 events; use `replay_batches()` for the admitted larger range.
For enclave use, set `TMPDIR` to approved private encrypted local scratch
and budget space for the spool and Rapid SQLite store. The spool holds
normalized sensitive telemetry only for the evaluation lifetime and closes
when `evaluate_manifest` exits; unlinking its name does not encrypt its bytes.

The manifest has exact `schema_version: "1.0"`, `capture_id`,
`security_domain`, safe basename `telemetry_file`, `telemetry_sha256`,
`event_count`, `collection`, and `labels` fields. `collection` records exact
`source_system`, `collector_id`, `mapping_version`, `collection_ref`, and
`clock_basis` (`none` or `collector_receipt_utc`). A label records exact
`label_id`, `kind` (`artex_activity`, `authorized_control`, or `unknown`), a
nonoverlapping set of `event_ids`, `expected_rule_ids`, and `basis_ref`. The
declared labels must cover every event; expected rules are restricted to the
reviewed case-engine or Rapid Guard rule IDs. Each normalized event must include a
nonblank source, raw source reference, and source-record SHA-256. For clock
basis `none`, JSONL lines are event objects. For `collector_receipt_utc`,
each line is an exact `{ "event": ..., "received_at": ... }` envelope.
The digest and supplied hashes establish consistency with the operator's
pin. They do not authenticate the collector, ARTEX label, or original record;
the validator reports `digest_pinned_operator_claim`.

## Offline operator workflow

The operator, not CyberSentinel's model, selects the capture and separately
retains its manifest SHA-256 through an approved channel. The intake validates
that manifest, the pinned JSONL digest/count, bounded schema, domain, and
private file paths before replay. The parity runner uses temporary,
domain-bound stores and returns a bounded report of observed leads, case
findings, missed expected rules, controls, timing, and provenance status.
Failed validation produces no parity verdict. Replaying a capture does not
modify production incident or Rapid Guard databases.

From the combined package parent, the operator can run:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.field_parity \
  --manifest /private/capture/manifest.json \
  --manifest-sha256 INDEPENDENTLY_RETAINED_SHA256 \
  --security-domain APPROVED_DOMAIN \
  --output /private/reports/field-parity.json
```

The output file must be new and in a private service-owned directory. The
command returns both its canonical report digest and exact-file digest; the
operator pins the latter for the model read. `--batch-size` is an optional
integer from 1 to 100 (default 100). Rapid Guard can replay at most 500,000
events from one admitted capture. The full case engine is **not evaluated**
above 10,000 events or its one-million-row worst-case replay budget; such
rules are marked unscored rather than missed. At most ten late Rapid keys are
repaired in one offline pass. Further pending keys remain unscored.

The current evaluator always reports provenance as
`digest_pinned_operator_claim`, ARTEX identity as `unverified`, and parity as
`not_established`. Independent lab attestation by an exercise controller and
capture owner, or incident corroboration through protected records and a
separate investigation, are **future external review gates**. This program
does not emit those statuses or turn either into `original ARTEX proven`.
The defender's behavioral rules can match authorized tools and other frameworks.

A local synthetic high-volume check admitted 496,000 invented authentication
events, replayed them through one Rapid Guard store in 40.3 seconds, and
reported one lead. The process peak resident set was 392,368 KiB on that
development host. The full case engine was correctly unscored above its
budget. This checks bounded offline intake and replay at that workload;
it does not include sensor, queue, HTTPS, model, or analyst time and says
nothing about field ARTEX parity or an enterprise service-level objective.

The replay report marks `event_order: supplied_collector_arrival_order` only
when the admitted envelopes carry `collector_receipt_utc`; without that clock
basis it marks `supplied_event_time_order`. Neither value certifies the
collector's clock or deployed ingest path. The report's per-label `episode_last_input_event`,
`rapid_first_lead_after_input_event_upper_bound`, and
`rapid_lead_before_episode_end` compare an offline replay's input-order batch
boundary with the **operator-claimed** end of that label's episode.
`claimed_activity_labels_with_early_rapid_lead` counts claimed activity labels
where a lead appeared before that boundary. These numbers show an early-warning
opportunity in a replay. They do not establish real ARTEX identity, predict a
next stage, or measure deployed source-to-lead latency. Optional collector
receipt timestamps support only a source-to-collector observed-lag calculation,
subject to independent clock trust; the evaluator does not measure field
source-to-lead time.

The report's `claimed_activity_engine_rule_pair_detection_ratio` divides
`claimed_activity_engine_rule_pairs_detected` by
`claimed_activity_engine_rule_pairs_scored` for operator-claimed activity
labels. One pair is one label, one engine, and one expected rule; the same
rule can count once in Rapid Guard and once in the case engine. Unsupported,
unobservable, or unscored pairs are excluded. The model read nests these
values under `claimed_activity_engine_rule_metrics`. This is a ratio against
unverified labels, not measured field recall or precision.

The optional CyberSentinel report read tool is an operator-pinned, bounded
**result view**. It must never accept a model-selected file path, execute
content from the capture, return raw log prose, grant ingest authority, or
turn a miss into a “safe” conclusion. The model may summarize cited results,
uncertainty, and follow-up evidence requests; a human controls any response.
An operator configures it with paired `--field-report ABS_PATH` and
`--field-report-sha256 SHA256` flags on MCP or HTTPS, or the optional
`field_parity_report: {"path": "...", "sha256": "..."}` operator config.
The report must be a private regular file of at most 256 KiB in a `0700`
service directory. The service rechecks its full-file hash and security
domain on each read, then exposes at most 32 KiB of aggregate metrics and
misses through `counterchain_get_field_parity`. The tool is always listed
but unavailable until an operator pins a report. Its result never contains
raw captured events, full label membership, log prose, file paths, or
response authority. The published status remains
`real_artex_parity_status: not_established` until a separate trusted
field assessment exists.

## Acceptance gates

- Verify the capture's hash, private-file provenance, ARTEX label basis,
  authorization, feed coverage, source mappings, clock accuracy, and negative
  controls before scoring it.
- Publish per-rule and per-stage eligible episode counts, matched leads,
  misses, false positives on controls, and unknowns due to missing feeds.
  Do not calculate recall with unverified or unobservable episodes in its
  denominator.
- Measure local 100-event batch latency and event-to-lead timing separately
  from actual collector-to-lead and lead-before-next-stage margins. Include
  p50/p95/p99, hot-key skew, queue depth, late repair lag, and overload/drop
  counts under representative authorized load.
- Run a held-out exercise and shadow pilot with the real CyberSentinel
  harness, internal HTTPS **8443** or MCP reads, actual collector fanout,
  analyst review, and failure injection. No model-generated SPL, source code,
  or response action enters the measurement path.
- Establish mission SLOs and failover/restore behavior from those results.
  This local SQLite/HTTPS reference has a 500,000-event Rapid Guard cap,
  a separate 100,000-event incident cap, shared HTTPS worker limits, and
  operator-triggered late repair. It is not an enterprise high-availability
  guarantee.

## Public-source boundary

The bundled FBI and vendor reporting is valuable for observable hypotheses.
Our review found **no complete public, first-party ARTEX adversary telemetry
export with independent tool labels and collector receipt timestamps**. These
sources have different evidentiary value:

The separate `counterchain_get_real_incident_casebook` tool presents four
fixed first-party accounts (DIVD, Bitrise, Previdian, and Eye Security) with
source links, attributed observations, and explicit gaps. The packaged
casebook is digest checked on each read and the Desktop **Real Incidents**
tab exposes the same research. Every case is derived public evidence with
`direct_replay_eligible: false`; neither the casebook nor a cited PDF is a
protected raw capture. See [the casebook contract](real_incidents/README.md).

| Source | What it offers | Field parity classification |
| --- | --- | --- |
| [FBI IC3 advisory](https://www.ic3.gov/CSA/2026/261113.pdf) | Reported behavior, stages, and defender actions. | Intelligence context, no replayable raw event series. |
| [Google/Mandiant ARTEX analysis](https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks) | Reported 2–25-second bursts, 27 events in 23 seconds, and roughly 330–400 ms same-object write/delete in observed cases. | Real incident-derived aggregate/examples; not a complete capture or field benchmark input. |
| [Microsoft Storm-0940 investigation](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) | More than 151,000 failed logons and a reported peak around 2,900 failures/minute across 327 targeted accounts. | Real incident aggregate; no complete replayable event export. The local five-account rule is our threshold. |
| [DIVD/Merlon/NVISO forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) and [DIVD case page](https://www.divd.nl/hacked/) | The TLP:CLEAR, 209-page real-intrusion report includes acquisition hashes, timestamped log excerpts, ARTEX-like intent names, and a reported 2,806 files exfiltrated via reverse proxy. Appendix 15.6 lists observed files with timestamps. DIVD says ARTEX was used; the forensic investigators assess that attribution as *likely*. | Strong real-incident casebook and outcome inventory, not a full ingress/proxy/Zammad event stream. §9.5 says no contemporaneous packet logging; original evidence and collector receipts are not public. |
| [Bitrise incident report](https://bitrise.io/artex-incident-report) | Victim-authored, evidence-graded and redacted timeline; a 33-entry summary of the November 18 return and 8,725 cloud audit entries counted across the broader incident. Its downloadable JSON/CSV contains 77 indicators. | Incident evidence and derived timeline, not the complete 8,725-record audit export or collector clock. Some chart entries summarize multiple requests. |
| [Previdian MONAI Label honeypot investigation](https://blog.previdian.com/uncovering-an-artex-linked-offensive-operation-in-the-wild/) | First-party observation of 454 requests, including 47 bodies containing ARTEX markers, and confirmed execution inside a honeypot container. | Only aggregates and excerpts are public. Previdian assesses ARTEX involvement at moderate confidence and leaves AI autonomy undetermined. |
| [Eye Security incident account](https://eye.security/blog/ai-vs-ai-artex-autonomous-attack-incident-response/) | Responders report about 496,000 requests through one tunnel, a peak of 9,251 in one minute, and more than 100 residential proxy IPs. | Real-incident capacity and correlation targets; anonymized case without released victim logs or collector clocks. |
| [Shinji BK local ARTEX lab article](https://zenn.dev/shinji_bk/articles/403b2510054c6a?locale=en) | Author-reported local exercise with 21 shown access-log rows from a claimed 634-request run. | Partial local lab excerpt, not real adversary or complete field telemetry. The bundled [21-row inert transcription](public_lab_excerpt/README.md) removes query payloads and is intentionally not admissible to this importer. |
| [ThreatDefence ARTEX sample pcap](https://github.com/ThreatDefence/agentic-attack-detections/blob/main/frameworks/artex/tests/artex-sample.pcap) | A published detection test fixture. | Synthetic test traffic, not authenticated victim telemetry; no pcap is bundled or executed here. |

The source archives verify against pinned unsigned Git trees, but a complete
source snapshot is not a victim sensor recording or a verified original
author's release. The 21-row local-lab excerpt has one base path and no HTTP
4xx responses, so it produces no current web-path lead; this describes only
the partial published excerpt, not the author's full run or an adversary miss
rate. Record any future public candidate's publisher, capture method, raw
event availability, labels, and independently retained hash before using it.
If those properties are absent, mark the candidate as *intelligence context*
and keep real-parity status **unmeasured**.
