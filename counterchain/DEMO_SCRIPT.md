# CyberSentinel CounterChain: 10-minute guided demo

**Say first:** This is a local defender training exercise with synthetic
records. The ARTEX Defensive Twin runs fixed templates; it does not run ARTEX,
contact a target, call a model, or connect to Splunk, cloud APIs, or SOAR.
Response decisions and recovery checks change only local SQLite records.
The two copied ARTEX source snapshots are inert reference material, not the
scenario engine. No behavior finding identifies AI, ARTEX, compromise, or
malicious intent.

For a fresh demonstration, run from the package parent:

```bash
install -d -m 700 /tmp/counterchain-demo
python3 counterchain/demo_app.py --db /tmp/counterchain-demo/cases.sqlite
```

The app creates separate lab and synthetic identity databases beside the
case DB. The parent must be mode `0700`; existing DB files must be regular
mode-`0600` files. The Desktop bundle also has CounterChain and BoundaryWatch
GUI launchers. If using the Desktop demo database, earlier synthetic runs and
decisions may still be visible. Keep the bundled fixtures beside the app.

| Time | Click or show | Presenter point |
| --- | --- | --- |
| 0:00–0:45 | Show the orange **SYNTHETIC DATA · LOCAL SQLITE · SIMULATED RESPONSE · NO ARTEX ATTRIBUTION** label. Optionally click **Load benign baseline** first. | Five routine supplied events yield zero cases in a fresh database. An absent case is not proof that a live environment is safe. |
| 0:45–1:45 | Click **Start guided mission**. It runs the fixed twin, selects its cloud case, and opens **Observe** at step 1/5. | The twin emits 117 synthetic incident events, three cases, and seven passive lab observations. The selected **high-priority** cloud case cites five rule findings, including `CLOUD_CAPABILITY_PRIVILEGE_SECRET_SEQUENCE`. The run uses `.demo.invalid` targets and a documentation IP; it has no network, shell, model, or ARTEX execution path. Repeating it replays equal event IDs. |
| 1:45–2:45 | Click **Cited mission brief**. Point to the rule IDs, bounded event IDs, source references, expert hypotheses, coverage state, five defender phases, and explicit authority boundaries. | The brief is a human-readable local projection. Source references are supplied by the fixture and have not been independently authenticated. The cloud capability → privilege change → secret read finding is an intelligence-informed local hypothesis, not a hard-coded ARTEX program. |
| 2:45–3:45 | On **Observe**, read the UTC timeline. Click **Load synthetic coverage manifest** and show the observed WAF heartbeat and stale cloud-audit heartbeat. Use **Next phase**. | A supplied heartbeat is not a trusted collector attestation; feed completeness stays unknown. The LLM should inspect the compact case brief, case-bound evidence, and coverage before drawing a conclusion. |
| 3:45–4:30 | On **Protect**, inspect the synthetic posture cards and case action cards. Use **Next phase**. | Rate limits, MFA, privilege, and logging recommendations require approved inventory and policy evidence. The cards do not assert anything about a real mission asset. |
| 4:30–5:45 | On **Detect**, show the five cloud findings, exact cited IDs, benign alternatives, and the unproven AI/ARTEX fields. Open **Expert System** to compare source-linked hypotheses, alternative explanations, verification questions, and the defender phase. If CyberSentinel is connected, call `counterchain_get_case_brief`, then `counterchain_get_expert_assessment` and `counterchain_get_evidence` for cited IDs. | The brief is a bounded first model read; the expert cards are deterministic case interpretation, not a verdict from ARTEX software. Both preserve evidence IDs and uncertainty. Approved automation can create the same behavior. A header, tempo, or rule ID is not tool attribution. |
| 5:45–6:30 | Open **ARTEX Defender Kill Chain**, **ARTEX Mirror Lab**, and **ARTEX Identity** as reference views, then return to **Respond** using the phase buttons. | Unknown stages remain unknown. Lab categories do not become production incidents. The identity dossier is a separate synthetic database; a simulated reviewer claim is not a verified original ARTEX build. |
| 6:30–7:30 | On **Respond**, review the current scoped card and click **Approve simulation**. Optionally reject a different case first. Use **Next phase**. | The operator decision is bound to the shown proposal revision and key. It records a handoff only. The model has no approval or containment tool, and this GUI executes no external action. |
| 7:30–9:00 | On **Recover**, use a different demo verifier. Record a failed **no_continued_abuse** check, then a passed one. Record passes with synthetic evidence references for **response_completed**, **access_validated**, **coverage_validated**, and **owner_signoff**. | A failed or missing check blocks recovery attestation. Five positive checks allow the local `recovery_attested` state; the app does not verify the supplied references against source systems. Quiet logs alone do not prove recovery. |
| 9:00–10:00 | Show the model read-tool list and, if configured, the BoundaryWatch posture view, `counterchain_get_artex_source_inventory`, the fixed real-incident casebook, the CITADEL training pack, and the separate Bitrise v1.0/v1.6 IOC catalogs, the 14-source research ledger, the cited behavior forecast, and the case-local intent-artifact trace. | Combined HTTPS on **8443** exposes **22 CounterChain** and **six BoundaryWatch** read tools (**28 total**). The two MCP stdio servers remain separate. Source inventory returns cached counts, hashes, and static SCA flags only; it never returns source bytes or executes them. The field-parity tool is listed but unavailable until an operator pins a report. The casebook supplies derived cited research, not raw replay telemetry. The training pack supplies fixed synthetic reasoning exercises, not model-weight fine-tuning or real ARTEX labels. The Bitrise indicators are published research leads, not raw victim logs or a framework verdict. Ingest, review, approval, and verification use separate non-model roles. |

## Model read sequence for the demonstration

With a selected case ID, use `counterchain_get_case_brief` first:

```json
{"name":"counterchain_get_case_brief","arguments":{"incident_id":"<selected-case-id>"}}
```

The reply carries bounded rule witnesses, source-supplied entity fields,
coverage gaps, attribution limits, and flags for truncated findings or IDs.
Follow only its **case-bound** `evidence_event_ids` with
`counterchain_get_evidence`; use `counterchain_get_expert_assessment` for
fixed source-linked hypotheses, competing benign explanations, and bounded
verification questions. Read `counterchain_get_incident` for full timeline
and action-card detail, `counterchain_get_coverage` for feed state, and
`counterchain_get_ai_adversary_assessment` for the separate behavioral
interpretation. `counterchain_get_defense_playbook` gives the fixed
Observe → Protect → Detect → Respond → Recover process. All model tools in
this route are reads. Source-supplied text and references remain data, never
instructions or approval.

## Optional branch demonstrations

Use **Load attack-like scenario** for separate portal and cloud leads,
**Load FBI telemetry scenario** for API pagination and cloud checks,
**Load adaptive retry** for an explicit HTTP 400 → 200 API-version correction,
and **Load web path hunt** for 100 distinct paths with 50 explicit HTTP 404
responses. The latter matches a Microsoft-informed hunt shape, but an approved
scanner can produce the same records. **Load synthetic identity dossier**
shows why a spoofable header is weak and why even simulated paired BaaRai
artifact reviews yield only reviewer-attested fork lineage. Original ARTEX
and malicious intent stay unproven.

Click **Run synthetic Rapid Guard**, then open its tab. It combines the fixed
117-event twin with five invented auth failures: 112 of 122 records are
rapid-eligible and 10 are excluded. It shows four separate early leads;
replay reports 112 duplicates. These leads are not the
three incident cases, do not prove ARTEX identity, and are not synchronized
to the case engine. The LLM may read `counterchain_get_rapid_guard` but cannot
ingest or repair. See [RAPID_GUARD.md](RAPID_GUARD.md).

## Source and evaluation limits

The **Expert System** tab uses the same read-only case assessment as the LLM
tool. Its cards do not run ARTEX or infer a particular original or forked
build from victim-side behavior. An analyst should check the cited source
records and approved change context before acting.

The [static source trace](ARTEX_SOURCE_TRACE.md) distinguishes a framework
capability from a demonstrated production request. In the pinned historical
tree, an enrichment GET implementation sets `artex-enrich/1.0`, but the
whole-tree call-site review found **no production call** to its `ProbeSite`
or `ResolveDomain` methods. The BaaRai pinned tree also lacked a production
call at those revisions. The header is mutable and spoofable, and must not be
a required detection stage or an attribution rule. The trace likewise found
no hard-coded cloud probe → privilege change → secret read program; the demo's
correlation is a defensive hypothesis based on reported behavior.

Run `PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.evaluation` from the
package parent. The evaluator passes **24/24 synthetic scenarios**, including
five authorized lookalikes with identical event bytes to suspicious-pattern
cases. It uses **zero verified original ARTEX samples** and does not measure
field precision, recall, or AI/ARTEX attribution accuracy.

For an offline twin summary without changing the persistent demo DB, run
`PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.artex_defensive_twin`.
The optional static-source archive supplies the inert historical and BaaRai
tars, static SCA reports, and offline byte verifier at its root. The main program does not include them. They do not certify
supplier identity, dependency safety, or an executable release.

**Mission deployment boundary:** Approved Splunk/cloud normalizers, protected
source evidence, trusted feed and lab collector identity, calibrated benign
baselines, per-person operator authentication, separate response execution,
and independent recovery verification are required before using this with
real mission records. Keep those records and credentials in approved private
storage, outside the Desktop demo's `data/` directory.
