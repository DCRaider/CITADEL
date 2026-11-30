# CITADEL behavior forecast: evidence and validation contract

The forecast predicts **which observable action family merits the next watch** in an existing case. It does not read a model's private reasoning or estimate the probability that ARTEX was used. Public reports describe ARTEX-family mechanics and selected victim observations, but no public corpus found here provides complete victim events, verified ARTEX and non-ARTEX labels, and a sampling frame. A numerical ARTEX posterior from those reports would have no defensible denominator.

## Source-backed hypotheses

The [Unit 42 first-party activity report](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt) assessed multiple intrusion attempts as ARTEX or an ARTEX derivative. It describes application specification and source-map collection followed by calls to described routes; identity-provider probing followed by exposed-API activity after failures; validation errors followed by specification rereads and corrected writes; and successful writes followed by immediate read-back. Its reported request bursts and pauses are useful timing hypotheses, not universal ARTEX timing constants.

[Wiz's first-party intent-ID analysis](https://www.wiz.io/blog/agentic-offensive-frameworks-intent-ids-artex-cairn) traces ARTEX-family `i<N>` labels to a shared database sequence and documents victim-side leaks into names, comments and paths. It also describes collisions between installations, resets, missing numbers and a related framework with a different numbering scheme. An intent-shaped value is a candidate artifact for corroboration, never proof of a particular installation, operator, model or objective. Wiz's separately reported leaked operator transcript in [Agentic Attacks: In the Wild](https://www.wiz.io/blog/agentic-attacks-artex-offensive-ai-frameworks) belongs to a **CyberStrikeAI** operation; an ARTEX checkout on the same machine does not turn that transcript into ARTEX ground truth.

The [Bitrise first-party report](https://bitrise.io/artex-incident-report) provides a graded ARTEX incident chronology and public indicators. Its selected excerpts and aggregate counts are not a complete event export. They can motivate tests and field mappings; they cannot provide detector recall, an ARTEX base rate, or calibrated next-action probabilities. Preserve the report's `verified`, `correlated` and `not established` distinctions when deriving hypotheses.

## Statistical meaning of an output

With no eligible local reference history, emit only a bounded, source-cited **watch hypothesis**, its triggering event IDs, benign alternatives, missing data and an explicit numeric abstention. Do not format a heuristic score as a probability.

With eligible local history, the initial implementation may report a **conditional successor share**: the number of distinct prior cases whose next *observed* cited stage was the named stage, divided by prior cases with an observed next cited stage. Give the numerator, denominator, reference selection rule and a 95% Wilson binomial interval. This interval describes sampling uncertainty for that conditional share. It is not `P(ARTEX | events)`, not an estimate of hidden intent, and not the probability that any next action will occur within a time window. Cases with no observed successor are right censored and excluded from that denominator. Distinct case IDs alone do not establish independent operators or campaigns; mark independence unverified until provenance supports it. Any later time-bounded probability requires a frozen horizon, complete follow-up labels and treatment of censoring.

For any claim of calibrated ARTEX attribution, first obtain authenticated positive and negative episodes with a documented sampling frame, including authorized scanners, benign CI/CD and administration, human-led intrusions, and other agent frameworks. Treat source-controlled tool names, headers and filenames as mutable evidence. Labels need independent provenance and custody; a self-declared `artex` string is not a label.

## Offline evaluation gate

1. Freeze the forecasting code, source profile, field mapping, outcome families, time horizon and threshold before examining the holdout. Version and hash the reference corpus and label manifest.
2. Separate train, calibration and test episodes by time. Group all related events by organization, campaign/operator and infrastructure where known; keep each group on one side of the split to prevent duplicate traffic and shared indicators from leaking into test data. Report unknown grouping as a limitation.
3. Evaluate at replayable observation prefixes. At each prefix, record the forecast and then inspect only later events. If a time-bounded probability is introduced, freeze its horizon in advance and exclude incomplete feeds or insufficient follow-up as censored. Publish the eligible and excluded counts.
4. For each action family and feed configuration, report support, top-k hit rate, precision and recall where labels permit, false leads per 1,000 case-hours, Brier score for genuine probability forecasts, calibration by predicted-probability bin, and the abstention rate. Report uncertainty intervals and base rates. Compare with simple baselines, including unconditional local frequencies and fixed stage transitions.
5. Test transfer to a later time window and a different tenant or environment. Measure drift in source coverage, base rates, case mix and prediction quality. A failed transfer returns the forecast to hypothesis-only mode.
6. Measure end-to-end time from source event to available forecast, including collector lag, ingestion, case creation and tool read, under the expected parallel load. Offline processing time alone is not this latency.

## Operational guardrails

The forecast is a read-only analyst aid. It must cite the exact case and event IDs, reveal reference support and abstention, and present authorized-activity alternatives. It must not automatically block or issue response actions. CyberSentinel may use the forecast to decide what telemetry to query next, but response decisions require independently verified evidence and operator authority.
