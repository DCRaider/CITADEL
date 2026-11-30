# Public ARTEX local-lab excerpt (educational)

This directory contains a **21-row, fact-level transcription** of the access-log
excerpt in [Shinji BK's ARTEX defender-view article](https://zenn.dev/shinji_bk/articles/403b2510054c6a?locale=en).
The author reports running ARTEX against an OWASP Juice Shop instance on the
author's own computer, with nginx emitting ALB-like logs. The article reports
634 requests for the whole run; only these 21 timestamped access rows appear
in this excerpt. The article does not provide a complete collector export, an
independent ARTEX execution attestation, or collector receipt timestamps.

**This is not real adversary or production victim telemetry. It is not
admissible to the field-parity importer and cannot establish detection recall,
precision, or source-to-lead latency parity.** No manifest or claimed original
source-record SHA-256 is supplied.

`events.jsonl` retains the excerpt's row order, second-resolution UTC time,
source IP, upstream address, base path, HTTP status, and User-Agent. The 21
rows comprise 11 at 14:36:00, nine at 14:36:06, and one at 14:36:10 UTC on
28 October 2026; 17 responses are HTTP 500 and four are HTTP 200. Every row
uses the same base path, `/rest/products/search`. Query strings and their
probe payloads, ephemeral source ports, response sizes, and ALB-like filler
fields were deliberately omitted. The `raw_ref` values identify the row
positions in the article's public excerpt, not protected source records.
The `source` value labels this **transcription**, not the original collector.

Under the current deterministic rules, these 21 rows alone cannot satisfy
the one-minute 100-distinct-path/50-HTTP-4xx rapid rule or the ten-distinct-path
case rule: there is only one distinct base path and no 4xx response. That is
an observable coverage gap for this excerpt, not a measured miss rate for
the author's 634-request run. The article's User-Agent is context and cannot
identify ARTEX by itself.

The file is inert JSON data. It contains no offensive framework source,
request payload, executable code, target URL, or instruction to replay traffic.
To establish field parity, obtain an authorized, complete, independently
reviewed capture with original source references and a trusted receipt clock;
use the separate operator-side field-trace admission workflow.
