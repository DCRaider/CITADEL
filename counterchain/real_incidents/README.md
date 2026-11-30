# Real incident evidence casebook

This is a **read-only, inert** aid for CyberSentinel analysts. The four cases
summarize first-party public reports about distinct incidents or honeypot
observations. Each observation points to its source and carries an evidence
kind. Attribution is an assessed claim; `direct_replay_eligible` is always
`false` and `real_artex_parity_status` is always `not_established`.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.real_incidents
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.real_incidents --case-id divd_2026
```

The fixed Python API is `get_casebook(case_id: str | None = None)`.
The default returns the case index; a fixed case ID returns cited detail.
An unknown ID or changed asset raises `CasebookError`. The function accepts
no file path or URL, makes no network request, rechecks the packaged JSON
digest on every call, and returns no original log line, secret, executable,
or attack payload. A model may compare reported behaviors and ask for source
records. A model must not treat these derived reports as a replay capture or
as proof of a specific ARTEX build, AI autonomy, or detection performance.

The PDF digest in the DIVD source entry pins the **public forensic report**
checked on 30 November 2026. It is not a digest for the unreleased raw logs,
disk images, or collector records.
