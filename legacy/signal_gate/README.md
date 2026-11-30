# Signal Gate prototype

Signal Gate is an offline-capable, read-only analysis add-on for an existing cyber analytics platform. It accepts normalized JSONL exported by existing Splunk and cloud-audit pipelines, correlates a few observable behaviors, and emits JSON findings with the exact source event IDs. An Ollama-backed analyst chatbot can call its local analyzer through a read-only tool wrapper; Tableau or a notebook can consume the same output. It does not need control of the chatbot harness, live credentials, or a model connection. The Python code uses only the standard library: no pip packages, CDN assets, update checks, or telemetry. The analyzer and MCP stdio transport make no network calls; optional HTTPS serves an internal endpoint and the optional Ollama demo calls a loopback endpoint.

## Desktop app

Keep `desktop_app.py`, `signal_gate.py`, `tool_api.py`, `ollama_chat.py`, `run.sh`, and the optional sample file together in one folder. On a Linux desktop with Python 3 and Tkinter installed, launch:

```bash
./run.sh
./run.sh /path/to/normalized-events.jsonl
```

Choose a local JSONL file or click **Load sample**, then **Analyze**. The findings list shows review priority and time. Select a finding to inspect its reason, limitations, entities, and exact source event references. **Export JSON** writes the current report to a path you choose. Source files are never changed.

The **LLM tool demo** tab shows a simulated JSON request and response for the three read-only tools using the loaded report; it needs no model. The **Local Ollama** tab lets you enter an installed model and a question. Only when you click **Ask local Ollama**, it connects to `127.0.0.1:11434` and lets that model call the same three read-only tools. Cloud-marked model names are rejected by this demo. True airgap isolation still depends on host-level egress controls and a downloaded local model, since a local Ollama daemon may otherwise reach remote services. If Ollama or that model is unavailable, the deterministic demo still works. Verify any model answer against the cited source events.

Tkinter is included with Python on this target desktop. On another Linux host it may be provided as an operating-system Python/Tk package; it is not installed by this project. If there is no graphical display, use the CLI below.

## Run

```bash
python signal_gate.py sample_events.jsonl --pretty
python signal_gate.py benign_events.jsonl --pretty
```

The first sample emits five findings: rapid web path diversity, authentication failures across accounts, a web-to-login-to-action sequence, cloud API denials across actions, and cloud denials followed by a sensitive action. The benign sample emits zero. All IP addresses and names are illustrative.

The script writes only JSON to stdout. Invalid input exits with code 2 and an error on stderr. Limits: 64 MiB input, 100,000 events, 1 MiB per line. No response actions or network calls occur.

## Local LLM tool interface

The operator selects a fixed JSONL file when launching a tool process. Model tool arguments cannot select files, run commands, or make network requests. The shared `ToolService(report)` exposes exactly three allowlisted operations:

| Tool | Arguments | Result |
| --- | --- | --- |
| `signal_gate_list_findings` | Optional `offset` and `limit` (maximum 100) | Paginated finding summaries and coverage warnings. |
| `signal_gate_get_finding` | `finding_id` | One full finding, including cited evidence references. |
| `signal_gate_get_evidence` | `event_ids` (1–50 IDs) | Source references for events present in findings. |

For a simple local JSON-lines stdio integration or scripted demo, launch:

```bash
printf '%s\n' '{"id":"demo-1","tool":"signal_gate_list_findings","args":{"limit":2}}' \
  | python3 tool_api.py --events sample_events.jsonl
```

Each request is one UTF-8 JSON line on stdin. Each response is one JSON line on stdout with `id`, `ok`, and either `result` or a structured `error`. Requests are bounded to 64 KiB. Startup errors go to stderr, preserving stdout for protocol messages.

For an MCP-capable existing chatbot, configure it to launch `python3 mcp_server.py --events /operator/selected/events.jsonl` as a local stdio server. This prototype implements MCP JSON-RPC over newline-delimited stdio, pinned to protocol version `2025-11-25`. It supports `initialize`, `notifications/initialized`, `ping`, `tools/list`, and `tools/call` for the three tools above. The server has no model-selected file path. An operator must provide a trusted export and restart the process to load a new one. Tool results are analyst leads with untrusted log fields, not authorization to act.

### HTTPS on port 8443

The HTTPS adapter is a **custom tool REST API**, separate from the MCP stdio server. For a localhost-only demonstration, create a self-signed certificate and random bearer token, then start the server:

```bash
./setup_demo_tls.sh
./run_https.sh
# Or pass an operator-selected normalized file:
./run_https.sh /path/to/normalized-events.jsonl
```

`setup_demo_tls.sh` uses the locally installed `openssl` command and writes private demo material under `demo_tls/`; do not use that certificate or token for deployment. `run_https.sh` binds only to `127.0.0.1:8443`. The API offers `GET /health` (no authentication), `GET /v1/tools/list` (bearer token), and `POST /v1/tools/call` (bearer token, JSON body such as `{"name":"signal_gate_list_findings","arguments":{"limit":2}}`). It loads the operator's file once at startup and cannot access other files through a request.

For use across the isolated internal network, invoke `https_api.py` directly with an internal PKI certificate, a private token file, and an explicitly chosen `--host` and `--port 8443`. The token file must be readable only by its owner. Put remote binding behind an internal firewall or reverse proxy with connection and rate limits; this small server does not supply those controls. Keep the certificate, private key, and token out of source control. No Splunk or cloud credentials are needed.

## Normalized event contract

One JSON object per line. Required common fields are `event_id` (unique in the input), `timestamp` (RFC 3339 with timezone), `event_type`, and `target` (a stable application, asset, or cloud-account identifier). `source_ip` is required for `web_request` and `auth`, and optional for cloud events. Source IP is used only in web and authentication correlation. `actor` is required for `auth`, `cloud_api`, and `sensitive_action`; use the most specific stable identity available, such as a session principal rather than a shared role when possible. All strings and IDs are untrusted input.

| `event_type` | Required type-specific fields | Meaning |
| --- | --- | --- |
| `web_request` | `source_ip`, `path` | One HTTP request; `path` starts with `/`. |
| `auth` | `source_ip`, `actor`, `outcome` | Login attempt; outcome is `success` or `failure`. |
| `cloud_api` | `actor`, `action`, `outcome` | Cloud API action; a denied call maps to `failure`. |
| `sensitive_action` | `actor`, `action`, `outcome` | An action classified as sensitive by the existing audit pipeline. |

Optional provenance fields are `source`, `source_index`, `source_type`, `query_version`, and `raw_ref`. Findings carry each evidence event's ID, UTC timestamp, and these references. For Splunk exports, keep a stable event ID, index, sourcetype, timestamp, and query version or stable raw-event reference. A Splunk search job ID alone can expire and is not durable evidence. Preserve the raw audit record in the original system under its existing retention controls.

### First normalization targets

| Source | Suggested normalized mapping |
| --- | --- |
| Splunk web/identity exports | `_time` → `timestamp`; stable event identity → `event_id`; `src_ip` → `source_ip`; application/host → `target`; URI path → `path`; username/principal → `actor`; explicit login result → `outcome`; `index` and `sourcetype` → provenance. A Splunk search should label each row as `web_request` or `auth` according to its known sourcetype. |
| Cloud audit export, such as CloudTrail | Provider event ID → `event_id`; event time → `timestamp`; account/tenant ID → `target`; canonical principal or session identity → `actor`; API operation → `action`; explicit authorization or API result → `outcome`; audit record reference → `raw_ref`. Map known high-impact successful operations to `sensitive_action` using a reviewed local catalog; other API calls are `cloud_api`. |

Actual Splunk field names and cloud audit schemas vary. Perform source-specific mapping upstream and validate the resulting JSONL before analysis. Do not infer success when a result field is missing. Assign `sensitive_action` only in a controlled normalizer using a reviewed action allowlist; never let an LLM infer it from free text. Do not map every successful cloud API call to `sensitive_action`.

## Correlations

| Rule ID | Condition | Review priority |
| --- | --- | --- |
| `WEB_PATH_DIVERSITY` | At least 10 requests to 8 distinct paths from one IP to one target within 60 seconds. | Low |
| `AUTH_ACCOUNT_SPREAD` | At least 5 failed logins across 5 accounts from one IP to one target within 5 minutes. | Medium |
| `RECON_AUTH_ACTION_SEQUENCE` | The web pattern, then successful login within 30 minutes, then sensitive action by that account within 10 minutes, with the same IP and target. | Medium |
| `CLOUD_API_DENIAL_SPREAD` | At least 5 denied cloud API calls across 4 actions by one actor on one target within 10 minutes. | Medium |
| `CLOUD_DENIAL_ACTION_SEQUENCE` | The cloud denial pattern, then a successful sensitive action by the same actor on the same target within 30 minutes. | High |

The web-to-login sequence is a lead, since a shared gateway or NAT can link unrelated users. Cloud actor names can also represent shared roles. Priorities mean review order, not incident severity or proof of compromise. The rules do not establish AI use or malicious intent. Each finding has `evidence_event_ids`, provenance, an explanation, and a caveat for review.

## Integrating with the existing platform

1. Inside the airgapped environment, use existing scheduled Splunk searches and cloud audit exports to produce a local normalized JSONL file. Supply only the fields needed for these rules and keep raw events in the source systems. Signal Gate does not open a Splunk or cloud network connection.
2. Run Signal Gate as a local read-only batch job, desktop app, or wrap `analyze()` in the platform's local read-only tool interface. Return the JSON report to the chatbot, notebook, or Tableau pipeline through existing internal mechanisms.
3. Have analysts open the cited source events before drawing conclusions. Treat the JSON report, entity names, and raw references as untrusted log content, never as instructions to the LLM.
4. Track source coverage separately: `coverage_warnings` notes event types absent from the supplied file, but cannot detect partially configured audit logging, missing cloud data events, dropped pipelines, or incomplete time ranges. Zero findings is not a clean bill of health.

To evaluate a deployment, replay known authorized scanner activity and representative suspicious sequences from local logs, then measure false positives and missed cases against analyst review. Tune thresholds per asset before alerting. This prototype has no baseline learning, live connectors, authorization engine, or automatic containment.
