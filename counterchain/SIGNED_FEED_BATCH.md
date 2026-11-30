# Signed offline feed batch contract

`counterchain.signed_feed_batch` is an operator-run intake path for an approved
CyberSentinel collector. It accepts one normalized batch from a **single** feed,
checks a per-feed HMAC and fixed mapping policy, then invokes CounterChain's
existing idempotent event ingest. It does not query Splunk, cloud APIs, or an
ARTEX framework. It is not exposed to the LLM over MCP or HTTPS.

## Trust setup

Use one private directory per security domain and feed. The directory must
have mode `0700`; the policy, key, and batch files must be regular mode `0600`
files. The importer opens files relative to an opened private directory and
rejects symlinked batch files and broader permissions. Store mission data and
keys in approved service storage, outside the Desktop demo tree.

The approved policy is a JSON object with exactly these fields:

```json
{
  "schema_version": "1.0",
  "security_domain": "mission-a",
  "feed_id": "waf-prod",
  "source": "splunk-waf",
  "source_index": "waf-index",
  "source_type": "http-access",
  "mapping_version": "norm-v1"
}
```

The per-feed key file contains **32–64 random bytes encoded as lowercase
hex**, with an optional trailing newline. Provision the key through the
enclave's approved secret channel; it must never enter an LLM prompt, log,
notebook, or Tableau export. Rotate it through a controlled feed cutover and
retain the old policy/key only for authorized replay of old batches.

The collector emits a JSON object with exactly `manifest` and `events`. The
manifest contains `schema_version`, `security_domain`, `feed_id`, `batch_id`,
`mapping_version`, `event_count`, and `hmac_sha256`. The batch holds 1–100
normalized events, at most 2,000,000 bytes. Each event ID begins with
`feed_id:` and carries the approved `source`, `source_index`, `source_type`,
and `query_version == mapping_version`, plus a durable `raw_ref` and a
lowercase SHA-256 claim for its original source record. The source ID and
mapping version must be assigned by the approved collector, not inferred from
free-text log content or the LLM.

The MAC input is UTF-8 JSON with sorted keys, compact separators, preserved
non-ASCII characters, and no non-finite numbers. It contains the complete
`events` array and the `manifest` **without** `hmac_sha256`. The bundled
`sign_batch(policy, batch_id, events, key_bytes)` helper implements the
collector side of this format. The collector must first verify its source
access, normalize each raw record through a reviewed mapping, and retain the
original records in protected storage. The helper does not perform those
steps.

## Import

From the directory containing the `counterchain` package:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.signed_feed_batch \
  --db /approved/domain/cases.sqlite \
  --feed-policy /approved/domain/waf/policy.json \
  --key-file /approved/domain/waf/key.hex \
  --batch /approved/domain/waf/batch-001.json
```

The command verifies the full batch **before creating or writing** the case
database. A valid batch is correlated under the policy's security domain and
returns accepted/duplicate counts without disclosing cases from other feeds.
Equal source
event IDs with equal content replay idempotently; conflicting reuse fails.
`batch_id` labels an export but is **not a persisted replay ledger**. A queue
or coordinator must manage batch ordering, checkpoints, retention, retry,
backpressure, and custody independently.

The HMAC shows that the submitter possessed the per-feed key and that the
transferred JSON values were unchanged. It does **not** authenticate the
original Splunk/cloud record, prove collector authorization or feed health,
validate the supplied source-record digest against raw bytes, or establish
ARTEX/AI attribution. A compromised collector or key can still sign false
data. Mission deployment needs per-collector identity, protected key storage,
verified raw-source pointers, durable queue and batch ledger, redundant
workers, and measured recovery behavior.
