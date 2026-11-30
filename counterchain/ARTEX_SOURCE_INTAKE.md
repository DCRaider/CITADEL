# Offline ARTEX source intake

CounterChain can **contain a locally supplied source copy** in a private,
non-executing vault. This is separate from its incident, lab-observation, and
attribution stores. The source is not available to the CyberSentinel model as
code and is never imported or run by the service. The current package does not
include an authentic original ARTEX or BaaRai source tree; a repository name,
commit, or file hash supplied by an operator is a claim until independently
matched to a trusted supplier record.

## Copy a local directory without network access

Use a separately acquired, approved **local directory** on removable media or
an internal staging volume. From the directory containing `counterchain`, run:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.artex_source_vault copy-local \
  --source /approved/offline-media/ARTEX-source \
  --vault /approved/private-source-vault/artex-copy-001 \
  --security-domain mission-a \
  --claimed-family baarai_fork \
  --revision-claim reviewed-revision-id \
  --source-ref custody-record-001
```

The vault destination must be **new**, with a private (`0700`) parent. The
intake copies all regular files byte-for-byte, stores them without execute
permission (`0600`), and records each SHA-256, total size, and a canonical
inventory digest. It rejects symlinks, special files, unsafe paths, and a
source/vault overlap. Limits are 50,000 files, 2 GiB total, 256 MiB per file,
32 path components, and a 16 MiB manifest. A failed copy removes its staging
directory. It never downloads a repository, resolves package dependencies,
builds a container, or executes an entrypoint.

Retain the printed `manifest_sha256` through an independently protected
channel. The local manifest alone cannot authenticate itself if someone can
replace both the manifest and source copy. Verify the vault again with:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.artex_source_vault verify \
  --vault /approved/private-source-vault/artex-copy-001 \
  --manifest-sha256 DIGEST_FROM_INTAKE
```

This rehashes copied files, checks the exact inventory, rejects extra files or
symlinks, and checks private modes. A match establishes **copy integrity since
intake**, subject to the separately retained manifest digest. It does not
prove a supplier identity, authentic release, benign code, or authorization.

## Static software-composition review

Intake creates a private `sca_report.json` by parsing selected Go, npm,
Python, Dockerfile, and Compose manifests as data. It records bounded
dependency names and declared versions plus fixed review flags for such
conditions as unpinned dependencies, remote package resolution, network
fetches during a container build, host networking, privileged containers,
`NET_ADMIN`, or Docker socket mounts. Files beyond parser limits are counted
as skipped and the result is marked incomplete. Read the operator report in
the vault; for a model-safe **metadata-only** summary run:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.artex_source_vault summary \
  --vault /approved/private-source-vault/artex-copy-001 \
  --manifest-sha256 DIGEST_FROM_INTAKE
```

The summary returns counts, fixed review flags, claims, and digests. It does
not return source text, commands, URLs, or executable content. This static
inventory has **no offline advisory database**, so it does not identify CVEs
or certify code as malware-free. An approved SCA engine and signed offline
advisory snapshot would need to be supplied and validated separately.

## CyberSentinel read tool

The optional read-only `counterchain_get_artex_source_inventory` tool is
available over MCP stdio and the same HTTPS 8443 service as CounterChain.
Configure up to eight **fixed** source IDs at service startup with a repeated
triple of ID, private vault path, and independently retained manifest digest:

```bash
--artex-source-vault historical /approved/private-source-vault/historical DIGEST_1 \
--artex-source-vault community /approved/private-source-vault/community DIGEST_2
```

Each vault must have the **same security domain** as that CounterChain service.
Startup rehashes the source and checks its manifest against the configured
digest. A configured vault must be at most 10,000 files and 256 MiB for this
shared model-facing service. Larger source copies can remain in the offline
vault but cannot be mounted into this local model interface.

An empty tool call lists the fixed IDs only. A call with `source_id` returns a
cached, bounded metadata snapshot with `verified_at`; the model cannot choose
an arbitrary path, receive source bytes, or trigger a full-file rehash on the
bounded HTTPS listener. Source changes after startup require an operator-side
reverification or service restart. Failed reverification invalidates the
cached snapshot. The `verified_at` time is a copy-integrity snapshot, **not**
proof of a safe or authentic ARTEX release.

## Separate authorized lab handoff

If a source review and exercise approval later authorize execution, the
operational vault can only produce a **handoff plan**. The plan binds the
verified manifest to a different lab domain and explicit scope, authorization,
lab-environment, and operator references:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m counterchain.artex_source_vault \
  plan-lab-handoff --vault /approved/private-source-vault/artex-copy-001 \
  --manifest-sha256 DIGEST_FROM_INTAKE \
  --lab-domain isolated-lab --scope-ref range-001 \
  --authorization-ref approval-001 --lab-environment-ref lab-001 \
  --operator-id operator-001
```

This record does **not** approve, transfer, build, or execute ARTEX. An
independent, authorized range would verify the same manifest, enforce its own
network boundary and rules of engagement, build from approved offline inputs,
and collect passive sensor observations. Only those bounded observations can
enter the CounterChain ARTEX Mirror lab store. The CyberSentinel model has no
source-execution authority, and the mission network is not an exercise target.
