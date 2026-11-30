# CITADEL offline per-domain HTTPS deployment

This bundle renders **one CounterChain HTTPS 8443 pod and one private SQLite claim per security domain**. The pod can enable Rapid Guard, BoundaryWatch, lab observations, and attribution dossiers as separate files on that claim. It exposes the existing 22 CounterChain read tools and, when BoundaryWatch is enabled, six additional namespaced reads. Operator ingest and review routes remain separate role credentials. No ARTEX source archive enters the image.

This is a single-writer pilot topology. The enterprise fanout journal and sharded read router are separate reference components; this manifest does not wire them into a cluster, provide a durable external broker, make SQLite multi-writer, provide failover, or establish a mission throughput SLO. See [SHARDED_REFERENCE.md](SHARDED_REFERENCE.md) when evaluating that path and [security acceptance](SECURITY_ACCEPTANCE.md) for field gates.

## Cluster and storage prerequisites

- An airgapped internal OCI registry and an approved, locally loaded **digest-pinned Python 3.12** base image with `ssl` and `sqlite3`. The build installs no packages and has no build egress. Verify and retain the base, source, and final registry digests through your enclave release process.
- Kubernetes with `ReadWriteOncePod` support and a CSI storage class that enforces it. The target namespace must already exist. A single claim retains incident, rapid, BoundaryWatch, lab, and dossier stores. Back it up and encrypt it according to mission policy. If the CSI driver cannot enforce `ReadWriteOncePod`, stop; changing this to `ReadWriteOnce` weakens the single-writer boundary.
- A stable non-root service UID that can create `/state/private` on the PVC and will own that directory on later pod revisions. The app rejects a DB parent or file owned by another UID or accessible to group/other users. The sample sets UID and fsGroup to `10001` for a cluster that admits them. OpenShift restricted SCC often assigns a namespace UID range: set `run_as_user` and `fs_group` to `null` or to admission-approved values **and** provision a writable PVC for that assigned UID. A fresh root-owned, nonwritable PVC or a changed UID will fail closed in the init container; use an approved storage migration, not a privileged `chown` sidecar.
- An internal PKI certificate with a DNS SAN for `citadel-<domain>.<namespace>.svc` (and any approved gateway name). Clients must verify the internal CA. Kubelet's HTTPS probes check the endpoint without certificate identity verification; separate client smoke must verify the CA and DNS name.
- A NetworkPolicy-enforcing CNI. The generated policy allows TCP 8443 only from pods labeled `citadel-access=<domain>` in the exact namespaces listed in the settings, and denies all pod egress. A client also needs its own egress authorization. Test that the chosen CNI permits kubelet probes and blocks unapproved clients.

The rendered Service is `ClusterIP` only. The pod does not contact Splunk, cloud APIs, a public service, or an ARTEX executor. Approved collectors or an internal gateway must reach the service through the namespace policy and handle backpressure, stable event IDs, and accepted-count reconciliation.

## Offline image build

Run from a trusted checkout after source review. Load the approved Python base into the local Docker daemon first; the build script checks that exact digest is present and creates a temporary **allowlisted runtime context**. It excludes research archives, legacy code, generated databases, caches, tests, and downloaded bundles. It then runs Docker with `--pull=false --network=none`:

```sh
sh deploy/build_offline.sh \
  'registry.internal.example/python:3.12-slim@sha256:<approved-64-hex-digest>' \
  'registry.internal.example/citadel:pilot-1'
docker save -o /approved/export/citadel-pilot-1.tar \
  registry.internal.example/citadel:pilot-1
sha256sum /approved/export/citadel-pilot-1.tar
```

Transfer the saved image through the approved airgap path, load it into the enclave registry, and obtain its **registry manifest digest**. Set `image` in the settings to the resulting `registry.../citadel@sha256:<digest>`. The Dockerfile runs as non-root, drops no additional OS packages into the image, and only copies first-party runtime modules. The cluster's `readOnlyRootFilesystem` setting and mounted volumes prevent code writes at runtime. Local test evidence does not replace an approved base-image/SBOM/advisory review.

## Prepare credentials and render

Copy [example-config.json](example-config.json) into an operator-controlled private location. Replace its example image digest, storage class, namespace, security domain, identities, allowed client namespaces, UID/fsGroup values, and feature selection. The reserved `registry.example.invalid` image and `replace-with-rwop-csi` storage class are deliberately nondeployable examples. `incident` is always enabled. The generator uses only Python's standard library and writes **no token values** into its output:

```sh
python3 deploy/render.py --config /approved/private/mission-a.json \
  --output /approved/staging/citadel-mission-a.json
```

For the all-feature example, provision one Kubernetes Secret named `citadel-mission-a-credentials-v1` in the chosen namespace. Use an approved secret manager or a private directory containing exactly these files: `tls.crt`, `tls.key`, `ingest.token`, `llm.token`, `approver.token`, `verifier.token`, `rapid_ingest.token`, `rapid_repair.token`, `boundarywatch_policy_ingest.token`, `boundarywatch_sensor_ingest.token`, `lab_ingest.token`, `dossier_ingest.token`, and `dossier_reviewer.token`. The generated manifest projects only the files required by enabled stores. Each token must be a distinct 32–512-character printable ASCII value; do not put values in this repository or process arguments. The certificate and key must match. Protect the source directory and secret manager audit trail.

The init container reads the projected Kubernetes Secret, which is normally root-owned and readable, and copies only the selected files into a service-owned mode `0700` memory-backed directory with mode `0600` files. The main container **does not mount the source Secret**. It checks or initializes the separate domain-bound SQLite stores under the service-owned mode `0700` PVC subdirectory. Existing stores with wrong ownership, mode, or security domain fail startup. The private copies live only for the pod lifetime. The config is public metadata in a hash-versioned ConfigMap, while the Secret name is versioned by `secret_revision`; create the new Secret before each rotation and update that revision to trigger a single-pod rollout. Retain old ConfigMaps and Secrets through the rollback window, then remove them through the approved change process.

After a cluster-side manifest schema and admission check, apply the resources through your approved GitOps or `kubectl`/`oc` process:

```sh
kubectl apply --dry-run=server -f /approved/staging/citadel-mission-a.json
kubectl apply -f /approved/staging/citadel-mission-a.json
kubectl -n citadel-mission-a rollout status statefulset/citadel-mission-a
```

The generator creates a dedicated ServiceAccount with token automount disabled, ConfigMap, ClusterIP Service, one-replica StatefulSet with `ReadWriteOncePod` claim, and a default-deny egress/limited-ingress NetworkPolicy. It requests `500m` CPU/`1Gi` memory and caps the HTTPS container at `2` CPU/`2Gi`; these are starting bounds, **not** measured capacity guarantees. The pod uses a read-only root filesystem, `RuntimeDefault` seccomp, no privilege escalation, and drops all Linux capabilities. Validate your cluster's admission, storage, CNI, memory use, and source-to-case latency before promoting it.

## Health, access, and rollout

`/health` is process liveness. `/ready` checks required stores and lists static-asset integrity components; it does **not** prove feed freshness, collector coverage, successful dual-fanout, model correctness, or ARTEX attribution. Startup/readiness/liveness probes use these endpoints over 8443. Perform an independent CA-verified HTTPS read smoke through the Service DNS, then use the separate `llm` token to read `/v1/tools/list` and a bounded case. Verify the model harness has only the read token. Test that unapproved clients and egress are blocked. Monitor 503 overload and 507 capacity results, Rapid Guard pending repairs, case reconciliation, feed heartbeats, and external queue checkpoints.

Before changing the image, schema, storage class, or feature set, stop ingress writers and checkpoint upstream collectors. Scale this StatefulSet to zero and wait for its pod to terminate; snapshot **all** SQLite files and WAL state as one coherent recovery point from the detached PVC. Retain the prior image digest, Secret version, settings, and independently recorded snapshot hash. Apply a new digest and versioned Secret, start one pod, then check readiness, source acceptance, cited cases, role boundaries, and recovery drill results. Roll back an image only if its schema is compatible; otherwise stop the pod, restore the prior coherent snapshot and prior image/Secret, and replay from durable source checkpoints. Never run two pods against the claim or copy live SQLite files as a backup.

This pod hosts the current single-store HTTPS interface. It cannot use the local `operator_deploy` loopback-only `start` command because the Service must bind `0.0.0.0:8443`; the dedicated entrypoint passes the same bounded HTTPS flags directly. The StatefulSet's `replicas: 1` and claim access mode are hard requirements for this reference topology, not autoscaling settings.
