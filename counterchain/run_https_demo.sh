#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
umask 077

app_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -L "$app_dir/data" ]]; then
  printf 'Demo data directory must not be a symlink.\n' >&2
  exit 2
fi
secret_dir="$app_dir/data/demo_secrets"
if [[ -L "$secret_dir" ]]; then
  printf 'Demo secret directory must not be a symlink.\n' >&2
  exit 2
fi
if [[ ! -f "$secret_dir/cert.pem" ]]; then
  printf 'Run setup_demo_tls.sh first.\n' >&2
  exit 2
fi
mkdir -p -- "$app_dir/data"
chmod 700 -- "$app_dir/data"
boundarywatch_dir="$(dirname -- "$app_dir")/boundarywatch"
if [[ -L "$boundarywatch_dir" || ! -f "$boundarywatch_dir/core.py" || -L "$boundarywatch_dir/data" ]]; then
  printf 'Combined BoundaryWatch package is missing or its data directory is a symlink.\n' >&2
  exit 2
fi
mkdir -p -- "$boundarywatch_dir/data"
chmod 700 -- "$boundarywatch_dir/data"
source_args=()
if [[ -d "$app_dir/data/artex_sources/historical_e6ec" ]]; then
  source_args+=(--artex-source-vault historical_e6ec \
    "$app_dir/data/artex_sources/historical_e6ec" \
    3c043238f2921c8fcb006eda63b14fa2fed472dbbd7035b862d048a1e0cdaa3d)
fi
if [[ -d "$app_dir/data/artex_sources/baarai_v0_7_0" ]]; then
  source_args+=(--artex-source-vault baarai_v0_7_0 \
    "$app_dir/data/artex_sources/baarai_v0_7_0" \
    670b2c8c133465c73f1cdfae82b9c7e0f73eead6b1b304fd9de43caa56677bd0)
fi
cd -- "$(dirname -- "$app_dir")"
exec python3 -m counterchain.https_server \
  --db "$app_dir/data/demo.sqlite" \
  --rapid-db "$app_dir/data/rapid_guard.sqlite" \
  --lab-db "$app_dir/data/artex_lab.sqlite" --lab-security-domain lab-demo \
  --dossier-db "$app_dir/data/attribution.sqlite" \
  --boundarywatch-db "$boundarywatch_dir/data/demo.sqlite" \
  --certfile "$secret_dir/cert.pem" --keyfile "$secret_dir/key.pem" \
  --ingest-token-file "$secret_dir/ingest.token" \
  --rapid-ingest-token-file "$secret_dir/rapid_ingest.token" \
  --rapid-repair-token-file "$secret_dir/rapid_repair.token" \
  --lab-ingest-token-file "$secret_dir/lab_ingest.token" \
  --dossier-ingest-token-file "$secret_dir/dossier_ingest.token" \
  --dossier-reviewer-token-file "$secret_dir/dossier_reviewer.token" \
  --boundarywatch-policy-ingest-token-file "$secret_dir/boundarywatch_policy_ingest.token" \
  --boundarywatch-sensor-ingest-token-file "$secret_dir/boundarywatch_sensor_ingest.token" \
  --boundarywatch-demo-ingest-token-file "$secret_dir/boundarywatch_demo_ingest.token" \
  --llm-token-file "$secret_dir/llm.token" \
  --approver-token-file "$secret_dir/approver.token" \
  --verifier-token-file "$secret_dir/verifier.token" \
  --approver-id 'demo-approver' --verifier-id 'demo-verifier' \
  --dossier-collector-id 'demo-dossier-collector' \
  --dossier-reviewer-id 'demo-dossier-reviewer' \
  --host 127.0.0.1 --port 8443 "${source_args[@]}"
