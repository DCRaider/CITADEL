#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
umask 077

app_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -L "$app_dir/data" || -L "$app_dir/data/demo_secrets" ]]; then
  printf 'Demo data and secret directories must not be symlinks.\n' >&2
  exit 2
fi
secret_dir="$app_dir/data/demo_secrets"
if [[ ! -f "$secret_dir/cert.pem" ]]; then
  printf 'Run setup_demo_tls.sh first.\n' >&2
  exit 2
fi
mkdir -p -- "$app_dir/data"
chmod 700 -- "$app_dir/data"
cd -- "$(dirname -- "$app_dir")"
exec python3 -m boundarywatch.https_server \
  --db "$app_dir/data/demo.sqlite" \
  --certfile "$secret_dir/cert.pem" --keyfile "$secret_dir/key.pem" \
  --policy-ingest-token-file "$secret_dir/policy_ingest.token" \
  --sensor-ingest-token-file "$secret_dir/sensor_ingest.token" \
  --demo-ingest-token-file "$secret_dir/demo_ingest.token" \
  --llm-token-file "$secret_dir/llm.token" \
  --host 127.0.0.1 --port 8443
