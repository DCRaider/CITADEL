#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
umask 077

app_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
if [[ -L "$app_dir/data" ]]; then
  printf 'Demo data directory must not be a symlink.\n' >&2
  exit 2
fi
mkdir -p -- "$app_dir/data"
chmod 700 -- "$app_dir/data"
secret_dir="$app_dir/data/demo_secrets"
if [[ -L "$secret_dir" ]]; then
  printf 'Demo secret directory must not be a symlink.\n' >&2
  exit 2
fi
mkdir -p -- "$secret_dir"
chmod 700 -- "$secret_dir"

if [[ ! -e "$secret_dir/ingest.token" && ! -e "$secret_dir/lab_ingest.token" && ! -e "$secret_dir/dossier_ingest.token" && ! -e "$secret_dir/dossier_reviewer.token" && ! -e "$secret_dir/llm.token" && ! -e "$secret_dir/approver.token" && ! -e "$secret_dir/verifier.token" ]]; then
  python3 "$app_dir/generate_demo_tokens.py" --directory "$secret_dir"
else
  for role in rapid_ingest rapid_repair lab_ingest dossier_ingest dossier_reviewer boundarywatch_policy_ingest boundarywatch_sensor_ingest boundarywatch_demo_ingest; do
    if [[ ! -e "$secret_dir/$role.token" ]]; then
      python3 "$app_dir/generate_demo_tokens.py" --directory "$secret_dir" --role "$role"
    fi
  done
fi

if [[ ! -e "$secret_dir/cert.pem" && ! -e "$secret_dir/key.pem" ]]; then
  openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 7 \
    -subj '/CN=localhost' \
    -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost' \
    -keyout "$secret_dir/key.pem" -out "$secret_dir/cert.pem" >/dev/null 2>&1
  chmod 600 -- "$secret_dir/key.pem" "$secret_dir/cert.pem"
fi

for name in ingest.token rapid_ingest.token rapid_repair.token lab_ingest.token dossier_ingest.token dossier_reviewer.token llm.token approver.token verifier.token boundarywatch_policy_ingest.token boundarywatch_sensor_ingest.token boundarywatch_demo_ingest.token cert.pem key.pem; do
  if [[ ! -f "$secret_dir/$name" ]]; then
    printf 'Missing %s; repair the private demo_secrets folder.\n' "$name" >&2
    exit 2
  fi
done
printf 'Local demo TLS credentials are ready in %s\n' "$secret_dir"
printf 'Certificate is self-signed and expires after seven days.\n'
