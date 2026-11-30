#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
umask 077

app_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
secret_dir="$app_dir/data/demo_secrets"
mkdir -p -- "$secret_dir"
chmod 700 -- "$secret_dir"
cd -- "$(dirname -- "$app_dir")"
python3 -m boundarywatch.generate_demo_tokens --directory "$secret_dir" --missing-only

if [[ ! -e "$secret_dir/cert.pem" && ! -e "$secret_dir/key.pem" ]]; then
  openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 7 \
    -subj '/CN=localhost' \
    -addext 'subjectAltName=IP:127.0.0.1,DNS:localhost' \
    -keyout "$secret_dir/key.pem" -out "$secret_dir/cert.pem" >/dev/null 2>&1
  chmod 600 -- "$secret_dir/key.pem" "$secret_dir/cert.pem"
fi

for name in policy_ingest.token sensor_ingest.token demo_ingest.token llm.token cert.pem key.pem; do
  if [[ ! -f "$secret_dir/$name" ]]; then
    printf 'Missing %s in the private demo_secrets folder.\n' "$name" >&2
    exit 2
  fi
done
printf 'BoundaryWatch localhost demo TLS credentials are ready.\n'
printf 'The self-signed certificate expires after seven days.\n'
