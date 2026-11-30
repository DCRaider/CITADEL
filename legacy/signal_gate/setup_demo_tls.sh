#!/usr/bin/env bash
set -euo pipefail

# Creates localhost-only demo TLS material. For deployment, use an internal PKI
# certificate and a separately managed token instead of this self-signed cert.
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
tls_dir="$script_dir/demo_tls"
cert_file="$tls_dir/cert.pem"
key_file="$tls_dir/key.pem"
token_file="$tls_dir/token.txt"

umask 077
mkdir -p -- "$tls_dir"
if [[ -e "$cert_file" || -e "$key_file" || -e "$token_file" ]]; then
    if [[ -f "$cert_file" && -f "$key_file" && -f "$token_file" ]]; then
        printf 'Demo TLS material already exists in %s\n' "$tls_dir"
        exit 0
    fi
    printf 'Incomplete demo TLS material in %s; inspect it before retrying.\n' "$tls_dir" >&2
    exit 2
fi

openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 30 \
    -keyout "$key_file" -out "$cert_file" \
    -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
    >/dev/null 2>&1
python3 - "$token_file" <<'PY'
from pathlib import Path
import secrets
import sys

path = Path(sys.argv[1])
with path.open('x', encoding='utf-8') as stream:
    stream.write(secrets.token_urlsafe(48) + '\n')
PY
chmod 600 -- "$key_file" "$token_file"
printf 'Created localhost-only demo TLS material in %s\n' "$tls_dir"
printf 'Use your internal PKI certificate and managed token for deployment.\n'
