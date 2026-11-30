#!/usr/bin/env bash
set -euo pipefail

# Local demo only: serves the bundled synthetic events on 127.0.0.1:8443.
# Production deployments should invoke https_api.py with an internal PKI cert,
# managed token, and operator-selected local event export.
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
tls_dir="$script_dir/demo_tls"
if [[ ! -f "$tls_dir/cert.pem" || ! -f "$tls_dir/key.pem" || ! -f "$tls_dir/token.txt" ]]; then
    printf 'Run ./setup_demo_tls.sh first.\n' >&2
    exit 2
fi
events_file="${1:-$script_dir/sample_events.jsonl}"
exec python3 "$script_dir/https_api.py" \
    --events "$events_file" \
    --certfile "$tls_dir/cert.pem" \
    --keyfile "$tls_dir/key.pem" \
    --token-file "$tls_dir/token.txt" \
    --host 127.0.0.1 --port 8443
