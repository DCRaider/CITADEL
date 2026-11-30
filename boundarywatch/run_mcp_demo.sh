#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

app_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
db="$app_dir/data/demo.sqlite"
if [[ ! -f "$db" ]]; then
  printf 'Load the synthetic BoundaryWatch snapshot in the Desktop demo first.\n' >&2
  exit 2
fi
cd -- "$(dirname -- "$app_dir")"
exec python3 -m boundarywatch.mcp_server --db "$db"
