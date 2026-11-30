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
exec python3 "$app_dir/demo_app.py" --db "$app_dir/data/demo.sqlite"
