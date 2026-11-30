#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1
umask 077

app_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
mkdir -p -- "$app_dir/data"
cd -- "$(dirname -- "$app_dir")"
exec python3 -m boundarywatch.demo_app --db "$app_dir/data/demo.sqlite"
