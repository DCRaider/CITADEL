#!/usr/bin/env bash
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

app_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd -- "$(dirname -- "$app_dir")"
args=(--db "$app_dir/data/demo.sqlite")
if [[ -f "$app_dir/data/rapid_guard.sqlite" ]]; then
  args+=(--rapid-db "$app_dir/data/rapid_guard.sqlite")
fi
if [[ -f "$app_dir/data/artex_lab.sqlite" ]]; then
  args+=(--lab-db "$app_dir/data/artex_lab.sqlite" --lab-security-domain lab-demo)
fi
if [[ -f "$app_dir/data/artex_identity.sqlite" ]]; then
  args+=(--dossier-db "$app_dir/data/artex_identity.sqlite")
fi
if [[ -d "$app_dir/data/artex_sources/historical_e6ec" ]]; then
  args+=(--artex-source-vault historical_e6ec \
    "$app_dir/data/artex_sources/historical_e6ec" \
    3c043238f2921c8fcb006eda63b14fa2fed472dbbd7035b862d048a1e0cdaa3d)
fi
if [[ -d "$app_dir/data/artex_sources/baarai_v0_7_0" ]]; then
  args+=(--artex-source-vault baarai_v0_7_0 \
    "$app_dir/data/artex_sources/baarai_v0_7_0" \
    670b2c8c133465c73f1cdfae82b9c7e0f73eead6b1b304fd9de43caa56677bd0)
fi
exec python3 -m counterchain.mcp_server "${args[@]}"
