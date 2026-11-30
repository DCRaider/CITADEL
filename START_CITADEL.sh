#!/bin/sh
# Starts the local data console. Keep this terminal open while using CITADEL.
set -eu
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
if ! command -v python3 >/dev/null 2>&1; then
    printf '%s\n' 'CITADEL needs Python 3.12 or newer.' >&2
    exit 1
fi
if ! python3 -c 'import sys; raise SystemExit(sys.version_info < (3, 12))'; then
    printf '%s\n' 'CITADEL needs Python 3.12 or newer.' >&2
    exit 1
fi
exec python3 -m counterchain.console_server
