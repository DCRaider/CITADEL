#!/bin/sh
# Build with a locally loaded, digest-pinned Python base and no build egress.
set -eu

if [ "$#" -ne 2 ]; then
    printf '%s\n' 'usage: build_offline.sh BASE_IMAGE@sha256:<digest> INTERNAL_IMAGE_TAG' >&2
    exit 2
fi
base_image=$1
image_tag=$2
case "$base_image" in
    *@sha256:*) ;;
    *) printf '%s\n' 'Base image must include a sha256 digest' >&2; exit 2 ;;
esac
digest=${base_image##*@sha256:}
case "$digest" in
    *[!0-9a-f]*|'') printf '%s\n' 'Base image digest must be lowercase hex' >&2; exit 2 ;;
esac
if [ "${#digest}" -ne 64 ]; then
    printf '%s\n' 'Base image digest must be 64 hex characters' >&2
    exit 2
fi
if [ -z "$image_tag" ]; then
    printf '%s\n' 'Internal image tag is required' >&2
    exit 2
fi

repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if ! docker image inspect "$base_image" >/dev/null 2>&1; then
    printf '%s\n' 'Pinned base image is not present locally' >&2
    exit 2
fi
build_context=$(mktemp -d "${TMPDIR:-/tmp}/citadel-build.XXXXXX")
trap 'rm -rf -- "$build_context"' EXIT HUP INT TERM
python3 "$repo_root/deploy/build_context.py" "$build_context"
docker build --pull=false --network=none \
    --build-arg "BASE_IMAGE=$base_image" \
    -t "$image_tag" -f "$build_context/deploy/Dockerfile" "$build_context"
