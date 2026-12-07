#!/usr/bin/env bash
set -euo pipefail
if (( $# != 1 )); then echo "Usage: $0 NEW_BUNDLE_DIRECTORY" >&2; exit 2; fi
mkdir -- "$1"
bundle=$(realpath -- "$1")
cd "$(dirname "$0")/.."
compose=(docker compose -f compose.demo.yml)
"${compose[@]}" config --images | sort -u > "$bundle/images.txt"
mapfile -t images < "$bundle/images.txt"
docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}} {{join .RepoTags ","}}' "${images[@]}" > "$bundle/image-ids.txt"
docker save --output "$bundle/images.tar" "${images[@]}"
cp compose.demo.yml "$bundle/"
cp -R demo "$bundle/"
(cd "$bundle" && sha256sum images.tar > images.tar.sha256)
printf 'Offline bundle: %s\n' "$bundle"
