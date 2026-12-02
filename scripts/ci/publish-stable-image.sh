#!/usr/bin/env bash
# The GitHub and registry channels cannot be changed atomically. If GitHub
# refuses promotion, restore the registry only when GitHub is still on the old tag.
set -euo pipefail
tag=$1
image=$2
digest=$3
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
latest_tag() { gh api "repos/$GITHUB_REPOSITORY/releases/latest" --jq .tag_name; }
image_digest() { docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}'; }
point_latest() {
  docker buildx imagetools create -t "$image:latest" "$image@$1" &&
    [[ "$(image_digest "$image:latest")" == "$1" ]]
}
previous_tag=$(latest_tag)
previous_digest=$(image_digest "$image:latest")
[[ "$previous_digest" =~ ^sha256:[0-9a-f]{64}$ ]]
recover() {
  local current
  current=$(latest_tag) || current='unknown'
  if [[ "$current" == "$previous_tag" ]]; then
    point_latest "$previous_digest" && return 0
  fi
  printf 'Inspect the channels before retrying: GitHub latest=%s, previous tag=%s, previous image=%s, candidate=%s\n' \
    "$current" "$previous_tag" "$previous_digest" "$digest" >&2
  return 1
}
if ! point_latest "$digest"; then
  recover || true
  exit 1
fi
if ! gh release edit "$tag" --draft=false --latest; then
  [[ "$(latest_tag)" == "$tag" ]] || { recover || true; exit 1; }
fi
[[ "$(latest_tag)" == "$tag" && "$(image_digest "$image:latest")" == "$digest" ]]
