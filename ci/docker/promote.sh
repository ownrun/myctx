#!/usr/bin/env bash
set -euo pipefail
target="$IMAGE:$1"
if [[ "$1" != latest ]]; then
  # Only a missing tag permits creation. Do not overwrite a different version.
  if current=$(docker buildx imagetools inspect "$target" --format '{{json .Manifest}}' 2>&1); then
    test "$(jq -er .digest <<< "$current")" = "$DIGEST" || {
      echo "::error::$target already exists with a different digest"
      exit 1
    }
    exit 0
  elif [[ "$current" != *": not found"* && "$current" != *"manifest unknown"* ]]; then
    echo "$current" >&2
    exit 1
  fi
fi
docker buildx imagetools create --tag "$target" "$IMAGE@$DIGEST"
test "$(docker buildx imagetools inspect "$target" --format '{{json .Manifest}}' | jq -er .digest)" = "$DIGEST"
