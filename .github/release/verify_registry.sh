#!/usr/bin/env bash
# Rehearse the actual release scripts using only this job's two scanned archives.
set -euo pipefail
output=
registry=$(docker run -d --rm -p 127.0.0.1::5000 registry:3@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a)
trap 'rm -f "${output:-}"; docker rm -f "$registry" >/dev/null' EXIT
address=$(docker port "$registry" 5000/tcp)
[[ "$address" =~ ^127\.0\.0\.1:[0-9]+$ ]]
# Docker can accept and then reset connections while the registry is starting.
curl -fsS --retry 10 --retry-all-errors --retry-delay 1 --max-time 5 "http://$address/v2/"
export IMAGE="$address/myctx"
output=$(mktemp)
export GITHUB_OUTPUT="$output"
bash .github/release/publish.sh
DIGEST=$(sed -n 's/^digest=//p' "$GITHUB_OUTPUT")
[[ "$DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]]
export DIGEST
bash .github/release/promote.sh v0.0.0
bash .github/release/promote.sh v0.0.0
bash .github/release/promote.sh latest
for arch in amd64 arm64; do
  docker pull --platform "linux/$arch" "$IMAGE:latest"
done
