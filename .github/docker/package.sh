#!/usr/bin/env bash
# Produce the only images used for smoke tests, scanning, downloads and GHCR.
set -euo pipefail
tag=${1:?image tag required}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
for arch in amd64 arm64; do
  case "$arch" in
    amd64) asset=myctx-linux-x86_64 ;;
    arm64) asset=myctx-linux-arm64 ;;
  esac
  mkdir -p "$scratch/dist/$arch"
  install -m 0755 "dist/$asset" "$scratch/dist/$arch/myctx"
  docker buildx build --platform "linux/$arch" --provenance=false \
    --file examples/integrations/docker/Dockerfile --build-arg BINARY_SOURCE=prebuilt \
    --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
    --label "org.opencontainers.image.revision=$GITHUB_SHA" \
    --label "org.opencontainers.image.version=$tag" \
    --label org.opencontainers.image.licenses=Apache-2.0 \
    --tag "myctx:$tag" --output "type=docker,dest=$scratch/$arch.tar" "$scratch"
  gzip -n -c "$scratch/$arch.tar" > "dist/myctx-image-linux-$arch.tar.gz"
done
