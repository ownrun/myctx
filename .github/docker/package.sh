#!/usr/bin/env bash
# Export both release targets for anonymous downloads, even without a GHCR login.
set -euo pipefail
tag=${1:?image tag required}
scratch=$(mktemp -d)
for arch in amd64 arm64; do
  docker buildx build --platform "linux/$arch" --file .github/docker/Dockerfile.release \
    --tag "myctx:$tag" --output "type=docker,dest=$scratch/$arch.tar" .
  gzip -n "$scratch/$arch.tar"
  mv "$scratch/$arch.tar.gz" "dist/myctx-image-linux-$arch.tar.gz"
  gzip -t "dist/myctx-image-linux-$arch.tar.gz"
done
rmdir "$scratch"
docker load --input dist/myctx-image-linux-amd64.tar.gz
docker run --pull=never --rm "myctx:$tag" --help > /dev/null
docker run --pull=never --rm "myctx:$tag" roles-sql | grep "lifecontext_mcp" > /dev/null
