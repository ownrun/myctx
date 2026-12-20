#!/usr/bin/env bash
# Build one production image on its native runner.
set -euo pipefail
arch=${1:?architecture required}
tag=${2:?image tag required}
mkdir -p dist
docker buildx build --platform "linux/$arch" --provenance=false \
  --file examples/integrations/docker/Dockerfile \
  --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
  --label "org.opencontainers.image.revision=$GITHUB_SHA" \
  --label "org.opencontainers.image.version=$tag" \
  --label org.opencontainers.image.licenses=Apache-2.0 \
  --tag "myctx:$tag" --output type=docker,dest=- . |
  gzip -n > "dist/myctx-image-linux-$arch.tar.gz"
