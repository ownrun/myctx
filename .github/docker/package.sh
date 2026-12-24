#!/usr/bin/env bash
# Build one production image on its native runner, embedding the console bundle from web-dist/.
set -euo pipefail
arch=${1:?architecture required}
tag=${2:?image tag required}
mcp_name=$(jq -er '.name | strings | select(length > 0)' server.json)
mkdir -p dist
docker buildx build --platform "linux/$arch" --provenance=false \
  --file examples/integrations/docker/Dockerfile \
  --build-context web-dist=web-dist \
  --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
  --label "org.opencontainers.image.revision=$GITHUB_SHA" \
  --label "org.opencontainers.image.version=$tag" \
  --label "io.modelcontextprotocol.server.name=$mcp_name" \
  --label org.opencontainers.image.licenses=Apache-2.0 \
  --tag "myctx:$tag" --output type=docker,dest=- . |
  gzip -n > "dist/myctx-image-linux-$arch.tar.gz"
