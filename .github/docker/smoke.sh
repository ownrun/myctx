#!/usr/bin/env bash
set -euo pipefail
arch=${1:?architecture required}
image="myctx:${2:?tag required}"
docker load --input "dist/myctx-image-linux-$arch.tar.gz"
test "$(docker image inspect --format '{{.Architecture}}' "$image")" = "$arch"
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = "$GITHUB_SHA"
docker run --pull=never --rm "$image" --help >/dev/null
docker run --pull=never --rm "$image" roles-sql | diff -u server/myctx/sql/roles.sql -
