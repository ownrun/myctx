#!/usr/bin/env bash
set -euo pipefail
arch=${1:?architecture required}
image="myctx:${2:?tag required}"
docker load --input "dist/myctx-image-linux-$arch.tar.gz"
test "$(docker image inspect --format '{{.Architecture}}' "$image")" = "$arch"
test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = "$GITHUB_SHA"
test "$(docker image inspect --format '{{index .Config.Labels "io.modelcontextprotocol.server.name"}}' "$image")" = "$(jq -er .name server.json)"
docker run --pull=never --rm "$image" --help >/dev/null
docker run --pull=never --rm "$image" db roles-sql | diff -u server/myctx/sql/roles.sql -

# The standalone download is the executable from the tested archive.
case "$arch:$(uname -m)" in
  amd64:x86_64) binary=dist/myctx-linux-x86_64 ;;
  arm64:aarch64) binary=dist/myctx-linux-arm64 ;;
  *) echo "Expected a native Linux $arch runner" >&2; exit 1 ;;
esac
container=$(docker create "$image")
trap 'docker rm "$container" >/dev/null' EXIT
docker cp "$container:/usr/local/bin/myctx" "$binary"
"$binary" --help >/dev/null
"$binary" db roles-sql | diff -u server/myctx/sql/roles.sql -
highest=$(readelf --version-info "$binary" | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1)
echo "Highest required glibc version is $highest"
test "$(printf '%s\n' "$highest" GLIBC_2.36 | sort -V | tail -1)" = GLIBC_2.36
