#!/bin/sh
set -eu

platform=${DOCKER_DEFAULT_PLATFORM:-$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')}
case "$platform" in
  linux/amd64|linux/amd64/*) arch=amd64 ;;
  linux/arm64|linux/arm64/*) arch=arm64 ;;
  *) echo "Unsupported demo platform '$platform'. Use linux/amd64 or linux/arm64." >&2; exit 1 ;;
esac

dir=$(dirname "$0")
case "${1:-}" in
  up|build)
    if [ ! -f "$dir/../../webapp/myctx-web/dist/myctx-web_bg.wasm" ]; then
      echo "Missing webapp/myctx-web/dist/myctx-web_bg.wasm; run trunk build --locked --release in webapp/myctx-web first." >&2
      exit 1
    fi
    ;;
esac
exec docker compose -f "$dir/compose.yaml" -f "$dir/compose.$arch.yaml" "$@"
