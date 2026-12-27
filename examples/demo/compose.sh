#!/bin/sh
set -eu

platform=${DOCKER_DEFAULT_PLATFORM:-$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')}
case "$platform" in
  linux/amd64|linux/amd64/*) arch=amd64 ;;
  linux/arm64|linux/arm64/*) arch=arm64 ;;
  *) echo "Unsupported demo platform '$platform'. Use linux/amd64 or linux/arm64." >&2; exit 1 ;;
esac

dir=$(dirname "$0")
exec docker compose -f "$dir/compose.yaml" -f "$dir/compose.$arch.yaml" "$@"
