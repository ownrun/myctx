#!/usr/bin/env bash
# Always render from a freshly migrated, disposable cluster with fictional data.
set -euo pipefail
cd "$(dirname "$0")/../.."
image=$(docker compose -f database/compose.postgres.yaml config --images postgres)
docker run --rm --network none --user postgres --volume "$PWD:/src:ro" \
  --workdir /src --entrypoint bash "$image" demo/preview/run.sh |
  python3 demo/preview/build.py
