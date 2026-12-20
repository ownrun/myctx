#!/usr/bin/env bash
# Always render from a freshly migrated, disposable cluster with fictional data.
set -euo pipefail
cd "$(dirname "$0")/../../.."
image=$(docker compose -f examples/compose.postgres.yaml config --images postgres)
docker run --rm --network none --user postgres --volume "$PWD:/src:ro" \
  --workdir /src --entrypoint bash "$image" examples/demo/run.sh --snapshot |
  python3 examples/demo/preview/build.py
