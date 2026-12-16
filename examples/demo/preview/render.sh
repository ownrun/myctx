#!/usr/bin/env bash
# Always render from a freshly migrated, disposable cluster with fictional data.
set -euo pipefail
cd "$(dirname "$0")/../../.."
docker run --rm --network none --user postgres --volume "$PWD:/src:ro" \
  --workdir /src --entrypoint bash postgres:18 examples/demo/run.sh --snapshot |
  python3 examples/demo/preview/build.py
