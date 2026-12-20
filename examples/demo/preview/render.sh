#!/usr/bin/env bash
# Always render from a freshly migrated, disposable cluster with fictional data.
set -euo pipefail
cd "$(dirname "$0")/../../.."
docker run --rm --network none --user postgres --volume "$PWD:/src:ro" \
  --workdir /src --entrypoint bash postgres:18@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579 examples/demo/run.sh --snapshot |
  python3 examples/demo/preview/build.py
