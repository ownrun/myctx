#!/usr/bin/env bash
set -euo pipefail
if ! command -v skopeo; then
  sudo apt-get update
  sudo apt-get install -y skopeo
fi
