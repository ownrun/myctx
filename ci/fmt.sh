#!/usr/bin/env bash
# group_imports needs nightly. Select it only for this cargo fmt invocation.
set -euo pipefail
cd "$(dirname "$0")/.."
toolchain=nightly-2026-12-19
if ! rustup which --toolchain "$toolchain" rustfmt >/dev/null 2>&1; then
  rustup toolchain install "$toolchain" --profile minimal --component rustfmt --no-self-update
fi
cargo "+$toolchain" fmt --manifest-path ci/Cargo.toml --all "$@"
exec cargo "+$toolchain" fmt --all "$@"
