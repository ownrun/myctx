#!/usr/bin/env bash
# Run the workspace Dylint rules for native and wasm code. Pass --install to install cargo-dylint first.
set -euo pipefail

if [[ "${1:-}" == --install ]]; then
  cargo install --locked --version 6.7.0 cargo-dylint
fi
export DYLINT_RUSTFLAGS="-Fprefer-functional-iteration"
cargo dylint --all --workspace -- --all-targets --locked
cargo dylint --all -p myctx-types -- --no-default-features --target wasm32-unknown-unknown --locked
cargo dylint --all -p myctx-wire -p myctx-text -p myctx-http-client -p myctx-ui -p myctx-web \
  -- --target wasm32-unknown-unknown --locked
