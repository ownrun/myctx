#!/usr/bin/env bash
# Check each portable crate in isolation so workspace feature unification cannot mask a violation.
set -euo pipefail
check_tree() {
  local crate=$1 forbidden=$2 target=${3:-} tree
  shift 2
  if [[ -n "$target" ]]; then set -- --target "$target"; fi
  tree=$(cargo tree -p "$crate" --locked -e normal,build --prefix none "$@")
  if grep -E "^($forbidden)(-| )" <<< "$tree"; then
    echo "::error::$crate (${target:-host}) pulled a forbidden dependency"
    exit 1
  fi
}
server='axum|sqlx|tokio'
check_tree myctx-types "$server|toml|serde_json"
check_tree myctx-wire "$server|toml|myctx-core|myctx-store|myctx-sources|leptos|web-sys"
check_tree myctx-config "$server"
check_tree myctx-blobs 'axum|sqlx'
webapp="$server|myctx-(core|store|sources|console|mcp|oauth|files|blobs|config)"
check_tree myctx-text "$webapp|leptos|web-sys|gloo-net|wasm-bindgen"
check_tree myctx-text "$webapp|leptos|web-sys|gloo-net|wasm-bindgen" wasm32-unknown-unknown
check_tree myctx-http-client "$webapp|leptos"
check_tree myctx-http-client "$webapp|leptos" wasm32-unknown-unknown
check_tree myctx-ui "$webapp"
check_tree myctx-ui "$webapp" wasm32-unknown-unknown
check_tree myctx-web "$webapp"
check_tree myctx-web "$webapp" wasm32-unknown-unknown
