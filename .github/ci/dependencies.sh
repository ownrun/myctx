#!/usr/bin/env bash
# Check each portable crate in isolation so workspace feature unification cannot mask a violation.
set -euo pipefail
check_tree() {
  local crate=$1 forbidden=$2 target=${3:-} tree
  shift 2
  if [[ -n "$target" ]]; then set -- --target "$target"; fi
  tree=$(cargo tree -p "$crate" --locked -e normal,build --prefix none "$@")
  if grep -E "^($forbidden)" <<< "$tree"; then
    echo "::error::$crate (${target:-host}) pulled a forbidden dependency"
    exit 1
  fi
}
server='(axum|sqlx|tokio)(-| )'
check_tree myctx-types "$server|(toml|serde_json)(-| )"
check_tree myctx-wire "$server|(toml|leptos|web-sys)(-|_| )|myctx-(core|store|sources|http) "
check_tree myctx-config "$server"
check_tree myctx-blobs '(axum|sqlx)(-| )'
# Axum belongs in the HTTP and protocol adapters, never in their services.
for crate in myctx-core myctx-files myctx-oauth myctx-sources myctx-store; do
  check_tree "$crate" 'axum(-| )|myctx-http '
done
# Services can pull in http transitively through outbound clients. The server
# framework and protocol types must stay out of their direct dependencies.
for crate in myctx-core myctx-files myctx-oauth; do
  tree=$(cargo tree -p "$crate" --locked -e normal,build --depth 1 --prefix none)
  if grep -E '^http ' <<< "$tree"; then
    echo "::error::$crate depends directly on http"
    exit 1
  fi
done
webapp="$server|myctx-(core|store|sources|http|mcp|oauth|files|blobs|config) "
check_tree myctx-text "$webapp|(leptos|web-sys|gloo-net|wasm-bindgen)(-|_| )"
check_tree myctx-text "$webapp|(leptos|web-sys|gloo-net|wasm-bindgen)(-|_| )" wasm32-unknown-unknown
check_tree myctx-http-client "$webapp|leptos(-|_| )"
check_tree myctx-http-client "$webapp|leptos(-|_| )" wasm32-unknown-unknown
check_tree myctx-ui "$webapp"
check_tree myctx-ui "$webapp" wasm32-unknown-unknown
check_tree myctx-web "$webapp"
check_tree myctx-web "$webapp" wasm32-unknown-unknown
