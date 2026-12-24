#!/usr/bin/env bash
# Build the optimized Leptos WebAssembly bundle with deterministic path remapping,
# verify dist binary hygiene, and refresh webapp/myctx-web/dist/build-manifest.json.
set -euo pipefail

repo_root_logical="$(cd "$(dirname "$0")/.." && pwd -L)"
repo_root_physical="$(cd "$(dirname "$0")/.." && pwd -P)"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
rustc_sysroot="$(rustc --print sysroot)"

write_manifest=1
trunk_args=()
for arg in "$@"; do
  if [[ "$arg" == "--no-manifest" ]]; then
    write_manifest=0
  else
    trunk_args+=("$arg")
  fi
done

remap_flags=(
  "--remap-path-prefix=${repo_root_physical}=/myctx"
  "--remap-path-prefix=${cargo_home}=/cargo"
  "--remap-path-prefix=${rustc_sysroot}=/rustc"
)
if [[ "$repo_root_logical" != "$repo_root_physical" ]]; then
  remap_flags+=("--remap-path-prefix=${repo_root_logical}=/myctx")
fi
if [[ -n "${HOME:-}" ]]; then
  remap_flags+=("--remap-path-prefix=${HOME}=/env")
fi

wasm_rustflags="${RUSTFLAGS:+${RUSTFLAGS} }${remap_flags[*]}"

(
  cd "$repo_root_physical/webapp/myctx-web"
  CARGO_INCREMENTAL=0 RUSTFLAGS="$wasm_rustflags" trunk build --locked --release "${trunk_args[@]+"${trunk_args[@]}"}"
)

if [[ "$write_manifest" -eq 1 ]]; then
  python3 "$repo_root_physical/scripts/check.py" --write-web-manifest
fi
