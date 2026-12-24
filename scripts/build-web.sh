#!/usr/bin/env bash
# Build the optimized Leptos WebAssembly bundle with deterministic path remapping,
# verify dist binary hygiene, and refresh webapp/myctx-web/dist/build-manifest.json.
set -euo pipefail

repo_root_logical="$(cd "$(dirname "$0")/.." && pwd -L)"
repo_root_physical="$(cd "$(dirname "$0")/.." && pwd -P)"
cargo_home="${CARGO_HOME:-${HOME:+${HOME}/.cargo}}"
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

# rustc evaluates --remap-path-prefix in reverse order (last match wins), so place
# least-specific prefixes first and most-specific workspace/cargo/sysroot prefixes last.
remap_flags=()
if [[ -n "${HOME:-}" ]]; then
  remap_flags+=("--remap-path-prefix=${HOME}=/env")
fi
remap_flags+=("--remap-path-prefix=${rustc_sysroot}=/rustc")
if [[ -n "${cargo_home}" ]]; then
  remap_flags+=("--remap-path-prefix=${cargo_home}=/cargo")
fi
if [[ "$repo_root_logical" != "$repo_root_physical" ]]; then
  remap_flags+=("--remap-path-prefix=${repo_root_logical}=/myctx")
fi
remap_flags+=("--remap-path-prefix=${repo_root_physical}=/myctx")

encoded_parts=()
if [[ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]]; then
  IFS=$'\x1f' read -r -a encoded_parts <<< "$CARGO_ENCODED_RUSTFLAGS"
elif [[ -n "${RUSTFLAGS:-}" ]]; then
  read -r -a encoded_parts <<< "$RUSTFLAGS"
fi
encoded_parts+=("${remap_flags[@]}")
encoded_rustflags="$(IFS=$'\x1f'; printf '%s' "${encoded_parts[*]}")"

(
  cd "$repo_root_physical/webapp/myctx-web"
  unset RUSTFLAGS
  CARGO_INCREMENTAL=0 CARGO_ENCODED_RUSTFLAGS="$encoded_rustflags" \
    trunk build --locked --release "${trunk_args[@]+"${trunk_args[@]}"}"
)

# Trunk >=0.22 creates a lock file inside dist/; remove it so dist/ stays clean.
rm -f "$repo_root_physical/webapp/myctx-web/dist/.trunk-lock"

(
  cd "$repo_root_physical"
  if [[ "$write_manifest" -eq 1 ]]; then
    python3 scripts/check.py --write-web-manifest
  else
    python3 scripts/check.py --dist-hygiene
  fi
)
