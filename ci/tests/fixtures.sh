#!/usr/bin/env bash
# Stage an isolated diff so paths-filter exercises the same globs as a real run.
set -euo pipefail
root=$1
git init -q -b main "$root"
git -C "$root" -c user.name=alice -c user.email=alice@example.com -c commit.gpgsign=false \
  commit -qm fixtures --allow-empty
jq -r 'keys[]' ci/tests/paths.json | while IFS= read -r path; do
  mkdir -p "$(dirname "$root/$path")"
  touch "$root/$path"
done
git -C "$root" add -f .
