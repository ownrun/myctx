#!/usr/bin/env bash
set -euo pipefail
grype=${GRYPE:-grype}

# Scan both release archives even if one has a fixable high or critical finding.
tarball=$(mktemp)
trap 'rm -f "$tarball"' EXIT
failed=0
for arch in amd64 arm64; do
  archive="dist/myctx-image-linux-$arch.tar.gz"
  echo "Scanning $archive"
  gzip -dc "$archive" > "$tarball"
  "$grype" "docker-archive:$tarball" --only-fixed --fail-on high || failed=1
done

exit "$failed"
