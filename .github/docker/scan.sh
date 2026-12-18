#!/usr/bin/env bash
# Use one vulnerability database snapshot for both packaged images and the demo providers.
set -euo pipefail
grype=${GRYPE:-grype}
"$grype" db update
export GRYPE_DB_AUTO_UPDATE=false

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

# The demo providers are third-party images. Report their findings separately
# from the release gate, but still fail if a scan could not run.
dex=$(docker compose -f examples/demo/compose.yaml config --format json | jq -er '.services.login.image')
rauthy=$(awk '/^FROM / {print $2; exit}' examples/integrations/rauthy-external-as/Dockerfile.rauthy)
for image in "$dex" "$rauthy"; do
  echo "Scanning $image"
  "$grype" "registry:$image" --platform linux/amd64 --only-fixed -o json |
    jq -r --arg image "$image" '
      [.matches[] | select(.vulnerability.severity == "High" or .vulnerability.severity == "Critical")]
      | "### Example image `\($image)`\n\nFixable high or critical matches: \(length)\n",
        (group_by(.artifact.name, .artifact.version)[] |
          "- `\(.[0].artifact.name)@\(.[0].artifact.version)`: \(map(.vulnerability.id) | unique | join(", "))")
    ' >> "${GITHUB_STEP_SUMMARY:-/dev/stdout}"
done
exit "$failed"
