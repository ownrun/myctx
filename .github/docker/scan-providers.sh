#!/usr/bin/env bash
set -euo pipefail
grype=${GRYPE:-grype}

# The demo providers are third-party images. Report their findings separately
# from the release gate, but still fail if a scan could not run.
dex=$(DOCKER_DEFAULT_PLATFORM=linux/amd64 ./examples/demo/compose.sh config --images login)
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
