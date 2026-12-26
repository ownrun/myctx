#!/usr/bin/env bash
# Reuse each verified Docker archive. The staging index is safe to recreate on retry.
set -euo pipefail
stage="$IMAGE:ci-$GITHUB_SHA"
sources=()
options=()
if [[ "$IMAGE" =~ ^127\.0\.0\.1:[0-9]+/myctx$ ]]; then
  options+=(--dest-tls-verify=false)
fi
digest_file=$(mktemp)
trap 'rm -f "$digest_file"' EXIT
for arch in amd64 arm64; do
  skopeo copy "${options[@]}" --digestfile "$digest_file" "docker-archive:dist/myctx-image-linux-$arch.tar.gz" \
    "docker://$stage-$arch"
  sources+=("$IMAGE@$(cat "$digest_file")")
done
docker buildx imagetools create --tag "$stage" "${sources[@]}"
index=$(docker buildx imagetools inspect "$stage" --format '{{json .Manifest}}')
digest=$(jq -er .digest <<< "$index")
for arch in amd64 arm64; do
  manifest=$(jq -er --arg arch "$arch" '
    [.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch)]
    | select(length == 1) | .[0].digest' <<< "$index")
  config=$(docker buildx imagetools inspect "$IMAGE@$manifest" --raw | jq -er .config.digest)
  archive="dist/myctx-image-linux-$arch.tar.gz"
  name=$(tar xOf "$archive" manifest.json | jq -er '.[0].Config')
  test "$config" = "sha256:$(tar xOf "$archive" "$name" | sha256sum | cut -d' ' -f1)"
done
echo "digest=$digest" >> "$GITHUB_OUTPUT"
