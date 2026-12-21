#!/usr/bin/env bash
# Exercise the documented install in an isolated project with disposable volumes.
set -euo pipefail
export MYCTX_IMAGE=${1:?local image required}
scratch=$(mktemp -d)
export COMPOSE_PROJECT_NAME
COMPOSE_PROJECT_NAME="myctx-ci-$(basename "$scratch" | tr -cd 'a-z0-9')-$$"
unset COMPOSE_FILE COMPOSE_PROFILES
trap 'rm -rf "$scratch"' EXIT
stack=examples/integrations/docker
tar cf - examples/compose.postgres.yaml "$stack"/{docker-compose.yml,init-db.sh,prepare.py,compose.*yaml,enable-vector.sql} \
  examples/config/config.toml examples/integrations/caddy/Caddyfile server/myctx/sql/roles.sql |
  tar xf - -C "$scratch"
fixture="$PWD/.github/docker/fixtures/persistence.sql"
cd "$scratch/$stack"
python3 prepare.py ctx.example.com https://id.example.com myctx-console
# A missing selection must never pull a newer release over an existing database.
if MYCTX_IMAGE="" docker compose config -q 2>"$scratch/unset-image"; then
  echo "Compose accepted an empty MYCTX_IMAGE" >&2
  exit 1
fi
grep -q MYCTX_IMAGE "$scratch/unset-image"
MYCTX_EMBEDDING_URL=https://encoder.example.com MYCTX_EMBEDDING_MODEL=demo MYCTX_EMBEDDING_DIMENSIONS=384 \
  docker compose -f docker-compose.yml -f compose.embeddings.yaml -f compose.pdf.yaml -f compose.s3.yaml config -q

# Poll more often during startup only, including after the volume restart.
cat > docker-compose.override.yml <<'YAML'
services:
  postgres:
    healthcheck: {start_period: 10s, start_interval: 1s}
  myctx:
    healthcheck: {start_interval: 1s}
    ports: !override ["127.0.0.1::8090"]
YAML
docker compose config --format json | jq -e '
  [.services.postgres, .services.myctx] | all(.healthcheck.start_interval == "1s")
' >/dev/null
trap 'docker compose down -v --remove-orphans; rm -rf "$scratch"' EXIT
docker compose up -d --wait --wait-timeout 90 postgres
docker compose run --rm --pull never admin db migrate
docker compose run --rm --pull never admin db check
docker compose exec -T postgres psql -XAt -U postgres -d context -c \
  "SELECT installed_version IS NULL FROM pg_available_extensions WHERE name = 'vector'" | grep -qx t
docker compose up -d --wait --wait-timeout 90 --pull never myctx
check_health() {
  curl -fsS --retry 10 --retry-delay 1 --retry-all-errors --max-time 5 "http://$(docker compose port myctx 8090)/healthz"
}
check_health
# Put a real content-addressed attachment on myctx_state as well as an inline one in pgdata.
printf 'Spare poles' > "$scratch/poles.txt"
hash=$(sha256sum "$scratch/poles.txt" | cut -d' ' -f1)
shard="${hash:0:2}/${hash:2:2}"
blob_dir=/var/lib/myctx/blobs/sha256
mkdir -p "$scratch/$shard"
cp "$scratch/poles.txt" "$scratch/$shard/$hash"
tar -C "$scratch" --owner=65532 --group=65532 --mode=u=rwX,go= -cf - "${hash:0:2}" |
  docker cp -a - "$(docker compose ps -q myctx):$blob_dir/"
persist() {
  docker compose exec -T postgres psql -X -U postgres -d context -v seed="$1" -v blob="$hash" < "$fixture"
}
persist true
docker compose exec -T myctx /usr/local/bin/myctx local-qualify --store local
# Enable the worker only on the second boot. It extracts text/plain in-process,
# so no PDF sidecar is needed and a cached page cannot mask a lost volume.
docker compose down
cat >> docker-compose.override.yml <<'YAML'
    environment:
      MYCTX_PDF_EXTRACTOR_URL: http://127.0.0.1:8092/extract
YAML
docker compose up -d --wait --wait-timeout 90 --pull never myctx
docker compose run --rm --pull never admin db check
check_health
persist false
# Verify the server itself resolved, read and indexed the persisted attachment.
for _ in {1..30}; do
  indexed=$(docker compose exec -T postgres psql -XAt -v ON_ERROR_STOP=1 -U postgres -d context -c "
    SELECT p.body FROM vault.file_pages p JOIN vault.files f ON f.id=p.file_id AND f.checksum=p.checksum
    WHERE f.filename='poles.txt' AND f.external_uri='blob:sha256/$hash'")
  if [[ "$indexed" == "$(cat "$scratch/poles.txt")" ]]; then
    exit 0
  fi
  sleep 1
done
echo "Server did not index the persisted attachment after restart" >&2
exit 1
