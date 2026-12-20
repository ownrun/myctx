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
tar cf - "$stack"/{docker-compose.yml,init-db.sh,prepare.py,compose.*yaml} \
  examples/config/config.toml examples/integrations/caddy/Caddyfile server/myctx/sql/roles.sql |
  tar xf - -C "$scratch"
fixture="$PWD/tests/fixtures/persistence.sql"
cd "$scratch/$stack"
python3 prepare.py ctx.example.com https://id.example.com myctx-console
MYCTX_EMBEDDING_URL=https://encoder.example.com MYCTX_EMBEDDING_MODEL=demo MYCTX_EMBEDDING_DIMENSIONS=384 \
  docker compose -f docker-compose.yml -f compose.embeddings.yaml -f compose.pdf.yaml -f compose.s3.yaml config -q

# Assign a free host port so this can run alongside an existing installation.
cat > docker-compose.override.yml <<'YAML'
services:
  myctx:
    ports: !override ["127.0.0.1::8090"]
YAML
cleanup() {
  docker compose down -v --remove-orphans
  rm -rf "$scratch"
}
trap cleanup EXIT
docker compose up -d --wait --wait-timeout 90 postgres
docker compose run --rm --pull never admin migrate
docker compose run --rm --pull never admin check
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
docker compose down
docker compose up -d --wait --wait-timeout 90 --pull never myctx
docker compose run --rm --pull never admin check
check_health
persist false
docker compose cp "myctx:$blob_dir/$shard/$hash" "$scratch/restored.txt"
cmp "$scratch/poles.txt" "$scratch/restored.txt"
