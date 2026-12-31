#!/usr/bin/env bash
# Upgrade the database and configuration of the last release with the Linux download:
# in place, and after restoring a backup. The Rust tests cover older versions.
set -euo pipefail
binary=$(realpath "${1:?pass the myctx binary}")
# The oldest supported glibc. A program that needs a newer one does not start here.
debian=debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
postgres=postgres:18@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579
scratch=$(mktemp -d)
pg=
server=
cleanup() {
  if [[ -n "$server" ]]; then
    docker logs "$server" >&2
    docker rm -f "$server" >/dev/null
  fi
  if [[ -n "$pg" ]]; then docker rm -fv "$pg" >/dev/null; fi
  rm -rf "$scratch"
}
trap cleanup EXIT

tag=$(gh release view --json tagName --jq .tagName)
echo "Upgrading from $tag"
old="$scratch/${binary##*/}"
gh release download "$tag" --pattern "${binary##*/}" --pattern SHA256SUMS --dir "$scratch"
(cd "$scratch" && sha256sum --ignore-missing -c SHA256SUMS)
chmod 755 "$scratch" "$old"
gh api "repos/{owner}/{repo}/contents/self-hosting/config.toml?ref=$tag" \
  -H 'Accept: application/vnd.github.raw+json' > "$scratch/config.toml"

# The containers share a network that reaches nothing else.
pg=$(docker run -d --network none -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=installed "$postgres")
for _ in {1..45}; do
  if docker exec "$pg" pg_isready -q -h 127.0.0.1 -U postgres; then break; fi
  sleep 1
done
sql() { docker exec -i "$pg" psql -X -U postgres -v ON_ERROR_STOP=1 -d "$@"; }
sandbox=(--network "container:$pg" --user 65532:65532 --read-only)
# myctx BINARY DATABASE ARGUMENTS...
myctx() {
  docker run --rm "${sandbox[@]}" -v "$1:/myctx:ro" \
    -e "DATABASE_URL=postgresql://context:context@127.0.0.1/$2" -e MYCTX_MAIN_KEY -e MYCTX_RESTORE_RECIPIENT \
    -e MYCTX_SERVER_KEY -e MYCTX_RECOVERY_RECIPIENT \
    "$debian" /myctx "${@:3}"
}

MYCTX_MAIN_KEY=$(myctx "$old" installed db key new | tail -n 1)
myctx "$old" installed db key new > "$scratch/restore_key"
MYCTX_RESTORE_RECIPIENT=$(sed -n 's/^# public key: //p' "$scratch/restore_key")
# v0.2.0 knows only these names. Remove them after the next release.
MYCTX_SERVER_KEY=$MYCTX_MAIN_KEY
MYCTX_RECOVERY_RECIPIENT=$MYCTX_RESTORE_RECIPIENT
export MYCTX_MAIN_KEY MYCTX_RESTORE_RECIPIENT MYCTX_SERVER_KEY MYCTX_RECOVERY_RECIPIENT

sql installed -c 'CREATE DATABASE recovered'
for db in installed recovered; do myctx "$old" "$db" db setup-sql | sql "$db"; done
sql installed -c "ALTER ROLE context PASSWORD 'context'; ALTER ROLE myctx_mcp PASSWORD 'runtime'"
myctx "$old" installed db migrate
sql installed -v seed=true < .github/release/persistence.sql
docker exec "$pg" pg_dump -U postgres -Fc --no-unlogged-table-data installed | bash .github/release/restore_pg.sh "$pg" recovered

for db in installed recovered; do
  echo "Upgrading the $db database"
  myctx "$binary" "$db" db setup-sql | sql "$db"
  myctx "$binary" "$db" db migrate
  myctx "$binary" "$db" db check
  myctx "$binary" "$db" db key show
  sql "$db" -v seed=false < .github/release/persistence.sql

  server=$(docker run -d "${sandbox[@]}" --tmpfs /var/lib/myctx:uid=65532,gid=65532,mode=0700 \
    -v "$binary:/myctx:ro" -v "$scratch/config.toml:/config.toml:ro" \
    -v /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro \
    -e MYCTX_MAIN_KEY -e MYCTX_CONFIG=/config.toml -e "MYCTX_DB_URL=postgresql://myctx_mcp:runtime@127.0.0.1/$db" \
    "$debian" /myctx serve)
  attempts=0
  until docker exec "$server" /myctx healthcheck 2>/dev/null; do
    if (( ++attempts == 30 )) || [[ $(docker inspect -f '{{.State.Running}}' "$server") != true ]]; then
      echo "The server did not start on the $db database" >&2
      exit 1
    fi
    sleep 1
  done
  docker rm -f "$server" >/dev/null
  server=
done
