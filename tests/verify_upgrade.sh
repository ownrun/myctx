#!/usr/bin/env bash
# Use the published executable so the old database has the real SQLx ledger.
set -euo pipefail
release=$(python3 -B .github/release.py upgrade)
read -r tag binary digest <<< "$release"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
gh release download "$tag" --pattern "$binary" --dir "$scratch"
unset GH_TOKEN
echo "${digest#sha256:}  $scratch/$binary" | sha256sum -c -
chmod 700 "$scratch/$binary"

export PGHOST=127.0.0.1 PGUSER=postgres PGPASSWORD=postgres PGPORT=5432
export PGDATABASE="upgrade_$$"
export DATABASE_URL="postgresql://context:context@127.0.0.1:5432/$PGDATABASE"
createdb -O context "$PGDATABASE"
trap 'dropdb --force "$PGDATABASE"; rm -rf "$scratch"' EXIT
admin=(psql -X -v ON_ERROR_STOP=1)
"${admin[@]}" -c 'CREATE EXTENSION pg_trgm; CREATE EXTENSION unaccent'
"$scratch/$binary" roles-sql | "${admin[@]}"
"$scratch/$binary" migrate
"$scratch/$binary" check
"${admin[@]}" -v seed=true -f tests/fixtures/persistence.sql
target/debug/myctx roles-sql | "${admin[@]}"
target/debug/myctx migrate
target/debug/myctx check
"${admin[@]}" -v seed=false -f tests/fixtures/persistence.sql
