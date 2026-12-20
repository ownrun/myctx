#!/usr/bin/env bash
# Invoked by the encrypted-store test with a fresh database and an empty destination.
set -euo pipefail
source_db=$1
target_db=$2
store=$3
restored=$4
[[ "$source_db" =~ ^lc_e2e_[0-9a-f]+$ && "$target_db" == "${source_db}_restore" ]]
umask 077
backup=$(mktemp -d)
trap 'rm -rf "$backup"' EXIT
pg=(docker exec -i "${MYCTX_TEST_POSTGRES_CONTAINER:?}")
"${pg[@]}" pg_dump -U postgres -Fc "$source_db" > "$backup/context.dump"
tar -C "$store" --exclude=./.tmp --exclude=./.maintenance.lock -cf "$backup/store.tar" .

"${pg[@]}" psql -X -U postgres -v ON_ERROR_STOP=1 -d "$target_db" \
  -c 'CREATE EXTENSION pg_trgm; CREATE EXTENSION unaccent'
# The container shell owns the temporary files and positional parameter.
# shellcheck disable=SC2016
"${pg[@]}" sh -eu -c '
  dump=$(mktemp)
  toc=$(mktemp)
  trap "rm -f \"$dump\" \"$toc\"" EXIT
  cat > "$dump"
  pg_restore --list "$dump" | sed "/ COMMENT - EXTENSION /d" > "$toc"
  PGOPTIONS="-c session_preload_libraries=pg_trgm" pg_restore --exit-on-error \
    --single-transaction --no-owner --role=context --use-list="$toc" -U postgres -d "$1" "$dump"
' sh "$target_db" < "$backup/context.dump"
mkdir -m 700 "$restored"
tar -C "$restored" -xf "$backup/store.tar"
mkdir -m 700 "$restored/.tmp"
touch "$restored/.maintenance.lock"
