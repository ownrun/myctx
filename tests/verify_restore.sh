#!/usr/bin/env bash
# Invoked by the encrypted-store test with a fresh database and an empty destination.
set -euo pipefail
source_db=$1
target_db=$2
store=$3
[[ "$source_db" =~ ^lc_e2e_[0-9a-f]+$ && "$target_db" =~ ^lc_e2e_[0-9a-f]+$ && "$source_db" != "$target_db" ]]
umask 077
pg=(docker exec -i "${MYCTX_TEST_POSTGRES_CONTAINER:?}")
"${pg[@]}" pg_dump -U postgres -Fc "$source_db" > context.dump
# Archive the same NUL-delimited path list as backup-manifest --null.
# tar strips leading slashes so the restored tree is independent of the original.
tar -cf store.tar --null -T paths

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
' sh "$target_db" < context.dump
mkdir restored
tar -C restored -xf store.tar
mkdir -m 700 "restored$store/.tmp"
touch "restored$store/.maintenance.lock"
