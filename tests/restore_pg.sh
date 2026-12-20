#!/usr/bin/env bash
# Copy a real dump between two disposable databases on the same PG18 service.
set -euo pipefail
container=${1:?PostgreSQL container required}
source_db=$2
target_db=$3
[[ "$source_db" != "$target_db" ]]
pg=(docker exec -i "$container")
# The container shell owns the temporary files and positional parameter.
# shellcheck disable=SC2016
"${pg[@]}" sh -eu -c '
  dump=$(mktemp)
  toc=$(mktemp)
  trap "rm -f \"$dump\" \"$toc\"" EXIT
  pg_dump -U postgres -Fc -f "$dump" "$1"
  pg_restore --list "$dump" | sed "/ COMMENT - EXTENSION /d" > "$toc"
  PGOPTIONS="-c session_preload_libraries=pg_trgm" pg_restore --exit-on-error \
    --single-transaction --no-owner --role=context --use-list="$toc" -U postgres -d "$2" "$dump"
' sh "$source_db" "$target_db"
