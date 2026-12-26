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
  preload="ALTER ROLE context IN DATABASE \"$2\""
  trap "rm -f \"\$dump\" \"\$toc\"; psql -Xq -U postgres -c \"\$preload RESET session_preload_libraries\"" EXIT
  pg_dump -U postgres -Fc -f "$dump" "$1"
  pg_restore --list "$dump" | sed "/ COMMENT - EXTENSION /d" > "$toc"
  # Restore as the owner, so that code in the backup never runs as an administrator.
  # Only an administrator can preload pg_trgm, which a function in the dump needs.
  psql -Xq -v ON_ERROR_STOP=1 -U postgres -c "$preload SET session_preload_libraries = pg_trgm"
  pg_restore --exit-on-error --single-transaction --no-owner --use-list="$toc" \
    -U context -d "$2" "$dump"
' sh "$source_db" "$target_db"
