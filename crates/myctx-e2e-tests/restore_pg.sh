#!/usr/bin/env bash
# Restore a dump from standard input into an empty database, as docs/operations/backup-and-restore.md does.
set -euo pipefail
container=${1:?PostgreSQL container required}
database=${2:?database required}
# The container shell owns the temporary files and positional parameter.
# shellcheck disable=SC2016
docker exec -i "$container" sh -eu -c '
  dump=$(mktemp)
  toc=$(mktemp)
  preload="ALTER ROLE myctx_owner IN DATABASE \"$1\""
  trap "rm -f \"\$dump\" \"\$toc\"; psql -Xq -U postgres -c \"\$preload RESET session_preload_libraries\"" EXIT
  cat > "$dump"
  pg_restore --list "$dump" | sed "/ COMMENT - EXTENSION /d" > "$toc"
  # Restore as the owner, so that code in the backup never runs as an administrator.
  # Only an administrator can preload pg_trgm, which a function in the dump needs.
  psql -Xq -v ON_ERROR_STOP=1 -U postgres -c "$preload SET session_preload_libraries = pg_trgm"
  pg_restore --exit-on-error --single-transaction --no-owner --use-list="$toc" \
    -U myctx_owner -d "$1" "$dump"
' sh "$database"
