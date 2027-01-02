#!/usr/bin/env bash
# Print what each person of the stories sees, from a fresh local cluster. build.py makes a page of it.
set -euo pipefail
cd "$(dirname "$0")/../.."
export LC_ALL=C
if ! command -v initdb >/dev/null || [[ $(initdb --version) != *" 18."* ]]; then
  echo 'Put the PostgreSQL 18 bin directory on PATH.' >&2
  exit 1
fi
bin=$(dirname "$(command -v initdb)")
for tool in pg_ctl psql; do
  if [[ ! -x "$bin/$tool" ]]; then
    echo "Missing $bin/$tool" >&2
    exit 1
  fi
done

# A short, private socket path works on both Linux and macOS. Ignore libpq overrides.
unset PGHOSTADDR PGSERVICE PGSERVICEFILE PGOPTIONS PGPASSWORD PGPASSFILE
scratch=$(mktemp -d /tmp/myctx-demo.XXXXXXXX)
cleanup() {
  if [[ -f "$scratch/db/postmaster.pid" ]]; then
    "$bin/pg_ctl" -D "$scratch/db" -m fast -w stop >/dev/null || return 1
  fi
  rm -rf -- "$scratch"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# The plain C locale can strip non-ASCII letters during search normalization.
export PGHOST="$scratch" PGPORT=5432 PGUSER=postgres PGDATABASE=postgres
"$bin/initdb" -D "$scratch/db" -U postgres --encoding=UTF8 --locale=C --locale-provider=builtin --builtin-locale=C.UTF-8 \
  --auth-local=trust --auth-host=reject >/dev/null
"$bin/pg_ctl" -D "$scratch/db" -l "$scratch/server.log" -w \
  -o "-k $scratch -p $PGPORT -c listen_addresses=''" start >/dev/null

demo_sql() {
  "$bin/psql" -X -v ON_ERROR_STOP=1 "$@"
}

exec 3>&1 1>&2
echo 'Preparing a temporary myctx database...'
demo_sql -q -c 'CREATE DATABASE context'
export PGDATABASE=context
demo_sql -q -f crates/myctx-schema/sql/setup.sql
for migration in crates/myctx-schema/sql/migrations/*.up.sql; do
  PGOPTIONS='-c client_min_messages=warning' demo_sql -q -1 -U myctx_owner -f "$migration"
done
cat crates/myctx-schema/sql/rules/*.sql | demo_sql -q -1 -U myctx_owner
cd demo
demo_sql -qAt -f preview/snapshot.sql >&3
