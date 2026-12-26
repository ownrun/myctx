#!/usr/bin/env bash
# Exercise the shipped CLI against a disposable, password-authenticated cluster.
set -euo pipefail
binary=$(realpath "${1:?pass the myctx binary}")
engine=${CONTAINER_ENGINE:-docker}
image=docker.io/$(awk '/image:/ {print $2}' examples/compose.postgres.yaml)
scratch=$(mktemp -d)
cd "$scratch"
db=
managed=
cleanup() {
    if [[ -n "$db" ]]; then "$engine" rm -fv "$db" >/dev/null; fi
    if [[ -n "$managed" ]]; then "$engine" rm -fv "$managed" >/dev/null; fi
    rm -rf "$scratch"
}
trap cleanup EXIT
export POSTGRES_PASSWORD CONTEXT_OWNER_PASSWORD MYCTX_MCP_PASSWORD PGPORT
POSTGRES_PASSWORD=$(openssl rand -hex 32)
CONTEXT_OWNER_PASSWORD=$(openssl rand -hex 32)
MYCTX_MCP_PASSWORD=$(openssl rand -hex 32)
db=$("$engine" run -d -p 127.0.0.1::5432 -e POSTGRES_PASSWORD -e POSTGRES_DB=context "$image")
address=$("$engine" port "$db" 5432)
export PGHOST=127.0.0.1
PGPORT=${address##*:}
sql() {
    "$engine" exec "$db" psql -XAtq -v ON_ERROR_STOP=1 -U postgres -d context -c "$1"
}
bootstrap() {
    "$binary" db bootstrap >result.log 2>&1
}
expect_failure() {
    if bootstrap || ! grep -Fq "$1" result.log; then
        echo "Expected bootstrap failure containing $1" >&2
        cat result.log >&2
        exit 1
    fi
}

PGHOSTADDR=127.0.0.1 expect_failure 'unset PGHOSTADDR'
PGSSLMODE=invalid expect_failure 'ssl-mode'
PGHOST=postgres.example:5432 expect_failure 'single PostgreSQL TCP host'
for _ in {1..60}; do
    if "$engine" exec "$db" pg_isready -q -h 127.0.0.1 -U postgres -d context; then break; fi
    sleep 1
done
sql 'CREATE ROLE myctx_user'
expect_failure 'refusing to set up'
sql 'DROP ROLE myctx_user'
(unset POSTGRES_PASSWORD; expect_failure 'needs the administrator password')

# Interrupt the job after the setup transaction, then before the first migration.
# shellcheck disable=SC2016
"$engine" exec "$db" sh -ec '
    cd "$PGDATA"
    cp pg_hba.conf original
    { echo "host context context all reject"; cat original; } >pg_hba.conf
'
sql 'SELECT pg_reload_conf()'
expect_failure 'owner login failed'
# shellcheck disable=SC2016
"$engine" exec "$db" sh -ec 'cd "$PGDATA"; cat original >pg_hba.conf'
sql 'SELECT pg_reload_conf()'
sql 'ALTER ROLE context SET default_transaction_read_only = on'
expect_failure 'failed to apply sqlx migrations'
sql 'ALTER ROLE context RESET default_transaction_read_only'
# After setup the job does not need the administrator.
(unset POSTGRES_PASSWORD; bootstrap) || { cat result.log >&2; exit 1; }
test "$(sql "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'public._sqlx_migrations'::regclass")" = context
test "$(sql "SELECT NOT has_schema_privilege('myctx_mcp', 'context', 'USAGE') AND NOT has_schema_privilege('myctx_mcp', 'vault', 'USAGE')")" = t
MYCTX_MCP_PASSWORD=$(openssl rand -hex 32) expect_failure 'runtime login failed'
CONTEXT_OWNER_PASSWORD=$(openssl rand -hex 32) expect_failure 'check CONTEXT_OWNER_PASSWORD'
(unset POSTGRES_PASSWORD; CONTEXT_OWNER_PASSWORD=$(openssl rand -hex 32) expect_failure 'the login as context was refused')
printf '%s\n' "$MYCTX_MCP_PASSWORD" >runtime
(
    unset MYCTX_MCP_PASSWORD
    # Exercise the original top-level spelling on a retry.
    MYCTX_MCP_PASSWORD_FILE=runtime PGHOST=postgres.example PGPORT=1 \
        "$binary" bootstrap --host 127.0.0.1 --port "${address##*:}" >result.log 2>&1
) || { cat result.log >&2; exit 1; }
sql 'ALTER ROLE myctx_mcp NOLOGIN'
expect_failure 'ALTER ROLE myctx_mcp LOGIN'
test "$(sql "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'myctx_mcp'")" = f

# Managed services such as Amazon RDS provide an administrator without superuser.
managed=$("$engine" run -d -p 127.0.0.1::5432 -e POSTGRES_PASSWORD -e POSTGRES_USER=provider "$image" -c log_statement=all)
address=$("$engine" port "$managed" 5432)
PGPORT=${address##*:}
managed_sql() {
    "$engine" exec "$managed" psql -XAtq -v ON_ERROR_STOP=1 -U provider -d "$1" -c "$2"
}
for _ in {1..60}; do
    if "$engine" exec "$managed" pg_isready -q -h 127.0.0.1 -U provider; then break; fi
    sleep 1
done
managed_sql provider "CREATE ROLE postgres LOGIN CREATEDB CREATEROLE PASSWORD '$POSTGRES_PASSWORD'"
managed_sql provider 'CREATE DATABASE context OWNER postgres'
# Overlapping jobs must all succeed, during setup and on a finished database.
for _ in 1 2; do
    jobs=()
    for job in 1 2 3 4; do
        "$binary" db bootstrap >"job$job.log" 2>&1 &
        jobs+=($!)
    done
    for job in "${jobs[@]}"; do
        wait "$job" || { cat job*.log >&2; exit 1; }
    done
done
(unset POSTGRES_PASSWORD; bootstrap) || { cat result.log >&2; exit 1; }
test "$(managed_sql context "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'context'")" = context
test "$(managed_sql context "SELECT pg_has_role('postgres', 'context', 'SET') OR pg_has_role('postgres', 'context', 'USAGE')")" = f
"$engine" logs "$managed" >server.log 2>&1
grep -q 'ALTER ROLE context PASSWORD' server.log
if grep -F -e "$CONTEXT_OWNER_PASSWORD" -e "$MYCTX_MCP_PASSWORD" server.log >/dev/null; then
    echo 'The server log contains a password' >&2
    exit 1
fi
