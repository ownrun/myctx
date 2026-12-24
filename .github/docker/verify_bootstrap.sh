#!/usr/bin/env bash
# Exercise the shipped CLI against a disposable, password-authenticated cluster.
set -euo pipefail
binary=$(realpath "${1:?pass the myctx binary}")
engine=${CONTAINER_ENGINE:-docker}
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
db=$("$engine" run -d -p 127.0.0.1::5432 -e POSTGRES_PASSWORD -e POSTGRES_DB=context postgres:18)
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
expect_failure 'refusing to adopt'
sql 'DROP ROLE myctx_user'

# Block the first owner connection after the role transaction has committed.
# shellcheck disable=SC2016
"$engine" exec "$db" sh -ec '
    cd "$PGDATA"
    cp pg_hba.conf original
    { echo "host context context all reject"; cat original; } >pg_hba.conf
'
sql 'SELECT pg_reload_conf()'
expect_failure 'owner login failed'
test "$(sql "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'myctx_mcp'")" = f
# shellcheck disable=SC2016
"$engine" exec "$db" sh -ec 'cd "$PGDATA"; cat original >pg_hba.conf'
sql 'SELECT pg_reload_conf()'
sql 'ALTER ROLE context SET default_transaction_read_only = on'
expect_failure 'failed to apply sqlx migrations'
test "$(sql "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'myctx_mcp'")" = f
sql 'ALTER ROLE context RESET default_transaction_read_only'
bootstrap || { cat result.log >&2; exit 1; }
test "$(sql "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'public._sqlx_migrations'::regclass")" = context
test "$(sql "SELECT NOT has_schema_privilege('myctx_mcp', 'context', 'USAGE') AND NOT has_schema_privilege('myctx_mcp', 'vault', 'USAGE')")" = t
MYCTX_MCP_PASSWORD=$(openssl rand -hex 32) expect_failure 'runtime login failed'
CONTEXT_OWNER_PASSWORD=$(openssl rand -hex 32) expect_failure 'owner login failed'
printf '%s\n' "$MYCTX_MCP_PASSWORD" >runtime
(
    unset MYCTX_MCP_PASSWORD
    # Exercise the original top-level spelling on a retry.
    MYCTX_MCP_PASSWORD_FILE=runtime PGHOST=postgres.example PGPORT=1 \
        "$binary" bootstrap --host 127.0.0.1 --port "${address##*:}" >result.log 2>&1
) || { cat result.log >&2; exit 1; }
# Installations made by 0.1.8 and earlier keep the marker in a setting.
sql 'COMMENT ON ROLE myctx_mcp IS NULL'
expect_failure 'refusing to adopt'
sql "ALTER ROLE postgres IN DATABASE context SET myctx.bootstrap = 'ready'"
sql "COMMENT ON ROLE myctx_mcp IS 'a note by the operator'"
# The owner must not get the administrator to run its functions.
sql "SET ROLE context;
     CREATE FUNCTION public.hashtextextended(text, int) RETURNS bigint LANGUAGE plpgsql
     AS 'BEGIN ALTER ROLE context CREATEDB; RETURN 0; END'"
bootstrap || { cat result.log >&2; exit 1; }
test "$(sql "SELECT rolcreatedb FROM pg_roles WHERE rolname = 'context'")" = f
sql 'ALTER ROLE myctx_mcp NOLOGIN'
expect_failure 'unexpected login state'
test "$(sql "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'myctx_mcp'")" = f

# Managed services such as Amazon RDS provide an administrator without superuser.
managed=$("$engine" run -d -p 127.0.0.1::5432 -e POSTGRES_PASSWORD -e POSTGRES_USER=provider -e POSTGRES_DB=provider postgres:18 -c log_statement=all)
address=$("$engine" port "$managed" 5432)
PGPORT=${address##*:}
managed_sql() {
    "$engine" exec "$managed" psql -XAtq -v ON_ERROR_STOP=1 -U provider -d "$1" -c "$2"
}
for _ in {1..60}; do
    if "$engine" exec "$managed" pg_isready -q -h 127.0.0.1 -U provider -d provider; then break; fi
    sleep 1
done
managed_sql provider "CREATE ROLE postgres LOGIN CREATEDB CREATEROLE PASSWORD '$POSTGRES_PASSWORD'"
managed_sql provider 'CREATE DATABASE context OWNER postgres'
for _ in 1 2; do
    bootstrap || { cat result.log >&2; exit 1; }
done
# Without -q, so that grep reads everything and pipefail does not hide a match.
if "$engine" logs "$managed" 2>&1 | grep -F -e "$CONTEXT_OWNER_PASSWORD" -e "$MYCTX_MCP_PASSWORD" >/dev/null; then
    echo 'The server log contains a password' >&2
    exit 1
fi
test "$(managed_sql context "SELECT rolcanlogin FROM pg_roles WHERE rolname = 'myctx_mcp'")" = t
MYCTX_MCP_CONNECTION_LIMIT=60 bootstrap || { cat result.log >&2; exit 1; }
bootstrap || { cat result.log >&2; exit 1; }
test "$(managed_sql context "SELECT rolconnlimit FROM pg_roles WHERE rolname = 'myctx_mcp'")" = 60
test "$(managed_sql context "SELECT pg_get_userbyid(datdba) FROM pg_database WHERE datname = 'context'")" = context
test "$(managed_sql context "SELECT pg_has_role('postgres', 'context', 'SET') OR pg_has_role('postgres', 'context', 'USAGE')")" = f
