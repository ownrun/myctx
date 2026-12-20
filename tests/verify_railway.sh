#!/usr/bin/env bash
# Run the Railway startup sequence offline with a local binary and disposable PG.
set -euo pipefail
binary=$(realpath "${1:?pass the myctx binary}")
assets=$(realpath examples/integrations/one-click/railway)
engine=${CONTAINER_ENGINE:-docker}
scratch=$(mktemp -d)
cd "$scratch"
server=
setup=
db=
cleanup() {
    for pid in "${server:-}" "${setup:-}"; do
        if [[ -n "$pid" ]]; then kill "$pid" 2>/dev/null || true; fi
    done
    if [[ -n "${db:-}" ]]; then "$engine" rm -fv "$db" >/dev/null; fi
    rm -rf "$scratch"
}
trap cleanup EXIT

export POSTGRES_PASSWORD OWNER_PASSWORD RUNTIME_PASSWORD BOOTSTRAP_SCRIPT
POSTGRES_PASSWORD=$(openssl rand -hex 32)
export PGPASSWORD="$POSTGRES_PASSWORD"
OWNER_PASSWORD=$(openssl rand -hex 32)
RUNTIME_PASSWORD=$(openssl rand -hex 32)
BOOTSTRAP_SCRIPT=$(cat "$assets/bootstrap.sh")
db=$("$engine" run -d -p 127.0.0.1::5432 -e POSTGRES_PASSWORD -e POSTGRES_DB=context postgres:18)
pg=$("$engine" port "$db" 5432)
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
config=$(sed -e "s/0.0.0.0:8090/127.0.0.1:$port/" \
    -e 's/${{RAILWAY_PUBLIC_DOMAIN}}/ctx.example.com/g' \
    -e 's|${{OIDC_ISSUER}}|https://id.example.com|g' \
    -e 's/${{OIDC_CLIENT_ID}}/myctx-console/g' "$assets/inline.toml")
config+=$(printf '\n[files]\nblob_dir = "%s/blobs"\n' "$scratch")

bootstrap() {
    # shellcheck disable=SC2016
    "$engine" exec -e PGUSER=postgres -e PGDATABASE=context -e PGHOST=127.0.0.1 \
        -e PGPASSWORD -e OWNER_PASSWORD -e RUNTIME_PASSWORD -e BOOTSTRAP_SCRIPT "$db" \
        /bin/bash -ec 'exec /bin/bash -e <<< "$BOOTSTRAP_SCRIPT"'
}
sql() {
    "$engine" exec "$db" psql -XAtq -v ON_ERROR_STOP=1 -U postgres -d context -c "$1"
}

# Force the least convenient order. The login must stay closed until migration.
env -i MYCTX_CONFIG_TOML="$config" MYCTX_DB_URL="postgresql://myctx_mcp:$RUNTIME_PASSWORD@$pg/context" \
    "$binary" serve --wait-for-db-secs 240 >server.log 2>&1 &
server=$!
bootstrap &
setup=$!
for _ in {1..60}; do
    if [[ $(sql "SELECT rolcanlogin FROM pg_roles WHERE rolname='myctx_mcp'" 2>/dev/null) == f ]]; then break; fi
    sleep 1
done
test "$(sql "SELECT rolcanlogin FROM pg_roles WHERE rolname='myctx_mcp'")" = f
kill -0 "$server"
env -i DATABASE_URL="postgresql://context:$OWNER_PASSWORD@$pg/context" \
    "$binary" migrate --wait-for-db-secs 180 >/dev/null
wait "$setup"
setup=
curl -fsS --retry 30 --retry-all-errors --retry-delay 1 --max-time 5 "http://127.0.0.1:$port/readyz"
env -i MYCTX_CONFIG_TOML="$config" "$binary" healthcheck
test "$(curl -sS -o /dev/null -w '%{http_code}' -H 'X-Forwarded-Proto: https' "http://127.0.0.1:$port/readyz")" = 404
bootstrap
sql 'ALTER ROLE myctx_mcp NOLOGIN'
if bootstrap 2>disabled.log; then
    echo 'Bootstrap reopened a login disabled by the operator' >&2
    exit 1
fi
test "$(sql "SELECT rolcanlogin FROM pg_roles WHERE rolname='myctx_mcp'")" = f
