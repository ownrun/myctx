#!/usr/bin/env bash
# Run the Railway startup sequence offline with a local binary and disposable PG.
set -euo pipefail
binary=$(realpath "${1:?pass the myctx binary}")
assets=$(realpath one-click-deploy/providers/railway)
engine=${CONTAINER_ENGINE:-docker}
image=docker.io/$(awk '/image:/ {print $2}' examples/compose.postgres.yaml)
scratch=$(mktemp -d)
cd "$scratch"
server=
db=
cleanup() {
    if [[ -n "$server" ]]; then kill "$server" 2>/dev/null || true; fi
    if [[ -n "${db:-}" ]]; then "$engine" rm -fv "$db" >/dev/null; fi
    rm -rf "$scratch"
}
trap cleanup EXIT

export POSTGRES_PASSWORD
POSTGRES_PASSWORD=$(openssl rand -hex 32)
OWNER_PASSWORD=$(openssl rand -hex 32)
RUNTIME_PASSWORD=$(openssl rand -hex 32)
db=$("$engine" run -d -p 127.0.0.1::5432 -e POSTGRES_PASSWORD -e POSTGRES_DB=context "$image")
pg=$("$engine" port "$db" 5432)
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
config=$(sed -e "s/0.0.0.0:8090/127.0.0.1:$port/" \
    -e 's/${{RAILWAY_PUBLIC_DOMAIN}}/ctx.example.com/g' \
    -e 's|${{OIDC_ISSUER}}|https://id.example.com|g' \
    -e 's/${{OIDC_CLIENT_ID}}/myctx-console/g' "$assets/inline.toml")
config+=$(printf '\n[files]\nblob_dir = "%s/blobs"\n' "$scratch")

# Force the least convenient order. The server must wait until migration.
env -i MYCTX_CONFIG_TOML="$config" MYCTX_DB_URL="postgresql://myctx_mcp:$RUNTIME_PASSWORD@$pg/context" \
    "$binary" serve --with-worker --wait-for-db-secs 240 >server.log 2>&1 &
server=$!
kill -0 "$server"
env -i PGHOST=127.0.0.1 PGPORT="${pg##*:}" POSTGRES_PASSWORD="$POSTGRES_PASSWORD" \
    CONTEXT_OWNER_PASSWORD="$OWNER_PASSWORD" MYCTX_MCP_PASSWORD="$RUNTIME_PASSWORD" \
    "$binary" db bootstrap >/dev/null
curl -fsS --retry 30 --retry-all-errors --retry-delay 1 --max-time 5 "http://127.0.0.1:$port/readyz"
env -i MYCTX_CONFIG_TOML="$config" "$binary" healthcheck
if env -i MYCTX_CONFIG_TOML="$config" "$binary" backup-manifest 2>manifest.log; then
    echo "Inline backup silently used an unrelated config file" >&2
    exit 1
fi
grep -q -- '--config' manifest.log
printf '%s\n' "$config" >config.toml
env -i MYCTX_CONFIG_TOML="$config" "$binary" backup-manifest --config "$scratch/config.toml" >/dev/null
test "$(curl -sS -o /dev/null -w '%{http_code}' -H 'X-Forwarded-Proto: https' "http://127.0.0.1:$port/readyz")" = 404

# A server must not start on the schema of another version.
kill "$server"
wait "$server" || true
server=
"$engine" exec "$db" psql -XAtq -U postgres -d context \
    -c 'DELETE FROM public._sqlx_migrations WHERE version = (SELECT max(version) FROM public._sqlx_migrations)'
if env -i MYCTX_CONFIG_TOML="$config" MYCTX_DB_URL="postgresql://myctx_mcp:$RUNTIME_PASSWORD@$pg/context" \
    timeout 20 "$binary" serve >server.log 2>&1; then
    echo "The server started on an outdated schema" >&2
    exit 1
fi
grep -q 'myctx db migrate' server.log
