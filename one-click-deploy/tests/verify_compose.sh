#!/usr/bin/env bash
# Exercise the published stack (or CI's release image) with disposable local TLS.
set -euo pipefail
cd one-click-deploy
python3 templates/render.py --check
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
unset COMPOSE_FILE COMPOSE_PROJECT_NAME COMPOSE_PROFILES MYCTX_IMAGE
python3 install.py ctx.example.com --issuer https://id.example.com --client myctx-console \
    --prepare-only --external-proxy --directory "$scratch/external"
python3 install.py ctx.example.com --login auth.example.com --email alice@example.com \
    --prepare-only --directory "$scratch/bundle"
if python3 install.py ctx.example.com --login auth.example.com --email alice@example.com \
    --prepare-only --directory "$scratch/bundle" 2>/dev/null; then
    echo 'Installer overwrote existing deployment' >&2
    exit 1
fi

# Verify every copyable stack with only the inputs available to that platform.
(
    set -a
    # shellcheck disable=SC1091
    source "$scratch/external/.env"
    unset COMPOSE_FILE
    docker compose -f "$scratch/external/compose.yaml" config -q
    docker compose -f providers/dokploy/blueprints/myctx/docker-compose.yml config -q
    SERVICE_URL_MYCTX_8090=$PUBLIC_URL SERVICE_PASSWORD_64_POSTGRES=$POSTGRES_PASSWORD \
        SERVICE_PASSWORD_64_OWNER=$CONTEXT_OWNER_PASSWORD SERVICE_PASSWORD_64_RUNTIME=$MYCTX_MCP_PASSWORD \
        docker compose -f providers/coolify/myctx.yaml config -q
)
cd "$scratch/bundle"
export MYCTX_IMAGE=${1:-ghcr.io/ownrun/myctx:latest}
export COMPOSE_PROJECT_NAME="myctx-click-$$"
docker compose config -q
# Match a literal Caddy placeholder, before Compose expands dollar escapes.
# shellcheck disable=SC2016
sed '/^        {\$\$PUBLIC_URL} {/i\
        {\
            local_certs\
        }
' https.yaml >local.yaml
cat >ports.yaml <<'YAML'
services:
  postgres:
    healthcheck: &startup {start_period: 10s, start_interval: 1s}
  myctx:
    healthcheck: *startup
    ports: !override ["127.0.0.1::8090"]
  caddy:
    ports: !override ["127.0.0.1::443"]
YAML
export COMPOSE_FILE=compose.yaml:local.yaml:rauthy.yaml:ports.yaml
docker compose config --format json | python3 -c '
import json, sys
services = json.load(sys.stdin)["services"]
app = services["myctx"]
for name in ("postgres", "myctx"):
    assert services[name]["healthcheck"]["start_interval"] == "1s"
assert app["image"] == services["bootstrap"]["image"]
assert services["bootstrap"]["command"] == ["db", "bootstrap"]
assert "migrate" not in services
assert set(app["environment"]) == {"MYCTX_DB_URL", "MYCTX_CONFIG_TOML"}
import tomllib
config = tomllib.loads(app["environment"]["MYCTX_CONFIG_TOML"])
assert config["server"]["public_base_url"] == "https://ctx.example.com"
assert config["auth"]["provider"]["issuer"] == "https://auth.example.com/auth/v1"
assert app["environment"]["MYCTX_DB_URL"].startswith("postgresql://myctx_mcp:")
assert not services["postgres"].get("ports")
for svc in services.values():
    assert "image" in svc and "build" not in svc
    assert all(v["type"] != "bind" for v in svc.get("volumes", []))
'
cleanup() {
    docker compose down -v
    rm -rf "$scratch"
}
trap cleanup EXIT

start() {
    docker compose up -d --wait --wait-timeout 120
    curl -fsS "http://$(docker compose port myctx 8090)/readyz"
    local edge
    edge=$(docker compose port caddy 443)
    docker compose exec -T caddy cat /data/caddy/pki/authorities/local/root.crt >root.crt
    local tls=(curl --cacert root.crt --connect-to "::$edge" --max-time 5 -sS)
    "${tls[@]}" -f --retry 20 --retry-delay 1 --retry-all-errors \
        https://auth.example.com/auth/v1/.well-known/openid-configuration -o discovery.json
    grep -q '"issuer":"https://auth.example.com/auth/v1/' discovery.json
    "${tls[@]}" -f https://ctx.example.com/healthz
    test "$("${tls[@]}" -w '%{http_code}' -o /dev/null https://ctx.example.com/readyz)" = 404
}
start
docker compose exec -T myctx myctx serve --help | grep -F MYCTX_CONFIG_TOML
if MYCTX_MCP_PASSWORD=$(openssl rand -hex 32) docker compose run --rm --no-deps bootstrap; then
    echo 'Bootstrap accepted changed credentials' >&2
    exit 1
fi
docker compose down
start
