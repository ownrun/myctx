#!/usr/bin/env bash
# Test the release downloads without Compose, the source tree or host services.
set -euo pipefail
image=${1:?local image required}
downloads=(dist/myctx-linux-*)
[[ ${#downloads[@]} == 1 && -x "${downloads[0]}" ]]
binary=${downloads[0]##*/}
bookworm=debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

# Each baseline gets a separate cluster. Only loopback is available to the
# database and applications. No caller credentials enter the containers.
verify_installation() (
  local previous=$1 config=$2 before_baseline=${3:-} pg db server=
  # A native installation supplies its OS trust store. The image must supply its own.
  local roots=/etc/ssl/certs/ca-certificates.crt
  test -s "$roots"
  pg=$(docker run -d --network none -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=installed \
    postgres:18@sha256:5bf055c7e002b432aea71501b03b09c53097f68e4456a87529efb48637fae579)
  trap '
    if [[ -n "$server" ]]; then
      docker logs "$server" >&2
      docker rm -f "$server" >/dev/null
    fi
    docker rm -fv "$pg" >/dev/null
  ' EXIT
  for _ in {1..45}; do
    if docker exec "$pg" pg_isready -q -h 127.0.0.1 -U postgres; then break; fi
    sleep 1
  done
  sql() { docker exec -i "$pg" psql -X -U postgres -v ON_ERROR_STOP=1 -d "$@"; }
  local common=(--network "container:$pg" --user 65532:65532 --read-only)
  local old=(docker run --rm "${common[@]}" -v "$previous:/myctx:ro"
    -e DATABASE_URL=postgresql://context:context@127.0.0.1/installed "$bookworm" /myctx)
  "${old[@]}" roles-sql | sql installed
  sql installed <<'SQL'
ALTER DATABASE installed OWNER TO context;
ALTER ROLE context PASSWORD 'context';
ALTER ROLE myctx_mcp PASSWORD 'runtime';
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
CREATE DATABASE recovered OWNER context;
SQL
  "${old[@]}" migrate
  "${old[@]}" check
  sql installed -v seed=true < .github/docker/fixtures/persistence.sql
  sql recovered -c 'CREATE EXTENSION pg_trgm; CREATE EXTENSION unaccent'
  bash .github/docker/restore_pg.sh "$pg" installed recovered

  # Upgrade the original with the standalone binary at the glibc floor.
  # Independently migrate the restored backup using the production image.
  for db in installed recovered; do
    echo "Verifying $db database and server startup"
    local app=(--pull never "$image")
    if [[ "$db" == installed ]]; then
      app=(-v "$roots:$roots:ro" -v "$PWD/dist/$binary:/usr/local/bin/myctx:ro"
        "$bookworm" /usr/local/bin/myctx)
    fi
    local admin=(docker run --rm "${common[@]}" -e "DATABASE_URL=postgresql://context:context@127.0.0.1/$db" "${app[@]}")
    if [[ -n "$before_baseline" ]]; then
      # These releases need another version in between. The new one must stop and change nothing.
      if refusal=$("${admin[@]}" db migrate 2>&1); then
        echo "Upgraded a database from before the baseline" >&2
        exit 1
      fi
      grep -q 'See CHANGELOG.md' <<< "$refusal"
      sql "$db" -v seed=false < .github/docker/fixtures/persistence.sql
      continue
    fi
    "${admin[@]}" db setup-sql | sql "$db"
    "${admin[@]}" db migrate
    "${admin[@]}" db check
    sql "$db" -v seed=false < .github/docker/fixtures/persistence.sql

    server=$(docker run -d "${common[@]}" --tmpfs /var/lib/myctx:uid=65532,gid=65532,mode=0700 \
      -v "$config:/settings.toml:ro" -e MYCTX_CONFIG=/settings.toml \
      -e "MYCTX_DB_URL=postgresql://myctx_mcp:runtime@127.0.0.1/$db" "${app[@]}" serve)
    for attempt in {1..30}; do
      if docker exec "$server" /usr/local/bin/myctx healthcheck 2>/dev/null; then break; fi
      [[ $attempt -lt 30 && $(docker inspect -f '{{.State.Running}}' "$server") == true ]]
      sleep 1
    done
    docker rm -f "$server" >/dev/null
    server=
  done
)

# The latest stable release and the one before it.
gh release list --exclude-drafts --exclude-pre-releases --json tagName,isLatest \
  --jq '.[(map(.isLatest) | index(true)):][:2][].tagName' > "$scratch/releases"
if [[ ! -s "$scratch/releases" ]]; then
  echo "No stable release yet. Testing a fresh installation and same-version restore."
  verify_installation "$PWD/dist/$binary" "$PWD/examples/config/config.toml"
fi
while read -r tag <&3; do
  before_baseline=
  echo "Checking $binary with data and configuration from $tag"
  gh release download "$tag" --pattern "$binary" --pattern SHA256SUMS --dir "$scratch" --clobber
  (cd "$scratch" && sha256sum --ignore-missing -c SHA256SUMS)
  gh api "repos/{owner}/{repo}/contents/examples/config/config.toml?ref=$tag" \
    -H 'Accept: application/vnd.github.raw+json' > "$scratch/config.toml"
  case "$tag" in
    v0.1.[0-9])
      before_baseline=1
      # v0.1.10 replaced integer *_secs duration keys with unitless duration strings.
      python3 -c '
import pathlib, re, sys
p = pathlib.Path(sys.argv[1])
p.write_text(re.sub(
    r"^([a-z_]+)_secs(\s*=\s*)([0-9]+)",
    lambda m: f"{m.group(1)}{m.group(2)}\"{m.group(3)}s\"",
    p.read_text(),
    flags=re.M,
))
' "$scratch/config.toml"
      ;;
  esac
  # The changelog tells operators to delete this removed setting before the upgrade.
  sed -i '/^allow_secrets = /d' "$scratch/config.toml"
  chmod 755 "$scratch/$binary"
  chmod 644 "$scratch/config.toml"
  verify_installation "$scratch/$binary" "$scratch/config.toml" "$before_baseline"
done 3< "$scratch/releases"
