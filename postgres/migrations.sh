#!/usr/bin/env bash
set -euo pipefail

# Verify sqlx revert guardrails, automatic up -> down -> up reversibility for
# every contiguous reversible migration run, and fail-closed ERRCODE 0A000
# barriers for irreversible migrations. Discovers all migrations dynamically
# from postgres/migrations/*.up.sql with zero hardcoded migration versions or stems.

# Use the same validated, sorted list for the quick CI check and live replay.
export LC_ALL=C
shopt -s nullglob dotglob
STEMS=()
for file in postgres/migrations/*; do
  if [[ ! -f "$file" || ! "$file" =~ ^postgres/migrations/([0-9]+_[a-z0-9_]+)\.(up|down)\.sql$ ]]; then
    echo "Invalid migration filename: $file" >&2
    exit 1
  fi
  stem=${BASH_REMATCH[1]}
  if [[ ! -f "postgres/migrations/$stem.up.sql" || ! -f "postgres/migrations/$stem.down.sql" ]]; then
    echo "Missing migration pair for $file" >&2
    exit 1
  fi
  if [[ "$file" == *.up.sql ]]; then
    STEMS+=("$stem")
  fi
done
if [[ ${#STEMS[@]} -eq 0 ]]; then
  echo "No migration pairs found" >&2
  exit 1
fi
echo "Migration pairing OK (${#STEMS[@]} pairs)."
if [[ ${1:-} == --pairs-only ]]; then
  exit 0
fi
if [[ $# -ne 0 ]]; then
  echo "Usage: $0 [--pairs-only]" >&2
  exit 1
fi

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-postgres}"
PGPASSWORD="${PGPASSWORD:-postgres}"
PGDATABASE="${PGDATABASE:-context}"
OWNER_USER="${OWNER_USER:-context}"
OWNER_PASSWORD="${OWNER_PASSWORD:-context}"
MYCTX_BIN="${MYCTX_BIN:-./target/debug/myctx}"
DATABASE_URL="${DATABASE_URL:-postgresql://${OWNER_USER}:${OWNER_PASSWORD}@${PGHOST}:${PGPORT}/${PGDATABASE}}"
SCRATCH_DB="${SCRATCH_DB:-context_down_test}"

export PGPASSWORD
export DATABASE_URL

psql_admin() {
  psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -v ON_ERROR_STOP=1 "$@"
}

# Match sqlx: one transaction per migration, including locks and SET LOCAL.
psql_owner() {
  PGPASSWORD="$OWNER_PASSWORD" psql --single-transaction -h "$PGHOST" -p "$PGPORT" -U "$OWNER_USER" -v ON_ERROR_STOP=1 "$@"
}

# Verify CLI revert guardrails against the main database.
"$MYCTX_BIN" db revert --dry-run
if "$MYCTX_BIN" db revert --steps 1 >/dev/null 2>&1; then
  echo "FAIL: myctx db revert without --yes must fail closed" >&2
  exit 1
fi

is_irreversible() {
  local down_file="postgres/migrations/${1}.down.sql"
  grep -Eq "ERRCODE[[:space:]]*=[[:space:]]*'0A000'" "$down_file"
}

LAST_BARRIER_VER=""
LATEST_VER=""
for stem in "${STEMS[@]}"; do
  ver="${stem%%_*}"
  LATEST_VER="$ver"
  if is_irreversible "$stem"; then
    LAST_BARRIER_VER="$ver"
  fi
done

# On the main database, automatically test myctx db revert -> migrate -> check
#    for any migrations above the latest irreversible barrier.
if [[ -n "$LAST_BARRIER_VER" && "$LATEST_VER" > "$LAST_BARRIER_VER" ]]; then
  echo "=== Testing CLI up -> down -> up on ${PGDATABASE} for migrations > ${LAST_BARRIER_VER} ==="
  "$MYCTX_BIN" db revert --to "$LAST_BARRIER_VER" --yes
  "$MYCTX_BIN" db migrate
  "$MYCTX_BIN" db check
elif [[ -z "$LAST_BARRIER_VER" ]]; then
  echo "=== Testing CLI up -> down -> up on ${PGDATABASE} (no irreversible barriers) ==="
  "$MYCTX_BIN" db revert --to 0 --yes
  "$MYCTX_BIN" db migrate
  "$MYCTX_BIN" db check
fi

# On a fresh scratch database, partition migrations into contiguous reversible
#    runs separated by irreversible barriers:
#    - For every reversible run: up -> down (reverse) -> up (forward)
#    - For every irreversible barrier: apply up, verify down fails closed with 0A000
cleanup() {
  psql_admin -d postgres -c "DROP DATABASE IF EXISTS \"${SCRATCH_DB}\" WITH (FORCE);" >/dev/null 2>&1 || true
}
trap cleanup EXIT

psql_admin -d postgres -c "DROP DATABASE IF EXISTS \"${SCRATCH_DB}\" WITH (FORCE);" >/dev/null
psql_admin -d postgres <<SQL
CREATE DATABASE "${SCRATCH_DB}" OWNER "${OWNER_USER}";
\c "${SCRATCH_DB}"
CREATE EXTENSION pg_trgm;
CREATE EXTENSION unaccent;
SQL

exercise_reversible_run() {
  local -a run=("$@")
  local count="${#run[@]}"
  local i run_stem
  if [[ "$count" -eq 0 ]]; then
    return 0
  fi
  echo "=== Exercising reversible down -> up run (${run[0]} .. ${run[$((count - 1))]}) ==="
  for ((i = count - 1; i >= 0; i--)); do
    psql_owner -d "$SCRATCH_DB" -f "postgres/migrations/${run[$i]}.down.sql" >/dev/null
  done
  for run_stem in "${run[@]}"; do
    psql_owner -d "$SCRATCH_DB" -f "postgres/migrations/${run_stem}.up.sql" >/dev/null
  done
}

verify_barrier_fails_closed() {
  local stem="$1"
  local err_out
  echo "=== Verifying irreversible barrier ${stem}.down.sql fails closed with 0A000 ==="
  set +e
  err_out="$(psql_owner -d "$SCRATCH_DB" -v VERBOSITY=verbose -f "postgres/migrations/${stem}.down.sql" 2>&1 >/dev/null)"
  local rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    echo "FAIL: irreversible barrier postgres/migrations/${stem}.down.sql unexpectedly succeeded" >&2
    exit 1
  fi
  if ! grep -q "0A000" <<< "$err_out"; then
    echo "FAIL: irreversible barrier postgres/migrations/${stem}.down.sql failed without SQLSTATE 0A000:" >&2
    echo "$err_out" >&2
    exit 1
  fi
}

RUN_STEMS=()
for stem in "${STEMS[@]}"; do
  if is_irreversible "$stem"; then
    if [[ "${#RUN_STEMS[@]}" -gt 0 ]]; then
      exercise_reversible_run "${RUN_STEMS[@]}"
      RUN_STEMS=()
    fi
    psql_owner -d "$SCRATCH_DB" -f "postgres/migrations/${stem}.up.sql" >/dev/null
    verify_barrier_fails_closed "$stem"
  else
    psql_owner -d "$SCRATCH_DB" -f "postgres/migrations/${stem}.up.sql" >/dev/null
    RUN_STEMS+=("$stem")
  fi
done

if [[ "${#RUN_STEMS[@]}" -gt 0 ]]; then
  exercise_reversible_run "${RUN_STEMS[@]}"
fi

echo "Migration reversibility and barrier checks OK (${#STEMS[@]} migrations)."
