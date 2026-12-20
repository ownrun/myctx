#!/usr/bin/env bash
set -euo pipefail

# Verify sqlx revert guardrails, automatic up -> down -> up reversibility for
# every contiguous reversible migration run, and fail-closed ERRCODE 0A000
# barriers for irreversible migrations. Discovers all migrations dynamically
# from migrations/*.up.sql with zero hardcoded migration versions or stems.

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

# 1. Verify CLI revert guardrails against the main database.
"$MYCTX_BIN" revert --dry-run
if "$MYCTX_BIN" revert --steps 1 >/dev/null 2>&1; then
  echo "FAIL: myctx revert without --yes must fail closed" >&2
  exit 1
fi

# 2. Discover all migration stems in deterministic sorted order.
STEMS=()
while IFS= read -r stem; do
  [[ -n "$stem" ]] && STEMS+=("$stem")
done < <(
  find migrations -maxdepth 1 -type f -name '*.up.sql' -exec basename {} .up.sql \; \
    | LC_ALL=C sort
)

if [[ "${#STEMS[@]}" -eq 0 ]]; then
  echo "FAIL: no migrations/*.up.sql files found" >&2
  exit 1
fi

is_irreversible() {
  local down_file="migrations/${1}.down.sql"
  grep -Eq "ERRCODE[[:space:]]*=[[:space:]]*'0A000'" "$down_file"
}

LAST_BARRIER_VER=""
LATEST_VER=""
for stem in "${STEMS[@]}"; do
  if [[ ! -f "migrations/${stem}.down.sql" ]]; then
    echo "FAIL: missing paired down migration migrations/${stem}.down.sql" >&2
    exit 1
  fi
  ver="${stem%%_*}"
  LATEST_VER="$ver"
  if is_irreversible "$stem"; then
    LAST_BARRIER_VER="$ver"
  fi
done

# 3. On the main database, automatically test myctx revert -> migrate -> check
#    for any migrations above the latest irreversible barrier.
if [[ -n "$LAST_BARRIER_VER" && "$LATEST_VER" > "$LAST_BARRIER_VER" ]]; then
  echo "=== Testing CLI up -> down -> up on ${PGDATABASE} for migrations > ${LAST_BARRIER_VER} ==="
  "$MYCTX_BIN" revert --to "$LAST_BARRIER_VER" --yes
  "$MYCTX_BIN" migrate
  "$MYCTX_BIN" check
elif [[ -z "$LAST_BARRIER_VER" ]]; then
  echo "=== Testing CLI up -> down -> up on ${PGDATABASE} (no irreversible barriers) ==="
  "$MYCTX_BIN" revert --to 0 --yes
  "$MYCTX_BIN" migrate
  "$MYCTX_BIN" check
fi

# 3b. CHANGELOG.md "Moving from v0.1.0-rc.1": revert an empty database to the
#     base migration, import, migrate. Delete this block with examples/upgrade/rc1.sql.
if [[ -f examples/upgrade/rc1.sql ]]; then
  BASE_VER="${STEMS[0]%%_*}"
  if [[ -n "$LAST_BARRIER_VER" ]]; then
    echo "FAIL: migration ${LAST_BARRIER_VER} cannot be reverted, so the RC1 import no longer works. Remove examples/upgrade/rc1.sql and its CHANGELOG.md section." >&2
    exit 1
  fi
  if ! grep -Fq "myctx revert --to ${BASE_VER} --yes" CHANGELOG.md; then
    echo "FAIL: CHANGELOG.md does not name the revert that examples/upgrade/rc1.sql needs" >&2
    exit 1
  fi
  # A fully migrated database must be refused before anything is imported.
  if out="$(psql_admin -d "$PGDATABASE" -v dump_file=/dev/null -f examples/upgrade/rc1.sql 2>&1)" \
     || ! grep -q "at the base migration" <<<"$out"; then
    echo "FAIL: examples/upgrade/rc1.sql did not refuse a migrated database" >&2
    exit 1
  fi
  "$MYCTX_BIN" revert --to "$BASE_VER" --yes
  # The import deletes the search settings row, so the dump must restore it.
  psql_admin -d "$PGDATABASE" -v dump_file=<(echo "INSERT INTO context.search_settings (languages) VALUES ('{english}');") \
    -f examples/upgrade/rc1.sql
  "$MYCTX_BIN" migrate
fi

# 4. On a fresh scratch database, partition migrations into contiguous reversible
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
    psql_owner -d "$SCRATCH_DB" -f "migrations/${run[$i]}.down.sql" >/dev/null
  done
  for run_stem in "${run[@]}"; do
    psql_owner -d "$SCRATCH_DB" -f "migrations/${run_stem}.up.sql" >/dev/null
  done
}

verify_barrier_fails_closed() {
  local stem="$1"
  local err_out
  echo "=== Verifying irreversible barrier ${stem}.down.sql fails closed with 0A000 ==="
  set +e
  err_out="$(psql_owner -d "$SCRATCH_DB" -v VERBOSITY=verbose -f "migrations/${stem}.down.sql" 2>&1 >/dev/null)"
  local rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    echo "FAIL: irreversible barrier migrations/${stem}.down.sql unexpectedly succeeded" >&2
    exit 1
  fi
  if ! grep -q "0A000" <<< "$err_out"; then
    echo "FAIL: irreversible barrier migrations/${stem}.down.sql failed without SQLSTATE 0A000:" >&2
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
    psql_owner -d "$SCRATCH_DB" -f "migrations/${stem}.up.sql" >/dev/null
    verify_barrier_fails_closed "$stem"
  else
    psql_owner -d "$SCRATCH_DB" -f "migrations/${stem}.up.sql" >/dev/null
    RUN_STEMS+=("$stem")
  fi
done

if [[ "${#RUN_STEMS[@]}" -gt 0 ]]; then
  exercise_reversible_run "${RUN_STEMS[@]}"
fi

echo "Migration reversibility and barrier checks OK (${#STEMS[@]} migrations)."
