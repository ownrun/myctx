#!/usr/bin/env bash
# Fail-closed nightly backup for myctx (PostgreSQL 18 + all configured local blob stores
# and optional encrypted S3 store staging).
#
# See docs/operations.md#back-up-the-instance for ordering and recovery.
#
# IMPORTANT:
#   - NEVER run this script concurrently with `myctx gc`, `myctx gc-blobs`, `myctx keys ...`
#     maintenance, or edits to `config.toml`. This script acquires an exclusive flock on
#     `BACKUP_LOCK_FILE` from BEFORE `pg_dump` (T0) through `restic backup` completion (T1 >= T0).
#     ../systemd/myctx-gc.service uses the default lock file. Change both together.
#     Wrap `gc-blobs`, `keys` maintenance, and config edits with the same lock file, e.g.:
#       flock -n "${BACKUP_LOCK_FILE}" myctx gc-blobs --all-stores
#       flock -n "${BACKUP_LOCK_FILE}" myctx keys --store local_enc rewrap --all
#   - `docker compose` installations have no such lock. Run `docker compose stop gc` before the backup
#     and `docker compose start gc` after it.
#   - CRITICAL: NEVER store private `age` identities inside `blob_dir` or back them up in the same
#     restic snapshot as encrypted blobs. Keep private `age` identities (including your offline
#     break-glass restore key), `/etc/myctx/main_key` in a separate secret store
#     outside Postgres, local blob dirs, and S3.
#     Note: `keys/gen-<N>.age` is a key file. It is encrypted for the `age` recipients and MUST be
#     backed up alongside `blobs/` and `config.toml`.
#   - For encrypted S3 stores, either set `S3_BACKUP_REMOTE` below to stage `<prefix>/` into restic
#     at T1 >= T0, or mirror S3 buckets append-only per docs/operations.md.
#
# Requires jq to read the ID of the snapshot that restic just made.
# Required env vars:
#   RESTIC_REPOSITORY       Restic destination (e.g. s3:..., b2:..., sftp:...)
#   RESTIC_PASSWORD_FILE    Path to restic repository password file (0600)
#                           (or RESTIC_PASSWORD / RESTIC_PASSWORD_COMMAND)
# Optional env vars:
#   PGDATABASE              Default: context (must match the database for the active config)
#   BACKUP_STAGING_DIR      Default: /var/backups/myctx
#   MYCTX_CONFIG      Config file honored directly by `myctx backup-manifest`
#                           when `CONFIG_FILE` is unset (matches `myctx serve`)
#   MYCTX_MAIN_KEY_FILE     Path to the file with the main key, such as /etc/myctx/main_key. Set it here too if the
#                           server has one: then a backup with the key in it is refused. Without it nothing checks this.
#   CONFIG_FILE             Optional explicit `--config` override (deprecated alias: MCP_CONFIG_FILE);
#                           when unset, `myctx` resolves MYCTX_CONFIG / standard search path
#   MYCTX_BIN         Default: myctx
#   BACKUP_LOCK_FILE        Default: ${MAINT_LOCK_FILE:-${BACKUP_STAGING_DIR}/.backup-maintenance.lock}
#                           Shared flock file coordinating against gc, keys, and config edits.
#   LOCK_WAIT_SECS          Default: 0 (non-blocking fail-closed; set >0 to wait up to N seconds,
#                           for example 3600 if myctx-gc.timer runs at about the same time)
#   ALLOW_UNLOCKED_BACKUP   Default: 0 (set 1 ONLY if `flock` is unavailable and external
#                           scheduling guarantees mutual exclusion with gc/keys/config edits)
#
# Optional encrypted S3 store staging (requires `rclone` with credentials passed via env vars,
# e.g. RCLONE_CONFIG_S3BLOBS_TYPE=s3, _PROVIDER=Other, _ENDPOINT=..., _REGION=...,
# _ACCESS_KEY_ID=..., _SECRET_ACCESS_KEY=...):
#   S3_BACKUP_REMOTE        rclone remote + bucket/prefix (e.g. s3blobs:my-bucket/prod)
#   S3_STAGE_DIR            Default: /var/backups/myctx/s3-stage
#   S3_MAX_DELETE           Circuit breaker for `rclone sync` (default: 100)

set -euo pipefail
umask 0077

: "${RESTIC_REPOSITORY:?RESTIC_REPOSITORY must be set}"

PGDATABASE="${PGDATABASE:-context}"
BACKUP_STAGING_DIR="${BACKUP_STAGING_DIR:-/var/backups/myctx}"
EXPLICIT_CONFIG_FILE="${CONFIG_FILE:-${MCP_CONFIG_FILE:-}}"
MYCTX_BIN="${MYCTX_BIN:-myctx}"
BACKUP_LOCK_FILE="${BACKUP_LOCK_FILE:-${MAINT_LOCK_FILE:-${BACKUP_STAGING_DIR}/.backup-maintenance.lock}}"
LOCK_WAIT_SECS="${LOCK_WAIT_SECS:-0}"
ALLOW_UNLOCKED_BACKUP="${ALLOW_UNLOCKED_BACKUP:-0}"
S3_BACKUP_REMOTE="${S3_BACKUP_REMOTE:-}"
S3_STAGE_DIR="${S3_STAGE_DIR:-${BACKUP_STAGING_DIR}/s3-stage}"
S3_MAX_DELETE="${S3_MAX_DELETE:-100}"

if [[ -n "${BLOB_DIR:-}" ]]; then
  echo "NOTE: BLOB_DIR is ignored; local store roots are derived and validated from config via backup-manifest." >&2
fi

if [[ ! "${LOCK_WAIT_SECS}" =~ ^[0-9]+$ ]]; then
  echo "ERROR: LOCK_WAIT_SECS must be a non-negative integer (got '${LOCK_WAIT_SECS}')." >&2
  exit 1
fi

if [[ ! "${S3_MAX_DELETE}" =~ ^[0-9]+$ ]]; then
  echo "ERROR: S3_MAX_DELETE must be a non-negative integer (got '${S3_MAX_DELETE}')." >&2
  exit 1
fi

if ! command -v "${MYCTX_BIN}" >/dev/null 2>&1; then
  echo "ERROR: myctx binary not found: ${MYCTX_BIN}" >&2
  exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
  echo "ERROR: install jq to read the restic snapshot ID." >&2
  exit 1
fi

if [[ -n "${S3_BACKUP_REMOTE}" ]] && ! command -v rclone >/dev/null 2>&1; then
  echo "ERROR: S3_BACKUP_REMOTE is set but rclone was not found in PATH." >&2
  exit 1
fi

if [[ -n "${EXPLICIT_CONFIG_FILE}" ]]; then
  if [[ -L "${EXPLICIT_CONFIG_FILE}" ]]; then
    echo "ERROR: CONFIG_FILE must be a regular file, not a symlink: ${EXPLICIT_CONFIG_FILE}" >&2
    exit 1
  fi
  if [[ ! -f "${EXPLICIT_CONFIG_FILE}" || ! -r "${EXPLICIT_CONFIG_FILE}" ]]; then
    echo "ERROR: CONFIG_FILE is missing or unreadable: ${EXPLICIT_CONFIG_FILE}" >&2
    exit 1
  fi
fi

mkdir -p "${BACKUP_STAGING_DIR}"
mkdir -p "$(dirname -- "${BACKUP_LOCK_FILE}")"

DUMP_FILE="${BACKUP_STAGING_DIR}/context.dump"
DUMP_TMP="${BACKUP_STAGING_DIR}/context.dump.tmp.$$"
MANIFEST_FILE="${BACKUP_STAGING_DIR}/.backup-manifest.$$"
EXCLUDES_FILE="${BACKUP_STAGING_DIR}/.backup-excludes.$$"
LOCK_HELD=0

cleanup() {
  rm -f -- "${DUMP_TMP}" "${MANIFEST_FILE}" "${EXCLUDES_FILE}"
  if (( LOCK_HELD == 1 )); then
    flock -u 9 2>/dev/null || true
    exec 9>&- 2>/dev/null || true
    LOCK_HELD=0
  fi
}
trap cleanup EXIT

MANIFEST_PATHS=()
RESTIC_EXCLUDES=()

run_backup_manifest() {
  local mode_flag="$1"
  local out_file="$2"
  if [[ -n "${EXPLICIT_CONFIG_FILE}" ]]; then
    "${MYCTX_BIN}" backup-manifest --config "${EXPLICIT_CONFIG_FILE}" "${mode_flag}" > "${out_file}"
  else
    "${MYCTX_BIN}" backup-manifest "${mode_flag}" > "${out_file}"
  fi
}

load_and_validate_manifest() {
  MANIFEST_PATHS=()
  RESTIC_EXCLUDES=()
  : > "${MANIFEST_FILE}"
  : > "${EXCLUDES_FILE}"

  # Fail-closed validation of config.toml, local stores, pinned keys, identity containment,
  # and restic glob-escaped exclude patterns happens inside `myctx backup-manifest`.
  run_backup_manifest --null "${MANIFEST_FILE}"
  run_backup_manifest --restic-excludes-null "${EXCLUDES_FILE}"

  local entry=""
  local base=""
  while IFS= read -r -d '' entry || [[ -n "${entry}" ]]; do
    if [[ -z "${entry}" || "${entry}" != /* || "${entry}" == "/" || "${entry}" == *//* || "${entry}" == *$'\n'* ]]; then
      echo "ERROR: invalid backup-manifest path: ${entry}" >&2
      exit 1
    fi
    case "/${entry}/" in
      */./*|*/../*)
        echo "ERROR: backup-manifest path must not contain '.' or '..' components: ${entry}" >&2
        exit 1
        ;;
    esac
    base="$(basename -- "${entry}")"
    if [[ ! -e "${entry}" || ! -r "${entry}" || "${base}" == ".tmp" || "${base}" == ".maintenance.lock" ]]; then
      echo "ERROR: backup-manifest path is missing, unreadable, or excluded runtime path: ${entry}" >&2
      exit 1
    fi
    MANIFEST_PATHS+=("${entry}")
  done < "${MANIFEST_FILE}"

  if (( ${#MANIFEST_PATHS[@]} == 0 )); then
    echo "ERROR: myctx backup-manifest returned an empty path list." >&2
    exit 1
  fi

  local pat=""
  while IFS= read -r -d '' pat || [[ -n "${pat}" ]]; do
    if [[ -n "${pat}" ]]; then
      RESTIC_EXCLUDES+=(--exclude "${pat}")
    fi
  done < "${EXCLUDES_FILE}"

  if (( ${#RESTIC_EXCLUDES[@]} == 0 )); then
    echo "ERROR: myctx backup-manifest --restic-excludes-null returned an empty exclude list." >&2
    exit 1
  fi
}

# 0. Acquire backup-window coordination lock BEFORE pg_dump (T0) and hold through restic backup (T1 >= T0).
if command -v flock >/dev/null 2>&1; then
  exec 9>"${BACKUP_LOCK_FILE}"
  if (( LOCK_WAIT_SECS > 0 )); then
    if ! flock -w "${LOCK_WAIT_SECS}" 9; then
      echo "ERROR: timed out waiting for backup lock ${BACKUP_LOCK_FILE}; gc, keys maintenance, or config edits may be running." >&2
      exit 1
    fi
  else
    if ! flock -n 9; then
      echo "ERROR: backup lock ${BACKUP_LOCK_FILE} is held; refusing to run concurrently with gc, keys maintenance, or config edits." >&2
      exit 1
    fi
  fi
  LOCK_HELD=1
elif [[ "${ALLOW_UNLOCKED_BACKUP}" != "1" ]]; then
  echo "ERROR: flock not found; install util-linux flock to serialize backups against gc, keys maintenance, and config edits (or set ALLOW_UNLOCKED_BACKUP=1 only when external scheduling guarantees mutual exclusion)." >&2
  exit 1
fi

# Fail fast before dumping PostgreSQL if config, local stores, or identity env paths are invalid.
load_and_validate_manifest

# 1. T0: Atomic single-DB MVCC snapshot (`context.*`, `mcp.*`, and `ingest.*`),
#    omitting UNLOGGED table rows (such as pending password-manager sign-ins).
pg_dump -Fc --no-unlogged-table-data -d "${PGDATABASE}" -f "${DUMP_TMP}"
mv -f "${DUMP_TMP}" "${DUMP_FILE}"

if [[ ! -f "${DUMP_FILE}" || ! -s "${DUMP_FILE}" ]]; then
  echo "ERROR: PostgreSQL dump is missing or empty: ${DUMP_FILE}" >&2
  exit 1
fi

# 2. T1 >= T0: Optional incremental stage of encrypted S3 ciphertext + key files.
#    Staging into restic aligns blob retention with PostgreSQL snapshots (daily/weekly/monthly/yearly)
#    and works cleanly with `restic copy` to a second cloud provider.
if [[ -n "${S3_BACKUP_REMOTE}" ]]; then
  S3_REMOTE_TRIMMED="${S3_BACKUP_REMOTE%/}"
  # Fail closed if no key file exists in the remote prefix.
  if [[ -z "$(rclone lsf "${S3_REMOTE_TRIMMED}/keys" --include 'gen-*.age')" ]]; then
    echo "ERROR: no keys/gen-*.age found under ${S3_REMOTE_TRIMMED}; refusing to sync/snapshot" >&2
    exit 1
  fi

  mkdir -p "${S3_STAGE_DIR}"
  chmod 0700 "${S3_STAGE_DIR}"

  rclone sync \
    "${S3_REMOTE_TRIMMED}" \
    "${S3_STAGE_DIR}" \
    --exclude "_qualify/**" \
    --max-delete "${S3_MAX_DELETE}" \
    --fast-list \
    --transfers 8 \
    --checkers 16

  shopt -s nullglob
  GEN_KEYS=("${S3_STAGE_DIR}"/keys/gen-*.age)
  shopt -u nullglob
  if [[ ${#GEN_KEYS[@]} -eq 0 || ! -s "${GEN_KEYS[0]}" ]]; then
    echo "ERROR: staged keys/gen-*.age missing or empty after sync" >&2
    exit 1
  fi
fi

# 3. T1 >= T0: Re-validate manifest & excludes and back up context.dump, validated local store
#    paths (including config.toml), and optional staged S3 ciphertext.
load_and_validate_manifest

BACKUP_PATHS=("${DUMP_FILE}" "${MANIFEST_PATHS[@]}")
if [[ -n "${S3_BACKUP_REMOTE}" ]]; then
  BACKUP_PATHS+=("${S3_STAGE_DIR}")
fi

# restic may save a partial snapshot and exit with an error. With pipefail, only
# a successful backup reaches the tag command. Never tag an empty ID or latest.
snapshot_id=$(
  restic backup --json "${BACKUP_PATHS[@]}" "${RESTIC_EXCLUDES[@]}" --tag myctx-pending |
    jq -er 'select(.message_type == "summary") | .snapshot_id'
)
if [[ ! "${snapshot_id}" =~ ^([0-9a-f]{8}|[0-9a-f]{64})$ ]]; then
  echo "ERROR: restic did not return a single snapshot ID." >&2
  exit 1
fi
restic tag --set myctx,automated,myctx-complete "${snapshot_id}"

# Release coordination lock now that T1 >= T0 snapshot capture has succeeded.
if (( LOCK_HELD == 1 )); then
  flock -u 9
  exec 9>&-
  LOCK_HELD=0
fi

# 4. Retention pruning (operates only on remote restic repository)
restic forget \
  --tag myctx-complete \
  --keep-daily 14 \
  --keep-weekly 8 \
  --keep-monthly 12 \
  --prune
