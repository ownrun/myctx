#!/usr/bin/env bash
# Zero-lock nightly backup for lifecontext (PostgreSQL 18 + local blob_dir and/or encrypted S3 store).
#
# Consistency invariant (RFC 0001 / RFC 0003 / RFC 0006):
#   - All user accounts, OIDC identities, invites, circles, items, secrets, files, and audit logs
#     live inside one database (`context`). On a fresh host restore, run
#     `lifecontext roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1`
#     once to create the static cluster roles before running `pg_restore`.
#   - Immutable blobs are written to local `blob_dir` or S3 BEFORE PostgreSQL commits.
#     Capturing `pg_dump -Fc` at T0 and snapshotting blobs at T1 >= T0 guarantees every file row
#     in the DB dump exists in the matching blob snapshot with zero downtime and zero locks.
#
# IMPORTANT:
#   - NEVER run this script concurrently with `lifecontext gc-blobs` (set MAINT_LOCK_FILE to a
#     lock path shared with your `gc-blobs` timer, or keep schedules strictly non-overlapping).
#   - Do NOT back up `oauth_ed25519.pem` inside Postgres; if omitted from restore, `serve`
#     auto-generates a fresh key on boot (users simply sign in once to refresh tokens).
#   - CRITICAL: Keep `sources_key` and hybrid PQ `age` private identities (including your offline
#     break-glass recovery key) backed up in a separate secret store outside Postgres and S3.
#
# Required env vars:
#   RESTIC_REPOSITORY       Restic destination (e.g. s3:..., b2:..., sftp:...)
#   RESTIC_PASSWORD_FILE    Path to restic repository password file (0600)
# Optional env vars:
#   PGDATABASE              Default: context
#   BACKUP_STAGING_DIR      Default: /var/backups/lifecontext
#   BLOB_DIR                Default: /var/lib/lifecontext/blobs
#   CONFIG_FILE             Default: /etc/lifecontext/config.toml (deprecated alias: MCP_CONFIG_FILE)
#   MAINT_LOCK_FILE         Optional flock path shared with `lifecontext gc-blobs`
#
# Optional encrypted S3 store staging (requires `rclone` with credentials passed via env vars,
# e.g. RCLONE_CONFIG_S3BLOBS_TYPE=s3, _PROVIDER=Other, _ENDPOINT=..., _REGION=...,
# _ACCESS_KEY_ID=..., _SECRET_ACCESS_KEY=...):
#   S3_BACKUP_REMOTE        rclone remote + bucket/prefix (e.g. s3blobs:my-bucket/prod)
#   S3_STAGE_DIR            Default: /var/backups/lifecontext/s3-stage
#   S3_MAX_DELETE           Circuit breaker for `rclone sync` (default: 100)

set -euo pipefail
umask 0077

: "${RESTIC_REPOSITORY:?RESTIC_REPOSITORY must be set}"

PGDATABASE="${PGDATABASE:-context}"
BACKUP_STAGING_DIR="${BACKUP_STAGING_DIR:-/var/backups/lifecontext}"
BLOB_DIR="${BLOB_DIR:-/var/lib/lifecontext/blobs}"
CONFIG_FILE="${CONFIG_FILE:-${MCP_CONFIG_FILE:-/etc/lifecontext/config.toml}}"
MAINT_LOCK_FILE="${MAINT_LOCK_FILE:-}"
S3_BACKUP_REMOTE="${S3_BACKUP_REMOTE:-}"
S3_STAGE_DIR="${S3_STAGE_DIR:-${BACKUP_STAGING_DIR}/s3-stage}"
S3_MAX_DELETE="${S3_MAX_DELETE:-100}"

if [[ -n "${MAINT_LOCK_FILE}" ]]; then
  exec 9>"${MAINT_LOCK_FILE}"
  flock 9
fi

mkdir -p "${BACKUP_STAGING_DIR}"

# 1. T0: Atomic single-DB MVCC snapshot (`context.*`, `vault.*`, `mcp.*`, and `ingest.*`)
pg_dump -Fc -d "${PGDATABASE}" -f "${BACKUP_STAGING_DIR}/context.dump.tmp"
mv "${BACKUP_STAGING_DIR}/context.dump.tmp" "${BACKUP_STAGING_DIR}/context.dump"

# Dereference config.toml (e.g. NixOS symlinks) so non-secret store_id / key commitments are saved.
if [[ -f "${CONFIG_FILE}" ]]; then
  cp -L "${CONFIG_FILE}" "${BACKUP_STAGING_DIR}/config.toml"
  chmod 0600 "${BACKUP_STAGING_DIR}/config.toml"
fi

# 2. T1 >= T0: Optional incremental stage of encrypted S3 ciphertext + generation key envelopes.
#    Staging into restic aligns blob retention with PostgreSQL snapshots (daily/weekly/monthly/yearly)
#    and works cleanly with `restic copy` to a second cloud provider.
if [[ -n "${S3_BACKUP_REMOTE}" ]]; then
  S3_REMOTE_TRIMMED="${S3_BACKUP_REMOTE%/}"
  # Fail closed if no generation key envelope exists in the remote prefix.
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

# 3. Encrypted incremental restic snapshot (excludes .tmp/ partial local uploads)
BACKUP_PATHS=("${BACKUP_STAGING_DIR}")
if [[ -d "${BLOB_DIR}/sha256" ]]; then
  BACKUP_PATHS+=("${BLOB_DIR}/sha256")
fi
if [[ -n "${S3_BACKUP_REMOTE}" && "${S3_STAGE_DIR}" != "${BACKUP_STAGING_DIR}" && "${S3_STAGE_DIR}" != "${BACKUP_STAGING_DIR}/"* ]]; then
  BACKUP_PATHS+=("${S3_STAGE_DIR}")
fi

restic backup "${BACKUP_PATHS[@]}" \
  --tag lifecontext \
  --tag automated

# 4. Retention pruning
restic forget \
  --tag lifecontext \
  --keep-daily 14 \
  --keep-weekly 8 \
  --keep-monthly 12 \
  --prune
