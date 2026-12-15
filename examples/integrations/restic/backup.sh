#!/usr/bin/env bash
# Zero-lock nightly backup for lifecontext (PostgreSQL 18 + server-owned blob_dir).
#
# Consistency invariant (RFC 0001 Sec 3.3 / RFC 0003 Sec 5.5):
#   - All user accounts (`context.users`), OIDC identities (`mcp.user_identities`), invites,
#     circles, items, secrets, files, and audit logs live inside one database (`context`).
#     No `pg_dumpall --roles-only` is needed: on a fresh host restore, run
#     `lifecontext roles-sql | sudo -u postgres psql -d context -v ON_ERROR_STOP=1`
#     once to create the 4 static cluster roles before running `pg_restore`.
#   - Immutable blobs are fsynced and hard-linked into <blob_dir>/sha256 BEFORE PostgreSQL commits.
#     Capturing `pg_dump -Fc` at T0 and running restic over <blob_dir>/sha256 at T1 >= T0
#     guarantees every `blob:sha256/<hex>` row in the DB snapshot exists in the blob snapshot with
#     zero downtime and zero locks.
#
# IMPORTANT:
#   - NEVER run this script concurrently with `lifecontext gc-blobs` (use separate systemd timers
#     or a shared flock file).
#   - Do NOT back up `oauth_ed25519.pem` inside Postgres; if omitted from restore, `serve`
#     auto-generates a fresh key on boot (users simply sign in once to refresh tokens).
#   - CRITICAL: Keep `/etc/lifecontext/sources_key` (AES-256-GCM master key for `ingest.sources`)
#     backed up off-DB in your secret store (sops/vault). Losing `sources_key` permanently breaks
#     decryption of stored IMAP credentials on restore.
#
# Required env vars:
#   RESTIC_REPOSITORY       Restic destination (e.g. s3:..., b2:..., sftp:...)
#   RESTIC_PASSWORD_FILE    Path to restic repository password file (0600)
# Optional env vars:
#   PGDATABASE              Default: context
#   BACKUP_STAGING_DIR      Default: /var/backups/lifecontext
#   BLOB_DIR                Default: /var/lib/lifecontext/blobs
#   CONFIG_FILE             Default: /etc/lifecontext/config.toml (deprecated alias: MCP_CONFIG_FILE)

set -euo pipefail
umask 0077

: "${RESTIC_REPOSITORY:?RESTIC_REPOSITORY must be set}"

PGDATABASE="${PGDATABASE:-context}"
BACKUP_STAGING_DIR="${BACKUP_STAGING_DIR:-/var/backups/lifecontext}"
BLOB_DIR="${BLOB_DIR:-/var/lib/lifecontext/blobs}"
CONFIG_FILE="${CONFIG_FILE:-${MCP_CONFIG_FILE:-/etc/lifecontext/config.toml}}"

mkdir -p "${BACKUP_STAGING_DIR}"

# 1. T0: Atomic single-DB MVCC snapshot (`context.*`, `vault.*`, `mcp.*`, and `ingest.*`)
pg_dump -Fc -d "${PGDATABASE}" -f "${BACKUP_STAGING_DIR}/context.dump.tmp"
mv "${BACKUP_STAGING_DIR}/context.dump.tmp" "${BACKUP_STAGING_DIR}/context.dump"

# 2. T1 >= T0: Encrypted incremental restic snapshot (excludes .tmp/ partial uploads)
BACKUP_PATHS=("${BACKUP_STAGING_DIR}")
if [[ -d "${BLOB_DIR}/sha256" ]]; then
  BACKUP_PATHS+=("${BLOB_DIR}/sha256")
fi
if [[ -f "${CONFIG_FILE}" ]]; then
  BACKUP_PATHS+=("${CONFIG_FILE}")
fi

restic backup "${BACKUP_PATHS[@]}" \
  --tag lifecontext \
  --tag automated

# 3. Retention pruning
restic forget \
  --tag lifecontext \
  --keep-daily 14 \
  --keep-weekly 8 \
  --keep-monthly 12 \
  --prune
