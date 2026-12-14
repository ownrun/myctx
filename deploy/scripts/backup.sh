#!/usr/bin/env bash
# Zero-lock nightly backup for lifecontext (PostgreSQL 18 + server-owned blob_dir).
#
# Consistency invariant (RFC 0001 Sec 3.3):
#   Immutable blobs are fsynced and hard-linked into <blob_dir>/sha256 BEFORE PostgreSQL commits.
#   Capturing pg_dumpall + pg_dump at T0 and running restic over <blob_dir>/sha256 at T1 >= T0
#   guarantees every `blob:sha256/<hex>` row in the DB snapshot exists in the blob snapshot with
#   zero downtime and zero locks.
#
# IMPORTANT:
#   - NEVER run this script concurrently with `lifecontext-mcp gc-blobs` (use separate systemd timers
#     or a shared flock file).
#   - Keep `/etc/lifecontext/oauth_ed25519.pem` in your secret store (sops/vault), NOT in Postgres;
#     regenerating it on restore only requires a one-time Face ID re-login.
#   - CRITICAL: Keep `/etc/lifecontext/sources_key` (AES-256-GCM master key for `ingest.sources`)
#     backed up off-DB in your secret store (sops/vault). Unlike `oauth_ed25519.pem`, losing
#     `sources_key` permanently breaks decryption of all stored IMAP credentials on restore.
#
# Required env vars:
#   RESTIC_REPOSITORY       Restic destination (e.g. s3:..., b2:..., sftp:...)
#   RESTIC_PASSWORD_FILE    Path to restic repository password file (0600)
# Optional env vars:
#   PGDATABASE              Default: context
#   BACKUP_STAGING_DIR      Default: /var/backups/lifecontext
#   BLOB_DIR                Default: /var/lib/lifecontext/blobs
#   MCP_CONFIG_FILE         Default: /etc/lifecontext/mcp.toml

set -euo pipefail
umask 0077

: "${RESTIC_REPOSITORY:?RESTIC_REPOSITORY must be set}"

PGDATABASE="${PGDATABASE:-context}"
BACKUP_STAGING_DIR="${BACKUP_STAGING_DIR:-/var/backups/lifecontext}"
BLOB_DIR="${BLOB_DIR:-/var/lib/lifecontext/blobs}"
MCP_CONFIG_FILE="${MCP_CONFIG_FILE:-/etc/lifecontext/mcp.toml}"

mkdir -p "${BACKUP_STAGING_DIR}"

# 1. T0: Global PostgreSQL roles (space_*, alice, bob, lifecontext_mcp) + atomic MVCC DB dump
#        Captures context.*, vault.*, mcp.*, and ingest.* in one consistent snapshot.
pg_dumpall --roles-only -f "${BACKUP_STAGING_DIR}/roles.sql.tmp"
mv "${BACKUP_STAGING_DIR}/roles.sql.tmp" "${BACKUP_STAGING_DIR}/roles.sql"

pg_dump -Fc -d "${PGDATABASE}" -f "${BACKUP_STAGING_DIR}/context.dump.tmp"
mv "${BACKUP_STAGING_DIR}/context.dump.tmp" "${BACKUP_STAGING_DIR}/context.dump"

# 2. T1 >= T0: Encrypted incremental restic snapshot (excludes .tmp/ partial uploads)
BACKUP_PATHS=("${BACKUP_STAGING_DIR}")
if [[ -d "${BLOB_DIR}/sha256" ]]; then
  BACKUP_PATHS+=("${BLOB_DIR}/sha256")
fi
if [[ -f "${MCP_CONFIG_FILE}" ]]; then
  BACKUP_PATHS+=("${MCP_CONFIG_FILE}")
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
