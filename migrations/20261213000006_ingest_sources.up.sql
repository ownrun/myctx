-- Isolated multi-user email source connections & IMAP sync cursors.
-- Zero changes to context.* or vault.* schemas.
-- Only lifecontext_mcp receives grants on schema ingest; per-user and space_* roles receive ZERO grants.

CREATE SCHEMA IF NOT EXISTS ingest;
REVOKE ALL ON SCHEMA ingest FROM PUBLIC;

CREATE TABLE ingest.sources (
  id                UUID PRIMARY KEY DEFAULT uuidv7(),
  owner_role        TEXT NOT NULL REFERENCES mcp.users(db_role),
  name              TEXT NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 120),
  kind                TEXT NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]*$'),
  config              JSONB NOT NULL CHECK (jsonb_typeof(config) = 'object'),
  credentials_enc     BYTEA NOT NULL CHECK (octet_length(credentials_enc) > 0),
  credentials_nonce   BYTEA NOT NULL CHECK (octet_length(credentials_nonce) = 12),
  key_version         SMALLINT NOT NULL DEFAULT 1 CHECK (key_version >= 1),
  enabled             BOOLEAN NOT NULL DEFAULT TRUE,
  last_sync_at        TIMESTAMPTZ,
  last_success_at     TIMESTAMPTZ,
  next_sync_at        TIMESTAMPTZ,
  last_sync_count     INTEGER NOT NULL DEFAULT 0 CHECK (last_sync_count >= 0),
  consecutive_errors  SMALLINT NOT NULL DEFAULT 0 CHECK (consecutive_errors >= 0),
  last_error          TEXT,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE ingest.sources IS
  'Per-user connected ingestion sources (starting with IMAP) with AES-256-GCM encrypted credentials. Accessed solely by lifecontext_mcp; never granted to per-user or space_* roles. Synced items are written into each user''s private space (owner_role) under SET LOCAL ROLE.';

CREATE UNIQUE INDEX uq_ingest_sources_owner_name
  ON ingest.sources (owner_role, lower(name));

CREATE INDEX idx_ingest_sources_due
  ON ingest.sources (next_sync_at NULLS FIRST)
  WHERE enabled;

CREATE TABLE ingest.imap_cursors (
  source_id   UUID NOT NULL REFERENCES ingest.sources(id) ON DELETE CASCADE,
  folder      TEXT NOT NULL CHECK (btrim(folder) <> ''),
  uidvalidity BIGINT NOT NULL CHECK (uidvalidity >= 0),
  last_uid    BIGINT NOT NULL CHECK (last_uid >= 0),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (source_id, folder)
);

COMMENT ON TABLE ingest.imap_cursors IS
  'Incremental IMAP UIDVALIDITY + last synced UID watermarks per (source_id, folder).';

CREATE TABLE ingest.audit_log (
  id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  owner_role   TEXT NOT NULL,
  source_id    UUID,
  action       TEXT NOT NULL CHECK (btrim(action) <> ''),
  actor        TEXT NOT NULL CHECK (btrim(actor) <> ''),
  auth_key_id  TEXT,
  session_jti  TEXT,
  enc_key_id   TEXT,
  details      JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object')
);

COMMENT ON TABLE ingest.audit_log IS
  'Append-only audit log for /sources authentication, source mutations, and sync runs with non-secret key/session attribution. Granted SELECT, INSERT only to lifecontext_mcp; never logs passwords, cookies, or ciphertext.';

CREATE INDEX idx_ingest_audit_log_owner
  ON ingest.audit_log (owner_role, occurred_at DESC);

CREATE INDEX idx_ingest_audit_log_source
  ON ingest.audit_log (source_id, occurred_at DESC)
  WHERE source_id IS NOT NULL;
