-- RFC 0006 Phase 2: Durable resumable multipart upload tables (`mcp.blob_uploads`,
-- `mcp.blob_upload_parts`), authoritative publication reconciliation RPC
-- (`mcp.check_file_published`), narrowly scoped publication gate
-- (`context.assert_upload_publishable`), and static role grants.

CREATE TABLE mcp.blob_uploads (
  id                     UUID PRIMARY KEY DEFAULT uuidv7(),
  -- Preallocated target vault.files.id for idempotent completion reconciliation
  file_id                UUID NOT NULL UNIQUE DEFAULT uuidv7(),
  user_id                UUID NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  -- Audit actor preserved across restarts (e.g., "console-ui", "claude-mcp", "lifecontext-upload")
  actor                  TEXT NOT NULL CHECK (btrim(actor) <> ''),
  item_id                UUID NOT NULL,
  replace_file_id        UUID,
  -- Optional SHA-256 hash of /u/{tok} capability token (NULL for Console session uploads)
  capability_token_hash  BYTEA CHECK (
    capability_token_hash IS NULL OR octet_length(capability_token_hash) = 32
  ),
  -- Pinned store & cryptographic parameters (immutable for session lifetime)
  store_name             TEXT NOT NULL CHECK (store_name ~ '^[a-z][a-z0-9_]{0,31}$'),
  store_id               UUID NOT NULL,
  blob_id                UUID NOT NULL UNIQUE,
  s3_key                 TEXT NOT NULL CHECK (btrim(s3_key) <> ''),
  -- NULL only while status = 'initializing' (before CreateMultipartUpload returns)
  s3_upload_id           TEXT CHECK (s3_upload_id IS NULL OR btrim(s3_upload_id) <> ''),
  -- Captured on CompleteMultipartUpload for reconciliation diagnostics
  s3_etag                TEXT,
  upload_mode            TEXT NOT NULL CHECK (upload_mode IN ('proxied')),
  encryption_mode        TEXT NOT NULL CHECK (encryption_mode IN ('encrypted')),
  format_version         SMALLINT NOT NULL DEFAULT 2 CHECK (format_version = 2),
  chunk_size_bytes       INTEGER NOT NULL DEFAULT 1048576 CHECK (chunk_size_bytes = 1048576),
  -- Structural max 5119 (AWS 5 GiB ceiling); config/runtime enforces tighter provider cap (e.g. 5114 for R2)
  chunks_per_part        INTEGER NOT NULL CHECK (chunks_per_part BETWEEN 5 AND 5119),
  -- BIGINT covers full unsigned u32 generation range 1..=4_294_967_295 without i32 overflow
  gen_id                 BIGINT NOT NULL CHECK (gen_id BETWEEN 1 AND 4294967295),
  gen_commitment         TEXT NOT NULL CHECK (gen_commitment ~ '^[0-9a-f]{64}$'),
  -- Exact 72 B = session_wrap_nonce[24] || session_wrapped_dek[48] under gen_kek with session_dek_aad
  -- Cleared to NULL once status enters terminal state ('published' or 'aborted')
  encrypted_dek          BYTEA,
  filename               TEXT NOT NULL CHECK (btrim(filename) <> ''),
  description            TEXT NOT NULL DEFAULT '',
  declared_mime_type     TEXT,
  resolved_mime_type     TEXT,
  reason                 TEXT NOT NULL DEFAULT '',
  total_size_bytes       BIGINT NOT NULL CHECK (total_size_bytes > 0),
  part_size_bytes        BIGINT NOT NULL CHECK (part_size_bytes >= 5242880),
  total_parts            INTEGER NOT NULL CHECK (total_parts BETWEEN 1 AND 10000),
  -- Sequential progress cursor (next expected 1-based part; equals total_parts + 1 when all uploaded)
  next_part_number       INTEGER NOT NULL DEFAULT 1,
  -- Fenced part lease preventing stale-attempt overwrite races
  in_flight_part         INTEGER CHECK (in_flight_part IS NULL OR in_flight_part BETWEEN 1 AND 10000),
  in_flight_attempt_id   UUID,
  in_flight_lease_epoch  BIGINT NOT NULL DEFAULT 0 CHECK (in_flight_lease_epoch >= 0),
  in_flight_until        TIMESTAMPTZ,
  -- Versioned 106-byte sha2::Sha256 SerializableState checkpoint (u16 BE version=1 || 104B state)
  -- Populated ONLY while 2 <= next_part_number <= total_parts; cleared on final part
  sha256_checkpoint      BYTEA CHECK (
    sha256_checkpoint IS NULL OR octet_length(sha256_checkpoint) = 106
  ),
  -- Finalized 64-char lowercase hex plaintext SHA-256 set unconditionally on part_number == total_parts
  computed_sha256        TEXT CHECK (
    computed_sha256 IS NULL OR computed_sha256 ~ '^[0-9a-f]{64}$'
  ),
  expected_sha256        TEXT CHECK (
    expected_sha256 IS NULL OR expected_sha256 ~ '^[0-9a-f]{64}$'
  ),
  status                 TEXT NOT NULL DEFAULT 'initializing' CHECK (
    status IN (
      'initializing',
      'open',
      'completing',
      'object_committed',
      'published',
      'abort_requested',
      'aborted'
    )
  ),
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at             TIMESTAMPTZ NOT NULL,
  -- Structural math invariants
  CHECK (part_size_bytes = chunks_per_part::BIGINT * chunk_size_bytes::BIGINT),
  CHECK (total_parts = (((total_size_bytes - 1) / part_size_bytes) + 1)::INTEGER),
  CHECK (next_part_number BETWEEN 1 AND total_parts + 1),
  -- Explicit IS NOT NULL checks avoiding SQL 3-valued logic traps
  CHECK (
    (status = 'initializing' AND s3_upload_id IS NULL AND next_part_number = 1)
    OR (status IN ('open', 'completing', 'object_committed', 'published') AND s3_upload_id IS NOT NULL)
    OR (status IN ('abort_requested', 'aborted'))
  ),
  CHECK (
    (status IN ('published', 'aborted') AND encrypted_dek IS NULL)
    OR (status NOT IN ('published', 'aborted') AND encrypted_dek IS NOT NULL AND octet_length(encrypted_dek) = 72)
  ),
  -- Fenced lease invariants: active lease permitted ONLY while status = 'open', bound to next_part_number,
  -- and requiring monotonic in_flight_lease_epoch > 0 while held (epoch is never cleared to NULL;
  -- explicit IS NOT NULL on in_flight_part avoids SQL 3-valued logic UNKNOWN passing CHECK)
  CHECK (
    (in_flight_part IS NULL AND in_flight_attempt_id IS NULL AND in_flight_until IS NULL)
    OR (
      status = 'open'
      AND in_flight_part IS NOT NULL
      AND in_flight_part = next_part_number
      AND in_flight_attempt_id IS NOT NULL
      AND in_flight_until IS NOT NULL
      AND in_flight_lease_epoch > 0
    )
  ),
  -- State-dependent digest & MIME invariants
  CHECK (sha256_checkpoint IS NULL OR computed_sha256 IS NULL),
  CHECK (
    (next_part_number = 1 AND sha256_checkpoint IS NULL AND computed_sha256 IS NULL AND resolved_mime_type IS NULL)
    OR (next_part_number BETWEEN 2 AND total_parts AND sha256_checkpoint IS NOT NULL AND computed_sha256 IS NULL AND resolved_mime_type IS NOT NULL)
    OR (next_part_number = total_parts + 1 AND computed_sha256 IS NOT NULL AND sha256_checkpoint IS NULL AND resolved_mime_type IS NOT NULL)
    OR (status IN ('abort_requested', 'aborted'))
  ),
  CHECK (
    status NOT IN ('completing', 'object_committed', 'published')
    OR (next_part_number = total_parts + 1 AND computed_sha256 IS NOT NULL AND resolved_mime_type IS NOT NULL)
  )
);

CREATE TABLE mcp.blob_upload_parts (
  upload_id         UUID NOT NULL REFERENCES mcp.blob_uploads(id) ON DELETE CASCADE,
  part_number       INTEGER NOT NULL CHECK (part_number BETWEEN 1 AND 10000),
  etag              TEXT NOT NULL CHECK (btrim(etag) <> ''),
  plaintext_bytes   BIGINT NOT NULL CHECK (plaintext_bytes > 0),
  ciphertext_bytes  BIGINT NOT NULL CHECK (ciphertext_bytes > 0),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (upload_id, part_number)
);

-- Authoritative RLS-independent publication check for reconciliation & sweeper ONLY.
-- Returns strictly BOOLEAN (zero metadata leakage); checks active AND soft-archived rows.
CREATE OR REPLACE FUNCTION mcp.check_file_published(
  p_file_id      UUID,
  p_external_uri TEXT
) RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM vault.files
    WHERE id = p_file_id
      AND external_uri = p_external_uri
  );
$$;

-- Narrowly scoped SECURITY DEFINER gate for with_user_tx() publication ONLY:
-- allows commit_staged_upload (running as lifecontext_user/lifecontext_vault with zero direct
-- mcp.* table grants) to verify under pg_advisory_xact_lock that the caller's upload row is
-- still strictly in status = 'object_committed' before inserting into vault.files.
CREATE OR REPLACE FUNCTION context.assert_upload_publishable(
  p_file_id      UUID,
  p_external_uri TEXT
) RETURNS BOOLEAN
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM mcp.blob_uploads
    WHERE user_id = context.acting_user_id()
      AND file_id = p_file_id
      AND ('store:' || store_name || '/v1/' || blob_id::text) = p_external_uri
      AND status = 'object_committed'
  );
$$;

REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM PUBLIC;
REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION context.assert_upload_publishable(UUID, TEXT) FROM PUBLIC;

-- Partial unique index: prevents duplicate live sessions per /u/{tok} while allowing retry if
-- initializing fails cleanly before open (marking aborted and releasing UploadCap reservation)
CREATE UNIQUE INDEX uq_mcp_blob_uploads_cap_hash
  ON mcp.blob_uploads (capability_token_hash)
  WHERE capability_token_hash IS NOT NULL AND status <> 'aborted';

CREATE INDEX idx_mcp_blob_uploads_user_active
  ON mcp.blob_uploads (user_id, created_at DESC)
  WHERE status IN ('initializing', 'open', 'completing', 'object_committed');

CREATE INDEX idx_mcp_blob_uploads_sweeper
  ON mcp.blob_uploads (status, expires_at, updated_at)
  WHERE status NOT IN ('published', 'aborted');

-- Update static role object grants helper to include Migration 14 objects
-- while keeping lifecontext_user/lifecontext_vault at ZERO grants on mcp.*
-- and ZERO grant on mcp.check_file_published.
CREATE OR REPLACE FUNCTION context.grant_static_roles()
RETURNS VOID
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, vault, mcp, ingest AS $$
BEGIN
  -- 1. Runtime proxy role: lifecontext_mcp (ZERO USAGE on context and vault!)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    REVOKE ALL ON SCHEMA context, vault FROM lifecontext_mcp;
    REVOKE ALL ON FUNCTION context.assert_upload_publishable(UUID, TEXT) FROM lifecontext_mcp;

    GRANT USAGE ON SCHEMA mcp, ingest TO lifecontext_mcp;

    REVOKE ALL ON TABLE mcp.users_ro, mcp.user_identities, mcp.user_invites FROM lifecontext_mcp;
    GRANT SELECT ON mcp.users_ro, mcp.user_identities, mcp.user_invites TO lifecontext_mcp;

    GRANT SELECT, INSERT, UPDATE, DELETE ON
      mcp.refresh_tokens,
      mcp.oauth_clients,
      mcp.blob_uploads,
      mcp.blob_upload_parts
    TO lifecontext_mcp;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sources, ingest.imap_cursors TO lifecontext_mcp;

    REVOKE ALL ON TABLE ingest.audit_log FROM lifecontext_mcp;
    GRANT SELECT, INSERT ON ingest.audit_log TO lifecontext_mcp;

    REVOKE ALL ON TABLE ingest.email_triage FROM lifecontext_mcp;
    GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO lifecontext_mcp;

    GRANT EXECUTE ON FUNCTION
      mcp.bind_legacy_issuer(TEXT),
      mcp.touch_identity_login(TEXT, TEXT, TEXT),
      mcp.redeem_invite(BYTEA, TEXT, TEXT, TEXT),
      mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[]),
      mcp.check_file_published(UUID, TEXT)
    TO lifecontext_mcp;
  END IF;

  -- 2. Base user capability role: lifecontext_user (ZERO USAGE on vault, mcp, ingest; ZERO grants on context.users)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_user') THEN
    REVOKE ALL ON SCHEMA vault, mcp, ingest FROM lifecontext_user;
    REVOKE ALL ON TABLE context.users FROM lifecontext_user;
    REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM lifecontext_user;
    REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM lifecontext_user;

    GRANT USAGE ON SCHEMA context TO lifecontext_user;

    REVOKE ALL ON TABLE context.items, context.circles, context.audit_log, context.user_directory FROM lifecontext_user;
    GRANT SELECT, INSERT, UPDATE ON context.items, context.circles TO lifecontext_user;
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      context.circle_members,
      context.item_members,
      context.item_circles,
      context.item_links
    TO lifecontext_user;
    GRANT SELECT ON
      context.audit_log,
      context.active_items,
      context.catalog,
      context.expiring_soon,
      context.recent_changes,
      context.item_versions,
      context.user_directory
    TO lifecontext_user;

    GRANT EXECUTE ON FUNCTION
      context.acting_user_id(),
      context.acting_user(),
      context.acting_role(),
      context.my_can_access_vault(),
      context.my_is_admin(),
      context.my_is_enabled(),
      context.user_exists(TEXT),
      context.resolve_user_id(TEXT),
      context.whoami(),
      context.my_circles(),
      context.search(TEXT, TEXT, TEXT[], BOOLEAN, INTEGER),
      context.role_rank(TEXT),
      context.my_circle_access(TEXT),
      context.my_circle_access_any(TEXT),
      context.my_circle_role(TEXT),
      context.my_circle_member_exists(TEXT),
      context.my_item_access(UUID),
      context.my_item_access_name(UUID),
      context.my_item_from_version(UUID),
      context.my_secret_from_version(UUID),
      context.my_item_added_at(UUID),
      context.item_current_space(UUID),
      context.revoke_user_sessions(UUID),
      context.admin_list_users(),
      context.admin_create_user(TEXT, TEXT, BOOLEAN, BOOLEAN),
      context.admin_update_user(UUID, TEXT, BOOLEAN, BOOLEAN, BOOLEAN, TEXT),
      context.admin_create_invite(BYTEA, UUID, TEXT[], INTEGER),
      context.admin_revoke_invite(UUID),
      context.admin_unlink_identity(UUID, TEXT, TEXT),
      context.assert_upload_publishable(UUID, TEXT)
    TO lifecontext_user;
  END IF;

  -- 3. Vault capability role: lifecontext_vault (inherits lifecontext_user + vault.*)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_vault') THEN
    REVOKE ALL ON SCHEMA mcp, ingest FROM lifecontext_vault;
    REVOKE ALL ON TABLE context.users FROM lifecontext_vault;
    REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM lifecontext_vault;
    REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM lifecontext_vault;

    GRANT USAGE ON SCHEMA vault TO lifecontext_vault;

    REVOKE ALL ON TABLE vault.secrets, vault.files, vault.secret_versions FROM lifecontext_vault;
    GRANT SELECT, INSERT, UPDATE ON vault.secrets, vault.files TO lifecontext_vault;
    GRANT SELECT ON vault.active_files, vault.secret_versions TO lifecontext_vault;
    GRANT EXECUTE ON FUNCTION vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]) TO lifecontext_vault;
    GRANT EXECUTE ON FUNCTION context.assert_upload_publishable(UUID, TEXT) TO lifecontext_vault;
  END IF;
END;
$$;

REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;

-- Re-apply static role grants when static roles already exist.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    PERFORM context.grant_static_roles();
  END IF;
END
$$;
