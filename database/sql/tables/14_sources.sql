-- Mailboxes and Paperless servers that people connected.

-- The server works on sources as the person who owns them. Its own login has no direct access.
CREATE TABLE ingest.sources (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  aad_owner text NOT NULL,
  name text NOT NULL CHECK (btrim(name) <> '' AND char_length(name) <= 120),
  kind text NOT NULL CHECK (kind ~ '^[a-z][a-z0-9_]*$'),
  config jsonb NOT NULL CHECK (jsonb_typeof(config) = 'object'),
  credentials_enc bytea NOT NULL CHECK (octet_length(credentials_enc) > 0),
  credentials_nonce bytea NOT NULL CHECK (octet_length(credentials_nonce) = 12),
  key_version smallint DEFAULT 1 NOT NULL CHECK (key_version >= 1),
  enabled boolean DEFAULT true NOT NULL,
  last_sync_at timestamptz,
  last_success_at timestamptz,
  next_sync_at timestamptz,
  last_sync_count integer DEFAULT 0 NOT NULL CHECK (last_sync_count >= 0),
  consecutive_errors smallint DEFAULT 0 NOT NULL CHECK (consecutive_errors >= 0),
  last_error text,
  created_at timestamptz DEFAULT now() NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  owner_user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE RESTRICT,
  CONSTRAINT chk_ingest_sources_aad_owner_non_empty CHECK (btrim(aad_owner) <> ''),
  CONSTRAINT chk_ingest_sources_key_version CHECK (key_version IN (1, 2)),
  CONSTRAINT chk_ingest_sources_kind CHECK (kind IN ('imap', 'paperless'))
);
CREATE INDEX idx_ingest_sources_due ON ingest.sources (next_sync_at NULLS FIRST) WHERE enabled;
CREATE UNIQUE INDEX uq_ingest_sources_owner_name ON ingest.sources (owner_user_id, lower(name));
ALTER TABLE ingest.sources ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.sources IS
'Per-user connected ingestion sources (IMAP, Paperless) with AES-256-GCM encrypted credentials. Keyed by owner_user_id -> context.users(id); aad_owner stores immutable AAD owner string (legacy slug or owner_user_id::text) so ciphertexts survive username renames with zero re-encryption. Row rules limit access to the owner.';

-- One server at a time syncs a source.
CREATE TABLE ingest.sync_claims (
  source_id uuid PRIMARY KEY REFERENCES ingest.sources (id) ON DELETE CASCADE,
  ticket uuid NOT NULL,
  expires_at timestamptz NOT NULL
);
ALTER TABLE ingest.sync_claims ENABLE ROW LEVEL SECURITY;

CREATE TABLE ingest.imap_cursors (
  source_id uuid NOT NULL REFERENCES ingest.sources (id) ON DELETE CASCADE,
  folder text NOT NULL,
  uidvalidity bigint NOT NULL CHECK (uidvalidity >= 0),
  last_uid bigint NOT NULL CHECK (last_uid >= 0),
  updated_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (source_id, folder),
  CONSTRAINT imap_cursors_folder_check CHECK (
    folder <> '' AND folder = btrim(folder) AND char_length(folder) <= 200 AND folder !~ '[[:cntrl:]]'
  )
);
ALTER TABLE ingest.imap_cursors ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.imap_cursors IS
'Incremental IMAP UIDVALIDITY + last synced UID watermarks per (source_id, folder).';

CREATE TABLE ingest.email_triage (
  source_id uuid NOT NULL REFERENCES ingest.sources (id) ON DELETE CASCADE,
  external_key text NOT NULL,
  status text DEFAULT 'dismissed' NOT NULL CHECK (status = 'dismissed'),
  dismissed_at timestamptz DEFAULT now() NOT NULL,
  owner_user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE RESTRICT,
  PRIMARY KEY (source_id, external_key),
  CONSTRAINT chk_ingest_triage_external_key CHECK (
    external_key ~ '^email:[0-9a-f]{32}:[0-9a-f]{24}$'
    AND external_key ~~ (('email:' || replace(source_id::text, '-', '')) || ':%')
    OR external_key ~ '^paperless:[0-9a-f]{32}:[0-9]{1,12}$'
    AND external_key ~~ (('paperless:' || replace(source_id::text, '-', '')) || ':%')
  )
);
CREATE INDEX idx_ingest_email_triage_owner_key ON ingest.email_triage (owner_user_id, external_key);
CREATE INDEX idx_ingest_email_triage_owner_source ON ingest.email_triage (owner_user_id, source_id);
ALTER TABLE ingest.email_triage ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.email_triage IS
'Per-user hash-only triage state (dismissed/skipped feed items). Stores only source-bound email:<source32>:<hash24> or paperless:<source32>:<doc_id> keys (zero subject, sender, title, or body). Row rules limit access to the owner.';

CREATE TABLE ingest.audit_log (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at timestamptz DEFAULT now() NOT NULL,
  owner_role text NOT NULL,
  source_id uuid,
  action text NOT NULL CHECK (btrim(action) <> ''),
  actor text NOT NULL CHECK (btrim(actor) <> ''),
  auth_key_id text,
  session_jti text,
  enc_key_id text,
  details jsonb DEFAULT '{}' NOT NULL CHECK (jsonb_typeof(details) = 'object'),
  owner_user_id uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  CONSTRAINT chk_ingest_audit_log_non_empty CHECK (length(btrim(action)) > 0 AND length(btrim(actor)) > 0)
);
CREATE INDEX idx_ingest_audit_log_owner ON ingest.audit_log (owner_role, occurred_at DESC);
CREATE INDEX idx_ingest_audit_log_owner_user_id ON ingest.audit_log (owner_user_id, occurred_at DESC);
CREATE INDEX idx_ingest_audit_log_source ON ingest.audit_log (source_id, occurred_at DESC)
WHERE source_id IS NOT null;
ALTER TABLE ingest.audit_log ENABLE ROW LEVEL SECURITY;
COMMENT ON TABLE ingest.audit_log IS
'Append-only audit log for /sources authentication, source mutations, and sync runs with non-secret key/session attribution. The server can only add entries; never logs passwords, cookies, or ciphertext.';
