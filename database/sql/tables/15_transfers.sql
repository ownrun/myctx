-- Uploads in progress and single-use links.

CREATE TABLE mcp.blob_uploads (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  file_id uuid DEFAULT uuidv7() NOT NULL UNIQUE,
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE RESTRICT,
  actor text NOT NULL CHECK (btrim(actor) <> ''),
  document_id uuid NOT NULL,
  replace_file_id uuid,
  capability_token_hash bytea CHECK (capability_token_hash IS NULL OR octet_length(capability_token_hash) = 32),
  store_name text NOT NULL CHECK (store_name ~ '^[a-z][a-z0-9_]{0,31}$'),
  store_id uuid NOT NULL,
  blob_id uuid NOT NULL UNIQUE,
  s3_key text NOT NULL CHECK (btrim(s3_key) <> ''),
  s3_upload_id text CHECK (s3_upload_id IS NULL OR btrim(s3_upload_id) <> ''),
  s3_etag text,
  upload_mode text NOT NULL CHECK (upload_mode = 'proxied'),
  encryption_mode text NOT NULL CHECK (encryption_mode = 'encrypted'),
  format_version smallint DEFAULT 2 NOT NULL CHECK (format_version = 2),
  chunk_size_bytes integer DEFAULT 1048576 NOT NULL CHECK (chunk_size_bytes = 1048576),
  chunks_per_part integer NOT NULL CHECK (chunks_per_part >= 5 AND chunks_per_part <= 5119),
  gen_id bigint NOT NULL CHECK (gen_id >= 1 AND gen_id <= '4294967295'::bigint),
  gen_commitment text NOT NULL CHECK (gen_commitment ~ '^[0-9a-f]{64}$'),
  encrypted_dek bytea,
  filename text NOT NULL,
  description text DEFAULT '' NOT NULL,
  declared_mime_type text,
  resolved_mime_type text,
  reason text DEFAULT '' NOT NULL,
  total_size_bytes bigint NOT NULL CHECK (total_size_bytes > 0),
  part_size_bytes bigint NOT NULL CHECK (part_size_bytes >= 5242880),
  total_parts integer NOT NULL CHECK (total_parts >= 1 AND total_parts <= 10000),
  next_part_number integer DEFAULT 1 NOT NULL,
  in_flight_part integer CHECK (in_flight_part IS NULL OR in_flight_part >= 1 AND in_flight_part <= 10000),
  in_flight_attempt_id uuid,
  in_flight_lease_epoch bigint DEFAULT 0 NOT NULL CHECK (in_flight_lease_epoch >= 0),
  in_flight_until timestamptz,
  sha256_checkpoint bytea CHECK (sha256_checkpoint IS NULL OR octet_length(sha256_checkpoint) = 106),
  computed_sha256 text CHECK (computed_sha256 IS NULL OR computed_sha256 ~ '^[0-9a-f]{64}$'),
  expected_sha256 text CHECK (expected_sha256 IS NULL OR expected_sha256 ~ '^[0-9a-f]{64}$'),
  status text DEFAULT 'initializing' NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  expires_at timestamptz NOT NULL,
  agent_id text,
  is_secret boolean DEFAULT false NOT NULL,
  declaration_digest bytea,
  CONSTRAINT blob_uploads_check CHECK (part_size_bytes = (chunks_per_part::bigint * chunk_size_bytes::bigint)),
  CONSTRAINT blob_uploads_check1 CHECK (total_parts = ((total_size_bytes - 1) / part_size_bytes + 1)::integer),
  CONSTRAINT blob_uploads_check2 CHECK (next_part_number >= 1 AND next_part_number <= (total_parts + 1)),
  CONSTRAINT blob_uploads_check3 CHECK (
    status = 'initializing' AND s3_upload_id IS NULL AND next_part_number = 1
    OR (status IN ('open', 'completing', 'object_committed', 'published')) AND s3_upload_id IS NOT NULL
    OR (status IN ('abort_requested', 'aborted'))
  ),
  CONSTRAINT blob_uploads_check4 CHECK (
    (status IN ('published', 'aborted')) AND encrypted_dek IS NULL
    OR (status NOT IN ('published', 'aborted'))
        AND encrypted_dek IS NOT NULL
        AND octet_length(encrypted_dek) = 72
  ),
  CONSTRAINT blob_uploads_check5 CHECK (
    in_flight_part IS NULL AND in_flight_attempt_id IS NULL AND in_flight_until IS NULL
    OR status = 'open'
        AND in_flight_part IS NOT NULL
        AND in_flight_part = next_part_number
        AND in_flight_attempt_id IS NOT NULL
        AND in_flight_until IS NOT NULL
        AND in_flight_lease_epoch > 0
  ),
  CONSTRAINT blob_uploads_check6 CHECK (sha256_checkpoint IS NULL OR computed_sha256 IS NULL),
  CONSTRAINT blob_uploads_check7 CHECK (
    next_part_number = 1
        AND sha256_checkpoint IS NULL
        AND computed_sha256 IS NULL
        AND resolved_mime_type IS NULL
    OR next_part_number >= 2
        AND next_part_number <= total_parts
        AND sha256_checkpoint IS NOT NULL
        AND computed_sha256 IS NULL
        AND resolved_mime_type IS NOT NULL
    OR next_part_number = (total_parts + 1)
        AND computed_sha256 IS NOT NULL
        AND sha256_checkpoint IS NULL
        AND resolved_mime_type IS NOT NULL
    OR (status IN ('abort_requested', 'aborted'))
  ),
  CONSTRAINT blob_uploads_check8 CHECK (
    (status NOT IN ('completing', 'object_committed', 'published'))
    OR next_part_number = (total_parts + 1) AND computed_sha256 IS NOT NULL AND resolved_mime_type IS NOT NULL
  ),
  CONSTRAINT blob_uploads_status_check CHECK (
    status IN ('initializing', 'open', 'completing', 'object_committed', 'published', 'abort_requested', 'aborted')
  ),
  CONSTRAINT blob_uploads_filename_check CHECK (
    filename <> ''
    AND filename = btrim(filename)
    AND char_length(filename) <= 200
    AND filename !~ '[[:cntrl:]]'
  )
);
CREATE INDEX idx_mcp_blob_uploads_sweeper ON mcp.blob_uploads (status, expires_at, updated_at)
  WHERE status NOT IN ('published', 'aborted');
CREATE INDEX idx_mcp_blob_uploads_user_active ON mcp.blob_uploads (user_id, created_at DESC)
  WHERE status IN ('initializing', 'open', 'completing', 'object_committed');
CREATE UNIQUE INDEX uq_mcp_blob_uploads_cap_hash ON mcp.blob_uploads (capability_token_hash)
  WHERE capability_token_hash IS NOT NULL AND status <> 'aborted';

CREATE TABLE mcp.blob_upload_parts (
  upload_id uuid NOT NULL REFERENCES mcp.blob_uploads(id) ON DELETE CASCADE,
  part_number integer NOT NULL CHECK (part_number >= 1 AND part_number <= 10000),
  etag text NOT NULL CHECK (btrim(etag) <> ''),
  plaintext_bytes bigint NOT NULL CHECK (plaintext_bytes > 0),
  ciphertext_bytes bigint NOT NULL CHECK (ciphertext_bytes > 0),
  created_at timestamptz DEFAULT now() NOT NULL,
  PRIMARY KEY (upload_id, part_number)
);

-- Anonymous endpoints present high-entropy tokens. Keep only their digests.
-- Entry points below own the rows. No runtime role can enumerate link data.
CREATE TABLE mcp.file_links (
  digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
  owner_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN ('download', 'secret', 'upload')),
  target_id uuid NOT NULL,
  payload jsonb NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  activation bytea,
  failures smallint DEFAULT 0 NOT NULL CHECK (failures >= 0),
  outcome text CHECK (outcome IN ('published', 'multipart', 'exhausted')),
  attempt uuid UNIQUE,
  lease_until timestamptz,
  CONSTRAINT file_links_check CHECK (expires_at > issued_at),
  CONSTRAINT file_links_check1 CHECK (kind = 'download' AND octet_length(activation) = 32 OR activation IS NULL),
  CONSTRAINT file_links_check2 CHECK (outcome IS NULL OR kind = 'upload' AND attempt IS NULL),
  CONSTRAINT file_links_check3 CHECK ((attempt IS NULL) = (lease_until IS NULL)),
  CONSTRAINT file_links_check4 CHECK (attempt IS NULL OR kind = 'upload')
);
CREATE INDEX file_links_owner ON mcp.file_links (owner_id, issued_at);
CREATE INDEX file_links_expiry ON mcp.file_links (expires_at);
ALTER TABLE mcp.file_links ENABLE ROW LEVEL SECURITY;

-- Redemption and eviction must not refund the rolling rate budget.
CREATE TABLE mcp.link_issues (
  owner_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  upload boolean NOT NULL,
  issued_at timestamptz NOT NULL
);
CREATE INDEX link_issues_owner ON mcp.link_issues (owner_id, upload, issued_at);
CREATE INDEX link_issues_time ON mcp.link_issues (issued_at);
ALTER TABLE mcp.link_issues ENABLE ROW LEVEL SECURITY;

CREATE TABLE mcp.setup_drafts (
  digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
  owner_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  payload jsonb NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  CONSTRAINT setup_drafts_check CHECK (expires_at > issued_at)
);
CREATE INDEX setup_drafts_owner ON mcp.setup_drafts (owner_id, issued_at);
CREATE INDEX setup_drafts_expiry ON mcp.setup_drafts (expires_at);
ALTER TABLE mcp.setup_drafts ENABLE ROW LEVEL SECURITY;
