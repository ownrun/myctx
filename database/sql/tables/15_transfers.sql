-- Uploads in progress and single-use links.

CREATE TABLE mcp.blob_uploads (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  file_id uuid DEFAULT uuidv7() NOT NULL UNIQUE,
  user_id uuid NOT NULL REFERENCES context.users (id) ON DELETE RESTRICT,
  actor text NOT NULL CHECK (btrim(actor) <> ''),
  -- The document to attach the file to, and the version it replaces. Both can be empty.
  document_id uuid,
  replace_file_id uuid,
  -- Empty for the personal space, whose name can change before the upload ends.
  space context.space_name,
  prefix context.record_prefix DEFAULT '' NOT NULL,
  capability_token_hash context.token_hash,
  store_name context.store_name NOT NULL,
  store_id uuid NOT NULL,
  blob_id uuid NOT NULL UNIQUE,
  s3_key text NOT NULL CHECK (btrim(s3_key) <> ''),
  s3_upload_id text CHECK (s3_upload_id IS NULL OR btrim(s3_upload_id) <> ''),
  s3_etag text,
  chunks_per_part integer NOT NULL CHECK (chunks_per_part >= 5 AND chunks_per_part <= 5119),
  gen_id bigint NOT NULL CHECK (gen_id >= 1 AND gen_id <= '4294967295'::bigint),
  gen_commitment context.generation_commitment NOT NULL,
  encrypted_dek bytea,
  filename context.upload_filename NOT NULL,
  description context.document_body DEFAULT '' NOT NULL,
  declared_mime_type context.mime_type,
  resolved_mime_type context.mime_type,
  reason context.audit_reason NOT NULL,
  total_size_bytes bigint NOT NULL CHECK (total_size_bytes > 0),
  part_size_bytes bigint NOT NULL CHECK (part_size_bytes >= 5242880),
  total_parts integer NOT NULL CHECK (total_parts >= 1 AND total_parts <= 10000),
  next_part_number integer DEFAULT 1 NOT NULL,
  in_flight_part integer CHECK (in_flight_part IS NULL OR in_flight_part >= 1 AND in_flight_part <= 10000),
  in_flight_attempt_id uuid,
  in_flight_lease_epoch bigint DEFAULT 0 NOT NULL CHECK (in_flight_lease_epoch >= 0),
  in_flight_until timestamptz,
  sha256_checkpoint bytea CHECK (sha256_checkpoint IS NULL OR octet_length(sha256_checkpoint) = 106),
  computed_sha256 context.sha256_hex,
  expected_sha256 context.sha256_hex,
  status context.multipart_upload_status DEFAULT 'initializing' NOT NULL,
  created_at timestamptz DEFAULT now() NOT NULL,
  updated_at timestamptz DEFAULT now() NOT NULL,
  expires_at timestamptz NOT NULL,
  agent_id context.agent_id,
  sensitive boolean DEFAULT FALSE NOT NULL,
  declaration_digest bytea,
  -- The description for a sensitive file, encrypted. Then description is empty.
  sealed_description context.sealed_value,
  -- The title, tags, dates and search aliases for a new file.
  details jsonb DEFAULT '{}' NOT NULL,
  -- The version with these contents, once it exists. It is not file_id if the file had the same contents before.
  published_version_id uuid,
  CONSTRAINT blob_uploads_sealed CHECK (CASE WHEN sensitive THEN description = '' ELSE sealed_description IS NULL END),
  CONSTRAINT blob_uploads_check CHECK (part_size_bytes = (chunks_per_part::bigint * 1048576)),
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
  )
);
CREATE INDEX idx_mcp_blob_uploads_sweeper ON mcp.blob_uploads (status, expires_at, updated_at)
WHERE status NOT IN ('published', 'aborted');
CREATE INDEX idx_mcp_blob_uploads_user_active ON mcp.blob_uploads (user_id, created_at DESC)
WHERE status IN ('initializing', 'open', 'completing', 'object_committed');
CREATE UNIQUE INDEX uq_mcp_blob_uploads_cap_hash ON mcp.blob_uploads (capability_token_hash)
WHERE capability_token_hash IS NOT NULL AND status <> 'aborted';

CREATE TABLE mcp.blob_upload_parts (
  upload_id uuid NOT NULL REFERENCES mcp.blob_uploads (id) ON DELETE CASCADE,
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
  digest context.token_hash PRIMARY KEY,
  owner_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  kind context.file_link_kind NOT NULL,
  -- A version to download or to replace, or a document to attach a new file to. Empty for a file on its own.
  target_id uuid,
  payload jsonb NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  failures smallint DEFAULT 0 NOT NULL CHECK (failures >= 0),
  outcome context.upload_outcome,
  attempt uuid UNIQUE,
  lease_until timestamptz,
  CONSTRAINT file_links_check CHECK (expires_at > issued_at),
  CONSTRAINT file_links_check2 CHECK (outcome IS NULL OR kind = 'upload' AND attempt IS NULL),
  CONSTRAINT file_links_check3 CHECK ((attempt IS NULL) = (lease_until IS NULL)),
  CONSTRAINT file_links_check4 CHECK (attempt IS NULL OR kind = 'upload'),
  CONSTRAINT file_links_target CHECK (target_id IS NOT NULL OR kind = 'upload')
);
CREATE INDEX file_links_owner ON mcp.file_links (owner_id, issued_at);
CREATE INDEX file_links_expiry ON mcp.file_links (expires_at);
ALTER TABLE mcp.file_links ENABLE ROW LEVEL SECURITY;

-- Redemption and eviction must not refund the rolling rate budget.
CREATE TABLE mcp.link_issues (
  owner_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  upload boolean NOT NULL,
  issued_at timestamptz NOT NULL
);
CREATE INDEX link_issues_owner ON mcp.link_issues (owner_id, upload, issued_at);
CREATE INDEX link_issues_time ON mcp.link_issues (issued_at);
ALTER TABLE mcp.link_issues ENABLE ROW LEVEL SECURITY;

CREATE TABLE mcp.setup_drafts (
  digest context.token_hash PRIMARY KEY,
  owner_id uuid NOT NULL REFERENCES context.users (id) ON DELETE CASCADE,
  payload jsonb NOT NULL,
  issued_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  CONSTRAINT setup_drafts_check CHECK (expires_at > issued_at)
);
CREATE INDEX setup_drafts_owner ON mcp.setup_drafts (owner_id, issued_at);
CREATE INDEX setup_drafts_expiry ON mcp.setup_drafts (expires_at);
ALTER TABLE mcp.setup_drafts ENABLE ROW LEVEL SECURITY;
