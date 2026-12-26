-- Files attached to documents, and the text of their pages.

-- Ordinary file reads, metadata, page search and previously issued links all
-- pass through vault.files RLS. Only the Console can change classification.
-- A row remains the exact file a link or approval addressed. The first
-- row's id identifies the attachment. Never infer prior replacements by name.
CREATE TABLE vault.files (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  document_id uuid NOT NULL REFERENCES context.documents (id),
  filename text NOT NULL,
  description text DEFAULT '' NOT NULL,
  mime_type text DEFAULT '' NOT NULL CHECK (mime_type ~ '^[a-z0-9][a-z0-9.+_-]*/[a-z0-9][a-z0-9.+_-]*$'),
  external_uri text CHECK (external_uri IS NULL OR btrim(external_uri) <> ''),
  size_bytes integer GENERATED ALWAYS AS (octet_length(data)) STORED,
  checksum text DEFAULT '' NOT NULL,
  data bytea CHECK (data IS NULL OR octet_length(data) <= 26214400),
  archived_at timestamptz,
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  external_size_bytes bigint CHECK (external_size_bytes IS NULL OR external_size_bytes >= 0),
  is_secret boolean DEFAULT FALSE NOT NULL,
  attachment_id uuid,
  revision integer DEFAULT 1 NOT NULL,
  superseded boolean DEFAULT FALSE NOT NULL,
  CONSTRAINT files_check CHECK (data IS NOT NULL OR external_uri IS NOT NULL),
  CONSTRAINT attachment_revision CHECK (
    (attachment_id IS NULL AND revision = 1 OR attachment_id IS NOT NULL AND revision > 1 AND attachment_id <> id)
    AND (NOT superseded OR archived_at IS NOT NULL)
  ),
  CONSTRAINT files_filename_check CHECK (
    filename <> ''
    AND filename = btrim(filename)
    AND char_length(filename) <= 1024
    AND filename !~ '[[:cntrl:]]'
  )
);
CREATE INDEX idx_vault_files_document ON vault.files (document_id) WHERE archived_at IS NULL;
CREATE UNIQUE INDEX uq_vault_files_document_uri ON vault.files (document_id, external_uri)
WHERE external_uri IS NOT NULL AND archived_at IS NULL;
CREATE INDEX secret_files_document ON vault.files (document_id) WHERE is_secret;
CREATE UNIQUE INDEX attachment_revisions ON vault.files (coalesce(attachment_id, id), revision);
CREATE UNIQUE INDEX attachment_head ON vault.files (coalesce(attachment_id, id)) WHERE NOT superseded;
ALTER TABLE vault.files ENABLE ROW LEVEL SECURITY;
COMMENT ON COLUMN vault.files.external_size_bytes IS
'Plaintext byte length for externally stored blobs (blob:sha256/* and store:<name>/v1/*); NULL for inline BYTEA or pre-migration external rows.';

-- A text file is stored as one page and can be very long. Keep the words of
-- each part, so an excerpt reads only the part that matches best.
CREATE TABLE vault.file_pages (
  file_id uuid NOT NULL REFERENCES vault.files (id) ON DELETE CASCADE,
  checksum text NOT NULL,
  extractor integer NOT NULL CHECK (extractor > 0),
  page_no integer NOT NULL CHECK (page_no >= 1 AND page_no <= 100),
  body text NOT NULL CHECK (octet_length(body) <= 2097152),
  terms tsvector DEFAULT '' NOT NULL,
  sections tsvector[],
  PRIMARY KEY (file_id, checksum, extractor, page_no)
);
CREATE INDEX file_pages_terms ON vault.file_pages USING gin (terms);
ALTER TABLE vault.file_pages ENABLE ROW LEVEL SECURITY;
