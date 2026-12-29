-- The versions of records, the contents of files, and the text of their pages.

-- The bytes of files, once for each SHA-256. Only this table knows where they are:
-- at an address in one of the configured stores or, for older files, in the database.
CREATE TABLE context.blobs (
  sha256 context.sha256_hex PRIMARY KEY,
  size_bytes bigint CHECK (size_bytes >= 0),
  uri text UNIQUE CHECK (uri ~ '^(store:|blob:sha256/)'),
  data bytea CHECK (octet_length(data) <= 26214400),
  created_at timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT blobs_one_place CHECK (num_nonnulls(uri, data) = 1)
);
ALTER TABLE context.blobs ENABLE ROW LEVEL SECURITY;

-- One row is one version, and what it holds never changes. Every saved change of a record adds one, except a change of
-- only its prefix. If the contents of a file did not change, the new version points to the same ones. Pages and chunks
-- use the ID of a version.
-- The version without replaced_at is the current one.
CREATE TABLE context.record_versions (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  record_id uuid NOT NULL,
  kind context.record_kind NOT NULL,
  version integer NOT NULL CHECK (version >= 1),
  -- The title and text of a document, the name and description of a file, as they were then. Old ones
  -- can break rules that came later, so these have no type.
  title text NOT NULL,
  body text NOT NULL,
  -- Empty in old versions of a file, from the time when only new contents made a version.
  tags text[],
  starts_on timestamptz,
  ends_on timestamptz,
  -- Only for a file. external_uri is a link to another system. A file has it, contents or both.
  checksum context.sha256_hex REFERENCES context.blobs (sha256),
  external_uri text CHECK (btrim(external_uri) <> '' AND external_uri !~ '^(store|blob):'),
  mime_type context.mime_type,
  size_bytes bigint CHECK (size_bytes >= 0),
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  actor_app text,
  change_reason context.audit_reason,
  created_at timestamptz DEFAULT now() NOT NULL,
  replaced_at timestamptz,
  purge_at timestamptz,
  -- The text or description of a sensitive record, encrypted. Then body is empty.
  sealed context.sealed_value,
  CONSTRAINT record_versions_record FOREIGN KEY (record_id, kind) REFERENCES context.records (id, kind)
  ON DELETE CASCADE,
  CONSTRAINT record_versions_number UNIQUE (record_id, version),
  -- Lets a page or chunk name only the record of its version.
  CONSTRAINT record_versions_id_record UNIQUE (id, record_id),
  CONSTRAINT record_versions_contents CHECK (
    CASE kind
      WHEN 'document' THEN num_nonnulls(checksum, external_uri, mime_type, size_bytes) = 0
      ELSE mime_type IS NOT NULL AND num_nonnulls(checksum, external_uri) > 0
    END
  ),
  CONSTRAINT record_versions_details CHECK (
    tags IS NOT NULL OR kind = 'file' AND replaced_at IS NOT NULL AND num_nonnulls(starts_on, ends_on) = 0
  ),
  -- The current version cannot go to the trash alone.
  CONSTRAINT record_versions_trash CHECK (purge_at IS NULL OR replaced_at IS NOT NULL),
  CONSTRAINT record_versions_sealed CHECK (sealed IS NULL OR body = '')
);
CREATE UNIQUE INDEX record_versions_current ON context.record_versions (record_id) WHERE replaced_at IS NULL;
CREATE INDEX record_versions_checksum ON context.record_versions (checksum) WHERE checksum IS NOT NULL;
CREATE INDEX record_versions_due ON context.record_versions (purge_at) WHERE purge_at IS NOT NULL;
ALTER TABLE context.record_versions ENABLE ROW LEVEL SECURITY;

-- A text file is stored as one page and can be very long. Keep the words of
-- each part, so an excerpt reads only the part that matches best.
CREATE TABLE context.record_pages (
  version_id uuid NOT NULL,
  record_id uuid NOT NULL,
  extractor integer NOT NULL CHECK (extractor > 0),
  page_no context.page_number NOT NULL,
  body text NOT NULL CHECK (octet_length(body) <= 2097152),
  terms tsvector DEFAULT '' NOT NULL,
  sections tsvector[],
  PRIMARY KEY (version_id, extractor, page_no),
  CONSTRAINT record_pages_version FOREIGN KEY (version_id, record_id)
  REFERENCES context.record_versions (id, record_id) ON DELETE CASCADE
);
CREATE INDEX record_pages_record ON context.record_pages (record_id);
CREATE INDEX record_pages_terms ON context.record_pages USING gin (terms);
ALTER TABLE context.record_pages ENABLE ROW LEVEL SECURITY;
