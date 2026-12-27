-- Files and secret fields of documents, the contents of files, and the text of their pages.

-- The bytes of files, once for each SHA-256. Only this table knows where they are:
-- at an address in one of the configured stores or, for older files, in the database.
CREATE TABLE vault.blobs (
  sha256 context.sha256_hex PRIMARY KEY,
  size_bytes bigint CHECK (size_bytes >= 0),
  uri text UNIQUE CHECK (uri ~ '^(store:|blob:sha256/)'),
  data bytea CHECK (octet_length(data) <= 26214400),
  created_at timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT blobs_one_place CHECK (num_nonnulls(uri, data) = 1)
);
ALTER TABLE vault.blobs ENABLE ROW LEVEL SECURITY;

-- A file or a secret field of a document. Access, protection and removal belong to it, and so apply
-- to all its versions. The name of a file belongs to the version, because each upload has its own.
CREATE TABLE vault.entries (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  document_id uuid NOT NULL REFERENCES context.documents (id),
  kind context.entry_kind NOT NULL,
  name text,
  is_secret boolean DEFAULT FALSE NOT NULL,
  archived_at timestamptz,
  CONSTRAINT entries_kind CHECK (
    CASE kind WHEN 'file' THEN name IS NULL WHEN 'field' THEN name IS NOT NULL AND is_secret ELSE FALSE END
  ),
  -- Lets a version point only to an entry of its own kind.
  CONSTRAINT entries_id_kind UNIQUE (id, kind)
);
CREATE INDEX entries_document ON vault.entries (document_id);
-- An assistant asks for a field by its name.
CREATE UNIQUE INDEX entries_field_name ON vault.entries (document_id, name) WHERE archived_at IS NULL;
ALTER TABLE vault.entries ENABLE ROW LEVEL SECURITY;

-- One row is one version, and it never changes. Links, page text and approvals use its ID.
-- The version without replaced_at is the current one.
-- external_uri is a link to another system. A file has it, contents or both.
CREATE TABLE vault.file_versions (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  entry_id uuid NOT NULL,
  kind context.entry_kind GENERATED ALWAYS AS ('file') STORED,
  revision integer NOT NULL,
  filename context.upload_filename NOT NULL,
  description text DEFAULT '' NOT NULL,
  mime_type context.mime_type NOT NULL,
  external_uri text CHECK (btrim(external_uri) <> '' AND external_uri !~ '^(store|blob):'),
  size_bytes bigint CHECK (size_bytes IS NULL OR size_bytes >= 0),
  checksum context.sha256_hex REFERENCES vault.blobs (sha256),
  replaced_at timestamptz,
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT file_versions_contents CHECK (num_nonnulls(checksum, external_uri) > 0),
  CONSTRAINT file_versions_entry FOREIGN KEY (entry_id, kind) REFERENCES vault.entries (id, kind),
  CONSTRAINT file_versions_revision UNIQUE (entry_id, revision)
);
CREATE UNIQUE INDEX file_versions_current ON vault.file_versions (entry_id) WHERE replaced_at IS NULL;
CREATE INDEX file_versions_checksum ON vault.file_versions (checksum);
ALTER TABLE vault.file_versions ENABLE ROW LEVEL SECURITY;

-- The server encrypts each value before it saves it: v1:<key ID>:<nonce and ciphertext>.
CREATE TABLE vault.field_versions (
  id uuid DEFAULT uuidv7() PRIMARY KEY,
  entry_id uuid NOT NULL,
  kind context.entry_kind GENERATED ALWAYS AS ('field') STORED,
  revision integer NOT NULL,
  value context.encrypted_value NOT NULL,
  replaced_at timestamptz,
  created_by uuid REFERENCES context.users (id) ON DELETE RESTRICT,
  created_at timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT field_versions_entry FOREIGN KEY (entry_id, kind) REFERENCES vault.entries (id, kind),
  CONSTRAINT field_versions_revision UNIQUE (entry_id, revision)
);
CREATE UNIQUE INDEX field_versions_current ON vault.field_versions (entry_id) WHERE replaced_at IS NULL;
ALTER TABLE vault.field_versions ENABLE ROW LEVEL SECURITY;

-- A text file is stored as one page and can be very long. Keep the words of
-- each part, so an excerpt reads only the part that matches best.
CREATE TABLE vault.file_pages (
  file_id uuid NOT NULL REFERENCES vault.file_versions (id) ON DELETE CASCADE,
  checksum context.sha256_hex NOT NULL,
  extractor integer NOT NULL CHECK (extractor > 0),
  page_no context.page_number NOT NULL,
  body text NOT NULL CHECK (octet_length(body) <= 2097152),
  terms tsvector DEFAULT '' NOT NULL,
  sections tsvector[],
  PRIMARY KEY (file_id, checksum, extractor, page_no)
);
CREATE INDEX file_pages_terms ON vault.file_pages USING gin (terms);
ALTER TABLE vault.file_pages ENABLE ROW LEVEL SECURITY;
