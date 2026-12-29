-- Allow file names up to 1024 characters.
ALTER TABLE vault.files DROP CONSTRAINT files_filename_check,
ADD CONSTRAINT files_filename_check CHECK (
  filename <> ''
  AND filename = btrim(filename)
  AND char_length(filename) <= 1024
  AND filename !~ '[[:cntrl:]]'
);
ALTER TABLE mcp.blob_uploads DROP CONSTRAINT blob_uploads_filename_check,
ADD CONSTRAINT blob_uploads_filename_check CHECK (
  filename <> ''
  AND filename = btrim(filename)
  AND char_length(filename) <= 1024
  AND filename !~ '[[:cntrl:]]'
);
-- A label can be too long for an index entry, so index its hash.
ALTER TABLE context.target_embeddings DROP CONSTRAINT target_embeddings_document_source_key;
CREATE UNIQUE INDEX target_embeddings_source ON context.target_embeddings (
  document_id, model, file_id, md5(label), extractor, page_no, chunk_no
) NULLS NOT DISTINCT;

-- Keep the contents of files apart from the files. Files with the same bytes share one copy.
CREATE TABLE vault.blobs (
  sha256 text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  size_bytes bigint CHECK (size_bytes >= 0),
  uri text UNIQUE CHECK (uri ~ '^(store:|blob:sha256/)'),
  data bytea CHECK (octet_length(data) <= 26214400),
  created_at timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT blobs_one_place CHECK (num_nonnulls(uri, data) = 1)
);
ALTER TABLE vault.blobs ENABLE ROW LEVEL SECURITY;

-- A local address contains the checksum. An encrypted one does not.
UPDATE vault.files SET checksum = substr(external_uri, 13)
WHERE data IS NULL AND btrim(checksum) = '' AND external_uri LIKE 'blob:sha256/%';
DO $$
DECLARE
  broken uuid;
BEGIN
  SELECT id INTO broken FROM vault.files
  WHERE (data IS NOT NULL OR external_uri ~ '^(store:|blob:sha256/)') AND checksum !~ '^[0-9a-f]{64}$'
  LIMIT 1;
  IF FOUND THEN
    RAISE EXCEPTION 'File % has no valid SHA-256 checksum', broken
      USING HINT = 'Set vault.files.checksum to the SHA-256 of its contents, then upgrade again.';
  END IF;
END;
$$;

-- Of several copies, keep the one in the database, because the upgrade cannot read the others.
-- Then prefer an encrypted copy and the newest one.
INSERT INTO vault.blobs (sha256, size_bytes, uri, data)
SELECT DISTINCT ON (checksum)
  checksum,
  coalesce(size_bytes, external_size_bytes),
  CASE WHEN data IS NULL THEN external_uri END,
  data
FROM vault.files
WHERE data IS NOT NULL OR external_uri ~ '^(store:|blob:sha256/)'
ORDER BY checksum ASC, (data IS NOT NULL) DESC, (external_uri LIKE 'store:%') DESC, created_at DESC, id DESC;

ALTER TABLE vault.files DROP CONSTRAINT files_check, DROP CONSTRAINT files_external_uri_check;
UPDATE vault.files f SET
  external_size_bytes = b.size_bytes,
  external_uri = CASE WHEN f.external_uri ~ '^(store:|blob:sha256/)' THEN NULL ELSE f.external_uri END
FROM vault.blobs b
WHERE b.sha256 = f.checksum AND (f.data IS NOT NULL OR f.external_uri ~ '^(store:|blob:sha256/)');
-- A link has no contents, so it has no checksum.
UPDATE vault.files SET checksum = '', external_size_bytes = NULL
WHERE data IS NULL AND external_uri IS NOT NULL;

ALTER TABLE vault.files DROP COLUMN size_bytes, DROP COLUMN data;
ALTER TABLE vault.files RENAME COLUMN external_size_bytes TO size_bytes;
ALTER TABLE vault.files RENAME CONSTRAINT files_external_size_bytes_check TO files_size_bytes_check;
COMMENT ON COLUMN vault.files.size_bytes IS NULL;
ALTER TABLE vault.files
ADD COLUMN blob_sha256 text GENERATED ALWAYS AS (nullif(checksum, '')) STORED REFERENCES vault.blobs (sha256),
ADD CONSTRAINT files_check CHECK (checksum <> '' OR external_uri IS NOT NULL),
ADD CONSTRAINT files_external_uri_check CHECK (btrim(external_uri) <> '' AND external_uri !~ '^(store|blob):');
CREATE INDEX files_blob ON vault.files (blob_sha256);
