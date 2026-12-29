-- Give every file its own copy or address again.
DO $$
BEGIN
  IF EXISTS (
    SELECT FROM vault.files f JOIN vault.blobs b ON b.sha256 = f.blob_sha256
    WHERE b.uri IS NOT NULL AND f.external_uri IS NOT NULL
  ) THEN
    RAISE feature_not_supported USING MESSAGE = 'A file has both an outside link and stored contents';
  END IF;
  IF EXISTS (
    SELECT FROM vault.files f JOIN vault.blobs b ON b.sha256 = f.blob_sha256
    WHERE b.uri IS NOT NULL AND f.archived_at IS NULL
    GROUP BY f.document_id, b.uri HAVING count(*) > 1
  ) THEN
    RAISE feature_not_supported USING MESSAGE = 'A document has the same contents twice';
  END IF;
END;
$$;

DROP INDEX vault.files_blob;
ALTER TABLE vault.files DROP CONSTRAINT files_check, DROP CONSTRAINT files_external_uri_check;
ALTER TABLE vault.files RENAME COLUMN size_bytes TO external_size_bytes;
ALTER TABLE vault.files RENAME CONSTRAINT files_size_bytes_check TO files_external_size_bytes_check;
ALTER TABLE vault.files ADD COLUMN data bytea CHECK (data IS NULL OR octet_length(data) <= 26214400);
UPDATE vault.files f SET
  data = b.data,
  external_uri = coalesce(b.uri, f.external_uri),
  external_size_bytes = CASE WHEN b.uri IS NOT NULL THEN b.size_bytes END
FROM vault.blobs b
WHERE b.sha256 = f.blob_sha256;
ALTER TABLE vault.files
DROP COLUMN blob_sha256,
ADD COLUMN size_bytes integer GENERATED ALWAYS AS (octet_length(data)) STORED,
ADD CONSTRAINT files_check CHECK (data IS NOT NULL OR external_uri IS NOT NULL),
ADD CONSTRAINT files_external_uri_check CHECK (external_uri IS NULL OR btrim(external_uri) <> '');
COMMENT ON COLUMN vault.files.external_size_bytes IS
'Plaintext byte length for externally stored blobs (blob:sha256/* and store:<name>/v1/*); NULL for inline BYTEA or pre-migration external rows.';
DROP TABLE vault.blobs;

-- Fails if a file has a name of more than 200 characters. Rename it first.
ALTER TABLE vault.files DROP CONSTRAINT files_filename_check,
ADD CONSTRAINT files_filename_check CHECK (
  filename <> ''
  AND filename = btrim(filename)
  AND char_length(filename) <= 200
  AND filename !~ '[[:cntrl:]]'
);
ALTER TABLE mcp.blob_uploads DROP CONSTRAINT blob_uploads_filename_check,
ADD CONSTRAINT blob_uploads_filename_check CHECK (
  filename <> ''
  AND filename = btrim(filename)
  AND char_length(filename) <= 200
  AND filename !~ '[[:cntrl:]]'
);
DROP INDEX context.target_embeddings_source;
ALTER TABLE context.target_embeddings ADD CONSTRAINT target_embeddings_document_source_key
UNIQUE NULLS NOT DISTINCT (document_id, model, file_id, label, extractor, page_no, chunk_no);
