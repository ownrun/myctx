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
