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
