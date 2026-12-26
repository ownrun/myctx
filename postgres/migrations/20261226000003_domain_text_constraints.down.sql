-- Legacy values normalized during the upgrade stay normalized.
ALTER TABLE ingest.imap_cursors
  DROP CONSTRAINT imap_cursors_folder_check,
  ADD CONSTRAINT imap_cursors_folder_check CHECK (btrim(folder) <> '');

ALTER TABLE mcp.blob_uploads
  DROP CONSTRAINT blob_uploads_filename_check,
  ADD CONSTRAINT blob_uploads_filename_check CHECK (btrim(filename) <> '');

ALTER TABLE vault.files
  DROP CONSTRAINT files_filename_check,
  ADD CONSTRAINT files_filename_check CHECK (btrim(filename) <> '');

ALTER TABLE context.document_keys
  DROP CONSTRAINT document_keys_key_check,
  ADD CONSTRAINT document_keys_key_check CHECK (
    key <> '' AND key = btrim(key) AND key !~ '^(email|thread|paperless):[0-9a-f]{32}:'
  );

ALTER TABLE context.documents
  DROP CONSTRAINT documents_tags_check,
  DROP CONSTRAINT documents_external_key_check,
  ADD CONSTRAINT documents_external_key_check CHECK (
    external_key = btrim(external_key) AND external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:'
  ),
  DROP CONSTRAINT documents_title_check,
  ADD CONSTRAINT documents_title_check CHECK (btrim(title) <> ''),
  DROP CONSTRAINT documents_space_check,
  ADD CONSTRAINT documents_space_check CHECK (space ~ '^[a-z][a-z0-9_-]*$');

DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_domain_text_constraints() RENAME TO grant_static_roles;
DROP FUNCTION context.valid_tags(text[]);
