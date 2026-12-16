-- Rebuildable plaintext cache. Access always follows the live file and parent.
CREATE TABLE vault.file_pages (
  file_id UUID NOT NULL REFERENCES vault.files(id) ON DELETE CASCADE,
  checksum TEXT NOT NULL,
  extractor INTEGER NOT NULL CHECK (extractor > 0),
  page_no INTEGER NOT NULL CHECK (page_no BETWEEN 1 AND 100),
  body TEXT NOT NULL CHECK (octet_length(body) <= 2097152),
  PRIMARY KEY (file_id, checksum, extractor, page_no)
);
REVOKE ALL ON vault.file_pages FROM PUBLIC;
ALTER TABLE vault.file_pages ENABLE ROW LEVEL SECURITY;
CREATE POLICY file_pages_read ON vault.file_pages FOR SELECT USING (
  EXISTS (
    SELECT FROM vault.active_files f
    CROSS JOIN LATERAL context.vault_parent_item_meta(f.item_id, false) m
    WHERE f.id = file_id AND f.checksum = file_pages.checksum AND m.archived_at IS NULL
  )
);
CREATE POLICY file_pages_insert ON vault.file_pages FOR INSERT WITH CHECK (
  EXISTS (
    SELECT FROM vault.active_files f
    CROSS JOIN LATERAL context.vault_parent_item_meta(f.item_id, true) m
    WHERE f.id = file_id AND f.checksum = file_pages.checksum AND m.archived_at IS NULL
      AND f.mime_type = 'application/pdf'
  )
);
DO $$
BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = 'lifecontext_vault') THEN
    GRANT SELECT, INSERT ON vault.file_pages TO lifecontext_vault;
  END IF;
END $$;

CREATE FUNCTION vault.clear_file_pages() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  DELETE FROM vault.file_pages WHERE file_id = OLD.id;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION vault.clear_file_pages() FROM PUBLIC;
CREATE TRIGGER clear_file_pages AFTER UPDATE OF checksum, archived_at ON vault.files
FOR EACH ROW WHEN (OLD.checksum IS DISTINCT FROM NEW.checksum OR NEW.archived_at IS NOT NULL)
EXECUTE FUNCTION vault.clear_file_pages();
