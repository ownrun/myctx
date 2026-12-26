-- Who can open, add and replace files.

CREATE FUNCTION context.assert_upload_publishable(p_file_id uuid, p_external_uri text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT EXISTS (
    SELECT 1
    FROM mcp.blob_uploads
    WHERE user_id = context.acting_user_id()
      AND file_id = p_file_id
      AND ('store:' || store_name || '/v1/' || blob_id::text) = p_external_uri
      AND status = 'object_committed'
  );
$$;
GRANT EXECUTE ON FUNCTION context.assert_upload_publishable(uuid, text) TO myctx_user;

-- Only the upload session that reserved this ID can publish a file under it.
CREATE FUNCTION mcp.check_file_published(p_file_id uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT EXISTS (SELECT FROM vault.files WHERE id = p_file_id);
$$;
GRANT EXECUTE ON FUNCTION mcp.check_file_published(uuid) TO myctx_mcp;

-- Record contents that the server has just stored and hashed. The new copy replaces an
-- older one, which repairs contents that were lost or damaged. gc-blobs removes the old copy.
CREATE FUNCTION vault.add_blob(p_sha256 text, p_size bigint, p_uri text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT coalesce(context.my_is_enabled() AND context.has_scope('vault:write'), false) THEN
    RAISE insufficient_privilege;
  END IF;
  INSERT INTO vault.blobs AS b (sha256, size_bytes, uri) VALUES (p_sha256, p_size, p_uri)
  ON CONFLICT (sha256) DO UPDATE SET size_bytes = EXCLUDED.size_bytes, uri = EXCLUDED.uri, data = NULL
    WHERE b.uri IS DISTINCT FROM EXCLUDED.uri;
END;
$$;
GRANT EXECUTE ON FUNCTION vault.add_blob(text, bigint, text) TO myctx_user;

-- An import must also see protected files, even archived ones. Otherwise it would add
-- their contents again as an ordinary file.
CREATE FUNCTION vault.has_contents(p_document uuid, p_sha256 text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.has_scope('vault:write') AND context.my_document_access(p_document) >= 2 AND EXISTS (
    SELECT FROM vault.files
    WHERE document_id = p_document AND blob_sha256 = p_sha256 AND (archived_at IS NULL OR is_secret)
  );
$$;
GRANT EXECUTE ON FUNCTION vault.has_contents(uuid, text) TO myctx_user;

CREATE VIEW vault.active_files WITH (security_invoker = true) AS
SELECT
  id,
  document_id,
  filename,
  description,
  mime_type,
  external_uri,
  size_bytes,
  checksum,
  created_by,
  created_at
FROM vault.files
WHERE archived_at IS null;
GRANT SELECT ON vault.active_files TO myctx_user;

-- vault.files
GRANT SELECT, INSERT, UPDATE ON vault.files TO myctx_user;
CREATE POLICY rls_vault_files_insert ON vault.files FOR INSERT
WITH CHECK (
  context.my_is_enabled()
  AND context.my_document_access(document_id) >= 2
);
CREATE POLICY rls_vault_files_scope_insert ON vault.files AS RESTRICTIVE FOR INSERT
WITH CHECK (context.has_scope('vault:write'));
CREATE POLICY rls_vault_files_scope_select ON vault.files AS RESTRICTIVE FOR SELECT
USING ((SELECT context.has_scope('vault:read')));
CREATE POLICY rls_vault_files_scope_update ON vault.files AS RESTRICTIVE FOR UPDATE
USING (context.has_scope('vault:write'))
WITH CHECK (context.has_scope('vault:write'));
CREATE POLICY rls_vault_files_select ON vault.files FOR SELECT
USING (
  (SELECT context.my_is_enabled())
  AND CASE
    WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on' AND context.has_scope('context:read'))
      THEN document_id IN (SELECT context.search_readable_documents())
    ELSE context.my_document_access(document_id) >= 1
  END
);
CREATE POLICY rls_vault_files_update ON vault.files FOR UPDATE
USING (
  context.my_is_enabled()
  AND context.my_document_access(document_id) >= 2
)
WITH CHECK (
  context.my_is_enabled()
  AND context.my_document_access(document_id) >= 2
);
CREATE POLICY secret_files_select ON vault.files AS RESTRICTIVE FOR SELECT
USING (NOT is_secret OR (SELECT context.has_scope('console:full')));
CREATE POLICY secret_files_insert ON vault.files AS RESTRICTIVE FOR INSERT
WITH CHECK (NOT is_secret OR context.has_scope('console:full'));
CREATE POLICY secret_files_update ON vault.files AS RESTRICTIVE FOR UPDATE
USING (NOT is_secret OR context.has_scope('console:full'))
WITH CHECK (NOT is_secret OR context.has_scope('console:full'));
-- Includes ordinary archived attachments so restore cannot expose a pre-share file.
CREATE POLICY attachment_history_read ON vault.files AS RESTRICTIVE FOR SELECT
USING (archived_at IS null OR archived_at >= context.my_document_added_at(document_id));
CREATE POLICY attachment_history_write ON vault.files AS RESTRICTIVE FOR UPDATE
USING (archived_at IS null OR archived_at >= context.my_document_added_at(document_id))
WITH CHECK (true);

-- vault.blobs
-- Only someone who can read a file can find its contents.
GRANT SELECT ON vault.blobs TO myctx_user;
CREATE POLICY blobs_select ON vault.blobs FOR SELECT
USING (EXISTS (
  SELECT FROM vault.files f
  WHERE f.blob_sha256 = blobs.sha256
));

-- vault.file_pages
GRANT SELECT, INSERT ON vault.file_pages TO myctx_user;
CREATE POLICY file_pages_insert ON vault.file_pages FOR INSERT
WITH CHECK (EXISTS (
  SELECT FROM vault.active_files f
  CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id, true) m
  WHERE
    f.id = file_pages.file_id AND f.checksum = file_pages.checksum AND m.archived_at IS null
    AND f.mime_type = 'application/pdf'
));
-- active_files is a security-invoker view. Check the current checksum,
-- live file and unarchived parent as sets under the caller's RLS.
CREATE POLICY file_pages_read ON vault.file_pages FOR SELECT
USING (CASE
  WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on' AND context.has_scope('context:read'))
    THEN (file_id, checksum) IN (
      SELECT
        f.id,
        f.checksum
      FROM vault.active_files f JOIN context.documents d ON d.id = f.document_id
      WHERE d.archived_at IS null
    )
  ELSE EXISTS (
    SELECT FROM vault.active_files f
    CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id, false) m
    WHERE f.id = file_pages.file_id AND f.checksum = file_pages.checksum AND m.archived_at IS null
  )
END);
-- Local text extraction uses the same checksum-bound page store as PDF OCR.
CREATE POLICY text_pages_insert ON vault.file_pages FOR INSERT
WITH CHECK (EXISTS (
  SELECT FROM vault.active_files f
  CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id, true) m
  WHERE
    f.id = file_pages.file_id AND f.checksum = file_pages.checksum AND m.archived_at IS null
    AND (f.mime_type LIKE 'text/%' OR f.mime_type = 'application/json')
));

CREATE FUNCTION context.trg_vault_files_before_write() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, context AS $$
DECLARE
  v_actor   UUID := context.acting_person();
BEGIN
  NEW.filename     := btrim(NEW.filename);
  NEW.description  := btrim(COALESCE(NEW.description, ''));
  NEW.external_uri := NULLIF(btrim(COALESCE(NEW.external_uri, '')), '');
  NEW.mime_type    := lower(btrim(COALESCE(NEW.mime_type, '')));

  IF TG_OP = 'INSERT' THEN
    NEW.created_by := v_actor;
    NEW.created_at := now();
    NEW.checksum   := lower(btrim(COALESCE(NEW.checksum, '')));
  ELSE
    NEW.id          := OLD.id;
    NEW.document_id := OLD.document_id;
    NEW.created_by  := OLD.created_by;
    NEW.created_at  := OLD.created_at;
    -- New contents are a new version of the attachment, with a row of its own.
    NEW.checksum    := OLD.checksum;
    -- migrate-blobs and rotate-gen find out sizes that old files did not record.
    IF OLD.size_bytes IS NOT NULL OR NOT context.is_operator() THEN
      NEW.size_bytes := OLD.size_bytes;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_vault_files_before_write BEFORE INSERT OR UPDATE ON vault.files
FOR EACH ROW EXECUTE FUNCTION context.trg_vault_files_before_write();

-- The caller cannot see the contents before the file exists.
CREATE FUNCTION vault.set_file_size() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  NEW.size_bytes := (SELECT b.size_bytes FROM vault.blobs b WHERE b.sha256 = NEW.checksum);
  RETURN NEW;
END;
$$;
-- Runs after trg_vault_files_before_write cleans the checksum.
CREATE TRIGGER trg_vault_files_size BEFORE INSERT ON vault.files
FOR EACH ROW EXECUTE FUNCTION vault.set_file_size();

CREATE FUNCTION vault.clear_file_pages() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  -- The server reads a restored file again. It cannot recreate imported text (extractor 2).
  DELETE FROM vault.file_pages WHERE file_id = OLD.id AND (extractor <> 2 OR NEW.superseded);
  RETURN NEW;
END;
$$;
CREATE TRIGGER clear_file_pages AFTER UPDATE OF archived_at ON vault.files
FOR EACH ROW
WHEN (new.archived_at IS NOT null)
EXECUTE FUNCTION vault.clear_file_pages();

-- Writers can attach a new file as secret, but only a document owner can
-- reclassify an existing attachment. Keep the check in PostgreSQL as well.
CREATE FUNCTION vault.guard_file_protection() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT coalesce(context.has_scope('console:full') AND context.my_document_access(OLD.document_id) >= 3,false)
     OR NOT EXISTS (SELECT FROM context.documents WHERE id=OLD.document_id AND archived_at IS NULL FOR SHARE) THEN
    RAISE EXCEPTION 'Only the document owner can change file protection' USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER guard_file_protection BEFORE UPDATE OF is_secret ON vault.files
FOR EACH ROW
WHEN (old.is_secret IS DISTINCT FROM new.is_secret)
EXECUTE FUNCTION vault.guard_file_protection();

-- The previous head is retired in the same transaction as publication.
-- Use the caller's RLS visibility and row lock to inherit classification.
CREATE FUNCTION vault.check_attachment_revision() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  prev record;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    -- Only the owner toggle on the head can change historical protection.
    IF OLD.superseded AND pg_trigger_depth() = 1 AND
       (NEW.is_secret IS DISTINCT FROM OLD.is_secret OR
        current_user = 'myctx_user') THEN
      RAISE EXCEPTION 'Edit the current attachment instead' USING ERRCODE='42501';
    END IF;
    IF NEW.attachment_id IS DISTINCT FROM OLD.attachment_id OR NEW.revision <> OLD.revision
       OR (OLD.superseded AND (NOT NEW.superseded OR NEW.archived_at IS DISTINCT FROM OLD.archived_at))
       OR (NOT OLD.superseded AND NEW.superseded AND OLD.archived_at IS NOT NULL) THEN
      RAISE EXCEPTION 'Cannot rewrite attachment history' USING ERRCODE='23514';
    END IF;
    IF NEW.archived_at IS NOT NULL AND OLD.archived_at IS NULL THEN
      NEW.archived_at := clock_timestamp();
    END IF;
  ELSIF NEW.attachment_id IS NOT NULL THEN
    SELECT revision,is_secret,superseded INTO prev FROM vault.files
      WHERE coalesce(attachment_id,id)=NEW.attachment_id AND document_id=NEW.document_id
      ORDER BY revision DESC LIMIT 1 FOR UPDATE;
    IF NOT FOUND OR NOT prev.superseded OR NEW.superseded OR NEW.archived_at IS NOT NULL THEN
      RAISE EXCEPTION 'Missing previous attachment revision' USING ERRCODE='23514';
    END IF;
    IF NEW.is_secret AND NOT prev.is_secret THEN
      RAISE EXCEPTION 'Protect the attachment before replacing it' USING ERRCODE='42501';
    END IF;
    NEW.revision := prev.revision + 1;
    NEW.is_secret := prev.is_secret;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER validate_attachment_revision BEFORE INSERT OR UPDATE ON vault.files
FOR EACH ROW EXECUTE FUNCTION vault.check_attachment_revision();

-- The owner check on the head runs first. Synchronize even older versions
-- hidden from that owner by a later share, without returning their data.
CREATE FUNCTION vault.sync_attachment_protection() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  UPDATE vault.files SET is_secret = NEW.is_secret
   WHERE document_id=NEW.document_id AND coalesce(attachment_id,id)=coalesce(NEW.attachment_id,NEW.id)
     AND superseded AND is_secret <> NEW.is_secret;
  RETURN NULL;
END;
$$;
CREATE TRIGGER sync_attachment_protection AFTER UPDATE OF is_secret ON vault.files
FOR EACH ROW
WHEN (NOT new.superseded AND new.is_secret IS DISTINCT FROM old.is_secret)
EXECUTE FUNCTION vault.sync_attachment_protection();

-- Extractor 2 stores unpaginated Paperless OCR. Actual PDF extraction
-- replaces the fallback atomically, including any cached OCR vectors.
CREATE FUNCTION vault.retire_imported_ocr() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  DELETE FROM vault.file_pages WHERE file_id=NEW.file_id AND checksum=NEW.checksum AND extractor=2;
  RETURN NULL;
END;
$$;
CREATE TRIGGER retire_imported_ocr AFTER INSERT ON vault.file_pages
FOR EACH ROW
WHEN (new.extractor = 1 AND new.page_no = 1)
EXECUTE FUNCTION vault.retire_imported_ocr();

CREATE FUNCTION vault.set_page_terms() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    NEW.terms := context.page_vector(NEW.body);
    RETURN NEW;
END;
$$;
CREATE TRIGGER set_page_terms BEFORE INSERT OR UPDATE OF body ON vault.file_pages
FOR EACH ROW EXECUTE FUNCTION vault.set_page_terms();

-- Sections start every 8,000 characters and overlap by 200, so words on a
-- border stay together in one of them. page_excerpt relies on both numbers.
CREATE FUNCTION vault.set_page_sections() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    NEW.sections := CASE WHEN length(NEW.body)>8200 THEN ARRAY(
        SELECT context.page_vector(substr(NEW.body,n*8000+1,8200))
        FROM generate_series(0,(length(NEW.body)-201)/8000) n ORDER BY n) END;
    RETURN NEW;
END;
$$;
-- A language change rewrites terms, and the sections hold the same stems.
CREATE TRIGGER set_page_sections BEFORE INSERT OR UPDATE OF body, terms ON vault.file_pages
FOR EACH ROW EXECUTE FUNCTION vault.set_page_sections();
