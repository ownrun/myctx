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
GRANT EXECUTE ON FUNCTION context.assert_upload_publishable(uuid,text) TO myctx_user, myctx_vault;

CREATE FUNCTION mcp.check_file_published(p_file_id uuid, p_external_uri text) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT EXISTS (
    SELECT 1
    FROM vault.files
    WHERE id = p_file_id
      AND external_uri = p_external_uri
  );
$$;
GRANT EXECUTE ON FUNCTION mcp.check_file_published(uuid,text) TO myctx_mcp;

CREATE VIEW vault.active_files WITH (security_invoker=true) AS
SELECT id,
   document_id,
   filename,
   description,
   mime_type,
   external_uri,
   data IS NOT NULL AS has_data,
   size_bytes,
   checksum,
   created_by,
   created_at,
   external_size_bytes
  FROM vault.files
 WHERE archived_at IS NULL;
GRANT SELECT ON vault.active_files TO myctx_vault;

-- vault.files
GRANT SELECT, INSERT, UPDATE ON vault.files TO myctx_vault;
CREATE POLICY rls_vault_files_insert ON vault.files FOR INSERT
  WITH CHECK (context.my_is_enabled()
              AND has_schema_privilege(CURRENT_USER, 'vault', 'USAGE')
              AND context.my_document_access(document_id) >= 2);
CREATE POLICY rls_vault_files_scope_insert ON vault.files AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('vault:write'));
CREATE POLICY rls_vault_files_scope_select ON vault.files AS RESTRICTIVE FOR SELECT
  USING ((SELECT context.has_scope('vault:read')));
CREATE POLICY rls_vault_files_scope_update ON vault.files AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('vault:write'))
  WITH CHECK (context.has_scope('vault:write'));
CREATE POLICY rls_vault_files_select ON vault.files FOR SELECT
  USING ((SELECT context.my_is_enabled() AND has_schema_privilege(CURRENT_USER, 'vault', 'USAGE'))
         AND CASE
           WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on' AND context.has_scope('context:read'))
             THEN document_id IN (SELECT context.search_readable_documents())
           ELSE context.my_document_access(document_id) >= 1
         END);
CREATE POLICY rls_vault_files_update ON vault.files FOR UPDATE
  USING (context.my_is_enabled()
         AND has_schema_privilege(CURRENT_USER, 'vault', 'USAGE')
         AND context.my_document_access(document_id) >= 2)
  WITH CHECK (context.my_is_enabled()
              AND has_schema_privilege(CURRENT_USER, 'vault', 'USAGE')
              AND context.my_document_access(document_id) >= 2);
CREATE POLICY secret_files_select ON vault.files AS RESTRICTIVE FOR SELECT
  USING (NOT is_secret OR (SELECT context.has_scope('console:full')));
CREATE POLICY secret_files_insert ON vault.files AS RESTRICTIVE FOR INSERT
  WITH CHECK (NOT is_secret OR context.has_scope('console:full'));
CREATE POLICY secret_files_update ON vault.files AS RESTRICTIVE FOR UPDATE
  USING (NOT is_secret OR context.has_scope('console:full'))
  WITH CHECK (NOT is_secret OR context.has_scope('console:full'));
-- Includes ordinary archived attachments so restore cannot expose a pre-share file.
CREATE POLICY attachment_history_read ON vault.files AS RESTRICTIVE FOR SELECT
  USING (archived_at IS NULL OR archived_at >= context.my_document_added_at(document_id));
CREATE POLICY attachment_history_write ON vault.files AS RESTRICTIVE FOR UPDATE
  USING (archived_at IS NULL OR archived_at >= context.my_document_added_at(document_id))
  WITH CHECK (true);

-- vault.file_pages
GRANT SELECT, INSERT ON vault.file_pages TO myctx_vault;
CREATE POLICY file_pages_insert ON vault.file_pages FOR INSERT
  WITH CHECK (EXISTS (
    SELECT FROM vault.active_files f
    CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id, true) m
    WHERE f.id = file_pages.file_id AND f.checksum = file_pages.checksum AND m.archived_at IS NULL
      AND f.mime_type = 'application/pdf'));
-- active_files is a security-invoker view. Check the current checksum,
-- live file and unarchived parent as sets under the caller's RLS.
CREATE POLICY file_pages_read ON vault.file_pages FOR SELECT
  USING (CASE
           WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on' AND context.has_scope('context:read'))
             THEN (file_id, checksum) IN (
               SELECT f.id, f.checksum
               FROM vault.active_files f JOIN context.documents d ON d.id = f.document_id
               WHERE d.archived_at IS NULL)
           ELSE EXISTS (
             SELECT FROM vault.active_files f
             CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id, false) m
             WHERE f.id = file_pages.file_id AND f.checksum = file_pages.checksum AND m.archived_at IS NULL)
         END);
-- Local text extraction uses the same checksum-bound page store as PDF OCR.
CREATE POLICY text_pages_insert ON vault.file_pages FOR INSERT
  WITH CHECK (EXISTS (
    SELECT FROM vault.active_files f
    CROSS JOIN LATERAL context.vault_parent_document_meta(f.document_id, true) m
    WHERE f.id = file_pages.file_id AND f.checksum = file_pages.checksum AND m.archived_at IS NULL
      AND (f.mime_type LIKE 'text/%' OR f.mime_type = 'application/json')));

CREATE FUNCTION context.trg_vault_files_before_write() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, context AS $$
DECLARE
  v_user_id UUID := context.acting_user_id();
  v_actor   TEXT := context.acting_user();
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  NEW.filename     := btrim(NEW.filename);
  NEW.description  := btrim(COALESCE(NEW.description, ''));
  NEW.external_uri := NULLIF(btrim(COALESCE(NEW.external_uri, '')), '');
  NEW.mime_type    := lower(btrim(COALESCE(NEW.mime_type, '')));

  -- Auto-detect common image/PDF MIME types from magic bytes when mime_type is omitted
  IF NEW.mime_type = '' AND NEW.data IS NOT NULL THEN
    NEW.mime_type := CASE
      WHEN substring(NEW.data FROM 1 FOR 5) = '\x255044462d'::bytea THEN 'application/pdf'
      WHEN substring(NEW.data FROM 1 FOR 3) = '\xffd8ff'::bytea THEN 'image/jpeg'
      WHEN substring(NEW.data FROM 1 FOR 8) = '\x89504e470d0a1a0a'::bytea THEN 'image/png'
      WHEN substring(NEW.data FROM 1 FOR 4) = '\x47494638'::bytea THEN 'image/gif'
      WHEN substring(NEW.data FROM 1 FOR 4) = '\x52494646'::bytea
       AND substring(NEW.data FROM 9 FOR 4) = '\x57454250'::bytea THEN 'image/webp'
      WHEN substring(NEW.data FROM 5 FOR 4) = '\x66747970'::bytea
       AND substring(NEW.data FROM 9 FOR 4) IN ('\x68656963'::bytea, '\x68656978'::bytea, '\x6d696631'::bytea) THEN 'image/heic'
      ELSE ''
    END;
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.created_by := v_actor;
    NEW.created_at := now();
    NEW.checksum   := CASE
      WHEN NEW.data IS NOT NULL THEN encode(sha256(NEW.data), 'hex')
      ELSE lower(btrim(COALESCE(NEW.checksum, '')))
    END;
  ELSE
    NEW.id         := OLD.id;
    NEW.document_id    := OLD.document_id;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF NEW.data IS DISTINCT FROM OLD.data THEN
      NEW.checksum := CASE
        WHEN NEW.data IS NOT NULL THEN encode(sha256(NEW.data), 'hex')
        ELSE lower(btrim(COALESCE(NEW.checksum, '')))
      END;
    ELSIF NEW.data IS NOT NULL THEN
      NEW.checksum := OLD.checksum;
    ELSE
      NEW.checksum := lower(btrim(COALESCE(NEW.checksum, '')));
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_vault_files_before_write BEFORE INSERT OR UPDATE ON vault.files
  FOR EACH ROW EXECUTE FUNCTION context.trg_vault_files_before_write();

CREATE FUNCTION vault.clear_file_pages() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  DELETE FROM vault.file_pages WHERE file_id = OLD.id;
  RETURN NEW;
END;
$$;
CREATE TRIGGER clear_file_pages AFTER UPDATE OF checksum, archived_at ON vault.files
  FOR EACH ROW
  WHEN (old.checksum IS DISTINCT FROM new.checksum OR new.archived_at IS NOT NULL)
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
    -- Storage maintenance can still move the bytes to another store.
    IF OLD.superseded AND pg_trigger_depth() = 1 AND
       (NEW.is_secret IS DISTINCT FROM OLD.is_secret OR
        current_user IN ('myctx_vault','myctx_user')) THEN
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
