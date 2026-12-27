-- Who can open, add and replace files and secret fields.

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
  SELECT EXISTS (SELECT FROM vault.file_versions WHERE id = p_file_id);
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
    SELECT FROM vault.file_versions f JOIN vault.entries e ON e.id = f.entry_id
    WHERE e.document_id = p_document AND f.checksum = p_sha256
      AND (e.is_secret OR (e.archived_at IS NULL AND f.replaced_at IS NULL))
  );
$$;
GRANT EXECUTE ON FUNCTION vault.has_contents(uuid, text) TO myctx_user;

-- Add a file, or a new version of the current file p_replaces. Returns the ID of the version.
CREATE FUNCTION vault.save_file(
  p_document uuid, p_filename text, p_mime_type text, p_checksum text, p_is_secret boolean DEFAULT false,
  p_description text DEFAULT '', p_external_uri text DEFAULT null, p_id uuid DEFAULT uuidv7(),
  p_replaces uuid DEFAULT null
) RETURNS uuid
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  entry uuid := uuidv7();
  last integer := 0;
  secret boolean;
BEGIN
  IF p_replaces IS NULL THEN
    INSERT INTO vault.entries (id, document_id, kind, is_secret) VALUES (entry, p_document, 'file', p_is_secret);
  ELSE
    -- Removing the file waits for this. Everyone locks the version before the entry.
    PERFORM FROM vault.file_versions v JOIN vault.entries e ON e.id = v.entry_id
      WHERE v.id = p_replaces FOR NO KEY UPDATE OF v, e;
    SELECT e.id, v.revision, e.is_secret INTO entry, last, secret
      FROM vault.file_versions v JOIN vault.entries e ON e.id = v.entry_id
      WHERE v.id = p_replaces AND e.document_id = p_document AND v.replaced_at IS NULL AND e.archived_at IS NULL;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'This is not the current version' USING ERRCODE = '23514', DETAIL = 'version_replaced';
    ELSIF p_is_secret AND NOT secret THEN
      RAISE EXCEPTION 'Protect the file before replacing it' USING ERRCODE = '42501';
    END IF;
  END IF;
  INSERT INTO vault.file_versions (id, entry_id, revision, filename, description, mime_type, external_uri, checksum)
  VALUES (p_id, entry, last + 1, p_filename, btrim(coalesce(p_description, '')), p_mime_type,
          nullif(btrim(p_external_uri), ''), p_checksum);
  RETURN p_id;
END;
$$;
GRANT EXECUTE ON FUNCTION vault.save_file(uuid, text, text, text, boolean, text, text, uuid, uuid) TO myctx_user;

-- The same for a secret field. Fields from before the rule for names keep theirs.
CREATE FUNCTION vault.save_field(
  p_document uuid, p_name text, p_value text, p_replaces uuid DEFAULT null
) RETURNS uuid
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  version uuid := uuidv7();
  entry uuid := uuidv7();
  last integer := 0;
BEGIN
  IF p_replaces IS NULL THEN
    INSERT INTO vault.entries (id, document_id, kind, name, is_secret)
    VALUES (entry, p_document, 'field', p_name::context.secret_field_key, true);
  ELSE
    SELECT e.id, v.revision INTO entry, last
      FROM vault.field_versions v JOIN vault.entries e ON e.id = v.entry_id
      WHERE v.id = p_replaces AND e.document_id = p_document AND e.name = p_name
        AND v.replaced_at IS NULL AND e.archived_at IS NULL;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'This is not the current version' USING ERRCODE = '23514', DETAIL = 'version_replaced';
    END IF;
  END IF;
  INSERT INTO vault.field_versions (id, entry_id, revision, value) VALUES (version, entry, last + 1, p_value);
  RETURN version;
END;
$$;
GRANT EXECUTE ON FUNCTION vault.save_field(uuid, text, text, uuid) TO myctx_user;

-- vault.entries
-- People see what was current when they got access, and everything after that. Only the Console
-- opens secret entries. An assistant needs an approval.
GRANT SELECT, INSERT, UPDATE (is_secret, archived_at) ON vault.entries TO myctx_user;
CREATE POLICY entries_read ON vault.entries FOR SELECT
USING (
  (SELECT context.my_is_enabled() AND context.has_scope('vault:read'))
  AND CASE
    WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on' AND context.has_scope('context:read'))
      THEN document_id IN (SELECT context.search_readable_documents())
    ELSE context.my_document_access(document_id) >= 1
  END
  AND (NOT is_secret OR (SELECT context.has_scope('console:full')))
  AND (archived_at IS null OR archived_at >= context.my_document_added_at(document_id))
);
CREATE POLICY entries_add ON vault.entries FOR INSERT
WITH CHECK (
  context.my_is_enabled() AND context.has_scope('vault:write') AND context.my_document_access(document_id) >= 2
  AND (NOT is_secret OR context.has_scope('console:full'))
);
CREATE POLICY entries_change ON vault.entries FOR UPDATE
USING (
  context.my_is_enabled() AND context.has_scope('vault:write') AND context.my_document_access(document_id) >= 2
  AND (NOT is_secret OR context.has_scope('console:full'))
  AND (archived_at IS null OR archived_at >= context.my_document_added_at(document_id))
);

-- vault.file_versions and vault.field_versions
-- The policies of the entry apply to its versions, because they read it as the same person.
GRANT SELECT, INSERT ON vault.file_versions, vault.field_versions TO myctx_user;
CREATE POLICY file_versions_read ON vault.file_versions FOR SELECT
USING (EXISTS (
  SELECT FROM vault.entries e
  WHERE
    e.id = file_versions.entry_id AND (
      file_versions.replaced_at IS null
      OR file_versions.replaced_at >= context.my_document_added_at(e.document_id)
    )
));
CREATE POLICY field_versions_read ON vault.field_versions FOR SELECT
USING (EXISTS (
  SELECT FROM vault.entries e
  WHERE
    e.id = field_versions.entry_id AND (
      field_versions.replaced_at IS null
      OR field_versions.replaced_at >= context.my_document_added_at(e.document_id)
    )
));
CREATE FUNCTION vault.can_add_version(p_entry uuid) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.has_scope('vault:write') AND EXISTS (
    SELECT FROM vault.entries e
    WHERE e.id = p_entry AND e.archived_at IS NULL AND context.my_document_access(e.document_id) >= 2);
$$;
GRANT EXECUTE ON FUNCTION vault.can_add_version(uuid) TO myctx_user;
CREATE POLICY file_versions_add ON vault.file_versions FOR INSERT WITH CHECK (vault.can_add_version(entry_id));
CREATE POLICY field_versions_add ON vault.field_versions FOR INSERT WITH CHECK (vault.can_add_version(entry_id));
-- PostgreSQL asks for the right to change a row before it locks one. Indexing, replacing and removing
-- lock the current version. The check refuses every real change.
GRANT UPDATE (entry_id) ON vault.file_versions TO myctx_user;
CREATE POLICY file_versions_lock ON vault.file_versions FOR UPDATE
USING (vault.can_add_version(entry_id)) WITH CHECK (false);

-- vault.blobs
-- Only someone who can read a file can find its contents.
GRANT SELECT ON vault.blobs TO myctx_user;
CREATE POLICY blobs_select ON vault.blobs FOR SELECT
USING (EXISTS (
  SELECT FROM vault.file_versions f
  WHERE f.checksum = blobs.sha256
));

-- vault.file_pages
GRANT SELECT, INSERT ON vault.file_pages TO myctx_user;
-- The checksum binds the text to the contents it was read from.
CREATE POLICY file_pages_insert ON vault.file_pages FOR INSERT
WITH CHECK (EXISTS (
  SELECT FROM vault.file_versions f JOIN vault.entries e ON e.id = f.entry_id
  CROSS JOIN LATERAL context.vault_parent_document_meta(e.document_id, true) m
  WHERE
    f.id = file_pages.file_id AND f.checksum = file_pages.checksum
    AND f.replaced_at IS null AND e.archived_at IS null AND m.archived_at IS null
    AND (f.mime_type IN ('application/pdf', 'application/json') OR f.mime_type LIKE 'text/%')
));
-- Check the current checksum, live file and unarchived parent as sets under the caller's RLS.
CREATE POLICY file_pages_read ON vault.file_pages FOR SELECT
USING (CASE
  WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on' AND context.has_scope('context:read'))
    THEN (file_id, checksum) IN (
      SELECT
        f.id,
        f.checksum
      FROM vault.file_versions f JOIN vault.entries e ON e.id = f.entry_id
      JOIN context.documents d ON d.id = e.document_id
      WHERE f.replaced_at IS null AND e.archived_at IS null AND d.archived_at IS null
    )
  ELSE EXISTS (
    SELECT FROM vault.file_versions f JOIN vault.entries e ON e.id = f.entry_id
    CROSS JOIN LATERAL context.vault_parent_document_meta(e.document_id, false) m
    WHERE
      f.id = file_pages.file_id AND f.checksum = file_pages.checksum
      AND f.replaced_at IS null AND e.archived_at IS null AND m.archived_at IS null
  )
END);

-- A new version ends the one before it. The unique indexes refuse a wrong number and a second
-- current version, also when two people save at the same moment.
CREATE FUNCTION vault.add_version() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  NEW.created_by := context.acting_person();
  NEW.created_at := now();
  NEW.replaced_at := NULL;
  IF TG_TABLE_NAME = 'file_versions' THEN
    -- The caller cannot see the contents before the file exists.
    NEW.size_bytes := (SELECT b.size_bytes FROM vault.blobs b WHERE b.sha256 = NEW.checksum);
    UPDATE vault.file_versions SET replaced_at = clock_timestamp()
      WHERE entry_id = NEW.entry_id AND revision = NEW.revision - 1 AND replaced_at IS NULL;
  ELSE
    UPDATE vault.field_versions SET replaced_at = clock_timestamp()
      WHERE entry_id = NEW.entry_id AND revision = NEW.revision - 1 AND replaced_at IS NULL;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER add_version BEFORE INSERT ON vault.file_versions
FOR EACH ROW EXECUTE FUNCTION vault.add_version();
CREATE TRIGGER add_version BEFORE INSERT ON vault.field_versions
FOR EACH ROW EXECUTE FUNCTION vault.add_version();

-- now() is the start of the transaction, which can be before someone got access.
CREATE FUNCTION vault.set_archive_time() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  NEW.archived_at := clock_timestamp();
  RETURN NEW;
END;
$$;
CREATE TRIGGER set_archive_time BEFORE UPDATE OF archived_at ON vault.entries
FOR EACH ROW
WHEN (old.archived_at IS null AND new.archived_at IS NOT null)
EXECUTE FUNCTION vault.set_archive_time();

-- Limit the size of a secret. The lock makes saves wait for each other, so the sum is exact. The 8
-- bytes per field are the JSON around it in v0.1.10, so what fits here also fits there after a revert.
-- A plan made while the tables are still empty reads them fully for each field of a large save.
CREATE FUNCTION vault.check_field_limits() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp SET plan_cache_mode = force_custom_plan AS $$
DECLARE
  entry uuid;
  doc uuid;
BEGIN
  IF TG_TABLE_NAME = 'entries' THEN entry := NEW.id; ELSE entry := NEW.entry_id; END IF;
  SELECT d.id INTO doc FROM context.documents d JOIN vault.entries e ON e.document_id = d.id
    WHERE e.id = entry FOR NO KEY UPDATE OF d;
  IF (SELECT sum(octet_length(e.name) + octet_length(v.value) + 8) > 100000
      FROM vault.entries e JOIN vault.field_versions v ON v.entry_id = e.id
      WHERE e.document_id = doc AND e.archived_at IS NULL AND v.replaced_at IS NULL) THEN
    RAISE EXCEPTION 'The secret of a document is too large'
      USING ERRCODE = '23514', DETAIL = 'secret_too_large';
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER check_field_limits AFTER INSERT ON vault.field_versions
FOR EACH ROW EXECUTE FUNCTION vault.check_field_limits();
CREATE TRIGGER check_field_limits AFTER UPDATE OF archived_at ON vault.entries
FOR EACH ROW
WHEN (new.kind = 'field' AND new.archived_at IS null)
EXECUTE FUNCTION vault.check_field_limits();

-- The server reads a restored file again. It cannot recreate imported text (extractor 2), so only a
-- new version removes that.
CREATE FUNCTION vault.clear_file_pages() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_TABLE_NAME = 'entries' THEN
    DELETE FROM vault.file_pages p USING vault.file_versions f
      WHERE f.entry_id = OLD.id AND p.file_id = f.id AND p.extractor <> 2;
  ELSE
    DELETE FROM vault.file_pages WHERE file_id = OLD.id;
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER clear_file_pages AFTER UPDATE OF archived_at ON vault.entries
FOR EACH ROW
WHEN (new.kind = 'file' AND new.archived_at IS NOT null)
EXECUTE FUNCTION vault.clear_file_pages();
CREATE TRIGGER clear_file_pages AFTER UPDATE OF replaced_at ON vault.file_versions
FOR EACH ROW EXECUTE FUNCTION vault.clear_file_pages();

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
CREATE TRIGGER guard_file_protection BEFORE UPDATE OF is_secret ON vault.entries
FOR EACH ROW
WHEN (old.is_secret IS DISTINCT FROM new.is_secret)
EXECUTE FUNCTION vault.guard_file_protection();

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
