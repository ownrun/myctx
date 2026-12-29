-- Who can read the versions of a record, the pages of a file and stored contents, and how a file is replaced.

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

-- Remember which version has the contents of an upload. It is not the one that the session reserved if the file had
-- the same contents before. The transaction that publishes the contents calls this, so later answers name the same one.
CREATE FUNCTION context.note_upload_published(p_file_id uuid, p_version uuid) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  UPDATE mcp.blob_uploads u SET published_version_id = v.id FROM context.record_versions v
  WHERE u.user_id = context.acting_user_id() AND u.file_id = p_file_id AND u.status = 'object_committed'
    AND v.id = p_version AND v.checksum = u.computed_sha256;
$$;
GRANT EXECUTE ON FUNCTION context.note_upload_published(uuid, uuid) TO myctx_user;

-- Only the upload session that reserved this ID can publish a version under it. If the file had the same contents
-- before, there is no new version, and the session names the one that it found.
CREATE FUNCTION mcp.check_file_published(p_file_id uuid) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
  SELECT EXISTS (SELECT FROM context.record_versions WHERE id = p_file_id) OR EXISTS (
    SELECT FROM mcp.blob_uploads WHERE file_id = p_file_id AND published_version_id IS NOT NULL);
$$;
GRANT EXECUTE ON FUNCTION mcp.check_file_published(uuid) TO myctx_mcp;

-- Whether these contents were attached to a document before. An import must also see files that are sensitive,
-- archived, replaced or in the trash. Otherwise each new message of a thread would bring them back as they were.
-- It does not tell of a file that the person cannot see.
CREATE FUNCTION context.has_contents(p_document uuid, p_sha256 text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.has_scope('vault:write') AND context.my_record_access(p_document) >= 2 AND EXISTS (
    SELECT FROM context.record_links l JOIN context.records r ON r.id = l.to_id
    JOIN context.record_versions v ON v.record_id = r.id
    WHERE l.from_id = p_document AND l.relation = 'attachment' AND v.checksum = p_sha256
      AND context._account_record_access(r.id, context._acting_enabled_user_id()) >= 1
  );
$$;
GRANT EXECUTE ON FUNCTION context.has_contents(uuid, text) TO myctx_user;

-- The file with this ID, or with this ID of a version, its current version, and whether that still has the contents of
-- the version p_id. An assistant that may only find it cannot read the versions, but must still name the one that it
-- replaces. replace_file checks who may do that.
CREATE FUNCTION context.file_to_replace(p_id uuid) RETURNS TABLE (
  record_id uuid, version_id uuid, revision integer, same_contents boolean
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT r.id, v.id, r.revision, NOT EXISTS (
    SELECT FROM context.record_versions x
    WHERE x.id = p_id AND (x.checksum, x.external_uri, x.mime_type) IS DISTINCT FROM (v.checksum, v.external_uri, v.mime_type)
  )
  FROM context.records r JOIN context.record_versions v ON v.record_id = r.id
  -- An old file and its first version can have the same ID. Then it means the record.
  WHERE r.id = coalesce(
      (SELECT x.id FROM context.records x WHERE x.id = p_id), (SELECT x.record_id FROM context.record_versions x WHERE x.id = p_id))
    AND r.kind = 'file' AND v.replaced_at IS NULL
    AND context.has_scope('vault:write') AND context.my_record_access(r.id) >= 1
$$;
GRANT EXECUTE ON FUNCTION context.file_to_replace(uuid) TO myctx_user;

-- An earlier version that the caller may go back to, for restore_version. An assistant with only an approval to edit
-- cannot read the table of versions. For a sensitive record the person goes back, so the assistant learns nothing.
CREATE FUNCTION context.earlier_version(p_id uuid, p_version integer) RETURNS TABLE (version_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT v.id FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
  WHERE v.record_id = p_id AND v.version = p_version AND v.purge_at IS NULL
    AND NOT (r.sensitive AND context.is_assistant())
    AND v.replaced_at > context.my_record_added_at(p_id) AND context.may_edit(p_id)
$$;
GRANT EXECUTE ON FUNCTION context.earlier_version(uuid, integer) TO myctx_user;

-- Who can open what an upload link adds, for its page: a new file in p_space, or a new version of the file that
-- has p_version. It only counts the people whom the caller cannot see, such as those of a circle that the
-- assistant is not allowed to see, because the assistant can open the page too.
CREATE FUNCTION context.upload_readers(p_space text, p_version uuid) RETURNS TABLE (
  space text, sensitive boolean, people text[], others bigint
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH me AS (
    SELECT context._acting_enabled_user_id() AS id
  ), target AS (
    SELECT r.id, r.space::text, r.sensitive FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
    WHERE v.id = p_version AND context.may_edit(r.id)
    UNION ALL
    SELECT NULL, p_space, false WHERE p_version IS NULL AND context.has_scope('vault:write') AND context.may_add('file', p_space, true)
  ), circles AS (
    SELECT c.name, context._circle_access_for_user(c.name, me.id) >= 1 AND context.agent_allows_circle(c.name) AS mine
    FROM me CROSS JOIN target t JOIN context.circles c ON c.archived_at IS NULL AND (
      t.id IS NULL AND c.name = t.space
      OR EXISTS (SELECT FROM context.record_circles rc WHERE rc.record_id = t.id AND rc.circle = c.name))
  ), readers (user_id, named) AS (
    -- A new file belongs to the person who adds it.
    SELECT me.id, true FROM me CROSS JOIN target t WHERE t.id IS NULL
    UNION ALL
    SELECT m.user_id, true FROM target t JOIN context.record_members m ON m.record_id = t.id
    UNION ALL
    SELECT m.user_id, c.mine FROM circles c JOIN context.circle_members m ON m.circle = c.name
  ), people AS (
    SELECT u.username::text AS name, u.id = me.id OR bool_or(r.named) AND context.has_scope('context:read') AS named
    FROM me CROSS JOIN readers r JOIN context.users u ON u.id = r.user_id AND u.enabled GROUP BY u.id, u.username, me.id
  )
  SELECT t.space, t.sensitive, ARRAY(SELECT p.name FROM people p WHERE p.named ORDER BY p.name),
    (SELECT count(*) FROM people p WHERE NOT p.named)
  FROM target t
$$;
GRANT EXECUTE ON FUNCTION context.upload_readers(text, uuid) TO myctx_user;

-- The text that was read from the contents of a file belongs to the newest version that has these contents. Move it
-- there after a new version was added, or before the versions p_gone are deleted.
CREATE FUNCTION context._move_pages(p_records uuid[], p_gone uuid[] DEFAULT '{}') RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  WITH found AS (
    SELECT v.id, v.version, v.id = ANY(p_gone) AS gone, (v.record_id, coalesce(v.checksum, v.external_uri), v.mime_type) AS contents,
      EXISTS (SELECT FROM context.record_pages p WHERE p.version_id = v.id) AS has_text
    FROM context.record_versions v WHERE v.record_id = ANY(p_records) AND v.kind = 'file'
  ), source AS (
    SELECT DISTINCT ON (contents) id, contents FROM found WHERE has_text ORDER BY contents, gone, version DESC
  ), target AS (
    SELECT DISTINCT ON (contents) id, contents, has_text FROM found WHERE NOT gone ORDER BY contents, version DESC
  )
  UPDATE context.record_pages p SET version_id = t.id
  FROM source s JOIN target t USING (contents) WHERE p.version_id = s.id AND NOT t.has_text
$$;

-- Give a file new contents, as a new version with the ID p_version. Title, text, tags and dates stay, but the server
-- changes the title if its ending no longer fits. Returns the new revision, or the same one if the file has these
-- contents already.
CREATE FUNCTION context.replace_file(
  p_id uuid, p_revision integer, p_mime text, p_checksum text, p_uri text DEFAULT null,
  p_title text DEFAULT null, p_version uuid DEFAULT uuidv7()
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  old context.records := context._lock_for_edit(p_id, p_revision);
  v context.record_versions;
BEGIN
  IF old.kind <> 'file' THEN
    RAISE EXCEPTION 'Only a file has contents' USING ERRCODE = '23514';
  END IF;
  SELECT * INTO STRICT v FROM context.record_versions WHERE record_id = p_id AND replaced_at IS NULL;
  -- The same contents keep their link to another system.
  v.external_uri := CASE WHEN p_uri IS NULL AND v.checksum = p_checksum THEN v.external_uri ELSE nullif(btrim(p_uri), '') END;
  v.id := p_version;
  v.title := coalesce(p_title, v.title);
  v.checksum := p_checksum;
  v.mime_type := p_mime;
  -- Another ending of the title is no reason to lose the search aliases.
  RETURN context._save(old, v, p_aliases => (SELECT search_aliases FROM context.record_texts WHERE record_id = p_id));
END;
$$;

-- Go back to an earlier version by adding a new one like it: title, text, tags, dates and the contents of a file. An
-- assistant does it only with an ordinary record. Returns the new revision, or the same one if nothing changed.
CREATE FUNCTION context.restore_version(p_id uuid, p_revision integer, p_version uuid) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  old context.records;
  v context.record_versions;
BEGIN
  IF NOT (context.is_console() OR context.is_assistant()
    AND EXISTS (SELECT FROM context.records WHERE id = p_id AND NOT sensitive)) THEN
    RAISE EXCEPTION 'Only a person in the console can go back to an earlier version of this record' USING ERRCODE = '42501';
  END IF;
  old := context._lock_for_edit(p_id, p_revision);
  SELECT * INTO v FROM context.record_versions x
  WHERE x.id = p_version AND x.record_id = p_id AND x.purge_at IS NULL
    AND x.replaced_at > context.my_record_added_at(p_id);
  IF NOT FOUND THEN
    RAISE EXCEPTION 'permission denied: no such earlier version' USING ERRCODE = '42501';
  END IF;
  v.id := uuidv7();
  -- An old version of a file does not know its tags and dates.
  IF v.tags IS NULL THEN
    v.tags := old.tags;
    v.starts_on := old.starts_on;
    v.ends_on := old.ends_on;
  END IF;
  RETURN context._save(old, v);
END;
$$;
GRANT EXECUTE ON FUNCTION context.replace_file(uuid, integer, text, text, text, text, uuid),
context.restore_version(uuid, integer, uuid) TO myctx_user;

-- context.record_versions
-- People see what was current when they got access, and everything after that. Strictly after: if a save
-- and a share happen at the same moment, the text before the save stays hidden.
-- An earlier version in the trash is for owners in the console.
GRANT SELECT ON context.record_versions TO myctx_user;
CREATE POLICY read ON context.record_versions FOR SELECT
USING (
  CASE
    WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on')
      THEN record_id IN (
        SELECT m.record_id FROM context.my_records() m
        WHERE m.can_read
      )
    ELSE context.may_read(record_id)
  END
  AND (replaced_at IS null OR replaced_at > context.my_record_added_at(record_id))
  AND (
    purge_at IS null
    OR purge_at > clock_timestamp() AND (SELECT context.is_console()) AND context.my_record_access(record_id) = 3
  )
);

-- context.blobs
-- Only someone who can read a version can find its contents.
GRANT SELECT ON context.blobs TO myctx_user;
CREATE POLICY read ON context.blobs FOR SELECT
USING (EXISTS (
  SELECT FROM context.record_versions v
  WHERE v.checksum = blobs.sha256
));

-- context.record_pages
-- Only the pages of the current version of a file in use are visible. Those of other contents stay, because the server
-- cannot read every file again, such as a PDF. A sensitive file has none, because its text would be readable in the
-- database.
GRANT SELECT, INSERT ON context.record_pages TO myctx_user;
CREATE POLICY read ON context.record_pages FOR SELECT
USING (CASE
  WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on')
    THEN version_id IN (SELECT context.my_current_versions())
  ELSE EXISTS (
    SELECT FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
    WHERE v.id = record_pages.version_id AND v.replaced_at IS null AND r.archived_at IS null
  )
END);
CREATE POLICY add ON context.record_pages FOR INSERT
WITH CHECK (context.may_change(record_id) AND EXISTS (
  SELECT FROM context.record_versions v JOIN context.records r ON r.id = v.record_id
  WHERE
    v.id = record_pages.version_id AND v.record_id = record_pages.record_id
    AND v.replaced_at IS null AND r.archived_at IS null AND NOT r.sensitive
    AND (v.mime_type IN ('application/pdf', 'application/json') OR v.mime_type LIKE 'text/%')
));

-- The policy sees the versions of the moment when the statement began. Wait for a file that is being
-- replaced or made sensitive, or its old text would stay.
CREATE FUNCTION context.lock_page_version() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM FROM context.record_versions WHERE id = NEW.version_id AND replaced_at IS NULL FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'This is not the current version' USING ERRCODE = '23514', DETAIL = 'version_replaced';
  ELSIF EXISTS (SELECT FROM context.records WHERE id = NEW.record_id AND sensitive) THEN
    RAISE EXCEPTION 'The text of a sensitive file is not kept' USING ERRCODE = '23514', DETAIL = 'text_not_sealed';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER lock_page_version BEFORE INSERT ON context.record_pages
FOR EACH ROW EXECUTE FUNCTION context.lock_page_version();

-- Extractor 2 stores unpaginated Paperless OCR. Actual PDF extraction
-- replaces the fallback atomically, including any cached OCR vectors.
CREATE FUNCTION context.retire_imported_ocr() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  DELETE FROM context.record_pages WHERE version_id = NEW.version_id AND extractor = 2;
  RETURN NULL;
END;
$$;
CREATE TRIGGER retire_imported_ocr AFTER INSERT ON context.record_pages
FOR EACH ROW
WHEN (new.extractor = 1 AND new.page_no = 1)
EXECUTE FUNCTION context.retire_imported_ocr();

CREATE FUNCTION context.set_page_terms() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    NEW.terms := context.page_vector(NEW.body);
    RETURN NEW;
END;
$$;
CREATE TRIGGER set_page_terms BEFORE INSERT OR UPDATE OF body ON context.record_pages
FOR EACH ROW EXECUTE FUNCTION context.set_page_terms();

-- Sections start every 8,000 characters and overlap by 200, so words on a
-- border stay together in one of them. page_excerpt relies on both numbers.
CREATE FUNCTION context.set_page_sections() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    NEW.sections := CASE WHEN length(NEW.body)>8200 THEN ARRAY(
        SELECT context.page_vector(substr(NEW.body,n*8000+1,8200))
        FROM generate_series(0,(length(NEW.body)-201)/8000) n ORDER BY n) END;
    RETURN NEW;
END;
$$;
-- A language change rewrites terms, and the sections hold the same stems.
CREATE TRIGGER set_page_sections BEFORE INSERT OR UPDATE OF body, terms ON context.record_pages
FOR EACH ROW EXECUTE FUNCTION context.set_page_sections();
