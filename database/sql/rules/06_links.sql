-- Who can see and change links between records, and attach a file to a document.

-- A link belongs to the record that it starts from. To attach a file, find it: attaching gives nobody access to
-- it. An assistant also needs the right to write files.
CREATE FUNCTION context.may_link(p_from uuid, p_to uuid, p_relation text) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.may_edit(p_from) AND context.my_record_access(p_to) >= 1
    AND (p_relation <> 'attachment' OR context.has_scope('vault:write'))
$$;
GRANT EXECUTE ON FUNCTION context.may_link(uuid, uuid, text) TO myctx_user;

-- context.record_links
-- Someone who cannot find both records does not learn that there is a link.
GRANT SELECT, INSERT, UPDATE, DELETE ON context.record_links TO myctx_user;
CREATE POLICY find ON context.record_links FOR SELECT
USING ((SELECT context.has_scope('context:read')) AND CASE
  WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on')
    THEN
      from_id IN (SELECT m.record_id FROM context.my_records() m)
      AND to_id IN (SELECT m.record_id FROM context.my_records() m)
  ELSE context.my_record_access(from_id) >= 1 AND context.my_record_access(to_id) >= 1
END);
CREATE POLICY add ON context.record_links FOR INSERT
WITH CHECK (context.may_link(from_id, to_id, relation));
CREATE POLICY change ON context.record_links FOR UPDATE
USING (context.may_link(from_id, to_id, relation))
WITH CHECK (context.may_link(from_id, to_id, relation));
CREATE POLICY remove ON context.record_links FOR DELETE
USING (context.may_link(from_id, to_id, relation));

CREATE FUNCTION context.trg_record_links_before_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  NEW.note := COALESCE(NEW.note, '');
  IF TG_OP = 'UPDATE' THEN
    NEW.from_id    := OLD.from_id;
    NEW.to_id      := OLD.to_id;
    NEW.relation   := OLD.relation;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    RETURN NEW;
  END IF;

  NEW.created_by := context.acting_person();
  NEW.created_at := now();
  -- Lock both by ID, then check again: one may be archived, deleted or moved at this moment.
  PERFORM FROM context.records WHERE id IN (NEW.from_id, NEW.to_id) ORDER BY id FOR SHARE;
  -- First, so that the next error tells nothing about a record that the caller cannot find.
  IF NOT context.is_operator() AND NOT context.may_link(NEW.from_id, NEW.to_id, NEW.relation) THEN
    RAISE EXCEPTION 'permission denied: cannot link these records' USING ERRCODE = '42501';
  END IF;
  IF NEW.relation = 'attachment' THEN
    IF NOT EXISTS (
      SELECT FROM context.records d JOIN context.records f ON f.id = NEW.to_id
      WHERE d.id = NEW.from_id AND d.kind = 'document' AND f.kind = 'file'
    ) THEN
      RAISE EXCEPTION 'Only a file can be attached, and only to a document'
        USING ERRCODE = '23514', DETAIL = 'attachment_kind';
    ELSIF EXISTS (SELECT FROM context.records WHERE id IN (NEW.from_id, NEW.to_id) AND archived_at IS NOT NULL) THEN
      RAISE EXCEPTION 'The record is archived' USING ERRCODE = '23514', DETAIL = 'record_archived';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_record_links_before_write BEFORE INSERT OR UPDATE ON context.record_links
FOR EACH ROW EXECUTE FUNCTION context.trg_record_links_before_write();

-- The links of an archived record stay as they are until it is restored. It runs after the trigger above, which first
-- checks the rights and locks the records of a new link. It takes no lock itself, because a change has the lock of the
-- link already. Deleting a record for good deletes its links too, at a deeper level.
CREATE FUNCTION context.trg_record_links_from_archived() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  l context.record_links := CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
BEGIN
  IF pg_trigger_depth() = 1 AND NOT context.is_operator() AND (
    SELECT archived_at IS NOT NULL FROM context.records WHERE id = l.from_id
  ) THEN
    RAISE EXCEPTION 'The record is archived' USING ERRCODE = '23514', DETAIL = 'record_archived';
  END IF;
  RETURN l;
END;
$$;
CREATE TRIGGER trg_record_links_from_archived BEFORE INSERT OR UPDATE OR DELETE ON context.record_links
FOR EACH ROW EXECUTE FUNCTION context.trg_record_links_from_archived();

-- By its document the server knows that a file in Paperless or a mailbox is sensitive here. See
-- context._sensitive_with_keys.
CREATE FUNCTION context.trg_keep_sensitive_attached() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF context.is_assistant() AND EXISTS (SELECT FROM context.records WHERE id = OLD.to_id AND sensitive) THEN
    RAISE EXCEPTION 'Only a person can detach a sensitive file' USING ERRCODE = '42501', DETAIL = 'person_required';
  END IF;
  RETURN OLD;
END;
$$;
CREATE TRIGGER trg_keep_sensitive_attached BEFORE DELETE ON context.record_links
FOR EACH ROW WHEN (old.relation = 'attachment') EXECUTE FUNCTION context.trg_keep_sensitive_attached();
