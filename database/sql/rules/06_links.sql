-- Who can see and change links between documents.

-- context.document_links
GRANT SELECT, INSERT, UPDATE, DELETE ON context.document_links TO myctx_user;
CREATE POLICY rls_document_links_delete ON context.document_links FOR DELETE
USING (context.my_document_access(from_id) >= 2 AND context.my_document_access(to_id) >= 1);
CREATE POLICY rls_document_links_insert ON context.document_links FOR INSERT
WITH CHECK (context.my_document_access(from_id) >= 2 AND context.my_document_access(to_id) >= 1);
CREATE POLICY rls_document_links_scope_delete ON context.document_links AS RESTRICTIVE FOR DELETE
USING (context.has_scope('context:write'));
CREATE POLICY rls_document_links_scope_insert ON context.document_links AS RESTRICTIVE FOR INSERT
WITH CHECK (context.has_scope('context:write'));
CREATE POLICY rls_document_links_scope_select ON context.document_links AS RESTRICTIVE FOR SELECT
USING (context.has_scope('context:read'));
CREATE POLICY rls_document_links_scope_update ON context.document_links AS RESTRICTIVE FOR UPDATE
USING (context.has_scope('context:write'))
WITH CHECK (context.has_scope('context:write'));
CREATE POLICY rls_document_links_select ON context.document_links FOR SELECT
USING (context.my_document_access(from_id) >= 1 AND context.my_document_access(to_id) >= 1);
CREATE POLICY rls_document_links_update ON context.document_links FOR UPDATE
USING (context.my_document_access(from_id) >= 2 AND context.my_document_access(to_id) >= 1)
WITH CHECK (context.my_document_access(from_id) >= 2 AND context.my_document_access(to_id) >= 1);

CREATE FUNCTION context.trg_document_links_before_write() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, context AS $$
DECLARE
  v_actor   UUID := context.acting_person();
BEGIN
  NEW.relation := lower(btrim(NEW.relation));
  NEW.note     := btrim(COALESCE(NEW.note, ''));

  IF TG_OP = 'INSERT' THEN
    NEW.created_by := v_actor;
    NEW.created_at := now();
  ELSE
    NEW.from_id    := OLD.from_id;
    NEW.to_id      := OLD.to_id;
    NEW.relation   := OLD.relation;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
  END IF;

  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_document_links_before_write BEFORE INSERT OR UPDATE ON context.document_links
FOR EACH ROW EXECUTE FUNCTION context.trg_document_links_before_write();
