-- Who can see and change links between documents.

-- context.record_links
GRANT SELECT, INSERT, UPDATE, DELETE ON context.record_links TO myctx_user;
CREATE POLICY rls_record_links_delete ON context.record_links FOR DELETE
USING (context.may_edit(from_id) AND context.my_record_access(to_id) >= 1);
CREATE POLICY rls_record_links_insert ON context.record_links FOR INSERT
WITH CHECK (context.may_edit(from_id) AND context.my_record_access(to_id) >= 1);
CREATE POLICY rls_record_links_scope_select ON context.record_links AS RESTRICTIVE FOR SELECT
USING (context.has_scope('context:read'));
CREATE POLICY rls_record_links_select ON context.record_links FOR SELECT
USING (context.my_record_access(from_id) >= 1 AND context.my_record_access(to_id) >= 1);
CREATE POLICY rls_record_links_update ON context.record_links FOR UPDATE
USING (context.may_edit(from_id) AND context.my_record_access(to_id) >= 1)
WITH CHECK (context.may_edit(from_id) AND context.my_record_access(to_id) >= 1);

CREATE FUNCTION context.trg_record_links_before_write() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, context AS $$
DECLARE
  v_actor   UUID := context.acting_person();
BEGIN
  NEW.note := COALESCE(NEW.note, '');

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
CREATE TRIGGER trg_record_links_before_write BEFORE INSERT OR UPDATE ON context.record_links
FOR EACH ROW EXECUTE FUNCTION context.trg_record_links_before_write();
