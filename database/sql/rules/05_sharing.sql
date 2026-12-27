-- Who can share a document with people and circles.

-- context.record_members
GRANT SELECT, INSERT, UPDATE, DELETE ON context.record_members TO myctx_user;
CREATE POLICY rls_record_members_delete ON context.record_members FOR DELETE
USING (
  context.my_record_access(record_id) = 3 AND role <> 'owner'
  OR user_id = context.acting_user_id() AND context.my_is_enabled()
);
CREATE POLICY rls_record_members_insert ON context.record_members FOR INSERT
WITH CHECK (context.my_record_access(record_id) = 3);
CREATE POLICY rls_record_members_scope_delete ON context.record_members AS RESTRICTIVE FOR DELETE
USING (context.may_share(record_id));
CREATE POLICY rls_record_members_scope_insert ON context.record_members AS RESTRICTIVE FOR INSERT
WITH CHECK (context.may_share(record_id));
CREATE POLICY rls_record_members_scope_select ON context.record_members AS RESTRICTIVE FOR SELECT
USING (context.has_scope('context:read'));
CREATE POLICY rls_record_members_scope_update ON context.record_members AS RESTRICTIVE FOR UPDATE
USING (context.may_share(record_id))
WITH CHECK (context.may_share(record_id));
CREATE POLICY rls_record_members_select ON context.record_members FOR SELECT
USING (context.my_record_access(record_id) >= 1);
CREATE POLICY rls_record_members_update ON context.record_members FOR UPDATE
USING (
  context.my_record_access(record_id) = 3 AND role <> 'owner'
  OR user_id = context.acting_user_id()
  AND context.my_is_enabled()
  AND role = 'owner'
  AND context.my_record_access(record_id) = 3
)
WITH CHECK (role IN ('owner', 'write', 'read'));

-- context.record_circles
GRANT SELECT, INSERT, UPDATE, DELETE ON context.record_circles TO myctx_user;
CREATE POLICY rls_record_circles_delete ON context.record_circles FOR DELETE
USING (context.my_record_access(record_id) = 3 OR context.my_circle_access(circle) = 3);
CREATE POLICY rls_record_circles_insert ON context.record_circles FOR INSERT
WITH CHECK (context.my_record_access(record_id) = 3 AND context.my_circle_access(circle) >= 2);
CREATE POLICY rls_record_circles_scope_delete ON context.record_circles AS RESTRICTIVE FOR DELETE
USING (context.may_share(record_id));
CREATE POLICY rls_record_circles_scope_insert ON context.record_circles AS RESTRICTIVE FOR INSERT
WITH CHECK (
  context.may_share(record_id)
  OR context.may_change(record_id) AND circle = context.record_current_space(record_id)
);
CREATE POLICY rls_record_circles_scope_select ON context.record_circles AS RESTRICTIVE FOR SELECT
USING (context.has_scope('context:read'));
CREATE POLICY rls_record_circles_scope_update ON context.record_circles AS RESTRICTIVE FOR UPDATE
USING (context.may_share(record_id))
WITH CHECK (context.may_share(record_id));
CREATE POLICY rls_record_circles_select ON context.record_circles FOR SELECT
USING (context.my_record_access(record_id) >= 1);
CREATE POLICY rls_record_circles_update ON context.record_circles FOR UPDATE
USING (context.my_record_access(record_id) = 3)
WITH CHECK (context.my_record_access(record_id) = 3);
CREATE POLICY agent_links ON context.record_circles AS RESTRICTIVE
USING (context.agent_allows_circle(circle));

CREATE FUNCTION context.trg_record_circles_after_delete_space_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, pg_temp AS $$
DECLARE
  v_cur_space TEXT;
  v_ext_key   TEXT;
  v_created   UUID;
  v_archived  TIMESTAMPTZ;
  v_new_space TEXT;
  v_new_ext   TEXT;
BEGIN
  SELECT i.space, i.external_key, i.created_by, i.archived_at
  INTO v_cur_space, v_ext_key, v_created, v_archived
  FROM context.records i
  WHERE i.id = OLD.record_id
  FOR UPDATE;

  IF NOT FOUND OR v_cur_space <> OLD.circle THEN
    RETURN OLD;
  END IF;

  -- Prefer another remaining active linked circle; otherwise a remaining owner's current personal username
  SELECT ic.circle INTO v_new_space
  FROM context.record_circles ic
  JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
  WHERE ic.record_id = OLD.record_id
  ORDER BY ic.circle ASC
  LIMIT 1;

  IF v_new_space IS NULL THEN
    SELECT u.username INTO v_new_space
    FROM context.record_members im
    JOIN context.users u ON u.id = im.user_id
    WHERE im.record_id = OLD.record_id AND im.role = 'owner'
    ORDER BY (u.id = v_created) DESC NULLS LAST, u.username ASC
    LIMIT 1;
  END IF;

  IF v_new_space IS NULL OR v_new_space = v_cur_space THEN
    RETURN OLD;
  END IF;

  v_new_ext := v_ext_key;
  IF v_ext_key IS NOT NULL AND v_archived IS NULL THEN
    IF EXISTS (
      SELECT 1 FROM context.records
      WHERE space = v_new_space
        AND external_key = v_ext_key
        AND archived_at IS NULL
        AND id <> OLD.record_id
    ) THEN
      v_new_ext := left(v_ext_key, 175) || ':detached:' || left(OLD.record_id::TEXT, 8);
    END IF;
  END IF;

  UPDATE context.records
  SET space = v_new_space, external_key = v_new_ext
  WHERE id = OLD.record_id;

  RETURN OLD;
END;
$$;
CREATE TRIGGER trg_record_circles_after_delete_space_sync AFTER DELETE ON context.record_circles
FOR EACH ROW EXECUTE FUNCTION context.trg_record_circles_after_delete_space_sync();

CREATE FUNCTION context.trg_record_circles_after_insert_co_own() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_auto_co_own BOOLEAN;
BEGIN
  IF NEW.access <> 'write' THEN
    RETURN NEW;
  END IF;

  SELECT c.auto_co_own INTO v_auto_co_own
  FROM context.circles c
  WHERE c.name = NEW.circle AND c.archived_at IS NULL;

  IF COALESCE(v_auto_co_own, FALSE) THEN
    INSERT INTO context.record_members (record_id, user_id, role)
    SELECT NEW.record_id, cm.user_id, 'owner'
    FROM context.circle_members cm
    WHERE cm.circle = NEW.circle AND cm.role = 'owner'
    ON CONFLICT (record_id, user_id) DO UPDATE
      SET role = 'owner'
      WHERE context.record_members.role <> 'owner';
  END IF;

  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_record_circles_after_insert_co_own AFTER INSERT ON context.record_circles
FOR EACH ROW EXECUTE FUNCTION context.trg_record_circles_after_insert_co_own();

CREATE FUNCTION context.trg_record_circles_before_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_actor    UUID := context.acting_person();
  v_archived TIMESTAMPTZ;
BEGIN
  IF TG_OP = 'INSERT' THEN
    -- Canonical lock order: lock context.circles BEFORE context.records
    SELECT c.archived_at INTO v_archived
    FROM context.circles c
    WHERE c.name = NEW.circle
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Circle % does not exist', NEW.circle
        USING ERRCODE = '23503';
    END IF;
    IF v_archived IS NOT NULL THEN
      RAISE EXCEPTION 'Cannot link document to archived circle %', NEW.circle
        USING ERRCODE = '23514', DETAIL = 'circle_archived';
    END IF;

    PERFORM FROM context.records WHERE id = NEW.record_id FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Document % does not exist', NEW.record_id
        USING ERRCODE = '23503';
    END IF;

    NEW.added_by := v_actor;
    NEW.added_at := now();
    RETURN NEW;
  END IF;

  NEW.record_id := OLD.record_id;
  NEW.circle := OLD.circle;
  NEW.added_by := OLD.added_by;
  NEW.added_at := OLD.added_at;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_record_circles_before_write BEFORE INSERT OR UPDATE ON context.record_circles
FOR EACH ROW EXECUTE FUNCTION context.trg_record_circles_before_write();

CREATE FUNCTION context.trg_record_members_before_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_caller_id    UUID := context.acting_user_id();
  v_actor        UUID := context.acting_person();
  v_other_owners INTEGER;
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.user_id IS NULL OR NOT EXISTS (SELECT 1 FROM context.users WHERE id = NEW.user_id) THEN
      RAISE EXCEPTION 'User % does not exist', NEW.user_id
        USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;

    PERFORM FROM context.records WHERE id = NEW.record_id FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Document % does not exist', NEW.record_id
        USING ERRCODE = '23503';
    END IF;

    NEW.added_by := v_actor;
    NEW.added_at := now();
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    NEW.record_id := OLD.record_id;
    NEW.user_id := OLD.user_id;
    NEW.added_by := OLD.added_by;
    NEW.added_at := OLD.added_at;

    IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
      IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
        RAISE EXCEPTION 'Cannot demote another owner of document %', OLD.record_id
          USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
      END IF;

      PERFORM 1 FROM context.records WHERE id = OLD.record_id FOR UPDATE;

      SELECT COUNT(*)::INTEGER INTO v_other_owners
      FROM context.record_members
      WHERE record_id = OLD.record_id AND role = 'owner' AND user_id <> OLD.user_id;

      IF v_other_owners = 0 THEN
        RAISE EXCEPTION 'Cannot demote the last owner of document %', OLD.record_id
          USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  -- TG_OP = 'DELETE'
  PERFORM 1 FROM context.records WHERE id = OLD.record_id FOR UPDATE;

  IF OLD.role = 'owner' THEN
    IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot remove another owner from document %', OLD.record_id
        USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
    END IF;

    SELECT COUNT(*)::INTEGER INTO v_other_owners
    FROM context.record_members
    WHERE record_id = OLD.record_id AND role = 'owner' AND user_id <> OLD.user_id;

    IF v_other_owners = 0 THEN
      RAISE EXCEPTION 'Cannot remove the last owner from document %', OLD.record_id
        USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
    END IF;
  END IF;

  RETURN OLD;
END;
$$;
CREATE TRIGGER trg_record_members_before_write BEFORE INSERT OR DELETE OR UPDATE ON context.record_members
FOR EACH ROW EXECUTE FUNCTION context.trg_record_members_before_write();

-- An insert that waits for the document lock still passes RLS with the access its caller had before
-- the wait. Check again once the lock is held, so a former owner cannot regain access to a document
-- that has just moved. These triggers sort after the *_before_write ones, which take the lock.
CREATE FUNCTION context.trg_recheck_record_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF pg_trigger_depth() = 1
     AND NOT context.is_operator()
     AND context.my_record_access(NEW.record_id) < 3 THEN
    RAISE EXCEPTION 'permission denied: only an owner can share document %', NEW.record_id
      USING ERRCODE = '42501', DETAIL = 'owner_access_required';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_record_members_recheck_owner BEFORE INSERT ON context.record_members
FOR EACH ROW EXECUTE FUNCTION context.trg_recheck_record_owner();
CREATE TRIGGER trg_record_circles_recheck_owner BEFORE INSERT ON context.record_circles
FOR EACH ROW EXECUTE FUNCTION context.trg_recheck_record_owner();
