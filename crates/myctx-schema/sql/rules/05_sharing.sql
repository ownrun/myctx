-- Who can share a record with people and circles.

-- context.record_members
GRANT SELECT, INSERT, UPDATE, DELETE ON context.record_members TO myctx_request;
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
-- What one person can open can be thousands of rows, so it checks all records at once, like the policy on records.
CREATE POLICY rls_record_members_select ON context.record_members FOR SELECT
USING (CASE
  WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on')
    THEN record_id IN (SELECT m.record_id FROM context.my_records() m)
  ELSE context.my_record_access(record_id) >= 1
END);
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
GRANT SELECT, INSERT, UPDATE, DELETE ON context.record_circles TO myctx_request;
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
-- The list of a circle reads all its rows, so it checks all records at once, like the policy on records.
CREATE POLICY rls_record_circles_select ON context.record_circles FOR SELECT
USING (CASE
  WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on')
    THEN record_id IN (SELECT m.record_id FROM context.my_records() m)
  ELSE context.my_record_access(record_id) >= 1
END);
CREATE POLICY rls_record_circles_update ON context.record_circles FOR UPDATE
USING (context.my_record_access(record_id) = 3)
WITH CHECK (context.my_record_access(record_id) = 3);
CREATE POLICY agent_links ON context.record_circles AS RESTRICTIVE
USING (context.agent_allows_circle(circle));

-- Whether a circle on a record that the caller can find opens it for its members. An archived one does not. The caller
-- sees the link also if they are not in the circle, but not the circle itself.
CREATE FUNCTION context.circle_opens_record(p_circle text, p_record_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.has_scope('context:read') AND context.agent_allows_circle(p_circle)
    AND context.my_record_access(p_record_id) >= 1 AND EXISTS (
      SELECT FROM context.record_circles l JOIN context.circles c ON c.name = l.circle
      WHERE l.record_id = p_record_id AND l.circle = p_circle AND c.archived_at IS NULL)
$$;
GRANT EXECUTE ON FUNCTION context.circle_opens_record(text, uuid) TO myctx_request;

-- Moves a record to this circle, or without one to the personal space of an owner that is left. Only triggers
-- with the rights of the owner call it.
CREATE FUNCTION context._move_home(p_record uuid, p_circle text DEFAULT null) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r           context.records;
  v_new_space text := p_circle;
BEGIN
  SELECT * INTO r FROM context.records WHERE id = p_record FOR UPDATE;
  IF v_new_space IS NULL THEN
    SELECT u.username INTO v_new_space
    FROM context.record_members im
    JOIN context.users u ON u.id = im.user_id
    WHERE im.record_id = p_record AND im.role = 'owner'
    ORDER BY (u.id = r.created_by) DESC NULLS LAST, u.username ASC
    LIMIT 1;
  END IF;

  IF v_new_space IS NULL OR v_new_space = r.space THEN
    RETURN;
  END IF;

  -- Only active records hold their import key.
  IF r.archived_at IS NULL AND r.deleted_at IS NULL AND EXISTS (
    SELECT 1 FROM context.records
    WHERE space = v_new_space
      AND external_key = r.external_key
      AND archived_at IS NULL
      AND deleted_at IS NULL
  ) THEN
    r.external_key := left(r.external_key, 175) || ':detached:' || left(r.id::TEXT, 8);
  END IF;

  UPDATE context.records
  SET space = v_new_space, external_key = r.external_key
  WHERE id = r.id;
END;
$$;

CREATE FUNCTION context.trg_record_circles_after_delete_space_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_space text;
BEGIN
  -- A record that is removed for good is gone already.
  SELECT space INTO v_space FROM context.records WHERE id = OLD.record_id FOR UPDATE;
  IF NOT FOUND OR v_space <> OLD.circle THEN
    RETURN OLD;
  END IF;

  -- Prefer another remaining active linked circle.
  PERFORM context._move_home(OLD.record_id, (
    SELECT ic.circle
    FROM context.record_circles ic
    JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
    WHERE ic.record_id = OLD.record_id
    ORDER BY ic.circle ASC
    LIMIT 1
  ));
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
  v_actor    UUID := context.acting_person(TG_OP = 'DELETE' AND pg_trigger_depth() > 1);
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
      RAISE EXCEPTION 'Cannot share a record with archived circle %', NEW.circle
        USING ERRCODE = '23514', DETAIL = 'circle_archived';
    END IF;

    PERFORM FROM context.records WHERE id = NEW.record_id FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Record % does not exist', NEW.record_id
        USING ERRCODE = '23503';
    END IF;

    NEW.added_by := v_actor;
    NEW.added_at := now();
    RETURN NEW;
  ELSIF TG_OP = 'DELETE' THEN
    -- The owner of a circle can take out what others put in, but cannot put it back.
    IF context.is_assistant() AND pg_trigger_depth() = 1 AND context.my_record_access(OLD.record_id) < 3 THEN
      RAISE EXCEPTION 'Only a person can take record % of somebody else out of a circle', OLD.record_id
        USING ERRCODE = '42501', DETAIL = 'person_required';
    END IF;
    RETURN OLD;
  END IF;

  NEW.record_id := OLD.record_id;
  NEW.circle := OLD.circle;
  NEW.added_by := OLD.added_by;
  NEW.added_at := OLD.added_at;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_record_circles_before_write BEFORE INSERT OR DELETE OR UPDATE ON context.record_circles
FOR EACH ROW EXECUTE FUNCTION context.trg_record_circles_before_write();

CREATE FUNCTION context.trg_record_members_before_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_caller_id    UUID := context.acting_user_id();
  v_actor        UUID := context.acting_person(TG_OP = 'DELETE' AND pg_trigger_depth() > 1);
  v_other_owners INTEGER;
BEGIN
  -- Nobody can take a record back from an owner. This also stops sharing with and moving to a circle with joint
  -- ownership, if one of its owners does not own the record yet. A record of this transaction is new.
  IF TG_OP <> 'DELETE' AND NEW.role = 'owner' AND context.is_assistant()
    AND EXISTS (SELECT FROM context.records WHERE id = NEW.record_id AND created_at <> now())
    AND NOT EXISTS (
      SELECT FROM context.record_members WHERE record_id = NEW.record_id AND user_id = NEW.user_id AND role = 'owner') THEN
    RAISE EXCEPTION 'Only a person can add an owner to record %', NEW.record_id
      USING ERRCODE = '42501', DETAIL = 'person_required';
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF NEW.user_id IS NULL OR NOT EXISTS (SELECT 1 FROM context.users WHERE id = NEW.user_id) THEN
      RAISE EXCEPTION 'User % does not exist', NEW.user_id
        USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;

    PERFORM FROM context.records WHERE id = NEW.record_id FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Record % does not exist', NEW.record_id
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
        RAISE EXCEPTION 'Cannot demote another owner of record %', OLD.record_id
          USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
      END IF;

      PERFORM 1 FROM context.records WHERE id = OLD.record_id FOR UPDATE;

      SELECT COUNT(*)::INTEGER INTO v_other_owners
      FROM context.record_members
      WHERE record_id = OLD.record_id AND role = 'owner' AND user_id <> OLD.user_id;

      IF v_other_owners = 0 THEN
        RAISE EXCEPTION 'Cannot demote the last owner of record %', OLD.record_id
          USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
      END IF;
      IF context.is_assistant() THEN
        RAISE EXCEPTION 'Only a person can step down as an owner of record %', OLD.record_id
          USING ERRCODE = '42501', DETAIL = 'person_required';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  -- TG_OP = 'DELETE'
  PERFORM 1 FROM context.records WHERE id = OLD.record_id FOR UPDATE;
  -- The record is removed for good, so its last owner goes too.
  IF NOT FOUND THEN RETURN OLD; END IF;

  IF OLD.role = 'owner' THEN
    IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot remove another owner from record %', OLD.record_id
        USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
    END IF;

    SELECT COUNT(*)::INTEGER INTO v_other_owners
    FROM context.record_members
    WHERE record_id = OLD.record_id AND role = 'owner' AND user_id <> OLD.user_id;

    IF v_other_owners = 0 THEN
      RAISE EXCEPTION 'Cannot remove the last owner from record %', OLD.record_id
        USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
    END IF;
  END IF;
  IF OLD.user_id = v_caller_id AND context.is_assistant() THEN
    RAISE EXCEPTION 'Only a person can give up their access to record %', OLD.record_id
      USING ERRCODE = '42501', DETAIL = 'person_required';
  END IF;

  RETURN OLD;
END;
$$;
CREATE TRIGGER trg_record_members_before_write BEFORE INSERT OR DELETE OR UPDATE ON context.record_members
FOR EACH ROW EXECUTE FUNCTION context.trg_record_members_before_write();

-- Who gives up owning a record does not keep it in their personal space.
CREATE FUNCTION context.trg_record_members_leave_space() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF EXISTS (
    SELECT FROM context.records r JOIN context.users u ON u.username = r.space
    WHERE r.id = OLD.record_id AND u.id = OLD.user_id
  ) THEN
    PERFORM context._move_home(OLD.record_id);
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_record_members_after_delete_leave_space AFTER DELETE ON context.record_members
FOR EACH ROW WHEN (old.role = 'owner') EXECUTE FUNCTION context.trg_record_members_leave_space();
CREATE TRIGGER trg_record_members_after_update_leave_space AFTER UPDATE OF role ON context.record_members
FOR EACH ROW WHEN (old.role = 'owner' AND new.role <> 'owner')
EXECUTE FUNCTION context.trg_record_members_leave_space();

-- An insert that waits for the lock of the record still passes RLS with the access its caller had before
-- the wait. Check again once the lock is held, so a former owner cannot regain access to a record
-- that has just moved. These triggers sort after the *_before_write ones, which take the lock.
CREATE FUNCTION context.trg_recheck_record_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF pg_trigger_depth() = 1
     AND NOT context.is_operator()
     AND context.my_record_access(NEW.record_id) < 3 THEN
    RAISE EXCEPTION 'permission denied: only an owner can share record %', NEW.record_id
      USING ERRCODE = '42501', DETAIL = 'owner_access_required';
  -- An assistant leaves a sensitive one to the person. It can also have become sensitive during the wait.
  ELSIF pg_trigger_depth() = 1 AND NOT context.is_operator() AND NOT context.may_change(NEW.record_id) THEN
    RAISE EXCEPTION 'permission denied: only a person can share record %', NEW.record_id
      USING ERRCODE = '42501', DETAIL = 'person_required';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_record_members_recheck_owner BEFORE INSERT ON context.record_members
FOR EACH ROW EXECUTE FUNCTION context.trg_recheck_record_owner();
CREATE TRIGGER trg_record_circles_recheck_owner BEFORE INSERT ON context.record_circles
FOR EACH ROW EXECUTE FUNCTION context.trg_recheck_record_owner();

-- For the offer to share the files of a document together with it, or to stop sharing them: the files on it that the
-- caller can find, an archived one only if they have it already, because sharing needs a restore, whether a person, or
-- everybody in a circle, already has each of them, whether taking away their own share would hide it, and whether the
-- caller can share it. Taking it away would not hide it from an owner, or if a circle shows it too. It runs with the
-- rights of the caller, so it does not count a circle of the person that the caller is not in.
CREATE FUNCTION context.files_to_share(
  p_document uuid, p_user uuid DEFAULT null, p_circle text DEFAULT null
) RETURNS TABLE (record_id uuid, shared boolean, can_stop boolean, can_share boolean)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT r.id, s.role IS NOT NULL OR s.circle OR s.through,
    coalesce(s.role <> 'owner', s.circle) AND NOT s.through,
    context.my_record_access(r.id) = 3 AND context.may_share(r.id)
  FROM context.record_links l JOIN context.records r ON r.id = l.to_id
  CROSS JOIN LATERAL (SELECT
    (SELECT m.role FROM context.record_members m WHERE m.record_id = r.id AND m.user_id = p_user) AS role,
    EXISTS (SELECT FROM context.record_circles rc JOIN context.circles c ON c.name = rc.circle
      WHERE rc.record_id = r.id AND c.archived_at IS NULL AND c.name = p_circle) AS circle,
    EXISTS (SELECT FROM context.record_circles rc JOIN context.circles c ON c.name = rc.circle
      JOIN context.circle_members m ON m.circle = c.name
      WHERE rc.record_id = r.id AND c.archived_at IS NULL AND m.user_id = p_user) AS through) s
  WHERE l.from_id = p_document AND l.relation = 'attachment'
    AND (r.archived_at IS NULL OR s.role IS NOT NULL OR s.circle OR s.through)
$$;
GRANT EXECUTE ON FUNCTION context.files_to_share(uuid, uuid, text) TO myctx_request;
