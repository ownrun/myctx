-- Who can see, change and join a circle.

CREATE FUNCTION context.my_circles() RETURNS TABLE (
  circle text, role text, auto_co_own boolean, description text, member_count bigint, document_count bigint,
  file_count bigint
)
LANGUAGE sql STABLE SET search_path = pg_catalog, context AS $$
  SELECT
    c.name AS circle,
    cm.role,
    c.auto_co_own,
    c.description,
    (SELECT COUNT(*)::BIGINT FROM context.circle_members m WHERE m.circle = c.name) AS member_count,
    COALESCE(n.documents, 0) AS document_count,
    COALESCE(n.files, 0) AS file_count
  FROM context.circles c
  JOIN context.circle_members cm
    ON cm.circle = c.name
   AND cm.user_id = context.acting_user_id()
  LEFT JOIN (
    SELECT ic.circle, COUNT(*) FILTER (WHERE i.kind = 'document') AS documents, COUNT(*) FILTER (WHERE i.kind = 'file') AS files
    FROM context.record_circles ic
    JOIN context.records i ON i.id = ic.record_id
    WHERE i.archived_at IS NULL AND i.deleted_at IS NULL
    GROUP BY ic.circle
  ) n ON n.circle = c.name
  WHERE c.archived_at IS NULL
    AND context.my_is_enabled()
  ORDER BY c.name;
$$;
GRANT EXECUTE ON FUNCTION context.my_circles() TO myctx_request;

-- Inviting to a circle or restoring it opens its records to more people. Its owner may not be able
-- to open all of them, so answer only whether one is sensitive. An archived one counts too.
CREATE FUNCTION context.circle_has_sensitive(p_circle text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.has_scope('sharing:write') AND context.my_circle_access_any(p_circle) = 3 AND EXISTS (
    SELECT FROM context.record_circles l JOIN context.records r ON r.id = l.record_id
    WHERE l.circle = p_circle AND r.sensitive AND r.deleted_at IS NULL)
$$;
GRANT EXECUTE ON FUNCTION context.circle_has_sensitive(text) TO myctx_request;

-- Who joins a circle can open all its documents and files, so an assistant needs the level Edit, and the
-- scopes for both. The triggers below leave to the person what gives somebody more or takes something away:
-- inviting to a circle with a sensitive record or restoring it, a new owner, joint ownership, stepping down, and
-- members who go.
CREATE FUNCTION context.may_open_circles() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.has_scope('sharing:write') AND (NOT context.is_assistant()
    OR context.my_level('document') >= 3 AND context.my_level('file') >= 3)
$$;
GRANT EXECUTE ON FUNCTION context.may_open_circles() TO myctx_request;

-- context.circles
GRANT SELECT, INSERT, UPDATE ON context.circles TO myctx_request;
CREATE POLICY rls_circles_insert ON context.circles FOR INSERT
WITH CHECK (created_by = context.acting_user_id());
CREATE POLICY rls_circles_scope_insert ON context.circles AS RESTRICTIVE FOR INSERT
WITH CHECK (context.has_scope('context:write') AND (NOT context.is_assistant() OR context.my_level('document') >= 3));
CREATE POLICY rls_circles_scope_select ON context.circles AS RESTRICTIVE FOR SELECT
USING (context.has_scope('context:read'));
-- Archiving, restoring and auto_co_own change who can open the records of the circle,
-- so updating a circle needs the same right as an invitation. A limited agent never has sharing:write.
CREATE POLICY rls_circles_scope_update ON context.circles AS RESTRICTIVE FOR UPDATE
USING (context.may_open_circles())
WITH CHECK (context.may_open_circles());
CREATE POLICY rls_circles_select ON context.circles FOR SELECT
USING (context.my_circle_member_exists(name) OR NOT acl_ready AND created_by = context.acting_user_id());
CREATE POLICY rls_circles_update ON context.circles FOR UPDATE
USING (context.my_circle_access_any(name) = 3)
WITH CHECK (context.my_circle_access_any(name) = 3);
CREATE POLICY agent_circles ON context.circles AS RESTRICTIVE
USING (context.agent_allows_circle(name));

-- context.circle_members
GRANT SELECT, INSERT, UPDATE, DELETE ON context.circle_members TO myctx_request;
CREATE POLICY rls_circle_members_delete ON context.circle_members FOR DELETE
USING (
  context.my_circle_access(circle) = 3 AND role <> 'owner'
  OR user_id = context.acting_user_id() AND context.my_is_enabled()
);
CREATE POLICY rls_circle_members_insert ON context.circle_members FOR INSERT
WITH CHECK (context.my_circle_access(circle) = 3);
-- Leaving opens nothing, so it does not need the scopes for documents and files.
CREATE POLICY rls_circle_members_scope_delete ON context.circle_members AS RESTRICTIVE FOR DELETE
USING (
  context.may_open_circles()
  OR user_id = context.acting_user_id() AND context.has_scope('sharing:write') AND context.agent_level() >= 3
);
CREATE POLICY rls_circle_members_scope_insert ON context.circle_members AS RESTRICTIVE FOR INSERT
WITH CHECK (context.may_open_circles());
CREATE POLICY rls_circle_members_scope_select ON context.circle_members AS RESTRICTIVE FOR SELECT
USING (context.has_scope('context:read'));
CREATE POLICY rls_circle_members_scope_update ON context.circle_members AS RESTRICTIVE FOR UPDATE
USING (context.may_open_circles())
WITH CHECK (context.may_open_circles());
CREATE POLICY rls_circle_members_select ON context.circle_members FOR SELECT
USING (context.my_circle_member_exists(circle));
CREATE POLICY rls_circle_members_update ON context.circle_members FOR UPDATE
USING (
  context.my_circle_access(circle) = 3 AND role <> 'owner'
  OR user_id = context.acting_user_id()
  AND context.my_is_enabled()
  AND role = 'owner'
  AND context.my_circle_access(circle) = 3
)
WITH CHECK (role IN ('owner', 'write', 'read'));
CREATE POLICY agent_members ON context.circle_members AS RESTRICTIVE
USING (context.agent_allows_circle(circle));

-- Lock a circle that the caller can move records into, before those records. A plain FOR SHARE would only find it for
-- its owners.
CREATE FUNCTION context.lock_circle(p_name text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT FROM context.circles WHERE name = p_name AND context.my_circle_access_any(p_name) >= 2
    AND context.has_scope('sharing:write') AND context.agent_allows_circle(p_name) FOR SHARE
$$;
GRANT EXECUTE ON FUNCTION context.lock_circle(text) TO myctx_request;

-- Lock a circle before a member leaves it, so that nobody shares one more record with it after the server has listed
-- those that leave too. Only an owner could lock it with a plain FOR UPDATE.
CREATE FUNCTION context.lock_circle_to_leave(p_name text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT FROM context.circles WHERE name = p_name AND context.my_circle_member_exists(p_name)
    AND context.has_scope('sharing:write') AND context.agent_allows_circle(p_name) FOR UPDATE
$$;
GRANT EXECUTE ON FUNCTION context.lock_circle_to_leave(text) TO myctx_request;

-- Take the records out of the circle that no owner is left for. They go home with the person who left.
CREATE FUNCTION context.trg_circle_members_after_delete_detach() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_record_ids UUID[];
BEGIN
  -- trg_circle_members_before_write already locked the circle. Lock only the records that go home, by ID.
  -- Everybody can go on working with the others. A new approval waits for the circle, so it needs no lock here.
  SELECT COALESCE(ARRAY_AGG(locked.id ORDER BY locked.id), '{}'::UUID[])
  INTO v_record_ids
  FROM (
    SELECT i.id
    FROM context.records i
    JOIN context.record_circles ic ON ic.record_id = i.id AND ic.circle = OLD.circle
    WHERE NOT EXISTS (
      SELECT 1
      FROM context.record_members im
      JOIN context.circle_members cm ON cm.circle = OLD.circle AND cm.user_id = im.user_id
      WHERE im.record_id = i.id AND im.role = 'owner'
    )
    ORDER BY i.id ASC
    FOR UPDATE OF i
  ) locked;

  -- A person who allowed this saw a list of them. The server compares it. Nobody finds those in the trash, so the list
  -- does not have them.
  PERFORM set_config('myctx.left_circle', ARRAY(
    SELECT r.id FROM context.records r WHERE r.id = ANY(v_record_ids) AND r.deleted_at IS NULL)::text, true);
  IF cardinality(v_record_ids) > 0 THEN
    -- The triggers of 10_approvals lock the approvals record by record, but everybody else locks them by ID.
    -- Without this, each could wait for the other.
    PERFORM FROM context.record_grants g
    WHERE g.record_id = ANY(v_record_ids) OR g.user_id = OLD.user_id AND EXISTS (
        SELECT FROM context.record_circles l WHERE l.record_id = g.record_id AND l.circle = OLD.circle)
    ORDER BY g.id FOR UPDATE;
    DELETE FROM context.record_circles
    WHERE circle = OLD.circle AND record_id = ANY(v_record_ids);
  END IF;

  RETURN OLD;
END;
$$;
CREATE TRIGGER trg_circle_members_after_delete_detach AFTER DELETE ON context.circle_members
FOR EACH ROW EXECUTE FUNCTION context.trg_circle_members_after_delete_detach();

CREATE FUNCTION context.trg_circle_members_before_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_caller_id    UUID := context.acting_user_id();
  v_actor        UUID := context.acting_person(true);
  v_other_owners INTEGER;
  v_archived     TIMESTAMPTZ;
BEGIN
  IF TG_OP = 'INSERT' THEN
    -- Canonical lock order: lock context.circles first
    SELECT c.archived_at INTO v_archived
    FROM context.circles c
    WHERE c.name = NEW.circle
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Circle % does not exist', NEW.circle
        USING ERRCODE = '23503';
    END IF;
    IF v_archived IS NOT NULL AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot add members to archived circle %', NEW.circle
        USING ERRCODE = '23514', DETAIL = 'circle_archived';
    END IF;
    -- Whoever creates a circle owns it. That is not at depth 1.
    IF context.is_assistant() AND (NEW.role = 'owner' AND pg_trigger_depth() = 1 OR context.circle_has_sensitive(NEW.circle)) THEN
      RAISE EXCEPTION 'Only a person can add an owner to circle %, or anybody if it holds a sensitive record', NEW.circle
        USING ERRCODE = '42501', DETAIL = 'person_required';
    END IF;

    IF NEW.user_id IS NULL OR NOT EXISTS (SELECT 1 FROM context.users WHERE id = NEW.user_id) THEN
      RAISE EXCEPTION 'User % does not exist', NEW.user_id
        USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;

    -- Only the administrator and the server can name someone else.
    NEW.invited_by := COALESCE(v_actor, NEW.invited_by);
    NEW.joined_at := now();
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    NEW.circle     := OLD.circle;
    NEW.user_id    := OLD.user_id;
    NEW.joined_at  := OLD.joined_at;
    NEW.invited_by := OLD.invited_by;

    IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
      IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
        RAISE EXCEPTION 'Cannot demote another owner of circle %', OLD.circle
          USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
      END IF;

      -- Canonical lock order: lock parent circle row FOR UPDATE before counting remaining owners
      PERFORM 1 FROM context.circles WHERE name = OLD.circle FOR UPDATE;

      SELECT COUNT(*)::INTEGER INTO v_other_owners
      FROM context.circle_members
      WHERE circle = OLD.circle AND role = 'owner' AND user_id <> OLD.user_id;

      IF v_other_owners = 0 THEN
        RAISE EXCEPTION 'Cannot demote the last owner of circle %', OLD.circle
          USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
      END IF;
    END IF;
    -- Nobody can take it back from an owner, and who steps down cannot become one again without another owner.
    IF (OLD.role = 'owner') <> (NEW.role = 'owner') AND context.is_assistant() THEN
      RAISE EXCEPTION 'Only a person can change who owns circle %', OLD.circle
        USING ERRCODE = '42501', DETAIL = 'person_required';
    END IF;
    RETURN NEW;
  END IF;

  -- TG_OP = 'DELETE'
  PERFORM 1 FROM context.circles WHERE name = OLD.circle FOR UPDATE;

  IF OLD.role = 'owner' THEN
    IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot remove another owner from circle %', OLD.circle
        USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
    END IF;

    SELECT COUNT(*)::INTEGER INTO v_other_owners
    FROM context.circle_members
    WHERE circle = OLD.circle AND role = 'owner' AND user_id <> OLD.user_id;

    IF v_other_owners = 0 THEN
      RAISE EXCEPTION 'Cannot remove the last owner from circle %', OLD.circle
        USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
    END IF;
  END IF;
  -- Somebody loses access, and records that nobody else owns leave the circle too.
  IF context.is_assistant() THEN
    RAISE EXCEPTION 'Only a person can remove a member of circle %', OLD.circle
      USING ERRCODE = '42501', DETAIL = 'person_required';
  END IF;

  RETURN OLD;
END;
$$;
CREATE TRIGGER trg_circle_members_before_write BEFORE INSERT OR DELETE OR UPDATE ON context.circle_members
FOR EACH ROW EXECUTE FUNCTION context.trg_circle_members_before_write();

CREATE FUNCTION context.trg_circles_after_insert_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_owner_id UUID := COALESCE(context._acting_enabled_user_id(), NEW.created_by);
BEGIN
  IF v_owner_id IS NOT NULL THEN
    INSERT INTO context.circle_members (circle, user_id, role, invited_by, joined_at)
    VALUES (NEW.name, v_owner_id, 'owner', NEW.created_by, NEW.created_at)
    ON CONFLICT (circle, user_id) DO NOTHING;
  END IF;

  UPDATE context.circles SET acl_ready = TRUE WHERE name = NEW.name AND NOT acl_ready;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_circles_after_insert_owner AFTER INSERT ON context.circles
FOR EACH ROW EXECUTE FUNCTION context.trg_circles_after_insert_owner();

CREATE FUNCTION context.trg_circles_before_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_actor UUID := context.acting_person();
BEGIN
  NEW.description := COALESCE(NEW.description, '');

  IF TG_OP = 'INSERT' THEN
    -- Serialize users <-> circles namespace collision check under shared per-name advisory lock
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(NEW.name, 7101));

    IF EXISTS (SELECT 1 FROM context.users WHERE username = NEW.name) THEN
      RAISE EXCEPTION 'Circle name % conflicts with an existing user', NEW.name
        USING ERRCODE = '23514', DETAIL = 'circle_name_reserved';
    END IF;

    -- Only the administrator can name someone else.
    NEW.created_by := COALESCE(v_actor, NEW.created_by);
    NEW.created_at := now();
    NEW.acl_ready  := FALSE;
  ELSE
    NEW.name       := OLD.name;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF OLD.archived_at IS NOT NULL AND NEW.archived_at IS NULL
      AND context.is_assistant() AND context.circle_has_sensitive(OLD.name) THEN
      RAISE EXCEPTION 'Only a person can restore circle %, because it holds a sensitive record', OLD.name
        USING ERRCODE = '42501', DETAIL = 'person_required';
    END IF;
    IF NEW.auto_co_own AND NOT OLD.auto_co_own AND context.is_assistant() THEN
      RAISE EXCEPTION 'Only a person can turn on joint ownership of circle %', OLD.name
        USING ERRCODE = '42501', DETAIL = 'person_required';
    END IF;
    IF pg_trigger_depth() = 1 THEN
      NEW.acl_ready := OLD.acl_ready;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_circles_before_write BEFORE INSERT OR UPDATE ON context.circles
FOR EACH ROW EXECUTE FUNCTION context.trg_circles_before_write();
