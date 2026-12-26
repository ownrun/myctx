-- Who can see, change and join a circle.

CREATE FUNCTION context.my_circles() RETURNS TABLE(circle text, role text, auto_co_own boolean, description text, member_count bigint, document_count bigint)
LANGUAGE sql STABLE SET search_path = pg_catalog, context AS $$
  SELECT
    c.name AS circle,
    cm.role,
    c.auto_co_own,
    c.description,
    (SELECT COUNT(*)::BIGINT FROM context.circle_members m WHERE m.circle = c.name) AS member_count,
    (SELECT COUNT(*)::BIGINT
     FROM context.document_circles ic
     JOIN context.documents i ON i.id = ic.document_id
     WHERE ic.circle = c.name AND i.archived_at IS NULL) AS document_count
  FROM context.circles c
  JOIN context.circle_members cm
    ON cm.circle = c.name
   AND cm.user_id = context.acting_user_id()
  WHERE c.archived_at IS NULL
    AND context.my_is_enabled()
  ORDER BY c.name;
$$;
GRANT EXECUTE ON FUNCTION context.my_circles() TO myctx_user;

-- Inviting to a circle or restoring it opens its documents to more people. Its owner may not be able
-- to open all of them, so answer only whether one has a secret.
CREATE FUNCTION context.circle_has_secret(p_circle text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.has_scope('sharing:write') AND context.my_circle_access_any(p_circle) = 3 AND EXISTS (
    SELECT FROM context.document_circles dc
    WHERE dc.circle = p_circle
      AND (EXISTS (SELECT FROM vault.secrets s WHERE s.document_id = dc.document_id)
        OR EXISTS (SELECT FROM vault.files f WHERE f.document_id = dc.document_id AND f.is_secret)));
$$;
GRANT EXECUTE ON FUNCTION context.circle_has_secret(text) TO myctx_user;

-- context.circles
GRANT SELECT, INSERT, UPDATE ON context.circles TO myctx_user;
CREATE POLICY rls_circles_insert ON context.circles FOR INSERT
  WITH CHECK (created_by = context.acting_user());
CREATE POLICY rls_circles_scope_insert ON context.circles AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('context:write'));
CREATE POLICY rls_circles_scope_select ON context.circles AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('context:read'));
-- Archiving, restoring and auto_co_own change who can open the linked documents,
-- so updating a circle needs sharing:write. A limited agent never has that scope.
CREATE POLICY rls_circles_scope_update ON context.circles AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('sharing:write'))
  WITH CHECK (context.has_scope('sharing:write'));
CREATE POLICY rls_circles_select ON context.circles FOR SELECT
  USING (context.my_circle_member_exists(name) OR NOT acl_ready AND created_by = context.acting_user());
CREATE POLICY rls_circles_update ON context.circles FOR UPDATE
  USING (context.my_circle_access_any(name) = 3)
  WITH CHECK (context.my_circle_access_any(name) = 3);
CREATE POLICY agent_circles ON context.circles AS RESTRICTIVE
  USING (context.agent_allows_circle(name));

-- context.circle_members
GRANT SELECT, INSERT, UPDATE, DELETE ON context.circle_members TO myctx_user;
CREATE POLICY rls_circle_members_delete ON context.circle_members FOR DELETE
  USING (context.my_circle_access(circle) = 3 AND role <> 'owner'
         OR user_id = context.acting_user_id() AND context.my_is_enabled());
CREATE POLICY rls_circle_members_insert ON context.circle_members FOR INSERT
  WITH CHECK (context.my_circle_access(circle) = 3);
CREATE POLICY rls_circle_members_scope_delete ON context.circle_members AS RESTRICTIVE FOR DELETE
  USING (context.has_scope('sharing:write'));
CREATE POLICY rls_circle_members_scope_insert ON context.circle_members AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('sharing:write'));
CREATE POLICY rls_circle_members_scope_select ON context.circle_members AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('context:read'));
CREATE POLICY rls_circle_members_scope_update ON context.circle_members AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('sharing:write'))
  WITH CHECK (context.has_scope('sharing:write'));
CREATE POLICY rls_circle_members_select ON context.circle_members FOR SELECT
  USING (context.my_circle_member_exists(circle));
CREATE POLICY rls_circle_members_update ON context.circle_members FOR UPDATE
  USING (context.my_circle_access(circle) = 3 AND role <> 'owner'
         OR user_id = context.acting_user_id()
             AND context.my_is_enabled()
             AND role = 'owner'
             AND context.my_circle_access(circle) = 3)
  WITH CHECK (role IN ('owner', 'write', 'read'));
CREATE POLICY agent_members ON context.circle_members AS RESTRICTIVE
  USING (context.agent_allows_circle(circle));

CREATE FUNCTION context.trg_circle_members_after_delete_detach() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_document_ids UUID[];
BEGIN
  -- Parent circle row is already locked FOR UPDATE by trg_circle_members_before_write.
  -- Lock all candidate documents in canonical ORDER BY id ASC before deleting document_circles links.
  SELECT COALESCE(ARRAY_AGG(locked.id ORDER BY locked.id), '{}'::UUID[])
  INTO v_document_ids
  FROM (
    SELECT i.id
    FROM context.documents i
    JOIN context.document_circles ic ON ic.document_id = i.id AND ic.circle = OLD.circle
    WHERE NOT EXISTS (
      SELECT 1
      FROM context.document_members im
      JOIN context.circle_members cm ON cm.circle = OLD.circle AND cm.user_id = im.user_id
      WHERE im.document_id = i.id AND im.role = 'owner'
    )
    ORDER BY i.id ASC
    FOR UPDATE OF i
  ) locked;

  IF cardinality(v_document_ids) > 0 THEN
    DELETE FROM context.document_circles
    WHERE circle = OLD.circle AND document_id = ANY(v_document_ids);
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
  v_actor        TEXT := context.acting_user();
  v_pg_role      TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_other_owners INTEGER;
  v_archived     TIMESTAMPTZ;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_pg_role = 'myctx_mcp' AND v_caller_id IS NULL THEN
      v_actor := COALESCE(
        NULLIF(btrim(COALESCE(pg_catalog.current_setting('myctx.actor', true), '')), ''),
        'system'
      );
    ELSIF v_caller_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_caller_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    NEW.circle := lower(btrim(NEW.circle));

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

    IF NEW.user_id IS NULL OR NOT EXISTS (SELECT 1 FROM context.users WHERE id = NEW.user_id) THEN
      RAISE EXCEPTION 'User % does not exist', NEW.user_id
        USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;

    IF v_pg_role IN ('postgres', 'context', 'myctx_mcp')
       AND v_caller_id IS NULL
       AND NULLIF(btrim(COALESCE(NEW.invited_by, '')), '') IS NOT NULL THEN
      NEW.invited_by := lower(btrim(NEW.invited_by));
    ELSE
      NEW.invited_by := v_actor;
    END IF;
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

  RETURN OLD;
END;
$$;
CREATE TRIGGER trg_circle_members_before_write BEFORE INSERT OR DELETE OR UPDATE ON context.circle_members
  FOR EACH ROW EXECUTE FUNCTION context.trg_circle_members_before_write();

CREATE FUNCTION context.trg_circles_after_insert_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
DECLARE
  v_owner_id UUID;
BEGIN
  v_owner_id := context._acting_enabled_user_id();

  IF v_owner_id IS NULL THEN
    SELECT u.id INTO v_owner_id
    FROM context.users u
    WHERE u.username = NEW.created_by;
  END IF;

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

  NEW.name        := lower(btrim(NEW.name));
  NEW.description := btrim(COALESCE(NEW.description, ''));

  IF TG_OP = 'INSERT' THEN
    -- Serialize users <-> circles namespace collision check under shared per-name advisory lock
    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(NEW.name, 7101));

    IF EXISTS (SELECT 1 FROM context.users WHERE username = NEW.name) THEN
      RAISE EXCEPTION 'Circle name % conflicts with an existing user', NEW.name
        USING ERRCODE = '23514', DETAIL = 'circle_name_reserved';
    END IF;

    -- Normal runtime roles cannot spoof created_by; offline owner/superuser bootstrap may pass explicit created_by
    IF v_pg_role NOT IN ('postgres', 'context') OR NULLIF(btrim(COALESCE(NEW.created_by, '')), '') IS NULL THEN
      NEW.created_by := v_actor;
    ELSE
      NEW.created_by := lower(btrim(NEW.created_by));
    END IF;
    NEW.created_at := now();
    NEW.acl_ready  := FALSE;
  ELSE
    NEW.name       := OLD.name;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF pg_trigger_depth() = 1 THEN
      NEW.acl_ready := OLD.acl_ready;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_circles_before_write BEFORE INSERT OR UPDATE ON context.circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_circles_before_write();
