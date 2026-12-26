-- Who can share a document with people and circles.

-- context.document_members
GRANT SELECT, INSERT, UPDATE, DELETE ON context.document_members TO myctx_user;
CREATE POLICY rls_document_members_delete ON context.document_members FOR DELETE
  USING (context.my_document_access(document_id) = 3 AND role <> 'owner'
         OR user_id = context.acting_user_id() AND context.my_is_enabled());
CREATE POLICY rls_document_members_insert ON context.document_members FOR INSERT
  WITH CHECK (context.my_document_access(document_id) = 3);
CREATE POLICY rls_document_members_scope_delete ON context.document_members AS RESTRICTIVE FOR DELETE
  USING (context.has_scope('sharing:write'));
CREATE POLICY rls_document_members_scope_insert ON context.document_members AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('sharing:write'));
CREATE POLICY rls_document_members_scope_select ON context.document_members AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('context:read'));
CREATE POLICY rls_document_members_scope_update ON context.document_members AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('sharing:write'))
  WITH CHECK (context.has_scope('sharing:write'));
CREATE POLICY rls_document_members_select ON context.document_members FOR SELECT
  USING (context.my_document_access(document_id) >= 1);
CREATE POLICY rls_document_members_update ON context.document_members FOR UPDATE
  USING (context.my_document_access(document_id) = 3 AND role <> 'owner'
         OR user_id = context.acting_user_id()
             AND context.my_is_enabled()
             AND role = 'owner'
             AND context.my_document_access(document_id) = 3)
  WITH CHECK (role IN ('owner', 'write', 'read'));

-- context.document_circles
GRANT SELECT, INSERT, UPDATE, DELETE ON context.document_circles TO myctx_user;
CREATE POLICY rls_document_circles_delete ON context.document_circles FOR DELETE
  USING (context.my_document_access(document_id) = 3 OR context.my_circle_access(circle) = 3);
CREATE POLICY rls_document_circles_insert ON context.document_circles FOR INSERT
  WITH CHECK (context.my_document_access(document_id) = 3 AND context.my_circle_access(circle) >= 2);
CREATE POLICY rls_document_circles_scope_delete ON context.document_circles AS RESTRICTIVE FOR DELETE
  USING (context.has_scope('sharing:write'));
CREATE POLICY rls_document_circles_scope_insert ON context.document_circles AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('sharing:write')
              OR context.has_scope('context:write') AND circle = context.document_current_space(document_id));
CREATE POLICY rls_document_circles_scope_select ON context.document_circles AS RESTRICTIVE FOR SELECT
  USING (context.has_scope('context:read'));
CREATE POLICY rls_document_circles_scope_update ON context.document_circles AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('sharing:write'))
  WITH CHECK (context.has_scope('sharing:write'));
CREATE POLICY rls_document_circles_select ON context.document_circles FOR SELECT
  USING (context.my_document_access(document_id) >= 1);
CREATE POLICY rls_document_circles_update ON context.document_circles FOR UPDATE
  USING (context.my_document_access(document_id) = 3)
  WITH CHECK (context.my_document_access(document_id) = 3);
CREATE POLICY agent_links ON context.document_circles AS RESTRICTIVE
  USING (context.agent_allows_circle(circle));

CREATE FUNCTION context.trg_document_circles_after_delete_space_sync() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, pg_temp AS $$
DECLARE
  v_cur_space TEXT;
  v_ext_key   TEXT;
  v_created   TEXT;
  v_archived  TIMESTAMPTZ;
  v_new_space TEXT;
  v_new_ext   TEXT;
BEGIN
  SELECT i.space, i.external_key, i.created_by, i.archived_at
  INTO v_cur_space, v_ext_key, v_created, v_archived
  FROM context.documents i
  WHERE i.id = OLD.document_id
  FOR UPDATE;

  IF NOT FOUND OR v_cur_space <> OLD.circle THEN
    RETURN OLD;
  END IF;

  -- Prefer another remaining active linked circle; otherwise a remaining owner's current personal username
  SELECT ic.circle INTO v_new_space
  FROM context.document_circles ic
  JOIN context.circles c ON c.name = ic.circle AND c.archived_at IS NULL
  WHERE ic.document_id = OLD.document_id
  ORDER BY ic.circle ASC
  LIMIT 1;

  IF v_new_space IS NULL THEN
    SELECT u.username INTO v_new_space
    FROM context.document_members im
    JOIN context.users u ON u.id = im.user_id
    WHERE im.document_id = OLD.document_id AND im.role = 'owner'
    ORDER BY (u.username = v_created) DESC, u.username ASC
    LIMIT 1;
  END IF;

  IF v_new_space IS NULL OR v_new_space = v_cur_space THEN
    RETURN OLD;
  END IF;

  v_new_ext := v_ext_key;
  IF v_ext_key IS NOT NULL AND v_archived IS NULL THEN
    IF EXISTS (
      SELECT 1 FROM context.documents
      WHERE space = v_new_space
        AND external_key = v_ext_key
        AND archived_at IS NULL
        AND id <> OLD.document_id
    ) THEN
      v_new_ext := left(v_ext_key, 175) || ':detached:' || left(OLD.document_id::TEXT, 8);
    END IF;
  END IF;

  UPDATE context.documents
  SET space = v_new_space, external_key = v_new_ext
  WHERE id = OLD.document_id;

  RETURN OLD;
END;
$$;
CREATE TRIGGER trg_document_circles_after_delete_space_sync AFTER DELETE ON context.document_circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_document_circles_after_delete_space_sync();

CREATE FUNCTION context.trg_document_circles_after_insert_co_own() RETURNS trigger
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
    INSERT INTO context.document_members (document_id, user_id, role)
    SELECT NEW.document_id, cm.user_id, 'owner'
    FROM context.circle_members cm
    WHERE cm.circle = NEW.circle AND cm.role = 'owner'
    ON CONFLICT (document_id, user_id) DO UPDATE
      SET role = 'owner'
      WHERE context.document_members.role <> 'owner';
  END IF;

  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_document_circles_after_insert_co_own AFTER INSERT ON context.document_circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_document_circles_after_insert_co_own();

CREATE FUNCTION context.trg_document_circles_before_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_user_id  UUID := context.acting_user_id();
  v_actor    TEXT := context.acting_user();
  v_pg_role  TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_archived TIMESTAMPTZ;
  v_document_ver INTEGER;
  v_sec_ver  INTEGER;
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

  IF TG_OP = 'INSERT' THEN
    NEW.circle := lower(btrim(NEW.circle));

    -- Canonical lock order: lock context.circles BEFORE context.documents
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

    SELECT i.version INTO v_document_ver
    FROM context.documents i
    WHERE i.id = NEW.document_id
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Document % does not exist', NEW.document_id
        USING ERRCODE = '23503';
    END IF;

    SELECT s.version INTO v_sec_ver
    FROM vault.secrets s
    WHERE s.document_id = NEW.document_id;

    NEW.from_version        := v_document_ver;
    NEW.from_secret_version := CASE WHEN v_sec_ver IS NOT NULL THEN v_sec_ver + 1 ELSE 1 END;
    NEW.added_by            := v_actor;
    NEW.added_at            := now();
    RETURN NEW;
  END IF;

  NEW.document_id             := OLD.document_id;
  NEW.circle              := OLD.circle;
  NEW.from_version        := OLD.from_version;
  NEW.from_secret_version := OLD.from_secret_version;
  NEW.added_by            := OLD.added_by;
  NEW.added_at            := OLD.added_at;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_document_circles_before_write BEFORE INSERT OR UPDATE ON context.document_circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_document_circles_before_write();

CREATE FUNCTION context.trg_document_members_before_write() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_caller_id    UUID := context.acting_user_id();
  v_actor        TEXT := context.acting_user();
  v_pg_role      TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_document_ver     INTEGER;
  v_sec_ver      INTEGER;
  v_other_owners INTEGER;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_caller_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_caller_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: myctx.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF NEW.user_id IS NULL OR NOT EXISTS (SELECT 1 FROM context.users WHERE id = NEW.user_id) THEN
      RAISE EXCEPTION 'User % does not exist', NEW.user_id
        USING ERRCODE = '23514', DETAIL = 'member_not_found';
    END IF;

    SELECT i.version INTO v_document_ver
    FROM context.documents i
    WHERE i.id = NEW.document_id
    FOR SHARE;

    IF NOT FOUND THEN
      RAISE EXCEPTION 'Document % does not exist', NEW.document_id
        USING ERRCODE = '23503';
    END IF;

    SELECT s.version INTO v_sec_ver
    FROM vault.secrets s
    WHERE s.document_id = NEW.document_id;

    NEW.from_version        := v_document_ver;
    NEW.from_secret_version := CASE WHEN v_sec_ver IS NOT NULL THEN v_sec_ver + 1 ELSE 1 END;
    NEW.added_by            := v_actor;
    NEW.added_at            := now();
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    NEW.document_id             := OLD.document_id;
    NEW.user_id             := OLD.user_id;
    NEW.from_version        := OLD.from_version;
    NEW.from_secret_version := OLD.from_secret_version;
    NEW.added_by            := OLD.added_by;
    NEW.added_at            := OLD.added_at;

    IF OLD.role = 'owner' AND NEW.role <> 'owner' THEN
      IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
        RAISE EXCEPTION 'Cannot demote another owner of document %', OLD.document_id
          USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
      END IF;

      PERFORM 1 FROM context.documents WHERE id = OLD.document_id FOR UPDATE;

      SELECT COUNT(*)::INTEGER INTO v_other_owners
      FROM context.document_members
      WHERE document_id = OLD.document_id AND role = 'owner' AND user_id <> OLD.user_id;

      IF v_other_owners = 0 THEN
        RAISE EXCEPTION 'Cannot demote the last owner of document %', OLD.document_id
          USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  -- TG_OP = 'DELETE'
  PERFORM 1 FROM context.documents WHERE id = OLD.document_id FOR UPDATE;

  IF OLD.role = 'owner' THEN
    IF OLD.user_id IS DISTINCT FROM v_caller_id AND pg_trigger_depth() = 1 THEN
      RAISE EXCEPTION 'Cannot remove another owner from document %', OLD.document_id
        USING ERRCODE = '42501', DETAIL = 'cannot_modify_co_owner';
    END IF;

    SELECT COUNT(*)::INTEGER INTO v_other_owners
    FROM context.document_members
    WHERE document_id = OLD.document_id AND role = 'owner' AND user_id <> OLD.user_id;

    IF v_other_owners = 0 THEN
      RAISE EXCEPTION 'Cannot remove the last owner from document %', OLD.document_id
        USING ERRCODE = '23514', DETAIL = 'last_owner_protected';
    END IF;
  END IF;

  RETURN OLD;
END;
$$;
CREATE TRIGGER trg_document_members_before_write BEFORE INSERT OR DELETE OR UPDATE ON context.document_members
  FOR EACH ROW EXECUTE FUNCTION context.trg_document_members_before_write();

-- An insert that waits for the document lock still passes RLS with the access its caller had before
-- the wait. Check again once the lock is held, so a former owner cannot regain access to a document
-- that has just moved. These triggers sort after the *_before_write ones, which take the lock.
CREATE FUNCTION context.trg_recheck_document_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF pg_trigger_depth() = 1
     AND coalesce(nullif(nullif(current_setting('role',true),'none'),''),session_user) NOT IN ('postgres','context')
     AND context.my_document_access(NEW.document_id) < 3 THEN
    RAISE EXCEPTION 'permission denied: only an owner can share document %', NEW.document_id
      USING ERRCODE = '42501', DETAIL = 'owner_access_required';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_document_members_recheck_owner BEFORE INSERT ON context.document_members
  FOR EACH ROW EXECUTE FUNCTION context.trg_recheck_document_owner();
CREATE TRIGGER trg_document_circles_recheck_owner BEFORE INSERT ON context.document_circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_recheck_document_owner();
