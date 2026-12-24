-- Keep one user from choosing the external_key that another user's saves land on.
CREATE OR REPLACE FUNCTION context.trg_document_circles_after_delete_space_sync() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, context, pg_temp
    AS $$
DECLARE
  v_cur_space TEXT;
  v_ext_key   TEXT;
  v_created   TEXT;
  v_archived  TIMESTAMPTZ;
  v_new_space TEXT;
  v_new_ext   TEXT;
  v_personal  BOOLEAN;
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

  v_personal := v_new_space IS NULL;
  IF v_personal THEN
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
  -- A key names a record for whoever saves into that space. Anyone else who can still read this
  -- document could have chosen the key, and would then read what the new owner saves under it.
  -- Import keys stay: only the source owner can set those.
  IF v_personal AND v_ext_key !~ '^(email|thread|paperless):[0-9a-f]{32}:' AND (
    EXISTS (
      SELECT FROM context.document_members dm
      JOIN context.users u ON u.id = dm.user_id
      WHERE dm.document_id = OLD.document_id AND u.username <> v_new_space
    ) OR EXISTS (
      SELECT FROM context.document_circles dc WHERE dc.document_id = OLD.document_id
    )
  ) THEN
    v_new_ext := NULL;
  END IF;
  IF v_new_ext IS NOT NULL AND v_archived IS NULL THEN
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

CREATE OR REPLACE FUNCTION context.trg_documents_source_key_guard() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
    AS $$
DECLARE
  v_pg_role text := coalesce(nullif(nullif(current_setting('role',true),'none'),''),session_user);
  v_src text := substring(NEW.external_key from '^(?:email|thread|paperless):([0-9a-f]{32}):');
BEGIN
  -- Depth > 1 is trg_document_circles_after_delete_space_sync appending ':detached:' to an existing key.
  IF NEW.external_key IS NULL OR pg_trigger_depth() <> 1 OR v_pg_role IN ('postgres','context') THEN
    RETURN NEW;
  END IF;
  -- An unchanged key passes, so other writers can still edit an imported record.
  IF TG_OP = 'UPDATE' THEN
    IF NEW.external_key IS NOT DISTINCT FROM OLD.external_key THEN
      RETURN NEW;
    END IF;
  END IF;
  -- A key in a personal space decides where its owner's next save goes.
  IF EXISTS (
    SELECT FROM context.users u
    WHERE u.username = NEW.space AND u.id IS DISTINCT FROM context.acting_user_id()
  ) THEN
    RAISE EXCEPTION 'permission denied: only % can set external_key in their personal space', NEW.space
      USING ERRCODE = '42501', DETAIL = 'personal_space_key';
  END IF;
  IF v_src IS NOT NULL AND NOT EXISTS (
    SELECT FROM ingest.sources s
    WHERE s.id = v_src::uuid AND s.owner_user_id = context.acting_user_id()
  ) THEN
    RAISE EXCEPTION 'permission denied: external_key % is reserved for imports by the owner of that source', NEW.external_key
      USING ERRCODE = '42501', DETAIL = 'source_key_reserved';
  END IF;
  RETURN NEW;
END;
$$;

-- An insert that waits for the document lock still passes RLS with the access its caller had before
-- the wait. Check again once the lock is held, so a former owner cannot regain access to a document
-- that has just moved. These triggers sort after the *_before_write ones, which take the lock.
CREATE FUNCTION context.trg_recheck_document_owner() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
    AS $$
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
REVOKE ALL ON FUNCTION context.trg_recheck_document_owner() FROM PUBLIC;
CREATE TRIGGER trg_document_members_recheck_owner BEFORE INSERT ON context.document_members
  FOR EACH ROW EXECUTE FUNCTION context.trg_recheck_document_owner();
CREATE TRIGGER trg_document_circles_recheck_owner BEFORE INSERT ON context.document_circles
  FOR EACH ROW EXECUTE FUNCTION context.trg_recheck_document_owner();

-- A temporary type can shadow a built-in one inside a SECURITY DEFINER function and run its CHECK
-- as the owner. The server creates no temporary objects.
DO $$ BEGIN
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END $$;
