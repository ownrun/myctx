DO $$ BEGIN
  EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO PUBLIC', current_database());
END $$;

DROP TRIGGER trg_document_circles_recheck_owner ON context.document_circles;
DROP TRIGGER trg_document_members_recheck_owner ON context.document_members;
DROP FUNCTION context.trg_recheck_document_owner();

CREATE OR REPLACE FUNCTION context.trg_documents_source_key_guard() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
    AS $$
DECLARE
  v_pg_role text := coalesce(nullif(nullif(current_setting('role',true),'none'),''),session_user);
  v_src text := substring(NEW.external_key from '^(?:email|thread|paperless):([0-9a-f]{32}):');
BEGIN
  -- Depth > 1 is trg_document_circles_after_delete_space_sync appending ':detached:' to an existing key.
  IF v_src IS NULL OR pg_trigger_depth() <> 1 OR v_pg_role IN ('postgres','context') THEN
    RETURN NEW;
  END IF;
  -- An unchanged key passes, so other writers can still edit an imported record.
  IF TG_OP = 'UPDATE' THEN
    IF NEW.external_key IS NOT DISTINCT FROM OLD.external_key THEN
      RETURN NEW;
    END IF;
  END IF;
  IF NOT EXISTS (
    SELECT FROM ingest.sources s
    WHERE s.id = v_src::uuid AND s.owner_user_id = context.acting_user_id()
  ) THEN
    RAISE EXCEPTION 'permission denied: external_key % is reserved for imports by the owner of that source', NEW.external_key
      USING ERRCODE = '42501', DETAIL = 'source_key_reserved';
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_document_circles_after_delete_space_sync() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, context
    AS $$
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
