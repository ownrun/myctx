DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_document_keys() RENAME TO grant_static_roles;
DROP TRIGGER trg_documents_end_keys ON context.documents;
DROP FUNCTION context.trg_documents_end_keys();
DROP FUNCTION context.set_document_key(uuid, text);
DROP FUNCTION context.find_document_by_key(text, text);
DROP FUNCTION context.document_key(uuid, text, text);

CREATE OR REPLACE FUNCTION context.trg_users_after_rename_space_sync() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'context'
    AS $$
BEGIN
  IF NEW.username IS NOT DISTINCT FROM OLD.username THEN
    RETURN NEW;
  END IF;

  -- Lock affected personal documents in canonical ORDER BY id ASC before renaming space.
  -- Runs at pg_trigger_depth() = 2 inside context.documents triggers, so trg_guard_vault_space_move
  -- and trg_documents_before_write owner checks are cleanly bypassed for legitimate username renames.
  PERFORM 1
  FROM context.documents i
  WHERE i.space = OLD.username
  ORDER BY i.id ASC
  FOR UPDATE;

  UPDATE context.documents
  SET space = NEW.username
  WHERE space = OLD.username;

  RETURN NEW;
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

COMMENT ON COLUMN context.documents.external_key IS NULL;
ALTER TABLE context.documents DROP CONSTRAINT documents_external_key_check;
ALTER TABLE context.documents ADD CONSTRAINT documents_external_key_check CHECK (
  external_key IS NULL OR (external_key <> '' AND external_key = btrim(external_key)));

-- One document holds one key again, and one active document per space holds it. In a personal space
-- only its owner's key goes back, and an archived document gets its key back only if a newer one took
-- it over. Any other key is dropped with the table. The audit log does not say who set a key since the
-- upgrade, so a later upgrade gives it to whoever last set a key on the document before.
ALTER TABLE context.documents DISABLE TRIGGER USER;
WITH candidate AS (
  SELECT DISTINCT ON (d.id) d.id, d.space, k.key, d.archived_at, d.updated_at
  FROM context.document_keys k
  JOIN context.documents d ON d.id = k.document_id AND d.space = k.space
  WHERE d.external_key IS NULL
    AND (k.current OR (d.archived_at IS NOT NULL AND EXISTS (
      SELECT FROM context.document_keys n
      WHERE n.user_id = k.user_id AND n.space = k.space AND n.key = k.key AND n.current)))
    AND NOT EXISTS (SELECT FROM context.users u WHERE u.username = k.space AND u.id <> k.user_id)
  ORDER BY d.id, k.current DESC, k.user_id
), ranked AS (
  SELECT *, row_number() OVER (
    PARTITION BY space, key, archived_at IS NULL ORDER BY updated_at DESC, id
  ) AS place
  FROM candidate
)
UPDATE context.documents d SET external_key = r.key
FROM ranked r WHERE d.id = r.id AND (r.place = 1 OR r.archived_at IS NOT NULL);
ALTER TABLE context.documents ENABLE TRIGGER USER;

DROP TABLE context.document_keys;
