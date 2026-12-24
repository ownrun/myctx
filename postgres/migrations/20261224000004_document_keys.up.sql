-- A key decides where one person's next save goes, so it belongs to that person and not to the
-- document. See docs/decisions/0008-document-keys.md.
CREATE TABLE context.document_keys (
    document_id uuid NOT NULL REFERENCES context.documents(id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
    -- Where the document was when the key was set.
    space text NOT NULL,
    key text NOT NULL,
    -- False once the document left the space or a newer one took the key over. The row then only
    -- relates documents that had the same key.
    current boolean NOT NULL DEFAULT true,
    PRIMARY KEY (document_id, user_id),
    CONSTRAINT document_keys_key_check CHECK (
      key <> '' AND key = btrim(key) AND key !~ '^(email|thread|paperless):[0-9a-f]{32}:')
);
CREATE UNIQUE INDEX idx_document_keys_current ON context.document_keys (user_id, space, key) WHERE current;
CREATE INDEX idx_document_keys_key ON context.document_keys (key);
ALTER TABLE context.document_keys ENABLE ROW LEVEL SECURITY;
CREATE POLICY rls_document_keys_select ON context.document_keys FOR SELECT USING (
  user_id = context.acting_user_id()
  AND (SELECT context.has_scope('context:read'))
  AND context.my_document_access(document_id) > 0
);

-- Give each key to the person who last set it. A key planted in someone else's space goes back to
-- the person who planted it. Usernames in the audit log can be old, so resolve them as of that time,
-- and then follow merges to the account that is still in use.
WITH RECURSIVE names AS MATERIALIZED (
  SELECT id, changed_at, space AS username, (new_data->>'user_id')::uuid AS user_id
  FROM context.audit_log
  -- The record of a merge has no user_id.
  WHERE table_name = 'context.users' AND new_data ? 'user_id'
), accounts AS (
  SELECT id, id AS holder FROM context.users WHERE merged_into_user_id IS NULL
  UNION ALL
  SELECT u.id, a.holder FROM context.users u JOIN accounts a ON a.id = u.merged_into_user_id
)
INSERT INTO context.document_keys (document_id, user_id, space, key, current)
SELECT document_id, user_id, space, key,
       row_number() OVER (
         PARTITION BY user_id, space, key ORDER BY archived_at IS NOT NULL, updated_at DESC, document_id
       ) = 1
FROM (
  SELECT d.id AS document_id, h.holder AS user_id,
         d.space, d.external_key AS key, d.archived_at, d.updated_at
  FROM context.documents d
  LEFT JOIN LATERAL (
    SELECT a.changed_by, a.changed_at
    FROM context.audit_log a
    WHERE a.document_id = d.id AND a.table_name = 'context.documents'
      AND 'external_key' = ANY(a.changed_fields)
    ORDER BY a.id DESC
    LIMIT 1
  ) s ON true
  CROSS JOIN LATERAL (
    SELECT coalesce(s.changed_by, d.created_by) AS name, coalesce(s.changed_at, d.created_at) AS at
  ) w
  JOIN accounts h ON h.id = coalesce(
    (SELECT n.user_id
     FROM names n
     WHERE n.username = w.name AND n.changed_at <= w.at
     ORDER BY n.changed_at DESC, n.id DESC
     LIMIT 1),
    (SELECT c.id FROM context.users c WHERE c.username = w.name)
  )
  WHERE d.external_key !~ '^(email|thread|paperless):[0-9a-f]{32}:'
    -- Generated when two documents met under one key. Nobody chose it.
    AND d.external_key !~ ':detached:[0-9a-f]{8}$'
) k;

DO $$
DECLARE
  v_lost uuid[];
BEGIN
  SELECT array_agg(d.id ORDER BY d.id) INTO v_lost
  FROM context.documents d
  WHERE d.external_key !~ '^(email|thread|paperless):[0-9a-f]{32}:'
    AND NOT EXISTS (SELECT FROM context.document_keys k WHERE k.document_id = d.id);
  IF v_lost IS NOT NULL THEN
    RAISE WARNING 'dropped external_key on % document(s) because the user who set it is unknown, first: %',
      cardinality(v_lost), v_lost[1:20];
  END IF;
END $$;

-- The documents themselves do not change, so keep their versions, history and update times.
ALTER TABLE context.documents DISABLE TRIGGER USER;
UPDATE context.documents SET external_key = NULL WHERE external_key !~ '^(email|thread|paperless):[0-9a-f]{32}:';
ALTER TABLE context.documents ENABLE TRIGGER USER;

ALTER TABLE context.documents DROP CONSTRAINT documents_external_key_check;
ALTER TABLE context.documents ADD CONSTRAINT documents_external_key_check CHECK (
  external_key = btrim(external_key) AND external_key ~ '^(email|thread|paperless):[0-9a-f]{32}:');
COMMENT ON COLUMN context.documents.external_key IS
  'Import key: which source record this document came from. Keys chosen by people are in context.document_keys.';

-- A document that has left the space may come back shared with others, so its key ends for good.
CREATE FUNCTION context.trg_documents_end_keys() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
  UPDATE context.document_keys SET current = false
  WHERE document_id = NEW.id AND space <> NEW.space AND current;
  RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION context.trg_documents_end_keys() FROM PUBLIC;
CREATE TRIGGER trg_documents_end_keys AFTER UPDATE ON context.documents
  FOR EACH ROW WHEN (OLD.space IS DISTINCT FROM NEW.space) EXECUTE FUNCTION context.trg_documents_end_keys();

-- The key to show the caller: where the document was imported from, or their own key.
CREATE FUNCTION context.document_key(p_document_id uuid, p_space text, p_import_key text) RETURNS text
    LANGUAGE sql STABLE
    SET search_path = pg_catalog, pg_temp
    AS $$
  SELECT coalesce(p_import_key, (
    SELECT k.key FROM context.document_keys k
    WHERE k.document_id = p_document_id AND k.user_id = context.acting_user_id()
      AND k.space = p_space AND k.current
  ));
$$;

-- The active document a key names for the caller. Their own key wins. In a circle, fall back to a
-- document that another member keeps under the key, if the caller can read it: `usable` is then
-- false, and a save must not touch it. Never look at other people's keys in a personal space.
CREATE FUNCTION context.find_document_by_key(p_space text, p_key text)
    RETURNS TABLE(document_id uuid, usable boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
    AS $$
  SELECT f.id, f.own AND context.my_document_access(f.id) >= 2
  FROM (
    SELECT d.id, d.updated_at, k.user_id = context.acting_user_id() AS own
    FROM context.document_keys k
    JOIN context.documents d ON d.id = k.document_id AND d.space = k.space
    WHERE k.key = p_key AND k.space = p_space AND k.current AND d.archived_at IS NULL
      AND (k.user_id = context.acting_user_id()
        OR EXISTS (SELECT FROM context.circle_members m WHERE m.circle = p_space AND m.user_id = k.user_id))
    UNION ALL
    SELECT d.id, d.updated_at, true
    FROM context.documents d
    WHERE d.space = p_space AND d.external_key = p_key AND d.archived_at IS NULL
  ) f
  WHERE context.has_scope('context:read') AND context.my_document_access(f.id) > 0
  ORDER BY f.own DESC, f.updated_at DESC, f.id
  LIMIT 1;
$$;

-- Set or, with NULL, clear the caller's own key for a document. Returns whether anything changed.
CREATE FUNCTION context.set_document_key(p_document_id uuid, p_key text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog, pg_temp
    AS $$
DECLARE
  v_user  uuid := context._acting_enabled_user_id();
  v_space text;
BEGIN
  IF v_user IS NULL OR NOT context.has_scope('context:write')
     OR context.my_document_access(p_document_id) < 2 THEN
    RAISE EXCEPTION 'permission denied: write access to document % is required', p_document_id
      USING ERRCODE = '42501';
  END IF;
  IF p_key IS NULL THEN
    DELETE FROM context.document_keys k WHERE k.document_id = p_document_id AND k.user_id = v_user;
    RETURN FOUND;
  END IF;

  -- Wait for an open move. It cannot see this key yet, so it would not end it.
  SELECT d.space INTO v_space FROM context.documents d WHERE d.id = p_document_id FOR SHARE;
  IF EXISTS (
    SELECT FROM context.document_keys k
    WHERE k.document_id = p_document_id AND k.user_id = v_user
      AND k.space = v_space AND k.key = p_key AND k.current
  ) THEN
    RETURN false;
  END IF;
  -- Ask about the account's access: an agent limited to some documents must not take a key away
  -- from a document it cannot see.
  IF EXISTS (
    SELECT FROM context.document_keys k
    JOIN context.documents d ON d.id = k.document_id AND d.space = k.space
    WHERE k.user_id = v_user AND k.space = v_space AND k.key = p_key AND k.current
      AND d.id <> p_document_id AND d.archived_at IS NULL
      AND context._account_document_access(d.id, v_user) >= 2
  ) THEN
    RAISE EXCEPTION 'external_key is already in use for another document'
      USING ERRCODE = '23505', DETAIL = 'document_key_in_use';
  END IF;

  UPDATE context.document_keys k SET current = false
  WHERE k.user_id = v_user AND k.space = v_space AND k.key = p_key AND k.current
    AND k.document_id <> p_document_id;
  INSERT INTO context.document_keys (document_id, user_id, space, key)
  VALUES (p_document_id, v_user, v_space, p_key)
  ON CONFLICT (document_id, user_id)
  DO UPDATE SET space = excluded.space, key = excluded.key, current = true;
  RETURN true;
END;
$$;

-- Only import keys are left on documents, so moving one no longer has to clear or guard other keys.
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

  -- Move the keys before the documents, or trg_documents_end_keys would end them. Rows already under
  -- the new name are leftovers: no document can be in that space yet.
  DELETE FROM context.document_keys WHERE space = NEW.username;
  UPDATE context.document_keys SET space = NEW.username WHERE space = OLD.username;

  UPDATE context.documents
  SET space = NEW.username
  WHERE space = OLD.username;

  RETURN NEW;
END;
$$;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_document_keys;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_document_keys();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT SELECT ON context.document_keys TO myctx_user;
        GRANT EXECUTE ON FUNCTION context.document_key(uuid, text, text),
          context.find_document_by_key(text, text), context.set_document_key(uuid, text) TO myctx_user;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles(), context.document_key(uuid, text, text),
  context.find_document_by_key(text, text), context.set_document_key(uuid, text) FROM PUBLIC;
SELECT context.grant_static_roles();
