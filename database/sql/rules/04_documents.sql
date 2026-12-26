-- Who can read and change a document, and where it can move.

-- The key to show the caller: where the document was imported from, or their own key.
CREATE FUNCTION context.document_key(p_document_id uuid, p_space text, p_import_key text) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(p_import_key, (
    SELECT k.key FROM context.document_keys k
    WHERE k.document_id = p_document_id AND k.user_id = context.acting_user_id()
      AND k.space = p_space AND k.current
  ));
$$;
GRANT EXECUTE ON FUNCTION context.document_key(uuid,text,text) TO myctx_user;

-- The active document a key names for the caller. Their own key wins. In a circle, fall back to a
-- document that another member keeps under the key, if the caller can read it: `usable` is then
-- false, and a save must not touch it. Never look at other people's keys in a personal space.
CREATE FUNCTION context.find_document_by_key(
  p_space text, p_key text
) RETURNS TABLE(document_id uuid, usable boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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
GRANT EXECUTE ON FUNCTION context.find_document_by_key(text,text) TO myctx_user;

-- Set or, with NULL, clear the caller's own key for a document. Returns whether anything changed.
CREATE FUNCTION context.set_document_key(p_document_id uuid, p_key text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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
GRANT EXECUTE ON FUNCTION context.set_document_key(uuid,text) TO myctx_user;

CREATE VIEW context.active_documents WITH (security_invoker=true) AS
SELECT id,
   space,
   title,
   body,
   tags,
   external_key,
   starts_on,
   ends_on,
   version,
   created_by,
   updated_by,
   created_at,
   updated_at
  FROM context.documents
 WHERE archived_at IS NULL;
GRANT SELECT ON context.active_documents TO myctx_user;

CREATE VIEW context.catalog WITH (security_invoker=true) AS
SELECT i.space,
   t.tag,
   count(*) AS document_count,
   max(i.updated_at) AS latest_update,
   min(i.ends_on) FILTER (WHERE i.ends_on IS NOT NULL) AS next_expiry
  FROM context.documents i
    LEFT JOIN LATERAL unnest(
       CASE
           WHEN cardinality(i.tags) > 0 THEN i.tags
           ELSE ARRAY['(untagged)']
       END) t(tag) ON true
 WHERE i.archived_at IS NULL
 GROUP BY i.space, t.tag
 ORDER BY i.space, (count(*)) DESC, t.tag;
GRANT SELECT ON context.catalog TO myctx_user;

CREATE VIEW context.expiring_soon WITH (security_invoker=true) AS
SELECT id,
   space,
   title,
   tags,
   starts_on,
   ends_on,
   floor(EXTRACT(epoch FROM ends_on - now()) / 86400::numeric)::integer AS days_left,
   updated_at
  FROM context.documents
 WHERE archived_at IS NULL AND ends_on IS NOT NULL AND NOT (('travel' = ANY (tags)) AND ends_on < now())
 ORDER BY ends_on;
GRANT SELECT ON context.expiring_soon TO myctx_user;

-- context.documents
GRANT SELECT, INSERT, UPDATE ON context.documents TO myctx_user;
CREATE POLICY rls_documents_insert ON context.documents FOR INSERT
  WITH CHECK (created_by = context.acting_user()
              AND (space = context.acting_user() OR context.my_circle_access(space) >= 2));
CREATE POLICY rls_documents_scope_insert ON context.documents AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.has_scope('context:write'));
-- Scope, account status and schema privileges are constant for a statement.
-- Scalar subqueries let PostgreSQL evaluate them as initplans. Keep document,
-- attachment and approval checks correlated with each row.
CREATE POLICY rls_documents_scope_select ON context.documents AS RESTRICTIVE FOR SELECT
  USING ((SELECT context.has_scope('context:read')));
CREATE POLICY rls_documents_scope_update ON context.documents AS RESTRICTIVE FOR UPDATE
  USING (context.has_scope('context:write'))
  WITH CHECK (context.has_scope('context:write'));
-- The transaction flag only chooses between equivalent RLS plans. Keep
-- point lookups indexed and preserve vault-only access to parent metadata.
-- The restrictive scope, protection and history policies still apply.
CREATE POLICY rls_documents_select ON context.documents FOR SELECT
  USING (CASE
           WHEN (SELECT current_setting('myctx.keyword_search', true) = 'on')
             THEN id IN (SELECT context.search_readable_documents())
           ELSE context.my_document_access(id) >= 1
         END
         OR NOT acl_ready AND created_by = context.acting_user());
CREATE POLICY rls_documents_update ON context.documents FOR UPDATE
  USING (context.my_document_access(id) >= 2)
  WITH CHECK (context.my_document_access(id) >= 2
              AND (space = context.acting_user()
                   OR context.my_circle_access(space) >= 2
                   OR space = context.document_current_space(id)));
CREATE POLICY agent_create ON context.documents AS RESTRICTIVE FOR INSERT
  WITH CHECK (context.agent_allows_circle(NULL::text));

-- context.document_keys
GRANT SELECT ON context.document_keys TO myctx_user;
CREATE POLICY rls_document_keys_select ON context.document_keys FOR SELECT
  USING (user_id = context.acting_user_id()
         AND (SELECT context.has_scope('context:read'))
         AND context.my_document_access(document_id) > 0);

CREATE FUNCTION context.trg_guard_vault_space_move() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, vault AS $$
DECLARE
  v_pg_role TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
BEGIN
  IF NEW.space IS DISTINCT FROM OLD.space
     AND pg_trigger_depth() = 1
     AND v_pg_role NOT IN ('postgres', 'context')
     AND (
       NOT pg_catalog.has_schema_privilege(v_pg_role, 'vault', 'USAGE')
       OR NOT context.my_is_enabled()
       OR NOT context.has_scope('vault:write')
     ) THEN
    IF EXISTS (SELECT 1 FROM vault.secrets WHERE document_id = OLD.id)
       OR EXISTS (SELECT 1 FROM vault.files WHERE document_id = OLD.id) THEN
      RAISE EXCEPTION 'permission denied: cannot move document with vault attachments without vault access'
        USING ERRCODE = '42501', DETAIL = 'vault_access_denied';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_documents_guard_vault_space_move BEFORE UPDATE OF space ON context.documents
  FOR EACH ROW EXECUTE FUNCTION context.trg_guard_vault_space_move();

CREATE FUNCTION context.trg_documents_after_insert_acl() RETURNS trigger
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

  IF v_owner_id IS NULL THEN
    SELECT u.id INTO v_owner_id
    FROM context.users u
    WHERE u.username = NEW.space;
  END IF;

  IF v_owner_id IS NOT NULL THEN
    INSERT INTO context.document_members (document_id, user_id, role)
    VALUES (NEW.id, v_owner_id, 'owner')
    ON CONFLICT (document_id, user_id) DO NOTHING;
  END IF;

  IF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space AND c.archived_at IS NULL) THEN
    INSERT INTO context.document_circles (document_id, circle, access)
    VALUES (NEW.id, NEW.space, 'write')
    ON CONFLICT (document_id, circle) DO NOTHING;
  END IF;

  UPDATE context.documents SET acl_ready = TRUE WHERE id = NEW.id AND NOT acl_ready;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_documents_after_insert_acl AFTER INSERT ON context.documents
  FOR EACH ROW EXECUTE FUNCTION context.trg_documents_after_insert_acl();

CREATE FUNCTION context.trg_documents_after_space_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context AS $$
BEGIN
  -- Skip internal space reassignments initiated by trg_document_circles_after_delete_space_sync
  IF pg_trigger_depth() > 1 OR OLD.space IS NOT DISTINCT FROM NEW.space THEN
    RETURN NEW;
  END IF;

  -- Detach old circle link if OLD.space was linked
  DELETE FROM context.document_circles
  WHERE document_id = NEW.id AND circle = OLD.space;

  -- Attach new circle link if NEW.space is an active circle (auto_co_own fires via document_circles trigger)
  IF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space AND c.archived_at IS NULL) THEN
    INSERT INTO context.document_circles (document_id, circle, access)
    VALUES (NEW.id, NEW.space, 'write')
    ON CONFLICT (document_id, circle) DO NOTHING;
  END IF;

  UPDATE context.documents SET acl_ready = TRUE WHERE id = NEW.id AND NOT acl_ready;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_documents_after_space_change AFTER UPDATE OF space ON context.documents
  FOR EACH ROW EXECUTE FUNCTION context.trg_documents_after_space_change();

CREATE FUNCTION context.trg_documents_before_write() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, context, public AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['search_aliases', 'search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version', 'acl_ready'];
  v_user_id            UUID := context.acting_user_id();
  v_actor              TEXT := context.acting_user();
  v_pg_role            TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_searchable_changed BOOLEAN;
  v_meaningful_changed BOOLEAN;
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

  NEW.space        := lower(btrim(NEW.space));
  NEW.title        := btrim(NEW.title);
  NEW.body         := COALESCE(NEW.body, '');
  NEW.external_key := NULLIF(btrim(COALESCE(NEW.external_key, '')), '');
  NEW.tags         := COALESCE(ARRAY(
    SELECT DISTINCT lower(btrim(t)) FROM unnest(COALESCE(NEW.tags, '{}'::TEXT[])) AS t
    WHERE btrim(t) <> '' ORDER BY 1
  ), '{}'::TEXT[]);

  IF TG_OP = 'INSERT' THEN
    NEW.version    := 1;
    NEW.created_by := v_actor;
    NEW.updated_by := v_actor;
    NEW.created_at := now();
    NEW.updated_at := now();
    NEW.acl_ready  := FALSE;
    v_searchable_changed := TRUE;
  ELSE
    NEW.id         := OLD.id;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
    IF pg_trigger_depth() = 1 THEN
      NEW.acl_ready := OLD.acl_ready;
    END IF;

    -- Direct user updates (pg_trigger_depth() = 1) require document owner for space or archive transitions
    IF pg_trigger_depth() = 1 AND v_pg_role NOT IN ('postgres', 'context') THEN
      IF NEW.space IS DISTINCT FROM OLD.space AND context.my_document_access(OLD.id) < 3 THEN
        RAISE EXCEPTION 'Only a document owner can change document space'
          USING ERRCODE = '42501', DETAIL = 'owner_access_required';
      END IF;
      IF NEW.archived_at IS DISTINCT FROM OLD.archived_at AND context.my_document_access(OLD.id) < 3 THEN
        RAISE EXCEPTION 'Only a document owner can archive or restore a document'
          USING ERRCODE = '42501', DETAIL = 'owner_access_required';
      END IF;
    END IF;

    -- Also applies to console edits and source sync. A writer can supply replacement
    -- terms in a second UPDATE in this transaction, even when the terms are identical.
    IF NEW.title IS DISTINCT FROM OLD.title OR NEW.body IS DISTINCT FROM OLD.body THEN
      NEW.search_aliases := '{}';
    END IF;
    v_searchable_changed :=
         NEW.title IS DISTINCT FROM OLD.title
      OR NEW.body  IS DISTINCT FROM OLD.body
      OR NEW.tags  IS DISTINCT FROM OLD.tags
      OR NEW.search_aliases IS DISTINCT FROM OLD.search_aliases;

    v_meaningful_changed := (to_jsonb(NEW) - v_internal) IS DISTINCT FROM (to_jsonb(OLD) - v_internal);

    IF v_meaningful_changed THEN
      NEW.version    := OLD.version + 1;
      NEW.updated_by := v_actor;
      NEW.updated_at := now();
    ELSE
      NEW.version    := OLD.version;
      NEW.updated_by := OLD.updated_by;
      NEW.updated_at := OLD.updated_at;
    END IF;
  END IF;

  IF v_searchable_changed THEN
    NEW.search_tsv := context.search_vector(NEW.title, NEW.tags || NEW.search_aliases, NEW.body);
    NEW.search_text := left(
      public.unaccent(concat_ws(' ', NEW.title, array_to_string(NEW.tags, ' '), NEW.body)),
      4000
    );
  END IF;

  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_documents_before_write BEFORE INSERT OR UPDATE ON context.documents
  FOR EACH ROW EXECUTE FUNCTION context.trg_documents_before_write();

-- A space change alters who can see a record, in either direction, so it
-- needs the sharing scope like every other sharing change. The Console
-- passes: console:full grants every scope.
CREATE FUNCTION context.trg_guard_sharing_space_move() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_pg_role text := coalesce(nullif(nullif(current_setting('role',true),'none'),''),session_user);
BEGIN
  IF pg_trigger_depth() = 1 AND v_pg_role NOT IN ('postgres','context')
     AND NOT context.has_scope('sharing:write') THEN
    RAISE EXCEPTION 'permission denied: changing document space requires sharing:write'
      USING ERRCODE = '42501', DETAIL = 'sharing_scope_required';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER trg_documents_guard_sharing_space_move BEFORE UPDATE OF space ON context.documents
  FOR EACH ROW
  WHEN (old.space IS DISTINCT FROM new.space)
  EXECUTE FUNCTION context.trg_guard_sharing_space_move();

-- On-demand import matches records by external_key across every visible
-- space, so a forged importer key would pull a private thread into someone
-- else's record. Only the owner of source <src32> may label a record
-- email|thread|paperless:<src32>:... SECURITY DEFINER because user roles
-- have no access to ingest.
CREATE FUNCTION context.trg_documents_source_key_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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
-- Fires after trg_documents_before_write (alphabetical), which trims external_key.
CREATE TRIGGER trg_documents_source_key_guard BEFORE INSERT OR UPDATE ON context.documents
  FOR EACH ROW EXECUTE FUNCTION context.trg_documents_source_key_guard();

-- A document that has left the space may come back shared with others, so its key ends for good.
CREATE FUNCTION context.trg_documents_end_keys() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  UPDATE context.document_keys SET current = false
  WHERE document_id = NEW.id AND space <> NEW.space AND current;
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_documents_end_keys AFTER UPDATE ON context.documents
  FOR EACH ROW
  WHEN (old.space IS DISTINCT FROM new.space)
  EXECUTE FUNCTION context.trg_documents_end_keys();
