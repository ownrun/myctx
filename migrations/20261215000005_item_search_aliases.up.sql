-- RFC 0009: optional derived search terms on the same RLS-protected row as the item.
-- No backfill: an empty list leaves the existing vector unchanged.
ALTER TABLE context.items ADD COLUMN search_aliases TEXT[] NOT NULL DEFAULT '{}'
  CHECK (cardinality(search_aliases) <= 32
         AND COALESCE(array_ndims(search_aliases), 1) = 1
         AND array_position(search_aliases, NULL) IS NULL
         AND length(array_to_string(search_aliases, ' ')) <= 2048);

COMMENT ON COLUMN context.items.search_aliases IS
  'Derived synonyms, translations and alternate spellings. Searchable by every reader of this item.';

-- Pass aliases through the tag-weight input only. They never enter catalog tags or filters.
CREATE OR REPLACE FUNCTION context.search_set_languages(p_languages REGCONFIG[])
RETURNS BIGINT
LANGUAGE plpgsql
SET search_path = pg_catalog, context, pg_temp AS $$
DECLARE
  v_items BIGINT;
BEGIN
  IF p_languages IS NULL
     OR cardinality(p_languages) > 8
     OR EXISTS (SELECT 1 FROM unnest(p_languages) AS c WHERE c IS NULL OR c::OID = 'simple'::REGCONFIG::OID)
     OR cardinality(p_languages) <> (SELECT count(DISTINCT c::OID) FROM unnest(p_languages) AS c) THEN
    RAISE EXCEPTION 'search languages must be at most 8 distinct text search configurations other than simple'
      USING ERRCODE = '22023';
  END IF;

  UPDATE context.search_settings SET languages = p_languages;

  -- Rewrites search_tsv only: trg_items_before_write sees no meaningful change (version,
  -- updated_at and the audit log stay untouched) and trg_items_search_vocab_update refills the
  -- vocabulary.
  TRUNCATE context.search_vocab;
  UPDATE context.items SET search_tsv = context.search_vector(title, tags || search_aliases, body);
  GET DIAGNOSTICS v_items = ROW_COUNT;
  RETURN v_items;
END;
$$;

CREATE OR REPLACE FUNCTION context.trg_items_before_write()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, context, public AS $$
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
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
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
      IF NEW.space IS DISTINCT FROM OLD.space AND context.my_item_access(OLD.id) < 3 THEN
        RAISE EXCEPTION 'Only a document owner can change item space'
          USING ERRCODE = '42501', DETAIL = 'owner_access_required';
      END IF;
      IF NEW.archived_at IS DISTINCT FROM OLD.archived_at AND context.my_item_access(OLD.id) < 3 THEN
        RAISE EXCEPTION 'Only a document owner can archive or restore an item'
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

-- As with search_tsv, alias-only refreshes do not create historical versions.
CREATE OR REPLACE FUNCTION context.trg_audit_items()
RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, context, pg_temp AS $$
DECLARE
  v_internal CONSTANT TEXT[] := ARRAY['id', 'search_aliases', 'search_tsv', 'search_text', 'updated_at', 'updated_by', 'created_at', 'created_by', 'version', 'acl_ready'];
  v_user_id  UUID := context.acting_user_id();
  v_actor    TEXT := context.acting_user();
  v_pg_role  TEXT := COALESCE(NULLIF(NULLIF(pg_catalog.current_setting('role', true), 'none'), ''), session_user);
  v_app      TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason   TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_old      JSONB;
  v_new      JSONB;
  v_changed  TEXT[];
  v_old_diff JSONB;
  v_space    TEXT;
BEGIN
  IF v_actor IS NULL THEN
    IF v_pg_role IN ('postgres', 'context') THEN
      v_actor := v_pg_role;
    ELSIF v_user_id IS NOT NULL THEN
      RAISE EXCEPTION 'permission denied: user account % is not active', v_user_id
        USING ERRCODE = '42501', DETAIL = 'user_disabled';
    ELSE
      RAISE EXCEPTION 'permission denied: lifecontext.user_id is not set'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF TG_OP = 'INSERT' THEN
    v_new := to_jsonb(NEW) - v_internal;
    INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
    VALUES ('context.items', 'INSERT', NEW.id, NEW.version, NEW.space, v_actor, v_app, v_reason,
            ARRAY(SELECT k FROM jsonb_object_keys(v_new) AS k ORDER BY k), NULL, v_new);
    RETURN NEW;
  END IF;

  IF TG_OP = 'UPDATE' THEN
    v_old := to_jsonb(OLD) - v_internal;
    v_new := to_jsonb(NEW) - v_internal;

    SELECT
      COALESCE(array_agg(k ORDER BY k), '{}'),
      COALESCE(jsonb_object_agg(k, v_old -> k), '{}'::jsonb)
    INTO v_changed, v_old_diff
    FROM jsonb_object_keys(v_new) AS k
    WHERE (v_old -> k) IS DISTINCT FROM (v_new -> k);

    IF cardinality(v_changed) = 0 THEN
      RETURN NEW;
    END IF;

    IF OLD.space IS DISTINCT FROM NEW.space THEN
      IF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = NEW.space) THEN
        v_space    := NEW.space;
        v_old_diff := jsonb_build_object('space', OLD.space, 'redacted', true);
      ELSIF EXISTS (SELECT 1 FROM context.circles c WHERE c.name = OLD.space) THEN
        v_space := OLD.space;
        v_new   := jsonb_build_object('space', NEW.space, 'redacted', true);
      ELSE
        -- Personal-to-personal rename (e.g. username rename): no circle boundary crossed
        v_space := NEW.space;
      END IF;
    ELSE
      v_space := NEW.space;
    END IF;

    INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
    VALUES ('context.items', 'UPDATE', NEW.id, NEW.version, v_space, v_actor, v_app, v_reason, v_changed, v_old_diff, v_new);
    RETURN NEW;
  END IF;

  INSERT INTO context.audit_log (table_name, action, item_id, item_version, space, changed_by, actor_app, change_reason, changed_fields, old_data, new_data)
  VALUES ('context.items', 'DELETE', OLD.id, OLD.version, OLD.space, v_actor, v_app, v_reason, '{}', to_jsonb(OLD) - v_internal, NULL);
  RETURN OLD;
END;
$$;
