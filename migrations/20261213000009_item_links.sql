-- Typed, directional item links (`context.item_links`) with two-sided privacy-safe RLS
-- and leak-free audit logging (e.g. visa/Green Card dossiers, renewed physical docs).

-- ============================================================================
-- 1. Table & Index
-- ============================================================================

CREATE TABLE context.item_links (
  from_id    UUID NOT NULL REFERENCES context.items(id),
  to_id      UUID NOT NULL REFERENCES context.items(id),
  relation   TEXT NOT NULL CHECK (relation ~ '^[a-z][a-z0-9_]{0,31}$'),
  note       TEXT NOT NULL DEFAULT '' CHECK (char_length(note) <= 500),
  created_by TEXT NOT NULL DEFAULT current_user,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (from_id, to_id, relation),
  CHECK (from_id <> to_id)
);

CREATE INDEX idx_item_links_to_id ON context.item_links (to_id, relation, from_id);

REVOKE ALL ON TABLE context.item_links FROM PUBLIC;

-- ============================================================================
-- 2. Triggers (Normalization, Immutability & Leak-Free Audit)
-- ============================================================================

CREATE OR REPLACE FUNCTION context.trg_item_links_before_write()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, context AS $$
BEGIN
  NEW.relation := lower(btrim(NEW.relation));
  NEW.note     := btrim(COALESCE(NEW.note, ''));

  IF TG_OP = 'INSERT' THEN
    NEW.created_by := context.acting_role();
    NEW.created_at := now();
  ELSE
    NEW.from_id    := OLD.from_id;
    NEW.to_id      := OLD.to_id;
    NEW.relation   := OLD.relation;
    NEW.created_by := OLD.created_by;
    NEW.created_at := OLD.created_at;
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_item_links_before_write
  BEFORE INSERT OR UPDATE ON context.item_links
  FOR EACH ROW EXECUTE FUNCTION context.trg_item_links_before_write();

CREATE OR REPLACE FUNCTION context.trg_audit_item_links()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, context AS $$
DECLARE
  v_actor   TEXT := context.acting_role();
  v_app     TEXT := NULLIF(COALESCE(NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.actor', true), '')), ''), NULLIF(btrim(COALESCE(pg_catalog.current_setting('application_name', true), '')), '')), '');
  v_reason  TEXT := NULLIF(btrim(COALESCE(pg_catalog.current_setting('lifecontext.reason', true), '')), '');
  v_from_id UUID := COALESCE(NEW.from_id, OLD.from_id);
  v_space   TEXT;
  v_old     JSONB := NULL;
  v_new     JSONB := NULL;
  v_changed TEXT[];
BEGIN
  IF TG_OP = 'UPDATE' AND OLD.note IS NOT DISTINCT FROM NEW.note THEN
    RETURN NEW;
  END IF;

  SELECT i.space INTO v_space
  FROM context.items i
  WHERE i.id = v_from_id;

  IF v_space IS NULL THEN
    RETURN COALESCE(NEW, OLD);
  END IF;

  IF TG_OP = 'INSERT' THEN
    v_new := jsonb_build_object(
      'to_id',    NEW.to_id,
      'relation', NEW.relation,
      'note',     NEW.note
    );
    v_changed := ARRAY['note', 'relation', 'to_id'];
  ELSIF TG_OP = 'UPDATE' THEN
    v_old := jsonb_build_object(
      'to_id',    OLD.to_id,
      'relation', OLD.relation,
      'note',     OLD.note
    );
    v_new := jsonb_build_object(
      'to_id',    NEW.to_id,
      'relation', NEW.relation,
      'note',     NEW.note
    );
    v_changed := ARRAY['note'];
  ELSE
    v_old := jsonb_build_object(
      'to_id',    OLD.to_id,
      'relation', OLD.relation,
      'note',     OLD.note
    );
    v_changed := ARRAY['note', 'relation', 'to_id'];
  END IF;

  INSERT INTO context.audit_log (
    table_name, action, item_id, item_version, space,
    changed_by, actor_app, change_reason, changed_fields, old_data, new_data
  )
  VALUES (
    'context.item_links', TG_OP, v_from_id, NULL, v_space,
    v_actor, v_app, v_reason, v_changed, v_old, v_new
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;

REVOKE ALL ON FUNCTION context.trg_audit_item_links() FROM PUBLIC;

CREATE TRIGGER trg_audit_item_links
  AFTER INSERT OR UPDATE OR DELETE ON context.item_links
  FOR EACH ROW EXECUTE FUNCTION context.trg_audit_item_links();

-- ============================================================================
-- 3. Two-Sided Privacy-Safe RLS on context.item_links
-- ============================================================================

ALTER TABLE context.item_links ENABLE ROW LEVEL SECURITY;

CREATE POLICY rls_item_links_select ON context.item_links
  FOR SELECT
  USING (
    context.my_item_access(from_id) >= 1
    AND context.my_item_access(to_id) >= 1
  );

CREATE POLICY rls_item_links_insert ON context.item_links
  FOR INSERT
  WITH CHECK (
    context.my_item_access(from_id) >= 2
    AND context.my_item_access(to_id) >= 1
  );

CREATE POLICY rls_item_links_update ON context.item_links
  FOR UPDATE
  USING (
    context.my_item_access(from_id) >= 2
    AND context.my_item_access(to_id) >= 1
  )
  WITH CHECK (
    context.my_item_access(from_id) >= 2
    AND context.my_item_access(to_id) >= 1
  );

CREATE POLICY rls_item_links_delete ON context.item_links
  FOR DELETE
  USING (
    context.my_item_access(from_id) >= 2
    AND context.my_item_access(to_id) >= 1
  );

-- ============================================================================
-- 4. Expand context.audit_log Check Constraint & Two-Sided Audit RLS
-- ============================================================================

ALTER TABLE context.audit_log DROP CONSTRAINT IF EXISTS audit_log_table_name_check;
ALTER TABLE context.audit_log ADD CONSTRAINT audit_log_table_name_check
  CHECK (table_name IN (
    'context.items',
    'vault.secrets',
    'vault.files',
    'context.circles',
    'context.circle_members',
    'context.item_members',
    'context.item_circles',
    'context.item_links'
  ));

DROP POLICY IF EXISTS rls_audit_log_select ON context.audit_log;

CREATE POLICY rls_audit_log_select ON context.audit_log
  FOR SELECT
  USING (
    CASE
      WHEN table_name IN ('context.circles', 'context.circle_members') THEN
        context.my_circle_member_exists(space)

      WHEN table_name = 'context.items' THEN
        context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR item_version > context.my_item_from_version(item_id)
          OR (
            item_version = context.my_item_from_version(item_id)
            AND (old_data IS NULL OR COALESCE((old_data->>'redacted')::BOOLEAN, FALSE) = TRUE)
          )
        )

      WHEN table_name = 'vault.secrets' THEN
        pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
        AND context.my_item_access(item_id) >= 1
        AND (
          context.my_secret_from_version(item_id) = 1
          OR COALESCE(item_version, 0) >= context.my_secret_from_version(item_id)
          OR (action = 'READ' AND changed_at >= context.my_item_added_at(item_id))
        )

      WHEN table_name = 'vault.files' THEN
        pg_catalog.has_schema_privilege(current_user, 'vault', 'USAGE')
        AND context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )

      WHEN table_name IN ('context.item_members', 'context.item_circles') THEN
        context.my_item_access(item_id) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )

      WHEN table_name = 'context.item_links' THEN
        context.my_item_access(item_id) >= 1
        AND context.my_item_access(
          COALESCE((new_data->>'to_id')::UUID, (old_data->>'to_id')::UUID)
        ) >= 1
        AND (
          context.my_item_from_version(item_id) = 1
          OR changed_at >= context.my_item_added_at(item_id)
        )
        AND (
          context.my_item_from_version(
            COALESCE((new_data->>'to_id')::UUID, (old_data->>'to_id')::UUID)
          ) = 1
          OR changed_at >= context.my_item_added_at(
            COALESCE((new_data->>'to_id')::UUID, (old_data->>'to_id')::UUID)
          )
        )

      ELSE FALSE
    END
  );

-- ============================================================================
-- 5. Zero-Downtime Grants for Existing App Roles (NEVER to lifecontext_mcp)
-- ============================================================================

DO $$
DECLARE
  r TEXT;
BEGIN
  FOR r IN
    SELECT rolname
    FROM pg_catalog.pg_roles
    WHERE rolname NOT IN ('postgres', 'context', 'lifecontext_mcp', 'public')
      AND rolname NOT LIKE 'space_%'
      AND rolname NOT LIKE 'pg_%'
      AND NOT rolsuper
      AND pg_catalog.has_schema_privilege(rolname, 'context', 'USAGE')
    ORDER BY rolname
  LOOP
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON context.item_links TO %I', r);
  END LOOP;
END $$;
