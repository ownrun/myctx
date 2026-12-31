-- Go back to names. Fails if a person or a circle has a name that was reserved before.
ALTER TABLE context.users DROP CONSTRAINT users_username_check, ADD CONSTRAINT users_username_check CHECK (
  username ~ '^[a-z][a-z0-9_]*$'
  AND char_length(username) <= 63
  AND username !~~ 'space_%'
  AND username !~~ 'pg_%'
  AND (username NOT IN ('postgres', 'context', 'myctx_app', 'myctx_mcp', 'myctx_user', 'myctx_vault', 'public'))
);
ALTER TABLE context.circles DROP CONSTRAINT circles_name_check, ADD CONSTRAINT circles_name_check CHECK (
  name ~ '^[a-z][a-z0-9_-]*$'
  AND char_length(name) <= 63
  AND name !~~ 'space_%'
  AND name !~~ 'pg_%'
  AND (name NOT IN ('postgres', 'context', 'myctx_app', 'myctx_mcp', 'myctx_user', 'myctx_vault', 'public'))
);

-- acting_user() uses a function that comes with the rules.
SET LOCAL check_function_bodies = off;
CREATE FUNCTION context.acting_user() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, context AS $$
  SELECT u.username
  FROM context.users u
  WHERE u.id = context.acting_user_id()
    AND u.enabled = TRUE;
$$;
REVOKE ALL ON FUNCTION context.acting_user() FROM public;

CREATE FUNCTION context.name_of(p_id uuid) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce((SELECT u.username FROM context.users u WHERE u.id = p_id), 'context')
$$;

DO $$
DECLARE
  c record;
BEGIN
  FOR c IN
    SELECT * FROM (VALUES
      ('context.circles', 'created_by', true),
      ('context.circle_members', 'invited_by', true),
      ('context.documents', 'created_by', true),
      ('context.documents', 'updated_by', true),
      ('context.document_members', 'added_by', true),
      ('context.document_circles', 'added_by', true),
      ('context.document_links', 'created_by', true),
      ('context.audit_log', 'changed_by', false),
      ('vault.files', 'created_by', true),
      ('vault.secrets', 'updated_by', true),
      ('vault.secret_versions', 'changed_by', false)
    ) v (tab, col, has_default)
  LOOP
    EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', c.tab, split_part(c.tab, '.', 2) || '_' || c.col || '_fkey');
    EXECUTE format(
      'ALTER TABLE %1$s ALTER COLUMN %2$I TYPE text USING context.name_of(%2$I), ALTER COLUMN %2$I SET NOT NULL',
      c.tab, c.col);
    IF c.has_default THEN
      EXECUTE format('ALTER TABLE %s ALTER COLUMN %I SET DEFAULT context.acting_user()', c.tab, c.col);
    END IF;
  END LOOP;
END;
$$;

ALTER TABLE mcp.user_invites
RENAME CONSTRAINT user_invites_created_by_fkey TO user_invites_created_by_user_id_fkey;
ALTER TABLE mcp.user_invites RENAME COLUMN created_by TO created_by_user_id;
ALTER TABLE mcp.user_invites ADD COLUMN created_by text CHECK (btrim(created_by) <> '');
UPDATE mcp.user_invites SET created_by = context.name_of(created_by_user_id);
ALTER TABLE mcp.user_invites ALTER COLUMN created_by SET NOT NULL;
DROP FUNCTION context.name_of(uuid);
