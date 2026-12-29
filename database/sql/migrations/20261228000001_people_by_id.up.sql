-- Record the person behind a change by ID. NULL means the administrator or the server.
-- Before, these columns had a name, which a person can change and someone else can take later.

-- Who had a name, and until when. Every rename is in the audit log.
CREATE TABLE context.names_until AS
SELECT
  a.old_data ->> 'username' AS name,
  u.id AS user_id,
  a.changed_at AS until
FROM context.audit_log a JOIN context.users u ON u.id = (a.new_data ->> 'user_id')::uuid
WHERE
  a.table_name = 'context.users' AND a.action = 'UPDATE'
  AND a.old_data ->> 'username' <> a.new_data ->> 'username'
UNION ALL
SELECT
  username,
  id,
  'infinity'
FROM context.users;

CREATE FUNCTION context.person_at(p_name text, p_at timestamptz) RETURNS uuid
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT n.user_id FROM context.names_until n
  WHERE n.name = p_name AND n.until >= p_at
  ORDER BY n.until LIMIT 1
$$;

-- Keep a name that belongs to nobody, unless it only repeats the program or the administrator.
UPDATE context.audit_log
SET change_reason = concat_ws(' ', change_reason, format('(by %s)', changed_by))
WHERE
  context.person_at(changed_by, changed_at) IS null
  AND changed_by NOT IN ('context', 'postgres', 'system', coalesce(actor_app, ''));
UPDATE vault.secret_versions
SET change_reason = concat_ws(' ', change_reason, format('(by %s)', changed_by))
WHERE
  context.person_at(changed_by, changed_at) IS null
  AND changed_by NOT IN ('context', 'postgres', 'system', coalesce(actor_app, ''));

-- An open invite from an unknown person must not turn into one from the administrator.
UPDATE mcp.user_invites
SET created_by_user_id = context.person_at(created_by, created_at)
WHERE created_by_user_id IS null;
UPDATE mcp.user_invites
SET revoked_at = now()
WHERE
  created_by_user_id IS null AND created_by NOT IN ('context', 'postgres')
  AND redeemed_at IS null AND revoked_at IS null;
ALTER TABLE mcp.user_invites DROP COLUMN created_by;
ALTER TABLE mcp.user_invites RENAME COLUMN created_by_user_id TO created_by;
ALTER TABLE mcp.user_invites
RENAME CONSTRAINT user_invites_created_by_user_id_fkey TO user_invites_created_by_fkey;

DO $$
DECLARE
  c record;
BEGIN
  FOR c IN
    SELECT * FROM (VALUES
      ('context.circles', 'created_by', 'created_at'),
      ('context.circle_members', 'invited_by', 'joined_at'),
      ('context.documents', 'created_by', 'created_at'),
      ('context.documents', 'updated_by', 'updated_at'),
      ('context.document_members', 'added_by', 'added_at'),
      ('context.document_circles', 'added_by', 'added_at'),
      ('context.document_links', 'created_by', 'created_at'),
      ('context.audit_log', 'changed_by', 'changed_at'),
      ('vault.files', 'created_by', 'created_at'),
      ('vault.secrets', 'updated_by', 'updated_at'),
      ('vault.secret_versions', 'changed_by', 'changed_at')
    ) v (tab, col, at)
  LOOP
    EXECUTE format(
      'ALTER TABLE %1$s ALTER COLUMN %2$I DROP DEFAULT, ALTER COLUMN %2$I DROP NOT NULL,
         ALTER COLUMN %2$I TYPE uuid USING context.person_at(%2$I, %3$I)', c.tab, c.col, c.at);
    EXECUTE format(
      'ALTER TABLE %1$s ADD FOREIGN KEY (%2$I) REFERENCES context.users (id) ON DELETE RESTRICT', c.tab, c.col);
  END LOOP;
END;
$$;

DROP FUNCTION context.person_at(text, timestamptz);
DROP TABLE context.names_until;
-- No column calls it any more, so it moves to the rules.
DROP FUNCTION context.acting_user();

-- People and circles are not database roles, so they can have any name.
ALTER TABLE context.users DROP CONSTRAINT users_username_check, ADD CONSTRAINT users_username_check CHECK (
  username ~ '^[a-z][a-z0-9_]*$'
  AND char_length(username) <= 63
);
ALTER TABLE context.circles DROP CONSTRAINT circles_name_check, ADD CONSTRAINT circles_name_check CHECK (
  name ~ '^[a-z][a-z0-9_-]*$'
  AND char_length(name) <= 63
);
