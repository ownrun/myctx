-- A person or a circle can have any name. It never gives them what the administrator made.
BEGIN;

INSERT INTO context.users (username)
VALUES
  ('postgres'), ('context'), ('public'), ('myctx_mcp'), ('myctx_runtime'), ('myctx_owner'), ('myctx_request'),
  ('pgadmin'), ('spaceship'), ('space_family'), ('n_alice');

-- Made by the administrator, who is logged in as a role with such a name.
INSERT INTO context.circles (name) VALUES ('pg_circle');
INSERT INTO context.circles (name, created_by) VALUES ('myctx_user', context.resolve_user_id('n_alice'));
INSERT INTO context.records (kind, space, title) VALUES ('document', 'pg_circle', 'Plan');
INSERT INTO mcp.user_invites (token_hash, user_id, expires_at)
VALUES (sha256('n'), context.resolve_user_id('n_alice'), now() + interval '1 hour');

DO $$
DECLARE
  person record;
  doc uuid;
BEGIN
  IF EXISTS (SELECT FROM context.circles WHERE name = 'pg_circle' AND created_by IS NOT NULL)
    OR EXISTS (SELECT FROM context.records WHERE created_by IS NOT NULL OR updated_by IS NOT NULL)
    OR EXISTS (SELECT FROM mcp.user_invites WHERE created_by IS NOT NULL)
    OR EXISTS (SELECT FROM context.audit_log WHERE changed_by IS NOT NULL) THEN
    RAISE EXCEPTION 'the administrator was recorded as a person';
  END IF;
  IF (SELECT array_agg(circle::text) FROM context.circle_members) IS DISTINCT FROM ARRAY['myctx_user'] THEN
    RAISE EXCEPTION 'a name made someone a member of a circle';
  END IF;
  IF EXISTS (SELECT FROM context.record_members) THEN
    RAISE EXCEPTION 'a name made someone the owner of a document';
  END IF;

  FOR person IN SELECT id, username FROM context.users LOOP
    PERFORM set_config('myctx.user_id', person.id::text, true);
    PERFORM set_config('myctx.scopes', 'console:full', true);
    SET LOCAL ROLE myctx_request;
    IF EXISTS (SELECT FROM context.records WHERE title = 'Plan') THEN
      RAISE EXCEPTION '% reads a document of the administrator', person.username;
    END IF;
    doc := context.add_record('document', person.username, 'Mine');
    IF NOT EXISTS (SELECT FROM context.records WHERE id = doc AND created_by = person.id) THEN
      RAISE EXCEPTION '% did not get their own document', person.username;
    END IF;
    IF (SELECT count(*) FROM context.records) <> 1 THEN
      RAISE EXCEPTION '% reads documents of others', person.username;
    END IF;
    RESET ROLE;
  END LOOP;
END;
$$;

-- What a person did stays theirs after a rename, also when someone else takes the old name.
DO $$
DECLARE
  first uuid := context.resolve_user_id('n_alice');
  second uuid;
BEGIN
  PERFORM set_config('myctx.user_id', '', true);
  UPDATE context.users SET username = 'n_alicia' WHERE id = first;
  INSERT INTO context.users (username) VALUES ('n_alice') RETURNING id INTO second;
  IF NOT EXISTS (SELECT FROM context.record_history h JOIN context.records d ON d.id = h.record_id
                 WHERE d.created_by = first AND h.changed_by = 'n_alicia') THEN
    RAISE EXCEPTION 'a renamed person lost their history';
  END IF;
  IF EXISTS (SELECT FROM context.audit_log WHERE changed_by = second)
    OR EXISTS (SELECT FROM context.records WHERE created_by = second) THEN
    RAISE EXCEPTION 'a new person got the history of an old name';
  END IF;
END;
$$;

ROLLBACK;
