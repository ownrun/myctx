-- A circle owner learns whether the circle holds a secret, even in a document they cannot open.
BEGIN;
\ir ../../helpers/field.sql

INSERT INTO context.users (username) VALUES ('s_mom'), ('s_dad'), ('s_lee');

DO $$
DECLARE
  v_mom uuid := context.resolve_user_id('s_mom');
  v_dad uuid := context.resolve_user_id('s_dad');
  v_lee uuid := context.resolve_user_id('s_lee');
  v_doc uuid;
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.scopes', 'console:full,context:read,context:write,vault:read,vault:write,sharing:write', true);
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  INSERT INTO context.circles (name) VALUES ('s_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('s_home', v_dad, 'write'), ('s_home', v_lee, 'read');
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  INSERT INTO context.documents (space, title, body) VALUES ('s_dad', 'Locker', 'Code') RETURNING id INTO v_doc;
  INSERT INTO context.document_circles (document_id, circle, access) VALUES (v_doc, 's_home', 'read');

  PERFORM set_config('myctx.user_id', v_mom::text, true);
  IF context.circle_has_secret('s_home') THEN RAISE EXCEPTION 'FAIL: reported a secret that does not exist'; END IF;
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.field(v_doc, 'code', '1234');
  SET LOCAL ROLE myctx_user;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  IF NOT context.circle_has_secret('s_home') THEN RAISE EXCEPTION 'FAIL: missed a secret in an active circle'; END IF;

  PERFORM set_config('myctx.user_id', v_lee::text, true);
  IF context.secret_field_names(v_doc) <> '{code}' THEN RAISE EXCEPTION 'FAIL: a circle reader cannot list field names'; END IF;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  UPDATE context.circles SET archived_at = now() WHERE name = 's_home';
  IF context.my_document_access(v_doc) <> 0 THEN RAISE EXCEPTION 'FAIL: the owner can still open the document'; END IF;
  IF NOT context.circle_has_secret('s_home') THEN RAISE EXCEPTION 'FAIL: missed a secret in an archived circle'; END IF;

  PERFORM set_config('myctx.user_id', v_lee::text, true);
  IF context.circle_has_secret('s_home') THEN RAISE EXCEPTION 'FAIL: told a member who is not an owner'; END IF;
  IF context.secret_field_names(v_doc) <> '{}' THEN RAISE EXCEPTION 'FAIL: listed field names through an archived circle'; END IF;
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  PERFORM set_config('myctx.scopes', 'context:read,context:write', true);
  IF context.circle_has_secret('s_home') THEN RAISE EXCEPTION 'FAIL: answered without sharing:write'; END IF;

  -- A removed field stays in the history, but the document no longer has a secret.
  PERFORM set_config('myctx.scopes', 'console:full,context:read,context:write,vault:read,vault:write,sharing:write', true);
  PERFORM set_config('myctx.user_id', v_dad::text, true);
  IF NOT context.document_has_secret(v_doc) THEN RAISE EXCEPTION 'FAIL: missed a secret in a document'; END IF;
  UPDATE vault.entries SET archived_at = now() WHERE document_id = v_doc;
  IF context.document_has_secret(v_doc) THEN RAISE EXCEPTION 'FAIL: a removed field counts for its document'; END IF;
  -- The members of the archived circle never saw it removed. After the restore they can open it.
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  IF NOT context.circle_has_secret('s_home') THEN
    RAISE EXCEPTION 'FAIL: missed a field that was removed while the circle was archived';
  END IF;
  UPDATE context.circles SET archived_at = NULL WHERE name = 's_home';
  IF context.circle_has_secret('s_home') THEN RAISE EXCEPTION 'FAIL: a removed field counts for its circle'; END IF;

END $$;

ROLLBACK;
