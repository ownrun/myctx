-- A circle owner learns whether the circle holds something sensitive, even in a record they cannot open.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql

INSERT INTO context.users (username) VALUES ('s_mom'), ('s_dad'), ('s_lee'), ('s_harvey');

DO $$
DECLARE
  v_mom uuid := context.resolve_user_id('s_mom');
  v_dad uuid := context.resolve_user_id('s_dad');
  v_lee uuid := context.resolve_user_id('s_lee');
  v_harvey uuid := context.resolve_user_id('s_harvey');
  v_id uuid;
  v_kind text;
BEGIN
  SET LOCAL ROLE myctx_request;
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM set_config('myctx.user_id', v_mom::text, true);
  INSERT INTO context.circles (name) VALUES ('s_home');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES ('s_home', v_dad, 'write'), ('s_home', v_lee, 'read');

  FOREACH v_kind IN ARRAY ARRAY['document', 'file'] LOOP
    PERFORM set_config('myctx.user_id', v_dad::text, true), set_config('myctx.scopes', 'console:full', true);
    v_id := CASE v_kind
      WHEN 'document' THEN context.add_record('document', 's_dad', 'Locker', 'Code')
      ELSE context.add_record('file', 's_dad', 'code.txt', p_mime => 'text/plain', p_checksum => pg_temp.blob('1234'))
    END;
    INSERT INTO context.record_circles (record_id, circle, access) VALUES (v_id, 's_home', 'read');
    PERFORM set_config('myctx.user_id', v_mom::text, true);
    IF context.circle_has_sensitive('s_home') THEN RAISE EXCEPTION 'FAIL: % is ordinary', v_kind; END IF;
    IF (SELECT ARRAY[document_count, file_count] FROM context.my_circles())
      IS DISTINCT FROM ARRAY[v_kind = 'document', v_kind = 'file']::int[]::bigint[] THEN
      RAISE EXCEPTION 'FAIL: wrong counts with a %', v_kind;
    END IF;
    PERFORM set_config('myctx.user_id', v_dad::text, true);
    PERFORM pg_temp.sensitive(v_id);

    PERFORM set_config('myctx.user_id', v_mom::text, true);
    IF NOT context.circle_has_sensitive('s_home') THEN RAISE EXCEPTION 'FAIL: missed a % in an active circle', v_kind; END IF;
    UPDATE context.circles SET archived_at = clock_timestamp() WHERE name = 's_home';
    IF context.my_record_access(v_id) <> 0 THEN RAISE EXCEPTION 'FAIL: the owner can still find the %', v_kind; END IF;
    IF NOT context.circle_has_sensitive('s_home') THEN RAISE EXCEPTION 'FAIL: missed a % in an archived circle', v_kind; END IF;

    PERFORM set_config('myctx.user_id', v_lee::text, true);
    IF context.circle_has_sensitive('s_home') THEN RAISE EXCEPTION 'FAIL: told a member who is not an owner'; END IF;
    PERFORM set_config('myctx.user_id', v_mom::text, true), set_config('myctx.scopes', 'context:read,context:write', true);
    IF context.circle_has_sensitive('s_home') THEN RAISE EXCEPTION 'FAIL: answered without sharing:write'; END IF;

    -- Archived or not, a restore of the circle opens it for the members.
    PERFORM set_config('myctx.user_id', v_dad::text, true), set_config('myctx.scopes', 'console:full', true);
    UPDATE context.records SET archived_at = now() WHERE id = v_id;
    PERFORM set_config('myctx.user_id', v_mom::text, true);
    IF NOT context.circle_has_sensitive('s_home') THEN
      RAISE EXCEPTION 'FAIL: missed a % that was archived while the circle was', v_kind;
    END IF;
    UPDATE context.circles SET archived_at = NULL WHERE name = 's_home';
    IF NOT context.circle_has_sensitive('s_home') THEN RAISE EXCEPTION 'FAIL: missed an archived %', v_kind; END IF;
    PERFORM set_config('myctx.user_id', v_lee::text, true);
    IF context.my_record_access(v_id) <> 1 THEN RAISE EXCEPTION 'FAIL: restoring the circle did not open the %', v_kind; END IF;
    -- Whoever joins now can open it too.
    PERFORM set_config('myctx.user_id', v_harvey::text, true);
    IF context.my_record_access(v_id) <> 0 THEN RAISE EXCEPTION 'FAIL: a stranger finds the %', v_kind; END IF;
    PERFORM set_config('myctx.user_id', v_mom::text, true);
    INSERT INTO context.circle_members (circle, user_id, role) VALUES ('s_home', v_harvey, 'read');
    PERFORM set_config('myctx.user_id', v_harvey::text, true);
    IF NOT EXISTS (SELECT FROM context.my_records() m WHERE m.record_id = v_id AND m.access_level = 1 AND m.can_read)
       OR NOT EXISTS (SELECT FROM context.record_versions WHERE record_id = v_id) OR NOT context.may_read(v_id) THEN
      RAISE EXCEPTION 'FAIL: a new member cannot open an archived %', v_kind;
    END IF;
    PERFORM set_config('myctx.user_id', v_mom::text, true);
    DELETE FROM context.circle_members WHERE circle = 's_home' AND user_id = v_harvey;
    PERFORM set_config('myctx.user_id', v_harvey::text, true);
    IF context.my_record_access(v_id) <> 0 THEN RAISE EXCEPTION 'FAIL: a former member keeps the %', v_kind; END IF;
    PERFORM set_config('myctx.user_id', v_mom::text, true);
    RESET ROLE;
    -- What is in the trash opens for nobody.
    UPDATE context.records SET archived_at = NULL, deleted_at = now(), purge_at = now() + interval '1 day' WHERE id = v_id;
    SET LOCAL ROLE myctx_request;
    IF context.circle_has_sensitive('s_home') THEN RAISE EXCEPTION 'FAIL: a deleted % counts', v_kind; END IF;
  END LOOP;
END $$;

ROLLBACK;
