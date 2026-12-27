-- An approval ends with the access it was given for, in the trash and when the record becomes sensitive, and
-- only then. So does an open question. A denial stays.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/assistants.sql
INSERT INTO context.users (username) VALUES ('la_owner'), ('la_reader');

CREATE FUNCTION pg_temp.limit_all(p_user uuid, p_records uuid[], p_circles text[]) RETURNS void
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_temp.console(p_user);
  IF NOT (SELECT bool_and(context.set_agent_access(agent_id, access_revision, true, 'find', 'find', p_records, p_circles))
          FROM context.agents WHERE user_id = p_user) THEN RAISE EXCEPTION 'FAIL: could not limit the assistants'; END IF;
END $$;

DO $$
DECLARE
  owner_id constant uuid := context.resolve_user_id('la_owner');
  reader_id constant uuid := context.resolve_user_id('la_reader');
  everything constant text := 'both, direct, file, linked';
  ids uuid[];
  question uuid;
  change record;
  aid text;
  left_over text;
  problems text := '';
BEGIN
  SET LOCAL ROLE myctx_user;
  PERFORM pg_temp.console(owner_id);
  INSERT INTO context.circles (name) VALUES ('la_circle'), ('la_other');
  INSERT INTO context.circle_members (circle, user_id, role) VALUES
    ('la_circle', reader_id, 'read'), ('la_other', reader_id, 'read');
  ids := ARRAY[
    context.add_record('document', 'la_owner', 'direct', p_sensitive => true, p_sealed => pg_temp.seal('')), context.add_record('document', 'la_owner', 'linked'),
    context.add_record('document', 'la_owner', 'both', p_sensitive => true, p_sealed => pg_temp.seal('')),
    context.add_record('file', 'la_owner', 'file', p_sensitive => true, p_sealed => pg_temp.seal(''), p_mime => 'text/plain', p_checksum => pg_temp.blob('x'))];
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (ids[1], reader_id, 'read'), (ids[3], reader_id, 'read'), (ids[4], reader_id, 'read');
  INSERT INTO context.record_circles (record_id, circle, access) VALUES (ids[2], 'la_circle', 'read'), (ids[3], 'la_circle', 'read');

  -- The reader approves all four for one assistant, denies them to another and has an open question of a third.
  FOREACH aid IN ARRAY ARRAY['approved', 'denied', 'asking'] LOOP
    PERFORM pg_temp.assistant(reader_id, aid);
    RESET ROLE;
    UPDATE context.agents SET documents_level = 'find', files_level = 'find' WHERE user_id = reader_id;
    SET LOCAL ROLE myctx_user;
    SELECT DISTINCT question_id INTO STRICT question FROM context.ask_access(ids, NULL);
    PERFORM pg_temp.console(reader_id);
    IF aid = 'approved' THEN
      PERFORM context.answer_question(question, ids, array_fill('read'::text, '{4}'), array_fill('until_ended'::text, '{4}'));
    ELSIF aid = 'denied' THEN
      PERFORM context.answer_question(question);
    END IF;
  END LOOP;
  PERFORM pg_temp.console(owner_id);
  -- Nobody can move a record to the trash with a plain UPDATE.
  RESET ROLE;

  FOR change IN SELECT * FROM (VALUES
    ('nothing', everything, $q$SELECT$q$),
    ('remove from a document', 'both, file, linked',
      $q$DELETE FROM context.record_members WHERE record_id = $1[1] AND user_id = $2$q$),
    ('remove one of two ways to a document', everything,
      $q$DELETE FROM context.record_members WHERE record_id = $1[3] AND user_id = $2$q$),
    ('remove both ways to a document', 'direct, file, linked',
      $q$WITH m AS (DELETE FROM context.record_members WHERE record_id = $1[3] AND user_id = $2)
        DELETE FROM context.record_circles WHERE record_id = $1[3]$q$),
    ('move to another circle of the reader', everything,
      $q$DO 'BEGIN UPDATE context.records SET space = ''la_circle'' WHERE title = ''linked'';
        UPDATE context.records SET space = ''la_other'' WHERE title = ''linked''; END'$q$),
    ('unlink a document', 'both, direct, file', $q$DELETE FROM context.record_circles WHERE record_id = $1[2]$q$),
    ('remove from a circle', 'both, direct, file',
      $q$DELETE FROM context.circle_members WHERE circle = 'la_circle' AND user_id = $2$q$),
    ('archive a circle', 'both, direct, file', $q$UPDATE context.circles SET archived_at = now() WHERE name = 'la_circle'$q$),
    ('change the text', everything, $q$SELECT pg_temp.save($1[1], 'direct', 'new')$q$),
    ('replace the file', everything, $q$SELECT pg_temp.replace_file($1[4], 'text/plain', pg_temp.blob('y'))$q$),
    ('archive a record', everything, $q$UPDATE context.records SET archived_at = now() WHERE id = $1[1]$q$),
    ('make a record sensitive', 'both, direct, file', $q$SELECT pg_temp.sensitive($1[2])$q$),
    ('make a record ordinary', everything, $q$SELECT pg_temp.sensitive($1[1], false)$q$),
    ('move to the trash', 'both, file, linked',
      $q$UPDATE context.records SET deleted_at = now(), purge_at = now() + interval '30 days' WHERE id = $1[1]$q$),
    ('back from the trash', 'both, file, linked',
      $q$DO 'BEGIN UPDATE context.records SET deleted_at = now(), purge_at = now() WHERE title = ''direct'';
        UPDATE context.records SET deleted_at = NULL, purge_at = NULL WHERE title = ''direct''; END'$q$),
    ('limit the assistant to one record', 'file', $q$SELECT pg_temp.limit_all($2, ARRAY[$1[4]], '{}')$q$),
    ('limit the assistant to the circle', 'both, linked', $q$SELECT pg_temp.limit_all($2, '{}', '{la_circle}')$q$)
  ) t(name, expected, query) LOOP
    BEGIN
      EXECUTE change.query USING ids, reader_id;
      SELECT string_agg(DISTINCT kept, ' / ') INTO left_over FROM (
        SELECT string_agg(r.title, ', ' ORDER BY r.title) AS kept
        FROM context.agents a LEFT JOIN context.record_grants g USING (user_id, agent_id) LEFT JOIN context.records r ON r.id = g.record_id
        WHERE a.user_id = reader_id AND a.client_id <> 'denied' GROUP BY a.agent_id) x;
      IF (SELECT count(*) FROM context.record_grants WHERE denied_at IS NOT NULL) <> 4 THEN left_over := left_over || ', and a denial ended'; END IF;
      -- Undo it, so that every change starts from the same state.
      RAISE EXCEPTION USING ERRCODE = 'UNDO0';
    EXCEPTION WHEN SQLSTATE 'UNDO0' THEN NULL;
    END;
    IF left_over IS DISTINCT FROM change.expected THEN
      problems := problems || format(E'\n%s: %s, expected %s', change.name, coalesce(left_over, 'none'), change.expected);
    END IF;
  END LOOP;
  IF problems <> '' THEN RAISE EXCEPTION 'FAIL: remaining approvals:%', problems; END IF;

  -- An assistant that is limited to a circle loses the record with the circle, even if the person keeps it.
  PERFORM pg_temp.limit_all(reader_id, '{}', '{la_circle}');
  DELETE FROM context.circle_members WHERE circle = 'la_circle' AND user_id = reader_id;
  PERFORM pg_temp.same('a limited assistant keeps', (SELECT count(*)::text FROM context.record_grants WHERE denied_at IS NULL), '0');
  PERFORM pg_temp.same('ended by the system', (
    SELECT string_agg(DISTINCT actor, ',') FROM mcp.auth_audit_log WHERE user_id = reader_id AND action = 'approval.end'), 'system');
END $$;
ROLLBACK;
