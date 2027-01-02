-- A text of any length can be found by every word, also in its last part, and ranks like before if it is short.
BEGIN;
\ir ../../helpers/records.sql
INSERT INTO context.users (username) VALUES ('long_mom'), ('long_dad');

DO $$
DECLARE
  mom uuid := context.resolve_user_id('long_mom');
  dad uuid := context.resolve_user_id('long_dad');
  -- More different words than one tsvector can hold.
  words text := (SELECT string_agg('word' || md5(n::text), ' ') FROM generate_series(1, 60000) n);
  body text := 'Opening line. ' || words || repeat(' quiet garden path', 20) || ' The silver lantern hangs outside. '
    || repeat(' quiet garden path', 20) || ' ' || words || repeat(' quiet garden path', 20) || ' closing remark';
  doc uuid;
  short uuid;
  parts bigint;
  hit record;
  place tid;
BEGIN
  PERFORM set_config('myctx.scopes', 'console:full', true);
  PERFORM set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_request;
  doc := context.add_record('document', 'long_mom', 'Diary', body, p_tags => ARRAY['family']);
  short := context.add_record('document', 'long_mom', 'Lamp', 'A silver lamp and a lantern');
  SELECT count(*) INTO parts FROM context.record_words WHERE record_id = doc;
  IF parts < 100 OR (SELECT count(*) FROM context.record_words WHERE record_id = short) <> 1 THEN
    RAISE EXCEPTION 'FAIL: the long text has % parts', parts;
  END IF;

  -- Together the parts are the text, and neighbours share at least as much as the longest search.
  IF EXISTS (
    SELECT FROM (
      SELECT part_no, start_char, lead(start_char) OVER w AS later, lag(start_char) OVER w AS earlier
      FROM context.record_words WHERE record_id = doc WINDOW w AS (ORDER BY part_no)
    ) p WHERE part_no = 1 AND start_char <> 1 OR later - start_char NOT BETWEEN 1 AND 23000
  ) THEN RAISE EXCEPTION 'FAIL: the parts leave something out'; END IF;

  -- Words, stems and phrases in the middle and at the end. The snippet shows the place.
  SELECT * INTO hit FROM context.search('"silver lantern"');
  IF hit.id IS DISTINCT FROM doc OR hit.snippet NOT LIKE E'%\x02silver\x03 \x02lantern\x03%' THEN
    RAISE EXCEPTION 'FAIL: the phrase in the middle gives %', hit;
  END IF;
  SELECT * INTO hit FROM context.search('closing remarks');
  IF hit.id IS DISTINCT FROM doc OR hit.match_type <> 'fts' OR hit.snippet NOT LIKE E'%\x02closing\x03 \x02remark\x03%' THEN
    RAISE EXCEPTION 'FAIL: the end of the text gives %', hit;
  END IF;
  -- The title is in one part and the word in another.
  SELECT * INTO hit FROM context.search('diary lantern');
  IF hit.id IS DISTINCT FROM doc OR hit.match_type <> 'title+fts' AND hit.match_type <> 'fts' THEN
    RAISE EXCEPTION 'FAIL: title and text give %', hit;
  END IF;
  -- Every phrase must match, in any part. An excluded word counts in every part.
  IF (SELECT count(*) FROM context.search('"opening line" "closing remark"')) <> 1
    OR EXISTS (SELECT FROM context.search('"opening line" "closing lantern"'))
    OR EXISTS (SELECT FROM context.search('opening -remark'))
    OR (SELECT array_agg(id) FROM context.search('silver -remark')) IS DISTINCT FROM ARRAY[short] THEN
    RAISE EXCEPTION 'FAIL: phrases or exclusions look at one part only';
  END IF;
  -- A typing error in a word that only a later part has.
  IF NOT EXISTS (SELECT FROM context.search('lanternn') WHERE id = doc AND match_type = 'fuzzy') THEN
    RAISE EXCEPTION 'FAIL: no spelling help for a later part';
  END IF;
  -- One long text is one result.
  IF (SELECT count(*) FROM context.search('the silver')) <> 2 THEN RAISE EXCEPTION 'FAIL: a part became a result'; END IF;

  -- A new title touches only the first part, and a new end only the last one.
  place := (SELECT ctid FROM context.record_words WHERE record_id = doc AND part_no = 2);
  PERFORM pg_temp.save(doc, p_title => 'Journal');
  PERFORM pg_temp.save(doc, p_body => body || ' postscript');
  IF place IS DISTINCT FROM (SELECT ctid FROM context.record_words WHERE record_id = doc AND part_no = 2) THEN
    RAISE EXCEPTION 'FAIL: a small change wrote all parts again';
  END IF;
  IF NOT EXISTS (SELECT FROM context.search('journal postscript') WHERE id = doc)
    OR EXISTS (SELECT FROM context.search('diary') WHERE match_type <> 'fuzzy')
    OR (SELECT count(*) FROM context.record_words WHERE record_id = doc AND ts_filter(terms, '{a}') <> '') <> 1 THEN
    RAISE EXCEPTION 'FAIL: the words did not follow the change';
  END IF;

  -- Nobody else sees a part. A share shows all of them.
  PERFORM set_config('myctx.user_id', dad::text, true);
  IF EXISTS (SELECT FROM context.record_words) OR EXISTS (SELECT FROM context.search('lantern')) THEN
    RAISE EXCEPTION 'FAIL: another person sees the words';
  END IF;
  PERFORM set_config('myctx.user_id', mom::text, true);
  INSERT INTO context.record_members (record_id, user_id, role) VALUES (doc, dad, 'read');
  PERFORM set_config('myctx.user_id', dad::text, true);
  IF (SELECT count(*) FROM context.record_words) <> parts OR NOT EXISTS (SELECT FROM context.search('lantern')) THEN
    RAISE EXCEPTION 'FAIL: a reader does not see all words';
  END IF;

  -- A shorter text leaves no old parts.
  PERFORM set_config('myctx.user_id', mom::text, true);
  PERFORM pg_temp.save(doc, p_body => 'Short now');
  IF (SELECT count(*) FROM context.record_words WHERE record_id = doc) <> 1
    OR EXISTS (SELECT FROM context.search('lantern') WHERE id = doc) THEN
    RAISE EXCEPTION 'FAIL: old parts are left';
  END IF;
  IF has_table_privilege(current_user, 'context.record_words', 'INSERT,UPDATE,DELETE') THEN
    RAISE EXCEPTION 'FAIL: a caller can write words';
  END IF;
END;
$$;

RESET ROLE;
-- Around both borders of a part, no place cuts a phrase.
DO $$
DECLARE
  missed text;
BEGIN
  PERFORM set_config('myctx.user_id', context.resolve_user_id('long_dad')::text, true);
  SET LOCAL ROLE myctx_request;
  PERFORM context.add_record('document', 'long_dad', 'Border ' || place,
    rpad('', place, 'quiet garden path ') || ' silver lantern swings ' || repeat('quiet garden path ', 1000))
  FROM (SELECT generate_series(22580, 22640, 6) UNION ALL SELECT generate_series(24760, 25020, 6)) p (place);
  SELECT string_agg(r.title, ', ') INTO missed FROM context.records r
  WHERE r.title LIKE 'Border %' AND r.id NOT IN (SELECT record_id FROM context.search_records('"silver lantern swings"', p_limit => 100));
  IF missed IS NOT NULL OR (SELECT count(*) FROM context.record_words WHERE part_no = 2) < 55 THEN
    RAISE EXCEPTION 'FAIL: a phrase was cut in: %', missed;
  END IF;
END;
$$;

RESET ROLE;
-- An assistant finds a sensitive long text by its title only. No later part says anything about the text.
DO $$
DECLARE
  mom uuid := context.resolve_user_id('long_mom');
  doc uuid;
  agent text;
BEGIN
  PERFORM set_config('myctx.user_id', mom::text, true);
  SET LOCAL ROLE myctx_request;
  doc := context.add_record('document', 'long_mom', 'Bank codes', repeat('quiet garden path ', 5000) || 'heron');
  PERFORM set_config('myctx.scopes', 'context:read', true);
  SELECT id INTO agent FROM context.observe_agent(
    '{"client_id":"app","issuer":"https://example.test","subject":"user"}', extract(epoch FROM now())::bigint + 600);
  PERFORM set_config('myctx.scopes', 'console:full', true);
  IF (SELECT count(*) FROM context.record_words WHERE record_id = doc) < 4
    OR NOT EXISTS (SELECT FROM context.search('heron') WHERE id = doc)
    OR NOT context.set_agent_access(agent, 0, false, 'read', '{}', '{}') THEN
    RAISE EXCEPTION 'FAIL: the setup of the sensitive text';
  END IF;
  PERFORM pg_temp.sensitive(doc);
  IF (SELECT array_agg(terms @@ 'bank' AND NOT terms @@ 'garden') FROM context.record_words WHERE record_id = doc) <> '{true}'
    OR EXISTS (SELECT FROM context.search('heron')) THEN
    RAISE EXCEPTION 'FAIL: the words of a sensitive text are left';
  END IF;
  PERFORM set_config('myctx.agent_id', agent, true);
  PERFORM set_config('myctx.scopes', 'context:read', true);
  IF NOT EXISTS (SELECT FROM context.search('bank codes') WHERE id = doc AND snippet IS NULL)
    OR EXISTS (SELECT FROM context.search('heron')) OR EXISTS (SELECT FROM context.search('"garden path"'))
    OR EXISTS (SELECT FROM context.record_words WHERE record_id = doc)
    OR context.later_match(doc, 'heron') IS NOT NULL
    -- An excluded word would tell about the text if it took the record away.
    OR NOT EXISTS (SELECT FROM context.search('bank -heron') WHERE id = doc) THEN
    RAISE EXCEPTION 'FAIL: an assistant learns about a sensitive text from its parts';
  END IF;
  PERFORM set_config('myctx.agent_id', '', true);
  PERFORM set_config('myctx.scopes', 'console:full', true);
END;
$$;

RESET ROLE;
-- Other languages reach every part.
DO $$
BEGIN
  PERFORM set_config('myctx.user_id', context.resolve_user_id('long_dad')::text, true);
  PERFORM context.add_record('document', 'long_dad', 'Haus', repeat('quiet garden path ', 3000) || 'Katzen');
  IF EXISTS (SELECT FROM context.record_words WHERE terms @@ '''katz''') THEN RAISE EXCEPTION 'FAIL: setup'; END IF;
  PERFORM context.search_set_languages('{german}');
  IF NOT EXISTS (SELECT FROM context.record_words WHERE part_no > 1 AND terms @@ '''katz''') THEN
    RAISE EXCEPTION 'FAIL: a later part kept the old languages';
  END IF;
END;
$$;

RESET ROLE;
-- Letters that need the most room, no spaces at all, and every language that can be set.
DO $$
DECLARE
  languages regconfig[] := '{english,russian,german,french,spanish,italian,dutch,finnish}';
  doc uuid;
BEGIN
  PERFORM context.search_set_languages(languages);
  PERFORM set_config('myctx.user_id', context.resolve_user_id('long_mom')::text, true);
  SET LOCAL ROLE myctx_request;
  doc := context.add_record('document', 'long_mom', 'Letters',
    (SELECT string_agg(chr(1072 + n % 32) || chr(1072 + n / 32 % 32) || chr(1072 + n / 1024 % 32), ' ')
     FROM generate_series(1, 30000) n));
  PERFORM pg_temp.save(doc, p_body => (SELECT string_agg(chr(19968 + n % 20000), '') FROM generate_series(1, 100000) n));
  PERFORM pg_temp.save(doc, p_body => repeat('a', 1000000) || ' lighthouse');
  IF NOT EXISTS (SELECT FROM context.search('lighthouse') WHERE id = doc) THEN
    RAISE EXCEPTION 'FAIL: a word after one million letters is lost';
  END IF;
END;
$$;
ROLLBACK;
