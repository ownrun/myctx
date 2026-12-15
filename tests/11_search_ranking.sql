-- SQL Test Suite 11: Search ranking rework (RFC 0009): configurable search languages, token
-- splitting, typo and prefix expansion, phrase / exclusion syntax, coverage ranking, match types,
-- vocabulary maintenance, and vocabulary isolation between users.
-- Transactional: rolls back cleanly leaving zero rows or roles behind.

BEGIN;

-- Ensure static roles & grants exist inside this rolled-back test transaction
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_user') THEN
    CREATE ROLE lifecontext_user NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_vault') THEN
    CREATE ROLE lifecontext_vault NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    CREATE ROLE lifecontext_mcp LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
  GRANT lifecontext_user  TO lifecontext_vault WITH INHERIT TRUE, SET FALSE, ADMIN FALSE;
  GRANT lifecontext_user  TO lifecontext_mcp   WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
  GRANT lifecontext_vault TO lifecontext_mcp   WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
  PERFORM context.grant_static_roles();
END $$;

-- A fixed language list, whatever this database's default text search configuration is.
SELECT context.search_set_languages(ARRAY['english']::REGCONFIG[]);

INSERT INTO context.users (username, display_name, enabled)
VALUES ('r_alice', 'Alice', TRUE),
       ('r_bob',   'Bob',   TRUE);

INSERT INTO context.circles (name, description, auto_co_own, created_by)
VALUES ('r_family', 'Ranking test circle', FALSE, 'r_alice')
ON CONFLICT (name) DO NOTHING;

INSERT INTO context.circle_members (circle, user_id, role, invited_by)
VALUES ('r_family', context.resolve_user_id('r_alice'), 'owner', 'r_alice')
ON CONFLICT (circle, user_id) DO NOTHING;

DO $$
DECLARE
  v_alice_uid UUID := context.resolve_user_id('r_alice');
  v_bob_uid   UUID := context.resolve_user_id('r_bob');
  v_cnt       INTEGER;
  v_title     TEXT;
  v_type      TEXT;
  v_denied    BOOLEAN := FALSE;
  v_id        UUID;
BEGIN
  SET LOCAL ROLE lifecontext_user;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'context:read,context:write', true);

  INSERT INTO context.items (space, title, body, tags) VALUES
    ('r_family', 'Clinic visit notes',
     E'Booked through https://portal.northside-clinic.example/visits and confirmed by reception@northside-clinic.example.',
     ARRAY['medical']),
    ('r_family', 'Immigration timeline', 'Biometrics, medical exam and landing.', ARRAY['immigration']),
    ('r_family', 'Dental plan', 'Coverage for kids orthodontics and annual cleaning.', ARRAY['insurance']),
    ('r_family', 'Dental reminders',
     repeat('dental dental dental checkup reminder. ', 30), ARRAY['reminder']),
    ('r_family', 'Car insurance policy', 'Collision and liability insurance for the family car.', ARRAY['insurance', 'car']),
    ('r_family', 'Home insurance policy', 'Fire and flood insurance for the house.', ARRAY['insurance', 'home']),
    ('r_family', 'Residency paperwork', 'The green card arrived by mail.', ARRAY['immigration']),
    ('r_family', 'Garden shopping', 'A green watering can and a gift card for the nursery.', ARRAY['garden']);

  -- 1. URLs and email addresses are searchable by their words.
  SELECT count(*) INTO v_cnt FROM context.search('northside', p_space => 'r_family');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: word inside URL/email expected 1 hit, got %', v_cnt; END IF;

  -- 2. A prefix of an unknown word expands to the vocabulary word, flagged as a non-exact match.
  SELECT s.title, s.match_type INTO v_title, v_type FROM context.search('immig', p_space => 'r_family') s LIMIT 1;
  IF v_title IS DISTINCT FROM 'Immigration timeline' OR v_type <> 'fuzzy' THEN
    RAISE EXCEPTION 'FAIL: prefix query got % (%)', v_title, v_type;
  END IF;

  -- 3. Matching more of the query beats repeating one word.
  SELECT s.title INTO v_title FROM context.search('dental orthodontics kids', p_space => 'r_family') s LIMIT 1;
  IF v_title IS DISTINCT FROM 'Dental plan' THEN
    RAISE EXCEPTION 'FAIL: coverage ranking expected Dental plan at #1, got %', v_title;
  END IF;

  -- 4. -word excludes; a query of only exclusions returns nothing.
  SELECT count(*) INTO v_cnt FROM context.search('insurance policy', p_space => 'r_family');
  IF v_cnt < 2 THEN RAISE EXCEPTION 'FAIL: expected both insurance policies, got %', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.search('insurance policy -car', p_space => 'r_family') s
  WHERE s.title = 'Car insurance policy';
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: -car did not exclude the car policy'; END IF;
  SELECT count(*) INTO v_cnt FROM context.search('insurance policy -car', p_space => 'r_family') s
  WHERE s.title = 'Home insurance policy';
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: -car removed the home policy'; END IF;
  SELECT count(*) INTO v_cnt FROM context.search('-insurance', p_space => 'r_family');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: exclusion-only query returned % rows', v_cnt; END IF;

  -- 5. A quoted phrase requires adjacency; unquoted words match any-of (so does OR).
  SELECT count(*) INTO v_cnt FROM context.search('"green card"', p_space => 'r_family');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: phrase query expected 1 hit, got %', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.search('green card', p_space => 'r_family');
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: any-word query expected 2 hits, got %', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.search('orthodontics OR flood', p_space => 'r_family');
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: OR query expected 2 hits, got %', v_cnt; END IF;

  -- 6. Match types: all words in title or tags, all words anywhere, some words only.
  SELECT s.match_type INTO v_type FROM context.search('dental plan', p_space => 'r_family') s LIMIT 1;
  IF v_type <> 'title+fts' THEN RAISE EXCEPTION 'FAIL: expected title+fts, got %', v_type; END IF;
  SELECT s.match_type INTO v_type FROM context.search('orthodontics cleaning', p_space => 'r_family') s LIMIT 1;
  IF v_type <> 'fts' THEN RAISE EXCEPTION 'FAIL: expected fts, got %', v_type; END IF;
  SELECT s.match_type INTO v_type FROM context.search('orthodontics submarine', p_space => 'r_family') s LIMIT 1;
  IF v_type <> 'partial' THEN RAISE EXCEPTION 'FAIL: expected partial, got %', v_type; END IF;

  -- 7. Hostile input never raises.
  PERFORM * FROM context.search(E'\'";-- %_\\ ((( ::: | & ! <->', p_space => 'r_family');
  PERFORM * FROM context.search('"', p_space => 'r_family');
  PERFORM * FROM context.search('- -- -"" ""', p_space => 'r_family');
  PERFORM * FROM context.search(repeat('x', 5000), p_space => 'r_family');
  PERFORM * FROM context.search(repeat('word ', 400), p_space => 'r_family', p_limit => -5);

  -- 8. The vocabulary follows item edits.
  SELECT i.id INTO v_id FROM context.items i WHERE i.title = 'Garden shopping';
  UPDATE context.items SET body = body || ' Also buy a wheelbarrow.' WHERE id = v_id;
  SELECT s.title INTO v_title FROM context.search('wheelbarow', p_space => 'r_family') s LIMIT 1;
  IF v_title IS DISTINCT FROM 'Garden shopping' THEN
    RAISE EXCEPTION 'FAIL: typo for a word added by UPDATE got %', v_title;
  END IF;

  -- 9. App roles cannot read the global vocabulary or change the languages, and nothing new is
  --    executable by PUBLIC or by the proxy login role.
  BEGIN
    PERFORM 1 FROM context.search_vocab LIMIT 1;
  EXCEPTION WHEN insufficient_privilege THEN
    v_denied := TRUE;
  END;
  IF NOT v_denied THEN RAISE EXCEPTION 'FAIL: lifecontext_user could read context.search_vocab'; END IF;

  SELECT count(*) INTO v_cnt FROM pg_catalog.pg_class c
  WHERE c.oid = 'context.search_vocab'::regclass AND c.relrowsecurity;
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: row-level security is not enabled on context.search_vocab'; END IF;

  v_denied := FALSE;
  BEGIN
    PERFORM context.search_set_languages('{}'::REGCONFIG[]);
  EXCEPTION WHEN insufficient_privilege THEN
    v_denied := TRUE;
  END;
  IF NOT v_denied THEN RAISE EXCEPTION 'FAIL: lifecontext_user could call context.search_set_languages'; END IF;

  v_denied := FALSE;
  BEGIN
    UPDATE context.search_settings SET languages = '{}';
  EXCEPTION WHEN insufficient_privilege THEN
    v_denied := TRUE;
  END;
  IF NOT v_denied THEN RAISE EXCEPTION 'FAIL: lifecontext_user could update context.search_settings'; END IF;

  SELECT count(*) INTO v_cnt
  FROM unnest(ARRAY[
    'context.search_norm(text)', 'context.search_vector(text, text[], text)',
    'context.my_search_expansions(text)', 'context.trg_items_search_vocab()',
    'context.search_set_languages(regconfig[])'
  ]) AS f(sig)
  CROSS JOIN unnest(ARRAY['public', 'lifecontext_mcp']) AS r(rolname)
  WHERE pg_catalog.has_function_privilege(r.rolname, f.sig, 'EXECUTE');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: % new function grant(s) to PUBLIC or lifecontext_mcp', v_cnt; END IF;

  -- 10. Words of items a user cannot read never reach that user's expansions or results.
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);
  INSERT INTO context.items (space, title, body)
  VALUES ('r_bob', 'Bob private note', 'Codename zyxwvutsrq for the surprise party.');

  SELECT count(*) INTO v_cnt FROM context.my_search_expansions('zyxwvutsr');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: owner expected 1 expansion for own word, got %', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.search('zyxwvutsr');
  IF v_cnt <> 1 THEN RAISE EXCEPTION 'FAIL: owner typo search expected 1 hit, got %', v_cnt; END IF;

  -- Without the context:read scope even the owner gets no expansions.
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'sources:read', true);
  SELECT count(*) INTO v_cnt FROM context.my_search_expansions('zyxwvutsr');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: expansions returned % word(s) without context:read', v_cnt; END IF;
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'context:read,context:write', true);

  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  SELECT count(*) INTO v_cnt FROM context.my_search_expansions('zyxwvutsr');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: expansion leaked % word(s) of an unreadable item', v_cnt; END IF;
  SELECT count(*) INTO v_cnt FROM context.search('zyxwvutsr');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: search leaked an unreadable item through a typo'; END IF;
  SELECT count(*) INTO v_cnt FROM context.search('zyxwvutsrq');
  IF v_cnt <> 0 THEN RAISE EXCEPTION 'FAIL: search leaked an unreadable item'; END IF;

  -- A hidden near-match must not take a fuzzy slot from, or change the known/unknown decision
  -- for, a word the caller can read.
  SELECT s.title INTO v_title FROM context.search('wheelbarow', p_space => 'r_family') s LIMIT 1;
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_bob_uid::text, true);
  INSERT INTO context.items (space, title, body)
  VALUES ('r_bob', 'Bob second note', 'wheelbarow wheelbarows wheelbarowa wheelbarowb wheelbarowc wheelbarowd wheelbarowe wheelbarowf wheelbarowg');
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  IF v_title IS DISTINCT FROM (SELECT s.title FROM context.search('wheelbarow', p_space => 'r_family') s LIMIT 1) THEN
    RAISE EXCEPTION 'FAIL: hidden vocabulary words changed another user''s result';
  END IF;

  -- 11. A caller-made temporary type must not be resolved inside the SECURITY DEFINER helper,
  --     where its CHECK function would run as the owner role.
  BEGIN
    CREATE TEMP TABLE r_loot (who TEXT) ON COMMIT DROP;
    CREATE FUNCTION pg_temp.r_probe(q pg_catalog.tsquery) RETURNS BOOLEAN LANGUAGE plpgsql AS $f$
    BEGIN
      INSERT INTO r_loot VALUES (current_user);
      RETURN TRUE;
    END $f$;
    CREATE DOMAIN pg_temp.tsquery AS pg_catalog.tsquery CHECK (pg_temp.r_probe(VALUE));
    PERFORM * FROM context.my_search_expansions('wheelbarow');
    PERFORM * FROM context.my_search_expansions('policy');
    SELECT count(*) INTO v_cnt FROM r_loot;
    IF v_cnt <> 0 THEN
      RAISE EXCEPTION 'FAIL: a temporary type was resolved inside context.my_search_expansions';
    END IF;
    DROP DOMAIN pg_temp.tsquery;
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;  -- TEMP is revoked on this database, so there is nothing to shadow with
  END;
END $$;

-- 12. Languages are a deployment setting: each one is a text search configuration, and changing
--     the list recomputes the index without touching versions or the audit log.
DO $$
DECLARE
  v_alice_uid    UUID := context.resolve_user_id('r_alice');
  v_cnt          INTEGER;
  v_type         TEXT;
  v_rejected     BOOLEAN := FALSE;
  v_audit_before BIGINT;
  v_stamp_before TEXT;
BEGIN
  PERFORM pg_catalog.set_config('lifecontext.user_id', v_alice_uid::text, true);
  PERFORM pg_catalog.set_config('lifecontext.scopes', 'context:read,context:write', true);

  SET LOCAL ROLE lifecontext_user;
  INSERT INTO context.items (space, title, body)
  VALUES ('r_family', 'Hausrat', 'Unterlagen zu den Versicherungen der Wohnung.');

  -- With the first language only, an inflected word of that language is an exact match ...
  SELECT s.match_type INTO v_type FROM context.search('policies', p_space => 'r_family') s LIMIT 1;
  IF v_type IS DISTINCT FROM 'title+fts' THEN RAISE EXCEPTION 'FAIL: stemmed match expected title+fts, got %', v_type; END IF;
  -- ... and a word of a language that is not configured is found only as a near-spelling.
  SELECT s.match_type INTO v_type FROM context.search('versicherung', p_space => 'r_family') s LIMIT 1;
  IF v_type IS DISTINCT FROM 'fuzzy' THEN RAISE EXCEPTION 'FAIL: unconfigured language expected fuzzy, got %', v_type; END IF;
  RESET ROLE;

  SELECT count(*), string_agg(i.version || ':' || i.updated_at, ',' ORDER BY i.id)
    INTO v_audit_before, v_stamp_before
  FROM context.items i;
  SELECT count(*) INTO v_audit_before FROM context.audit_log;

  -- Adding a second configuration makes its inflections exact matches, with no code change.
  PERFORM context.search_set_languages(ARRAY['english', 'german']::REGCONFIG[]);
  SET LOCAL ROLE lifecontext_user;
  SELECT s.match_type INTO v_type FROM context.search('versicherung', p_space => 'r_family') s LIMIT 1;
  IF v_type IS DISTINCT FROM 'fts' THEN RAISE EXCEPTION 'FAIL: second language expected fts, got %', v_type; END IF;
  SELECT s.match_type INTO v_type FROM context.search('policies', p_space => 'r_family') s LIMIT 1;
  IF v_type IS DISTINCT FROM 'title+fts' THEN RAISE EXCEPTION 'FAIL: first language lost its stemming, got %', v_type; END IF;
  RESET ROLE;

  -- No languages at all: unstemmed matching only.
  PERFORM context.search_set_languages('{}'::REGCONFIG[]);
  SET LOCAL ROLE lifecontext_user;
  SELECT s.match_type INTO v_type FROM context.search('policies', p_space => 'r_family') s LIMIT 1;
  IF v_type IS DISTINCT FROM 'fuzzy' THEN RAISE EXCEPTION 'FAIL: no languages expected fuzzy, got %', v_type; END IF;
  SELECT count(*) INTO v_cnt FROM context.search('policy', p_space => 'r_family');
  IF v_cnt <> 2 THEN RAISE EXCEPTION 'FAIL: unstemmed exact search expected 2 hits, got %', v_cnt; END IF;
  RESET ROLE;

  IF v_audit_before <> (SELECT count(*) FROM context.audit_log)
     OR v_stamp_before <> (SELECT string_agg(i.version || ':' || i.updated_at, ',' ORDER BY i.id) FROM context.items i) THEN
    RAISE EXCEPTION 'FAIL: changing search languages touched versions, timestamps or the audit log';
  END IF;

  -- The unstemmed configuration is implicit and duplicates are refused.
  BEGIN
    PERFORM context.search_set_languages(ARRAY['simple']::REGCONFIG[]);
  EXCEPTION WHEN invalid_parameter_value THEN
    v_rejected := TRUE;
  END;
  IF NOT v_rejected THEN RAISE EXCEPTION 'FAIL: simple was accepted as a search language'; END IF;
  v_rejected := FALSE;
  BEGIN
    PERFORM context.search_set_languages(ARRAY['english', 'english']::REGCONFIG[]);
  EXCEPTION WHEN invalid_parameter_value THEN
    v_rejected := TRUE;
  END;
  IF NOT v_rejected THEN RAISE EXCEPTION 'FAIL: duplicate search languages were accepted'; END IF;

  RAISE NOTICE 'PASS: 11_search_ranking.sql';
END $$;

ROLLBACK;
