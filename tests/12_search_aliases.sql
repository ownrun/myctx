-- Derived terms are searchable under item RLS, separate from tags and article history.
BEGIN;

-- The agent may provide translations even on an instance with no stemmers configured.
SELECT context.search_set_languages('{}'::REGCONFIG[]);

INSERT INTO context.users (username, display_name, enabled)
VALUES ('alias_alice', 'Alice', TRUE), ('alias_bob', 'Bob', TRUE);

DO $$
DECLARE
  alice UUID := context.resolve_user_id('alias_alice');
  bob UUID := context.resolve_user_id('alias_bob');
  doc UUID;
  audit_before BIGINT;
BEGIN
  PERFORM set_config('lifecontext.user_id', alice::TEXT, TRUE);
  PERFORM set_config('lifecontext.scopes', 'context:read,context:write', TRUE);
  SET LOCAL ROLE lifecontext_user;
  INSERT INTO context.items (space, title, body, tags)
  VALUES ('alias_alice', 'Dental plan', 'Orthodontic treatment', ARRAY['benefits'])
  RETURNING id INTO doc;

  SELECT count(*) INTO audit_before FROM context.audit_log WHERE item_id = doc;
  UPDATE context.items SET search_aliases = ARRAY['braces', 'брекеты'] WHERE id = doc;
  IF NOT EXISTS (SELECT 1 FROM context.items
                 WHERE id = doc AND version = 1 AND tags = ARRAY['benefits']
                   AND ts_filter(search_tsv, '{b}') @@ to_tsquery('simple', 'брекеты'))
     OR (SELECT count(*) FROM context.audit_log WHERE item_id = doc) <> audit_before
     OR EXISTS (SELECT 1 FROM context.search('braces', p_tags => ARRAY['braces'])) THEN
    RAISE EXCEPTION 'Alias refresh must use tag weight without changing tags or history';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM context.search('брекеты') WHERE id = doc) THEN
    RAISE EXCEPTION 'A translated alias must match with only the simple configuration';
  END IF;

  PERFORM set_config('lifecontext.user_id', bob::TEXT, TRUE);
  IF EXISTS (SELECT 1 FROM context.search('брекеты') WHERE id = doc)
     OR EXISTS (SELECT 1 FROM context.my_search_expansions('брекетты') WHERE word = 'брекеты') THEN
    RAISE EXCEPTION 'Another reader found a private alias';
  END IF;

  RESET ROLE;
  PERFORM set_config('lifecontext.user_id', alice::TEXT, TRUE);
  PERFORM context.search_set_languages(ARRAY['english','russian']::REGCONFIG[]);
  SET LOCAL ROLE lifecontext_user;
  UPDATE context.items SET ends_on = now() WHERE id = doc;
  IF NOT EXISTS (SELECT 1 FROM context.search('брекеты') WHERE id = doc)
     OR NOT EXISTS (SELECT 1 FROM context.my_search_expansions('брекетты') WHERE word = 'брекеты')
     OR EXISTS (SELECT 1 FROM context.audit_log
                WHERE item_id = doc AND (new_data ? 'search_aliases' OR old_data ? 'search_aliases')) THEN
    RAISE EXCEPTION 'Reindex and metadata edits must preserve aliases outside the audit payload';
  END IF;
  UPDATE context.items SET title = 'Vision plan' WHERE id = doc;
  IF EXISTS (SELECT 1 FROM context.search('брекеты') WHERE id = doc)
     OR EXISTS (SELECT 1 FROM context.my_search_expansions('брекетты') WHERE word = 'брекеты') THEN
    RAISE EXCEPTION 'Stale alias survived title change';
  END IF;
END $$;

ROLLBACK;
