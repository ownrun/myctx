-- Derived terms are searchable by everybody who can read the text, separate from tags and history.
BEGIN;
\ir ../../helpers/records.sql

-- The agent may provide translations even on an instance with no stemmers configured.
SELECT context.search_set_languages('{}'::REGCONFIG[]);

INSERT INTO context.users (username) VALUES ('alias_alice'), ('alias_bob');

DO $$
DECLARE
  alice UUID := context.resolve_user_id('alias_alice');
  bob UUID := context.resolve_user_id('alias_bob');
  doc UUID;
  audit_before BIGINT;
BEGIN
  PERFORM set_config('myctx.user_id', alice::TEXT, TRUE);
  PERFORM set_config('myctx.scopes', 'context:read,context:write', TRUE);
  SET LOCAL ROLE myctx_request;
  doc := context.add_record('document', 'alias_alice', 'Dental plan', 'Orthodontic treatment', p_tags => ARRAY['benefits']);

  SELECT count(*) INTO audit_before FROM context.audit_log WHERE record_id = doc;
  PERFORM pg_temp.save(doc, p_aliases => ARRAY['braces', 'брекеты']);
  IF NOT EXISTS (SELECT 1 FROM context.records JOIN context.record_words ON record_id = id
                 WHERE id = doc AND revision = 1 AND tags = ARRAY['benefits']
                   AND ts_filter(terms, '{b}') @@ to_tsquery('simple', 'брекеты'))
     OR (SELECT count(*) FROM context.audit_log WHERE record_id = doc) <> audit_before
     OR EXISTS (SELECT 1 FROM context.search('braces', p_tags => ARRAY['braces'])) THEN
    RAISE EXCEPTION 'Alias refresh must use tag weight without changing tags or history';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM context.search('брекеты') WHERE id = doc) THEN
    RAISE EXCEPTION 'A translated alias must match with only the simple configuration';
  END IF;

  PERFORM set_config('myctx.user_id', bob::TEXT, TRUE);
  IF EXISTS (SELECT 1 FROM context.search('брекеты') WHERE id = doc)
     OR EXISTS (SELECT 1 FROM context.search('брекетты') WHERE id = doc) THEN
    RAISE EXCEPTION 'Another reader found a private alias';
  END IF;

  RESET ROLE;
  PERFORM set_config('myctx.user_id', alice::TEXT, TRUE);
  PERFORM context.search_set_languages(ARRAY['english','russian']::REGCONFIG[]);
  SET LOCAL ROLE myctx_request;
  PERFORM pg_temp.save(doc, p_ends => now());
  IF NOT EXISTS (SELECT 1 FROM context.search('брекеты') WHERE id = doc)
     OR NOT EXISTS (SELECT 1 FROM context.search('брекетты') WHERE id = doc)
     OR EXISTS (SELECT 1 FROM context.audit_log
                WHERE record_id = doc AND (new_data ? 'search_aliases' OR old_data ? 'search_aliases')) THEN
    RAISE EXCEPTION 'Reindex and metadata edits must preserve aliases outside the audit payload';
  END IF;
  PERFORM pg_temp.save(doc, 'Vision plan', 'Glasses');
  IF NOT EXISTS (SELECT 1 FROM context.search('брекеты') WHERE id = doc)
     OR EXISTS (SELECT 1 FROM context.search('orthodontic') WHERE id = doc) THEN
    RAISE EXCEPTION 'Another title and text must keep the aliases';
  END IF;
  PERFORM pg_temp.save(doc, p_body => 'Lenses', p_aliases => '{}');
  IF EXISTS (SELECT 1 FROM context.search('брекеты') WHERE id = doc)
     OR EXISTS (SELECT 1 FROM context.search('брекетты') WHERE id = doc) THEN
    RAISE EXCEPTION 'A removed alias still matched';
  END IF;
END $$;

ROLLBACK;
