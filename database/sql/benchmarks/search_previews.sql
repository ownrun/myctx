-- Run with psql on a disposable, migrated PostgreSQL 18 database as the
-- test administrator. Keep the same candidates for every page size.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL myctx.caller = 'background';
SELECT context.search_set_languages(ARRAY['english']::regconfig[]);
INSERT INTO context.users(username) VALUES ('preview_reader') RETURNING id AS reader \gset
-- Simulate persisting offsets and lexical vectors on writes. This table
-- exists only for this experiment, in the current session and transaction.
CREATE TEMP TABLE passages (
  id uuid, pos integer, words tsvector, PRIMARY KEY(id,pos)
) ON COMMIT DROP;
GRANT INSERT,SELECT ON passages TO myctx_user;
SET LOCAL ROLE myctx_user;
SET LOCAL myctx.user_id = :'reader';
SET LOCAL myctx.scopes = 'context:read,context:write';

-- Half the matches occur well beyond the first paragraph.
INSERT INTO context.documents(space,title,body)
SELECT 'preview_reader', 'Engineering notes ' || n,
       CASE WHEN n%2=0 THEN 'Repo review. ' ELSE '' END ||
       repeat('The team tested a change in a small, independent project. ', 320) ||
       CASE WHEN n%2=1 THEN 'Repo review. ' ELSE '' END
FROM generate_series(1,80) n;
SET LOCAL myctx.scopes = 'context:read';
SET LOCAL myctx.keyword_search = 'on';

DO $$
DECLARE
  sample integer;
  page_size integer;
  use_passages boolean;
  elapsed interval;
  started timestamptz;
  highlights integer;
  prefix_hits integer;
  candidates integer;
BEGIN
  started := clock_timestamp();
  INSERT INTO pg_temp.passages
    SELECT id,pos,to_tsvector('english',substring(body FROM pos FOR 1600))
    FROM context.documents
    CROSS JOIN LATERAL generate_series(1,length(body),1600) pos;
  RAISE NOTICE 'Build ms %, storage bytes %',extract(epoch FROM clock_timestamp()-started)*1000,
    pg_total_relation_size('pg_temp.passages');
  FOR sample IN 0..5 LOOP
    FOR page_size,use_passages IN VALUES
      (80,false),(10,false),(10,true),(1,false),(0,false)
    LOOP
      started := clock_timestamp();
      WITH ranked AS MATERIALIZED (
        SELECT doc_id AS id,query_terms::tsquery AS terms,ordinality FROM context.keyword_window(
          'repo review',NULL,NULL,false,100,NULL,true,false,NULL,NULL,false,1,false,'relevance') WITH ORDINALITY
      ), page AS MATERIALIZED (
        SELECT * FROM ranked ORDER BY ordinality LIMIT page_size
      )
      SELECT (SELECT count(*) FROM ranked),count(*) FILTER (WHERE snippet LIKE '%**%'),
             count(*) FILTER (WHERE prefix ILIKE '%repo review%')
      INTO candidates, highlights, prefix_hits
      FROM (
        SELECT context.search_headline(
                 CASE WHEN NOT use_passages THEN d.body ELSE
                   substring(d.body FROM (
                     SELECT pos FROM pg_temp.passages s
                     WHERE s.id=p.id AND s.words @@ p.terms ORDER BY pos LIMIT 1
                   ) FOR 1600) END,p.terms,
                   (SELECT languages FROM context.search_settings)) AS snippet,
               left(d.body,240) AS prefix
        FROM page p JOIN context.documents d ON d.id=p.id
      ) rendered;
      elapsed := clock_timestamp()-started;
      IF candidates<>80 OR highlights <> page_size OR (page_size=80 AND prefix_hits<>40) THEN
        RAISE EXCEPTION 'Unexpected matches: % highlights, % prefix hits',highlights,prefix_hits;
      END IF;
      IF sample>0 THEN
        RAISE NOTICE 'run %, page %, passages %, ms %, highlights %, prefix hits %',
          sample,page_size,use_passages,round(extract(epoch FROM elapsed)*1000,2),highlights,prefix_hits;
      END IF;
    END LOOP;
  END LOOP;
END $$;
ROLLBACK;
