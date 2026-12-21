-- Replace just the expansion call in the existing invoker ranker.
DO $$
DECLARE
    src text := pg_get_functiondef('context.rank_search(text,text,text[],boolean,integer,uuid[])'::regprocedure);
    old_call constant text := 'FROM context.search_spelling(ARRAY(SELECT w FROM u)) e JOIN u ON u.w=e.input_word';
BEGIN
    IF strpos(src,old_call)=0 THEN RAISE EXCEPTION 'Unexpected rank_search definition'; END IF;
    EXECUTE replace(src,old_call,'FROM u CROSS JOIN LATERAL context.my_search_expansions(u.w) AS e');
END;
$$;

CREATE OR REPLACE FUNCTION context.keyword_evidence(doc uuid, hints jsonb, q text, ver integer)
RETURNS jsonb LANGUAGE plpgsql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    literal text := lower(btrim(q));
    matches jsonb;
BEGIN
    IF NOT (hints @> '[{"kind":"file"}]') THEN RETURN hints; END IF;
    IF NOT (has_schema_privilege(current_user,'vault','USAGE') AND
        context.has_scope('vault:read') AND context.has_scope('context:read')) THEN RETURN NULL; END IF;
    IF literal ~ '^"[^"]+"$' THEN literal := btrim(literal,'"'); END IF;
    -- Resolve JSON casts before the RLS barriers so the file and page
    -- primary keys can be probed with typed parameters.
    WITH refs AS MATERIALIZED (
        SELECT hint,n,(hint->>'file_id')::uuid AS fid,
               (hint->>'extractor')::integer AS ext,(hint->>'page')::integer AS pg
        FROM jsonb_array_elements(hints) WITH ORDINALITY AS h(hint,n)
    )
    SELECT jsonb_agg(CASE WHEN hint->>'kind'<>'file' THEN hint ELSE
        jsonb_strip_nulls(jsonb_build_object('kind','file','file_id',f.id,'filename',f.filename,
           'page',CASE WHEN p.extractor=ver THEN p.page_no END,
           'excerpt',substr(p.body,greatest(1,strpos(lower(p.body),literal)-60),200)))
        END ORDER BY n) INTO matches
    FROM refs
    LEFT JOIN LATERAL (
        -- Probe by unique file ID first. Putting document_id in this
        -- subquery can repeat the parent's file scan for every hint.
        SELECT id,document_id,filename,checksum FROM vault.files
        WHERE hint->>'kind'='file' AND id=refs.fid
          AND archived_at IS NULL AND NOT is_secret LIMIT 1
    ) f ON f.document_id=doc
    LEFT JOIN LATERAL (
        SELECT extractor,page_no,body FROM vault.file_pages
        WHERE file_id=f.id AND checksum=f.checksum AND extractor=refs.ext
          AND page_no=refs.pg LIMIT 1
    ) p ON true
    WHERE hint->>'kind'<>'file' OR f.id IS NOT NULL;
    RETURN matches;
END;
$$;

CREATE OR REPLACE FUNCTION context.keyword_window(
    q text, space_filter text, required_tags text[], archived boolean, requested integer,
    days integer, overdue boolean, console_window boolean, origin text, source_prefix text,
    include_secrets boolean, ver integer, plain boolean, sort_order text)
RETURNS TABLE(doc_id uuid, query_terms text, relevance double precision, match_kind text,
              evidence jsonb, exact boolean, my_level smallint, access_us bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    started timestamptz := clock_timestamp();
    readable uuid[];
    levels smallint[];
    eligible uuid[];
    active uuid[];
    window_size integer := greatest(1,least(requested,100));
    ordinary boolean := current_setting('role',true)='myctx_vault' AND context.has_scope('vault:read');
BEGIN
    SELECT array_agg(a.doc),array_agg(a.access_level) INTO readable,levels FROM context._search_access() a;
    access_us := greatest(0,extract(epoch FROM clock_timestamp()-started)*1000000)::bigint;
    IF readable IS NULL THEN RETURN; END IF;

    SELECT array_agg(i.id), array_agg(i.id) FILTER (WHERE i.archived_at IS NULL)
    INTO eligible,active FROM context.documents i
    WHERE i.id IN (SELECT unnest(readable))
      AND (space_filter IS NULL OR i.space=space_filter OR (context.agent_allows_circle(space_filter)
           AND EXISTS (SELECT FROM context.document_circles c
                       WHERE c.document_id=i.id AND c.circle=space_filter)))
      AND (required_tags IS NULL OR i.tags @> required_tags)
      AND (days IS NULL OR (i.ends_on IS NOT NULL AND CASE WHEN console_window
          THEN floor(extract(epoch FROM (i.ends_on-now()))/86400)::integer<=days
               AND NOT ('travel'=ANY(i.tags) AND i.ends_on<now())
          ELSE i.ends_on<=now()+make_interval(days=>days) AND (overdue OR i.ends_on>=now())
      END))
      AND (origin IS NULL OR (origin='email' AND starts_with(i.external_key,'email:'))
           OR (origin='note' AND (i.external_key IS NULL OR NOT starts_with(i.external_key,'email:'))))
      AND (source_prefix IS NULL OR starts_with(i.external_key,source_prefix))
      AND (archived OR i.archived_at IS NULL);
    -- rank_search treats a NULL input list as unrestricted.
    IF eligible IS NULL THEN RETURN; END IF;

    RETURN QUERY
    WITH title_query AS MATERIALIZED (
        SELECT string_agg(quote_literal(word) ||
                          CASE WHEN length(word)>=4 THEN ':*' ELSE '' END,' & ')::tsquery AS prefixes,
               string_agg(quote_literal(word),' & ')::tsquery AS all_words
        FROM unnest(string_to_array(context.search_norm(q),' ')) word
        WHERE plain AND word<>''
        HAVING count(*) BETWEEN 1 AND 24 AND max(length(word))<=40
    ), titles AS (
        SELECT t.document_id AS id, CASE WHEN t.normalized=(SELECT context.search_norm(q)) THEN 3
                      WHEN t.words @@ x.all_words THEN 2 ELSE 1 END AS title_rank
        FROM title_query x CROSS JOIN context.title_terms t
        WHERE t.document_id IN (SELECT unnest(eligible)) AND t.words @@ x.prefixes
    ), lexical AS (
        SELECT id,terms,score,match_type,ordinality,title_rank
        FROM context.rank_search(q,NULL,NULL,archived,
            CASE WHEN sort_order='relevance' THEN window_size END,eligible) WITH ORDINALITY
        FULL JOIN titles USING(id)
    ), targets AS (
        SELECT t.*,row_number() OVER (
            PARTITION BY doc ORDER BY lower(label)=lower(q) DESC NULLS LAST,kind,label,file_id
        ) AS position
        FROM context._keyword_targets(q,include_secrets,ver,active,ordinary) t
    ), grouped AS (
        SELECT doc,min(kind) FILTER (WHERE position=1) AS first_kind,
        bool_or(lower(label)=lower(q)) IS TRUE AS exact_name
        FROM targets GROUP BY doc
    ), hits AS (
        SELECT i.id,i.title,i.updated_at,i.created_at,i.version,i.ends_on,l.terms::text AS terms,
            coalesce(l.score,0::float8) AS score,
            CASE WHEN l.title_rank IS NOT NULL THEN 'title+fts'
                 ELSE coalesce(l.match_type,g.first_kind) END AS match_type,
            l.ordinality,(l.title_rank=3) IS TRUE AS exact_title,
            greatest(l.title_rank,CASE WHEN g.exact_name THEN 3 ELSE 0 END) AS title_rank,
            CASE WHEN g.doc IS NOT NULL THEN row_number() OVER (
                PARTITION BY g.doc IS NOT NULL ORDER BY g.exact_name DESC,i.updated_at DESC,i.id
            ) END AS target_rank
        FROM lexical l FULL JOIN grouped g ON g.doc=l.id
        JOIN context.documents i ON i.id=coalesce(l.id,g.doc)
    ), winners AS MATERIALIZED (
        SELECT h.*,row_number() OVER (ORDER BY
            CASE WHEN sort_order='relevance' THEN h.exact_title END DESC,
            CASE WHEN sort_order='relevance' THEN h.title_rank END DESC,
            CASE WHEN sort_order='relevance' THEN least(h.ordinality,h.target_rank) END,
            CASE WHEN sort_order='relevance' THEN h.target_rank END NULLS LAST,
            CASE WHEN sort_order='created' THEN h.created_at END DESC,
            CASE WHEN sort_order='title' THEN lower(h.title) END,
            CASE WHEN sort_order='expiring' THEN h.ends_on END NULLS LAST,
            CASE WHEN sort_order='version' THEN h.version END DESC,
            CASE WHEN sort_order IN ('updated','expiring','version','relevance') THEN h.updated_at END DESC,
            CASE WHEN sort_order IN ('updated','created','version','expiring') THEN h.id END DESC,
            h.id
        ) AS pos
        FROM hits h ORDER BY pos LIMIT window_size
    ), details AS (
        -- Build evidence only for winners, even on broad file matches.
        SELECT t.doc,jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
            'kind',kind,'file_id',file_id,'page',page,'extractor',extractor,
            CASE WHEN kind='secret_field' THEN 'key' ELSE 'filename' END,
            CASE WHEN kind<>'file' THEN label END
        )) ORDER BY position) AS matches
        FROM targets t JOIN winners w ON w.id=t.doc
        GROUP BY t.doc
    )
    SELECT w.id,w.terms,w.score,w.match_type,d.matches,w.exact_title,
           levels[array_position(readable,w.id)],access_us
    FROM winners w LEFT JOIN details d ON d.doc=w.id
    ORDER BY w.pos;
END;
$$;

SELECT public.similarity('a','a');
CREATE OR REPLACE FUNCTION context.my_search_expansions(p_word text)
 RETURNS TABLE(word text, weight real)
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'context', 'pg_temp'
 SET "pg_trgm.similarity_threshold" TO '0.4'
AS $function$
DECLARE
  v_word  TEXT := left(COALESCE(p_word, ''), 40);
  v_forms TEXT;
BEGIN
  IF v_word !~ '^[[:alnum:]]{3,}$' OR NOT context.has_scope('context:read') THEN
    RETURN;
  END IF;

  -- The word as written plus its stem in every configured language.
  SELECT string_agg(DISTINCT '''' || f.lex || '''', ' | ') INTO v_forms
  FROM (
    SELECT v_word AS lex
    UNION ALL
    SELECT l.lexeme
    FROM context.search_settings s
    CROSS JOIN LATERAL unnest(s.languages) AS c(cfg)
    CROSS JOIN LATERAL unnest(to_tsvector(c.cfg, v_word)) AS l
  ) f
  WHERE f.lex ~ '^[[:alnum:]]+$';

  -- A word some readable document contains is not a typo: no expansion.
  IF EXISTS (
    SELECT 1
    FROM context.documents i
    WHERE i.search_tsv @@ v_forms::pg_catalog.tsquery
      AND context.my_document_access(i.id) >= 1
  ) THEN
    RETURN;
  END IF;

  RETURN QUERY
  WITH cand AS (
    SELECT v.word AS cw, max(public.similarity(v.word, v_word))::REAL AS wt
    FROM context.search_vocab v
    WHERE v.word OPERATOR(public.%) v_word
    GROUP BY v.word
  )
  SELECT c.cw, c.wt
  FROM cand c
  WHERE EXISTS (
    SELECT 1
    FROM context.documents i
    WHERE i.search_tsv @@ ('''' || c.cw || '''')::pg_catalog.tsquery
      AND context.my_document_access(i.id) >= 1
  )
  ORDER BY c.wt DESC, c.cw
  LIMIT 8;
END;
$function$;

DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_search_spelling() RENAME TO grant_static_roles;
DROP FUNCTION context.search_spelling(text[]);
DROP FUNCTION context._rank_keywords(text,integer,uuid[],uuid[]);
DROP FUNCTION context._expand_readable(text,uuid[]);
