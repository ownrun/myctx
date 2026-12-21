-- Load pg_trgm before setting its function-local user parameter on a fresh connection.
SELECT public.similarity('a','a');

-- Only the owner can supply the live readable set. A word outside the
-- requested filters still counts as correctly spelled if it is readable.
CREATE FUNCTION context._expand_readable(p_word text, readable uuid[])
 RETURNS TABLE(word text, weight real)
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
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

  -- Test membership as a filter here and in ranking. IS TRUE keeps
  -- generic plans from driving thousands of primary key probes from
  -- the low row estimate for unnest. A readable word needs no expansion.
  IF EXISTS (
    SELECT 1
    FROM context.documents i
    WHERE i.search_tsv @@ v_forms::pg_catalog.tsquery
      AND (i.id IN (SELECT unnest(readable))) IS TRUE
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
      AND (i.id IN (SELECT unnest(readable))) IS TRUE
  )
  ORDER BY c.wt DESC, c.cw
  LIMIT 8;
END;
$function$;

REVOKE ALL ON FUNCTION context._expand_readable(text,uuid[]) FROM PUBLIC;

-- Direct SQL ranking still reads documents as the invoker. Expand the
-- distinct query words in one call so the caller never supplies grants.
CREATE FUNCTION context.search_spelling(inputs text[])
RETURNS TABLE(input_word text, word text, weight real)
LANGUAGE plpgsql STABLE STRICT SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    term text;
    readable uuid[];
BEGIN
    IF NOT context.has_scope('context:read') THEN RETURN; END IF;
    FOREACH term IN ARRAY inputs LOOP
        IF coalesce(left(term,40),'') !~ '^[[:alnum:]]{3,}$' THEN CONTINUE; END IF;
        IF readable IS NULL THEN
            readable := ARRAY(SELECT context.search_readable_documents());
            IF cardinality(readable)=0 THEN RETURN; END IF;
        END IF;
        RETURN QUERY SELECT term,e.word,e.weight FROM context._expand_readable(term,readable) e;
    END LOOP;
END;
$$;
REVOKE ALL ON FUNCTION context.search_spelling(text[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION context.my_search_expansions(p_word text)
RETURNS TABLE(word text,weight real)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT word,weight FROM context.search_spelling(ARRAY[p_word])
$$;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_search_spelling;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_search_spelling();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.search_spelling(text[]) TO myctx_user;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();

-- Replace just the expansion call in the existing invoker ranker.
DO $$
DECLARE
    src text := pg_get_functiondef('context.rank_search(text,text,text[],boolean,integer,uuid[])'::regprocedure);
    old_call constant text := 'FROM u CROSS JOIN LATERAL context.my_search_expansions(u.w) AS e';
BEGIN
    IF strpos(src,old_call)=0 THEN RAISE EXCEPTION 'Unexpected rank_search definition'; END IF;
    EXECUTE replace(src,old_call,'FROM context.search_spelling(ARRAY(SELECT w FROM u)) e JOIN u ON u.w=e.input_word');
END;
$$;

-- The keyword window has already resolved live grants and filters. Keep
-- these inputs private. Direct rank_search callers supply only narrowing
-- filters and continue to use the invoker's document policies.
CREATE FUNCTION context._rank_keywords(p_query text, p_limit integer, p_eligible uuid[], p_readable uuid[])
RETURNS TABLE(id uuid, terms tsquery, score double precision, match_type text)
LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $function$
DECLARE
  v_query TEXT := NULLIF(btrim(COALESCE(p_query, '')), '');
  population bigint;
  v_limit INTEGER := CASE WHEN p_limit IS NOT NULL THEN GREATEST(1, LEAST(p_limit, 100)) END;
  -- The unstemmed configuration first, then the deployment's languages.
  v_cfgs  REGCONFIG[] := ARRAY['simple'::REGCONFIG] || (SELECT s.languages FROM context.search_settings s);
  v_cfg   REGCONFIG;
  v_rest  TEXT;
  v_norm  TEXT;
  v_term  TEXT;
  v_part  TSQUERY;
  v_req   TSQUERY;  -- every "quoted phrase" must match
  v_neg   TSQUERY;  -- any -excluded term removes the document
  r       RECORD;
BEGIN
  IF v_query IS NULL THEN
    RETURN QUERY
    SELECT
      i.id, NULL::tsquery, 1.0::DOUBLE PRECISION, 'filter'::TEXT
    FROM context.documents i
    WHERE i.id IN (SELECT unnest(p_eligible))
    ORDER BY i.updated_at DESC
    LIMIT v_limit;
    RETURN;
  END IF;

  v_query := left(v_query, 2000);

  -- -word and -"a phrase" exclude; a dash inside a word (EB-1A) or on its own does not.
  FOR r IN
    SELECT COALESCE(m[1], m[2]) AS term
    FROM regexp_matches(v_query, '(?:^|\s)-(?:"([^"]*)"|([^\s"]+))', 'g') AS m
  LOOP
    v_term := context.search_norm(r.term);
    CONTINUE WHEN v_term = '';
    FOREACH v_cfg IN ARRAY v_cfgs LOOP
      v_part := phraseto_tsquery(v_cfg, v_term);
      IF numnode(v_part) > 0 THEN
        v_neg := CASE WHEN v_neg IS NULL THEN v_part ELSE v_neg || v_part END;
      END IF;
    END LOOP;
  END LOOP;
  v_rest := regexp_replace(v_query, '(?:^|\s)-(?:"[^"]*"|[^\s"]+)', ' ', 'g');

  FOR r IN
    SELECT m[1] AS term FROM regexp_matches(v_rest, '"([^"]+)"', 'g') AS m
  LOOP
    v_term := context.search_norm(r.term);
    CONTINUE WHEN v_term = '';
    v_part := NULL;
    FOREACH v_cfg IN ARRAY v_cfgs LOOP
      IF numnode(phraseto_tsquery(v_cfg, v_term)) > 0 THEN
        v_part := CASE WHEN v_part IS NULL THEN phraseto_tsquery(v_cfg, v_term)
                       ELSE v_part || phraseto_tsquery(v_cfg, v_term) END;
      END IF;
    END LOOP;
    IF v_part IS NOT NULL THEN
      v_req := CASE WHEN v_req IS NULL THEN v_part ELSE v_req && v_part END;
    END IF;
  END LOOP;

  -- Words outside quotes are matched any-of, which also covers OR between them.
  v_norm := context.search_norm(v_rest);
  IF v_norm = '' THEN
    RETURN;
  END IF;

  -- IDF counts all eligible documents, including those without a term
  -- hit. Only phrase and exclusion filters can narrow this set further.
  IF v_req IS NULL AND v_neg IS NULL THEN
    population := cardinality(p_eligible);
  ELSE
    SELECT count(*) INTO population FROM context.documents i
    WHERE i.id IN (SELECT unnest(p_eligible))
      AND (v_req IS NULL OR i.search_tsv @@ v_req)
      AND (v_neg IS NULL OR NOT (i.search_tsv @@ v_neg));
  END IF;

  RETURN QUERY
  WITH u0 AS (
    SELECT t.w, min(t.ord) AS ord
    FROM regexp_split_to_table(v_norm, ' ') WITH ORDINALITY AS t(w, ord)
    WHERE t.w <> '' AND length(t.w) <= 40
    GROUP BY t.w
  ),
  u1 AS (
    -- A word is a stop word when a configured language discards it.
    SELECT u0.w, u0.ord,
           EXISTS (SELECT 1 FROM unnest(v_cfgs) AS c(cfg) WHERE to_tsvector(c.cfg, u0.w) = ''::TSVECTOR) AS stop
    FROM u0
  ),
  u AS MATERIALIZED (
    -- Stop words go, unless the query has nothing else.
    SELECT u1.w, u1.ord
    FROM u1
    WHERE NOT u1.stop OR NOT EXISTS (SELECT 1 FROM u1 x WHERE NOT x.stop)
    ORDER BY u1.ord
    LIMIT 24
  ),
  terms AS MATERIALIZED (
    SELECT x.ord, x.lex, max(x.wt) AS wt, bool_or(x.direct) AS direct
    FROM (
      -- The word as written and its stem in every configured language.
      SELECT u.ord, u.w AS lex, 1.0::REAL AS wt, TRUE AS direct FROM u
      UNION ALL
      SELECT u.ord, s.lexeme, 1.0::REAL, TRUE
      FROM u
      CROSS JOIN LATERAL unnest(v_cfgs) AS c(cfg)
      CROSS JOIN LATERAL unnest(to_tsvector(c.cfg, u.w)) AS s
      UNION ALL
      SELECT u.ord, e.word, e.weight, FALSE
      FROM u CROSS JOIN LATERAL context._expand_readable(u.w,p_readable) AS e
    ) x
    WHERE x.lex ~ '^[[:alnum:]]+$'
    GROUP BY x.ord, x.lex
  ),
  tq AS MATERIALIZED (
    SELECT t.ord, ('''' || t.lex || '''')::TSQUERY AS tsq, t.wt, t.direct FROM terms t
  ),
  hq AS MATERIALIZED (
    SELECT
      (SELECT string_agg(DISTINCT '''' || t.lex || '''', ' | ')::TSQUERY FROM terms t) AS any_q,
      (SELECT string_agg('(' || o.q || ')', ' & ')::TSQUERY
       FROM (SELECT string_agg('''' || t.lex || '''', ' | ') AS q
             FROM terms t WHERE t.direct GROUP BY t.ord) o) AS all_q,
      (SELECT count(*) FROM u) AS n_words
  ),
  -- Keep the match in WHERE so PostgreSQL can probe the existing GIN
  -- index. Carry the tie breaker through scoring to avoid a second scan
  -- of the materialized hits for each result on generic plans.
  vis AS MATERIALIZED (
    SELECT i.id,i.updated_at,i.search_tsv AS tsv
    FROM context.documents i CROSS JOIN hq
    WHERE i.search_tsv @@ hq.any_q
      AND (i.id IN (SELECT unnest(p_eligible))) IS TRUE
      AND (v_req IS NULL OR i.search_tsv @@ v_req)
      AND (v_neg IS NULL OR NOT (i.search_tsv @@ v_neg))
  ),
  m AS (
    SELECT tq.ord, v.id, max(v.updated_at) AS updated_at,
           max(tq.wt * ts_rank(v.tsv, tq.tsq, 1)) AS s, bool_or(tq.direct) AS direct
    FROM vis v
    JOIN tq ON v.tsv @@ tq.tsq
    GROUP BY tq.ord, v.id
  ),
  w AS (
    -- Rarity of each query word among the rows the caller can see.
    SELECT m.ord,
           ln(1 + (population - count(*) + 0.5) / (count(*) + 0.5)) AS idf
    FROM m
    GROUP BY m.ord
  ),
  scored AS (
    -- Sum of rarity x rank, times the share of the query's rarity mass the document matches.
    SELECT m.id, max(m.updated_at) AS updated_at,
           (sum(w.idf * m.s) * sum(w.idf) / (SELECT sum(w2.idf) FROM w w2))::DOUBLE PRECISION AS sc,
           count(*) FILTER (WHERE m.direct) AS n_direct,
           count(*) AS n_any
    FROM m
    JOIN w ON w.ord = m.ord
    GROUP BY m.id
  ),
  top_hits AS (
    SELECT s.id, s.sc, s.n_direct, s.n_any
    FROM scored s
    ORDER BY s.sc DESC, s.updated_at DESC, s.id
    LIMIT v_limit
  )
  SELECT
    i.id, hq.any_q, t.sc,
    CASE
      WHEN t.n_direct = hq.n_words AND ts_filter(i.search_tsv, '{a,b}') @@ hq.all_q THEN 'title+fts'
      WHEN t.n_direct = hq.n_words THEN 'fts'
      WHEN t.n_any > t.n_direct THEN 'fuzzy'
      ELSE 'partial'
    END
  FROM top_hits t
  JOIN context.documents i ON i.id = t.id
  CROSS JOIN hq
  ORDER BY t.sc DESC, i.updated_at DESC, i.id;
END;
$function$;

REVOKE ALL ON FUNCTION context._rank_keywords(text,integer,uuid[],uuid[]) FROM PUBLIC;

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
        FROM context._rank_keywords(q,
            CASE WHEN sort_order='relevance' THEN window_size END,eligible,readable) WITH ORDINALITY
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

-- Extraction can change page text without changing the file checksum
-- between ranking and the deferred read. Omit a stale passage.
CREATE OR REPLACE FUNCTION context.keyword_evidence(doc uuid, hints jsonb, q text, ver integer)
RETURNS jsonb LANGUAGE plpgsql STABLE STRICT SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    literal text := lower(btrim(q));
    needle text := nullif(context.search_norm(q),'');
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
           'excerpt',substr(p.body,greatest(1,p.hit-60),200)))
        END ORDER BY n) INTO matches
    FROM refs
    LEFT JOIN LATERAL (
        -- Probe by unique file ID first. Putting document_id in this
        -- subquery can repeat the parent's file scan for every hint.
        SELECT id,document_id,filename,description,checksum FROM vault.files
        WHERE hint->>'kind'='file' AND id=refs.fid
          AND archived_at IS NULL AND NOT is_secret LIMIT 1
    ) f ON f.document_id=doc
    LEFT JOIN LATERAL (
        SELECT extractor,page_no,body,strpos(lower(body),literal) AS hit FROM vault.file_pages
        WHERE file_id=f.id AND checksum=f.checksum AND extractor=refs.ext
          AND page_no=refs.pg LIMIT 1
    ) p ON p.hit>0
    -- A page can change without a new file checksum, and a rename or
    -- description edit need not change the parent version. Recheck the
    -- current metadata only when there is no live passage to show.
    WHERE hint->>'kind'<>'file' OR (f.id IS NOT NULL AND (
        p.page_no IS NOT NULL OR strpos(context.search_norm(f.filename),needle)>0
        OR strpos(context.search_norm(f.description),needle)>0
    ));
    RETURN matches;
END;
$$;
