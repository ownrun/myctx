-- Keep the query parser and ranking shared with the original SQL entry point.
-- Carry its exact expanded terms through fusion instead of parsing a second
-- time (especially important for fuzzy terms and multilingual queries).
CREATE FUNCTION context.search_candidates(p_query text, p_space text, p_tags text[],
                                          p_include_archived boolean, p_limit integer)
RETURNS TABLE(id uuid, terms tsquery, score double precision, match_type text)
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'context', 'public', 'pg_catalog'
AS $function$
DECLARE
  v_query TEXT := NULLIF(btrim(COALESCE(p_query, '')), '');
  v_space TEXT := NULLIF(lower(btrim(COALESCE(p_space, ''))), '');
  v_tags  TEXT[];
  v_limit INTEGER := GREATEST(1, LEAST(COALESCE(p_limit, 10), 100));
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
  IF p_tags IS NOT NULL AND cardinality(p_tags) > 0 THEN
    v_tags := NULLIF(ARRAY(SELECT DISTINCT lower(btrim(t)) FROM unnest(p_tags) AS t WHERE btrim(t) <> ''), '{}'::TEXT[]);
  END IF;

  IF v_query IS NULL THEN
    RETURN QUERY
    SELECT
      i.id, NULL::tsquery, 1.0::DOUBLE PRECISION, 'filter'::TEXT
    FROM context.documents i
    WHERE (p_include_archived OR i.archived_at IS NULL)
      AND (v_space IS NULL OR i.space = v_space OR EXISTS (
            SELECT 1 FROM context.document_circles ic WHERE ic.document_id = i.id AND ic.circle = v_space
          ))
      AND (v_tags  IS NULL OR i.tags @> v_tags)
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
      FROM u CROSS JOIN LATERAL context.my_search_expansions(u.w) AS e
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
  -- Row-level security is evaluated once per row here; the scoring below reads only this CTE.
  vis AS MATERIALIZED (
    SELECT i.id, i.updated_at,
           CASE WHEN i.search_tsv @@ hq.any_q THEN i.search_tsv END AS tsv
    FROM context.documents i
    CROSS JOIN hq
    WHERE (p_include_archived OR i.archived_at IS NULL)
      AND (v_space IS NULL OR i.space = v_space OR EXISTS (
            SELECT 1 FROM context.document_circles ic WHERE ic.document_id = i.id AND ic.circle = v_space
          ))
      AND (v_tags IS NULL OR i.tags @> v_tags)
      AND (v_req IS NULL OR i.search_tsv @@ v_req)
      AND (v_neg IS NULL OR NOT (i.search_tsv @@ v_neg))
  ),
  m AS (
    SELECT tq.ord, v.id, max(tq.wt * ts_rank(v.tsv, tq.tsq, 1)) AS s, bool_or(tq.direct) AS direct
    FROM vis v
    JOIN tq ON v.tsv @@ tq.tsq
    GROUP BY tq.ord, v.id
  ),
  w AS (
    -- Rarity of each query word among the rows the caller can see.
    SELECT m.ord,
           ln(1 + ((SELECT count(*) FROM vis) - count(*) + 0.5) / (count(*) + 0.5)) AS idf
    FROM m
    GROUP BY m.ord
  ),
  scored AS (
    -- Sum of rarity x rank, times the share of the query's rarity mass the document matches.
    SELECT m.id,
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
    JOIN vis v ON v.id = s.id
    ORDER BY s.sc DESC, v.updated_at DESC, s.id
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

-- A document body is supplied by the caller under document RLS. Stop at
-- the first language with a highlight and evaluate ts_headline only once
-- per language. Keep the original fallback and whitespace handling.
CREATE FUNCTION context.search_headline(body text, terms tsquery, languages regconfig[])
RETURNS text LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  cfg regconfig;
  fragment text;
BEGIN
  IF body = '' THEN RETURN ''; END IF;
  FOREACH cfg IN ARRAY (languages || ARRAY['simple'::regconfig]) LOOP
    fragment := ts_headline(cfg, left(body, 25000), terms,
      'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=**, StopSel=**, FragmentDelimiter= ... ');
    IF position('**' IN fragment) > 0 THEN
      RETURN left(regexp_replace(fragment, '\s+', ' ', 'g'), 260);
    END IF;
  END LOOP;
  RETURN regexp_replace(left(body, 240), '\s+', ' ', 'g');
END;
$$;

-- Existing SQL callers still receive fully rendered snippets in rank order.
CREATE OR REPLACE FUNCTION context.search(p_query text DEFAULT NULL::text, p_space text DEFAULT NULL::text, p_tags text[] DEFAULT NULL::text[], p_include_archived boolean DEFAULT false, p_limit integer DEFAULT 10)
 RETURNS TABLE(id uuid, space text, title text, snippet text, tags text[], external_key text, starts_on timestamp with time zone, ends_on timestamp with time zone, version integer, updated_at timestamp with time zone, updated_by text, score double precision, match_type text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT i.id, i.space, i.title,
         CASE WHEN c.terms IS NULL THEN left(regexp_replace(i.body, '\s+', ' ', 'g'), 240)
              ELSE context.search_headline(i.body, c.terms, (SELECT languages FROM context.search_settings))
         END, i.tags, i.external_key, i.starts_on, i.ends_on, i.version, i.updated_at,
         i.updated_by, c.score, c.match_type
  FROM context.search_candidates(p_query,p_space,p_tags,p_include_archived,p_limit) WITH ORDINALITY c
  JOIN context.documents i ON i.id=c.id
  ORDER BY c.ordinality
$$;

REVOKE ALL ON FUNCTION context.search_candidates(text,text,text[],boolean,integer),
  context.search_headline(text,tsquery,regconfig[]) FROM PUBLIC;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_search_previews;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_search_previews();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.search_candidates(text,text,text[],boolean,integer),
      context.search_headline(text,tsquery,regconfig[]) TO myctx_user;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
