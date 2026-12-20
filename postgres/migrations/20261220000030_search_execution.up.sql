-- The existing pg_trgm extension supports arbitrary substrings, including
-- fragments of words. Keep the same lower() expression as the exact check.
CREATE INDEX file_pages_body_trgm ON vault.file_pages USING gin (lower(body) public.gin_trgm_ops);

-- LIKE is not leakproof, so the planner cannot push the trigram scan
-- through page RLS. This bounded owner lookup exposes only current,
-- ordinary file IDs the caller can read. Never return text, protected
-- matches, or a count of other users' matches, even on direct invocation.
-- The invoker still reads every winning page through file and page RLS.
CREATE FUNCTION vault.keyword_page_candidates(literal text, ver integer)
RETURNS uuid[] LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  probe_limit CONSTANT integer := 64;
  pattern text;
  candidates uuid[];
BEGIN
  IF NOT context.has_scope('vault:read') OR NOT context.has_scope('context:read') THEN
    RETURN '{}'::uuid[];
  END IF;
  -- Absence of a usable trigram would require a full index scan.
  IF literal IS NULL OR literal !~ '[[:alnum:]]{3}' THEN RETURN NULL; END IF;
  pattern := '%' || replace(replace(replace(literal,'!','!!'),'%','!%'),'_','!_') || '%';
  candidates := ARRAY(
    SELECT p.file_id FROM vault.file_pages p
    WHERE lower(p.body) LIKE pattern ESCAPE '!' AND p.extractor IN (ver,2)
      -- Filter the index stream against live file keys. Building a hash
      -- table of matching pages instead would defeat the probe limit.
      AND ((p.file_id,p.checksum) IN (
        SELECT f.id,f.checksum FROM vault.files f
        JOIN context.documents d ON d.id=f.document_id
        WHERE f.archived_at IS NULL AND NOT f.is_secret AND d.archived_at IS NULL
          AND f.document_id IN (SELECT context.search_readable_documents())
      )) IS TRUE
    LIMIT probe_limit
  );
  -- NULL means use the ordered lookup for all files. This is a work
  -- budget, never a result limit. An empty array skips all page reads.
  IF cardinality(candidates)=probe_limit THEN RETURN NULL; END IF;
  RETURN candidates;
END;
$$;

CREATE OR REPLACE FUNCTION context.search_targets(q text, include_secrets boolean, extractor_version integer, docs uuid[])
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  literal text := lower(btrim(q));
  candidates uuid[];
  needle text := context.search_norm(q);
BEGIN
  IF needle IS NULL OR needle='' OR cardinality(docs)=0 OR NOT context.has_scope('context:read') THEN RETURN; END IF;
  IF literal ~ '^"[^"]+"$' THEN
    literal := btrim(literal,'"');
  ELSIF literal ~ '(^|[[:space:]])(-[^[:space:]]|or([[:space:]]|$))' THEN RETURN;
  END IF;
  IF include_secrets THEN
    RETURN QUERY SELECT * FROM context.search_protected_targets(needle,literal,extractor_version,docs);
  END IF;
  IF has_schema_privilege(current_user,'vault','USAGE') AND context.has_scope('vault:read') THEN
    -- A narrow document filter already bounds the ordered file probes.
    IF docs IS NULL OR cardinality(docs)>64 THEN
      candidates := vault.keyword_page_candidates(literal,extractor_version);
    END IF;
    RETURN QUERY
    WITH files AS MATERIALIZED (
      SELECT f.id,f.document_id,f.filename,f.description,f.checksum
      FROM vault.files f JOIN context.documents i ON i.id=f.document_id
      WHERE (docs IS NULL OR f.document_id=ANY(docs)) AND i.archived_at IS NULL
        AND f.archived_at IS NULL AND NOT f.is_secret
    )
    SELECT f.document_id,'file'::text,f.id,f.filename,hit.page,hit.excerpt
    FROM files f LEFT JOIN LATERAL (
      SELECT CASE WHEN p.extractor=extractor_version THEN p.page_no END AS page,
        substr(p.body,greatest(1,strpos(lower(p.body),literal)-60),200) AS excerpt
      FROM vault.file_pages p
      WHERE (candidates IS NULL OR f.id=ANY(candidates))
        AND p.file_id=f.id AND p.checksum=f.checksum
        AND p.extractor IN (extractor_version,2) AND strpos(lower(p.body),literal)>0
      ORDER BY p.extractor,p.page_no LIMIT 1
    ) hit ON true
    WHERE strpos(context.search_norm(f.filename),needle)>0
       OR strpos(context.search_norm(f.description),needle)>0 OR hit.excerpt IS NOT NULL;
  END IF;
END;
$$;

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

-- Only the final page needs this map. The parent key is the lookup index.
-- Word sets disclose document content and follow the live parent read policy.
CREATE TABLE context.preview_passages (
    document_id uuid PRIMARY KEY REFERENCES context.documents(id) ON DELETE CASCADE,
    languages regconfig[] NOT NULL,
    starts integer[] NOT NULL,
    words tsvector[] NOT NULL,
    CHECK (cardinality(starts) = cardinality(words) + 1)
);
ALTER TABLE context.preview_passages ENABLE ROW LEVEL SECURITY;
ALTER TABLE context.preview_passages FORCE ROW LEVEL SECURITY;
CREATE POLICY maintain_passages ON context.preview_passages TO CURRENT_USER USING (true);
CREATE POLICY read_passages ON context.preview_passages FOR SELECT USING (
    EXISTS (SELECT FROM context.documents d WHERE d.id = document_id)
);

-- Use the raw text and configurations consumed by search_headline. Positions
-- in the normalized, concatenated document vector are not character offsets.
-- starts includes an exclusive end sentinel. A NULL map means use the
-- original headline path, including for long tokens without a safe break.
CREATE FUNCTION context.make_preview_passages(doc uuid, body text, configs regconfig[])
RETURNS context.preview_passages LANGUAGE plpgsql STABLE
SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    src text := left(body, 25000);
    n integer := length(src);
    pos integer := 1;
    boundary integer;
    block_text text;
    cfg regconfig;
    lexemes tsvector;
    result context.preview_passages;
BEGIN
    -- Literal headline delimiters make the success check ambiguous.
    -- A whitespace break could also split markup inside a tag.
    IF n <= 6400 OR strpos(src, '**') > 0 OR strpos(src, '<') > 0 THEN RETURN NULL; END IF;
    -- Custom parsers and dictionaries can recognize a multiword synonym
    -- across a boundary. Only use built-in configurations and dictionaries.
    IF EXISTS (
        SELECT FROM pg_ts_config c
        JOIN pg_ts_config_map cm ON cm.mapcfg = c.oid
        JOIN pg_ts_dict d ON d.oid = cm.mapdict
        WHERE c.oid = ANY ((configs || ARRAY['simple'::regconfig])::oid[])
          AND (c.cfgnamespace <> 'pg_catalog'::regnamespace
               OR d.dictnamespace <> 'pg_catalog'::regnamespace)
    ) THEN RETURN NULL; END IF;
    result.document_id := doc;
    result.languages := configs;
    result.starts := ARRAY[1];
    WHILE pos <= n LOOP
        IF n - pos < 1800 THEN
            boundary := n + 1;
        ELSE
            -- Bound the regex input too. A start position alone still makes
            -- the regex engine process the entire prefix for every block.
            boundary := regexp_instr(substr(src, pos + 1599, 201), '[[:space:]]');
            IF boundary = 0 THEN RETURN NULL; END IF;
            boundary := pos + 1599 + boundary;
        END IF;
        block_text := substr(src, pos, boundary - pos);
        lexemes := to_tsvector('simple', block_text);
        -- Only interior blocks can pad a window away from the document
        -- edge. Require at least MaxWords tokens there, even on sparse text.
        IF pos > 1 AND boundary <= n AND
           (SELECT coalesce(sum(cardinality(positions)), 0) FROM unnest(lexemes)) < 22
        THEN RETURN NULL; END IF;
        lexemes := strip(lexemes);
        FOREACH cfg IN ARRAY configs LOOP
            lexemes := lexemes || strip(to_tsvector(cfg, block_text));
        END LOOP;
        result.words := array_append(result.words, lexemes);
        result.starts := array_append(result.starts, boundary);
        pos := boundary;
    END LOOP;
    RETURN result;
END;
$$;

-- Body changes and the explicit SET search_tsv in search_set_languages
-- maintain the same derived data. PostgreSQL UPDATE OF ignores assignments
-- made by the before-write trigger for title, alias and tag edits.
CREATE FUNCTION context.refresh_preview_passages() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    m context.preview_passages;
BEGIN
    m := context.make_preview_passages(NEW.id, NEW.body,
        (SELECT languages FROM context.search_settings));
    IF m.document_id IS NOT NULL THEN
        INSERT INTO context.preview_passages VALUES (m.*)
        ON CONFLICT (document_id) DO UPDATE SET
            languages = excluded.languages, starts = excluded.starts, words = excluded.words;
    ELSIF TG_OP = 'UPDATE' THEN
        DELETE FROM context.preview_passages WHERE document_id = NEW.id;
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER index_preview_passages AFTER INSERT OR UPDATE OF search_tsv
ON context.documents FOR EACH ROW WHEN (octet_length(NEW.body) > 6400)
EXECUTE FUNCTION context.refresh_preview_passages();
CREATE TRIGGER update_preview_passages AFTER UPDATE OF body ON context.documents
FOR EACH ROW WHEN (greatest(octet_length(OLD.body), octet_length(NEW.body)) > 6400
    AND left(OLD.body, 25000) IS DISTINCT FROM left(NEW.body, 25000))
EXECUTE FUNCTION context.refresh_preview_passages();

INSERT INTO context.preview_passages
SELECT m.* FROM context.documents d
CROSS JOIN LATERAL context.make_preview_passages(
    d.id, d.body, (SELECT languages FROM context.search_settings)) m
WHERE octet_length(d.body) > 6400 AND m.document_id IS NOT NULL;

-- search_candidates supplies a disjunction of all expanded positive lexemes.
-- Include every matching block, plus a whole block on either side for context.
-- Wide spans, missing maps and configuration changes use the original input.
CREATE FUNCTION context.preview_window(body text, terms tsquery, configs regconfig[],
                                       m context.preview_passages)
RETURNS text LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    lo integer;
    hi integer;
BEGIN
    IF m.document_id IS NULL OR m.languages IS DISTINCT FROM configs THEN RETURN NULL; END IF;
    FOR i IN 1..cardinality(m.words) LOOP
        IF m.words[i] @@ terms THEN
            lo := coalesce(lo, i);
            hi := i;
            IF hi > lo + 1 THEN RETURN NULL; END IF;
        END IF;
    END LOOP;
    -- An empty string distinguishes a proven miss from an unusable map.
    IF lo IS NULL THEN RETURN ''; END IF;
    lo := m.starts[greatest(1, lo - 1)];
    hi := m.starts[least(cardinality(m.starts), hi + 2)];
    IF hi - lo >= m.starts[cardinality(m.starts)] - 1 THEN RETURN NULL; END IF;
    RETURN substr(body, lo, hi - lo);
END;
$$;

CREATE FUNCTION context.document_headline(body text, terms tsquery, configs regconfig[],
                                          m context.preview_passages)
RETURNS text LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    fragment text;
BEGIN
    fragment := context.preview_window(body, terms, configs, m);
    IF fragment = '' THEN
        RETURN regexp_replace(left(body, 240), '\s+', ' ', 'g');
    END IF;
    IF fragment IS NOT NULL THEN
        fragment := context.search_headline(fragment, terms, configs);
        IF strpos(fragment, '**') > 0 THEN RETURN fragment; END IF;
    END IF;
    RETURN context.search_headline(body, terms, configs);
END;
$$;

-- Direct SQL callers still receive fully rendered snippets in rank order.
CREATE OR REPLACE FUNCTION context.search(p_query text DEFAULT NULL::text, p_space text DEFAULT NULL::text, p_tags text[] DEFAULT NULL::text[], p_include_archived boolean DEFAULT false, p_limit integer DEFAULT 10)
 RETURNS TABLE(id uuid, space text, title text, snippet text, tags text[], external_key text, starts_on timestamp with time zone, ends_on timestamp with time zone, version integer, updated_at timestamp with time zone, updated_by text, score double precision, match_type text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT i.id, i.space, i.title,
         CASE WHEN c.terms IS NULL THEN left(regexp_replace(i.body, '\s+', ' ', 'g'), 240)
              ELSE context.document_headline(i.body, c.terms, (SELECT languages FROM context.search_settings), b.passages)
         END, i.tags, i.external_key, i.starts_on, i.ends_on, i.version, i.updated_at,
         i.updated_by, c.score, c.match_type
  FROM context.search_candidates(p_query,p_space,p_tags,p_include_archived,p_limit) WITH ORDINALITY c
  JOIN context.documents i ON i.id=c.id
  LEFT JOIN LATERAL (
      SELECT m AS passages FROM context.preview_passages m
      WHERE m.document_id=i.id AND c.terms IS NOT NULL LIMIT 1
  ) b ON true
  ORDER BY c.ordinality
$$;

-- Install all privileges together, including on clusters bootstrapped after migration.
REVOKE ALL ON FUNCTION vault.keyword_page_candidates(text,integer),
    context.search_candidates(text,text,text[],boolean,integer),
    context.search_headline(text,tsquery,regconfig[]),
    context.make_preview_passages(uuid,text,regconfig[]),
    context.refresh_preview_passages(),
    context.preview_window(text,tsquery,regconfig[],context.preview_passages),
    context.document_headline(text,tsquery,regconfig[],context.preview_passages) FROM PUBLIC;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_search_execution;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_search_execution();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT SELECT ON context.preview_passages TO myctx_user;
        GRANT EXECUTE ON FUNCTION
            context.search_candidates(text,text,text[],boolean,integer),
            context.search_headline(text,tsquery,regconfig[]),
            context.preview_window(text,tsquery,regconfig[],context.preview_passages),
            context.document_headline(text,tsquery,regconfig[],context.preview_passages) TO myctx_user;
    END IF;
    IF to_regrole('myctx_vault') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION vault.keyword_page_candidates(text,integer) TO myctx_vault;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
