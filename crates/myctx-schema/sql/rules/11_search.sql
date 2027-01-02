-- What a search can find. It never returns more than its caller can read.

-- Load pg_trgm. Functions with a similarity threshold cannot be created without it.
DO $$ BEGIN PERFORM public.similarity('', ''); END $$;

-- Search and show the hits, best first. The caller reads every shown value itself, so a record that it can only
-- find has no snippet.
CREATE FUNCTION context.search(
  p_query text DEFAULT NULL::text, p_space text DEFAULT NULL::text, p_tags text[] DEFAULT NULL::text[],
  p_include_archived boolean DEFAULT FALSE, p_limit integer DEFAULT 10,
  p_prefix text DEFAULT NULL::text, p_kind text DEFAULT NULL::text
) RETURNS TABLE (
  id uuid,
  kind text,
  space text,
  prefix text,
  title text,
  snippet text,
  tags text[],
  external_key text,
  starts_on timestamp with time zone,
  ends_on timestamp with time zone,
  revision integer,
  updated_at timestamp with time zone,
  updated_by text,
  score double precision,
  match_type text
)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT i.id,i.kind,i.space,i.prefix,i.title,
           CASE WHEN w.terms IS NOT NULL THEN context.record_headline(t.body,w.terms::tsquery,
                    (SELECT languages FROM context.search_settings),b.passages,
                    context.later_match(i.id,w.terms::tsquery))
                WHEN w.match_type='page' THEN context.page_match(i.id,w.extractor,w.page,p_query)
                ELSE left(t.body,240)
           END,i.tags,i.external_key,i.starts_on,i.ends_on,i.revision,i.updated_at,
           context.person_name(i.updated_by),w.score,w.match_type
    FROM context.search_records(p_query,nullif(lower(btrim(p_space)),''),p_prefix,p_kind,
        (SELECT array_agg(DISTINCT lower(btrim(t))) FROM unnest(p_tags) t WHERE btrim(t)<>''),
        CASE WHEN p_include_archived THEN 'include' ELSE 'exclude' END,coalesce(p_limit,10)) WITH ORDINALITY w
    -- LIMIT 1 keeps a generic plan from checking the access to all records.
    CROSS JOIN LATERAL (SELECT * FROM context.records r WHERE r.id=w.record_id LIMIT 1) i
    LEFT JOIN LATERAL (SELECT x.body FROM context.record_texts x WHERE x.record_id=i.id LIMIT 1) t ON true
    LEFT JOIN LATERAL (
        SELECT m AS passages FROM context.preview_passages m
        WHERE m.record_id=i.id AND w.terms IS NOT NULL LIMIT 1
    ) b ON true
    ORDER BY w.ordinality
$$;
GRANT EXECUTE ON FUNCTION context.search(text, text, text[], boolean, integer, text, text) TO myctx_request;

CREATE FUNCTION context.search_norm(p_text text) RETURNS text
LANGUAGE sql STABLE PARALLEL SAFE SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT btrim(regexp_replace(lower(public.unaccent(COALESCE(p_text, ''))), '[^[:alnum:]]+', ' ', 'g'));
$$;
GRANT EXECUTE ON FUNCTION context.search_norm(text) TO myctx_request;
COMMENT ON FUNCTION context.search_norm(text) IS
'Changing normalization requires rebuilding context.record_words and context.record_titles.';

-- Set the languages and compute everything that search derives from records again. With the languages that are
-- already set, it fills what an upgrade left empty.
CREATE FUNCTION context.search_set_languages(p_languages regconfig[]) RETURNS bigint
LANGUAGE plpgsql SET search_path = pg_catalog, context, pg_temp AS $$
DECLARE
  v_records BIGINT;
  v_start TIMESTAMPTZ := clock_timestamp();
  v_limit INTERVAL := current_setting('lock_timeout');
BEGIN
  IF p_languages IS NULL
     OR cardinality(p_languages) > 8
     OR EXISTS (SELECT 1 FROM unnest(p_languages) AS c WHERE c IS NULL OR c::OID = 'simple'::REGCONFIG::OID)
     OR cardinality(p_languages) <> (SELECT count(DISTINCT c::OID) FROM unnest(p_languages) AS c) THEN
    RAISE EXCEPTION 'search languages must be at most 8 distinct text search configurations other than simple'
      USING ERRCODE = '22023';
  END IF;

  -- A save that is in progress would keep the words of the old languages. EXCLUSIVE also waits
  -- for one that has only locked its row. Saves take these locks in any order, so never wait for
  -- one while holding another: let go of all and try again. Changed pages also enter the queue.
  LOOP
    BEGIN
      LOCK TABLE context.records IN EXCLUSIVE MODE;
      LOCK TABLE context.record_texts, context.record_versions, context.record_pages, context.embedding_work IN EXCLUSIVE MODE NOWAIT;
      EXIT;
    EXCEPTION WHEN lock_not_available THEN
      IF v_limit > '0' AND clock_timestamp() >= v_start + v_limit THEN RAISE; END IF;
    END;
    PERFORM pg_sleep(0.05);
  END LOOP;
  UPDATE context.search_settings SET languages = p_languages;

  -- This changes no text. No trigger counts a revision or writes to the log for that.
  INSERT INTO context.record_titles (record_id, normalized, terms)
  SELECT r.id, context.search_norm(r.title), context.title_terms(r) FROM context.records r
  ON CONFLICT (record_id) DO UPDATE SET normalized = excluded.normalized, terms = excluded.terms;
  PERFORM context.index_text(t.record_id, true) FROM context.record_texts t;
  GET DIAGNOSTICS v_records = ROW_COUNT;
  DELETE FROM context.preview_passages;
  INSERT INTO context.preview_passages
  SELECT m.* FROM context.record_texts t
  CROSS JOIN LATERAL context.make_preview_passages(t.record_id, t.body, p_languages) m
  WHERE octet_length(t.body) > 6400 AND m.record_id IS NOT NULL;
  UPDATE context.record_pages SET terms = context.page_vector(body);
  PERFORM context.rebuild_vocabulary();
  RETURN v_records;
END;
$$;

CREATE FUNCTION context.search_vector(p_title text, p_tags text[], p_body text) RETURNS tsvector
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, context, pg_temp AS $$
DECLARE
  v_title TEXT := context.search_norm(p_title);
  v_body  TEXT := context.search_norm(p_body);
  v_cfg   REGCONFIG;
  v_tsv   TSVECTOR;
BEGIN
  v_tsv := setweight(to_tsvector('simple', v_title), 'A')
        || setweight(to_tsvector('simple', context.search_norm(array_to_string(p_tags, ' '))), 'B')
        || setweight(to_tsvector('simple', v_body), 'C');
  FOREACH v_cfg IN ARRAY (SELECT s.languages FROM context.search_settings s) LOOP
    v_tsv := v_tsv
          || setweight(to_tsvector(v_cfg, v_title), 'A')
          || setweight(to_tsvector(v_cfg, v_body), 'C');
  END LOOP;
  RETURN v_tsv;
END;
$$;
GRANT EXECUTE ON FUNCTION context.search_vector(text, text[], text) TO myctx_request;

-- A document body is supplied by the caller under document RLS. Stop at
-- the first language with a highlight and evaluate ts_headline only once
-- per language. Without a highlight it returns the start of the body with its
-- lines, because the console reads it as Markdown.
-- The characters 2 and 3 enclose each match (split_matches in myctx-database reads them).
-- Text does not contain them, but it does contain ** for bold.
CREATE FUNCTION context.search_headline(body text, terms tsquery, languages regconfig[]) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  cfg regconfig;
  fragment text;
BEGIN
  IF body = '' THEN RETURN ''; END IF;
  FOREACH cfg IN ARRAY (languages || ARRAY['simple'::regconfig]) LOOP
    fragment := ts_headline(cfg, left(body, 25000), terms,
      E'MaxFragments=2, MaxWords=22, MinWords=8, StartSel=\x02, StopSel=\x03, FragmentDelimiter= ... ');
    IF position(E'\x02' IN fragment) > 0 THEN
      RETURN left(regexp_replace(fragment, '\s+', ' ', 'g'), 260);
    END IF;
  END LOOP;
  RETURN left(body, 240);
END;
$$;
GRANT EXECUTE ON FUNCTION context.search_headline(text, tsquery, regconfig[]) TO myctx_request;

-- Use the raw text and configurations consumed by search_headline. Positions
-- in the normalized, concatenated document vector are not character offsets.
-- starts includes an exclusive end sentinel. A NULL map means use the
-- original headline path, including for long tokens without a safe break.
CREATE FUNCTION context.make_preview_passages(
  doc uuid, body text, configs regconfig[]
) RETURNS context.preview_passages
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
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
    IF n <= 6400 OR strpos(src, E'\x02') > 0 OR strpos(src, '<') > 0 THEN RETURN NULL; END IF;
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
    result.record_id := doc;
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

-- search_candidates supplies a disjunction of all expanded positive lexemes.
-- Include every matching block, plus a whole block on either side for context.
-- Wide spans, missing maps and configuration changes use the original input.
CREATE FUNCTION context.preview_window(
  body text, terms tsquery, configs regconfig[], m context.preview_passages
) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    lo integer;
    hi integer;
BEGIN
    IF m.record_id IS NULL OR m.languages IS DISTINCT FROM configs THEN RETURN NULL; END IF;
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
GRANT EXECUTE ON FUNCTION context.preview_window(text, tsquery, regconfig[], context.preview_passages)
TO myctx_request;

-- Where the part of the text that matches best starts, if that is not the first part.
CREATE FUNCTION context.later_match(p_record uuid, p_terms tsquery) RETURNS integer
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN w.part_no > 1 THEN w.start_char END FROM context.record_words w
  WHERE (SELECT true FROM context.record_words x WHERE x.record_id = p_record AND x.part_no = 2)
    AND w.record_id = p_record AND ts_filter(w.terms, '{c}') @@ p_terms
  ORDER BY ts_rank(ts_filter(w.terms, '{c}'), p_terms) DESC, w.part_no LIMIT 1
$$;
GRANT EXECUTE ON FUNCTION context.later_match(uuid, tsquery) TO myctx_request;

-- The map m covers only the first part. later is the place that later_match found.
CREATE FUNCTION context.record_headline(
  body text, terms tsquery, configs regconfig[], m context.preview_passages, later integer DEFAULT NULL
) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    fragment text;
BEGIN
    IF later IS NOT NULL THEN RETURN context.search_headline(substr(body, later, 25000), terms, configs); END IF;
    fragment := context.preview_window(body, terms, configs, m);
    IF fragment = '' THEN
        RETURN left(body, 240);
    END IF;
    IF fragment IS NOT NULL THEN
        fragment := context.search_headline(fragment, terms, configs);
        IF strpos(fragment, E'\x02') > 0 THEN RETURN fragment; END IF;
    END IF;
    RETURN context.search_headline(body, terms, configs);
END;
$$;
GRANT EXECUTE ON FUNCTION context.record_headline(text, tsquery, regconfig[], context.preview_passages, integer)
TO myctx_request;

-- What kind of file it is, for the filter file_type.
CREATE FUNCTION context.file_type(p_mime text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN p_mime = 'application/pdf' THEN 'pdf'
    WHEN p_mime LIKE 'image/%' THEN 'image'
    WHEN p_mime LIKE 'text/%' THEN 'text'
    ELSE 'other' END
$$;
GRANT EXECUTE ON FUNCTION context.file_type(text) TO myctx_request;

-- Find records, best first. There are two lists. In what the caller can read, every word counts. What it can only
-- find matches by title, tags and prefix, so neither a hit nor its place tells anything about the text. The
-- caller gives filters only, never a list of records. It gets no text: page and extractor name the first page
-- that matches, for page_match, and terms are the words for record_headline. p_archived is exclude, include or only.
-- p_file_type leaves out files that the caller cannot read. Only the type hidden finds them, whatever they are, so that
-- the caller can say that some were left out.
CREATE FUNCTION context.search_records(
  q text DEFAULT NULL, p_space text DEFAULT NULL, p_prefix text DEFAULT NULL, p_kind text DEFAULT NULL,
  p_tags text[] DEFAULT NULL, p_archived text DEFAULT 'exclude', p_limit integer DEFAULT 10,
  p_sort text DEFAULT 'relevance', p_days integer DEFAULT NULL, p_origin text DEFAULT NULL,
  p_connected_account_prefix text DEFAULT NULL, p_extractor integer DEFAULT 1, p_file_type text DEFAULT NULL,
  p_document uuid DEFAULT NULL, p_attached boolean DEFAULT NULL, p_sensitive boolean DEFAULT NULL
) RETURNS TABLE (
  record_id uuid,
  terms text,
  score double precision,
  match_type text,
  exact_title boolean,
  access_level smallint,
  can_read boolean,
  page integer,
  extractor integer,
  access_us bigint
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    started timestamptz := clock_timestamp();
    window_size integer := greatest(1,least(p_limit,100));
    below text := lower(btrim(p_prefix,'/'));
    -- Who sees no circles must not learn from the filter which records are in one.
    in_circle boolean := context.has_scope('context:read') AND context.agent_allows_circle(p_space);
    needle text := context.search_norm(q);
    literal text := lower(btrim(q));
    -- Only words: no phrase, no word that must be missing and no "or".
    plain boolean := literal !~ '"|(^|\s)(-|or(\s|$))';
    -- A page or a name without a word says nothing about the rest of the file, so they allow no operators.
    whole boolean := needle<>'' AND (literal ~ '^"[^"]+"$' OR literal !~ '(^|\s)(-\S|or(\s|$))');
    page_words tsquery := context.page_query(q);
    -- All that the caller finds, with the level and the right to read at the same place.
    found uuid[];
    levels smallint[];
    reads boolean[];
    readable uuid[];
    -- What the filters leave.
    eligible uuid[];
    texts uuid[];
    titles uuid[];
    files uuid[];
    scans uuid[];
BEGIN
    WITH mine AS MATERIALIZED (SELECT * FROM context.my_records())
    SELECT array_agg(a.id),array_agg(a.level),array_agg(a.reads),array_agg(a.id) FILTER (WHERE a.reads),
           array_agg(a.id) FILTER (WHERE a.fits),
           array_agg(a.id) FILTER (WHERE a.fits AND a.reads),
           array_agg(a.id) FILTER (WHERE a.fits AND NOT a.reads),
           array_agg(a.id) FILTER (WHERE a.fits AND a.kind='file'),
           array_agg(a.id) FILTER (WHERE a.fits AND a.reads AND a.kind='file')
    INTO found,levels,reads,readable,eligible,texts,titles,files,scans FROM (
        SELECT r.id,r.kind,m.access_level AS level,m.can_read AS reads,
            (p_kind IS NULL OR r.kind=p_kind)
            AND (p_space IS NULL OR r.space=p_space OR in_circle AND r.id IN (
                SELECT c.record_id FROM context.record_circles c WHERE c.circle=p_space))
            -- "a" is "a" and "a/b", not "ab".
            AND (coalesce(below,'')='' OR lower(r.prefix)=below OR starts_with(lower(r.prefix),below || '/'))
            AND (p_tags IS NULL OR r.tags @> p_tags)
            -- As in expiring_soon: what is over is in it too, except a trip.
            AND (p_days IS NULL OR r.ends_on IS NOT NULL
                 AND floor(extract(epoch FROM (r.ends_on-now()))/86400)::integer<=p_days
                 AND NOT ('travel'=ANY(r.tags) AND r.ends_on<now()))
            AND (p_origin IS NULL OR r.kind='document' AND (p_origin='email')=coalesce(starts_with(r.external_key,'email:'),false))
            AND (p_connected_account_prefix IS NULL OR starts_with(r.external_key,p_connected_account_prefix))
            AND (p_archived='include' OR (p_archived='only')=(r.archived_at IS NOT NULL))
            AND (p_sensitive IS NULL OR r.sensitive=p_sensitive)
            -- Only files fit from here on. A document that the caller cannot find has no files for them.
            AND (p_document IS NULL OR r.id IN (
                SELECT l.to_id FROM context.record_links l WHERE l.from_id=p_document AND l.relation='attachment'
                  AND l.from_id IN (SELECT mine.record_id FROM mine)))
            AND (p_attached IS NULL OR r.kind='file' AND p_attached=(r.id IN (
                SELECT l.to_id FROM context.record_links l JOIN mine ON mine.record_id=l.from_id
                WHERE l.relation='attachment')))
            AND (p_file_type IS NULL OR r.kind='file' AND CASE WHEN p_file_type='hidden' THEN NOT m.can_read
                ELSE m.can_read AND p_file_type=(SELECT context.file_type(v.mime_type) FROM context.record_versions v
                    WHERE v.record_id=r.id AND v.replaced_at IS NULL) END) AS fits
        FROM mine m JOIN context.records r ON r.id=m.record_id
    ) a;
    access_us := greatest(0,extract(epoch FROM clock_timestamp()-started)*1000000)::bigint;
    IF eligible IS NULL THEN RETURN; END IF;

    RETURN QUERY
    WITH title_query AS MATERIALIZED (
        SELECT string_agg(quote_literal(word) ||
                          CASE WHEN length(word)>=4 THEN ':*' ELSE '' END,' & ')::tsquery AS prefixes,
               string_agg(quote_literal(word),' & ')::tsquery AS all_words
        FROM unnest(string_to_array(needle,' ')) word
        WHERE plain AND word<>''
        HAVING count(*) BETWEEN 1 AND 24 AND max(length(word))<=40
    ), named AS (
        SELECT t.record_id AS id, CASE WHEN t.normalized=needle THEN 3
                      WHEN t.words @@ x.all_words THEN 2 ELSE 1 END AS title_rank
        FROM title_query x CROSS JOIN context.record_titles t
        WHERE t.record_id IN (SELECT unnest(eligible)) AND t.words @@ x.prefixes
    ), parts AS (
        -- Names of files have words that are written together: "scan" finds IMG_scan01.jpg.
        SELECT t.record_id AS id FROM context.record_titles t
        WHERE whole AND t.record_id IN (SELECT unnest(files)) AND strpos(t.normalized,needle)>0
    ), first_pages AS (
        SELECT DISTINCT ON (p.version_id) p.record_id AS id,p.version_id,p.page_no,p.extractor
        FROM context.record_pages p
        WHERE whole AND p.terms @@ page_words AND p.extractor IN (p_extractor,2)
          AND p.record_id IN (SELECT unnest(scans)) AND context._read_cost(p.version_id)
        ORDER BY p.version_id,p.extractor,p.page_no
    ), pages AS (
        -- The text of a file stays with an earlier version, but nobody finds it there.
        SELECT p.* FROM first_pages p JOIN context.record_versions v ON v.id=p.version_id AND v.replaced_at IS NULL
    ), lexical AS (
        SELECT * FROM context._rank_keywords(q,
            CASE WHEN p_sort='relevance' THEN window_size END,texts,titles,readable) WITH ORDINALITY
    ), hits AS (
        SELECT id,coalesce(n.title_rank,0) AS title_rank,l.terms,coalesce(l.score,0::float8) AS score,
            CASE WHEN n.id IS NOT NULL THEN 'title+fts'
                 ELSE coalesce(l.match_type,CASE WHEN p.id IS NULL THEN 'name' ELSE 'page' END) END AS match_type,
            l.ordinality,p.page_no,p.extractor,f.id IS NOT NULL OR p.id IS NOT NULL AS in_file
        FROM lexical l FULL JOIN named n USING (id) FULL JOIN parts f USING (id) FULL JOIN pages p USING (id)
    ), ranked AS (
        SELECT h.*,r.title,r.updated_at,r.created_at,r.revision,r.ends_on,
            CASE WHEN h.in_file THEN row_number() OVER (PARTITION BY h.in_file ORDER BY r.updated_at DESC,r.id) END
                AS file_rank
        FROM hits h JOIN context.records r ON r.id=h.id
    ), winners AS (
        SELECT h.*,row_number() OVER (ORDER BY
            CASE WHEN p_sort='relevance' THEN h.title_rank END DESC,
            CASE WHEN p_sort='relevance' THEN least(h.ordinality,h.file_rank) END,
            CASE WHEN p_sort='relevance' THEN h.file_rank END NULLS LAST,
            CASE WHEN p_sort='created' THEN h.created_at END DESC,
            CASE WHEN p_sort='title' THEN lower(h.title) END,
            CASE WHEN p_sort='expiring' THEN h.ends_on END NULLS LAST,
            CASE WHEN p_sort='version' THEN h.revision END DESC,
            CASE WHEN p_sort IN ('updated','expiring','version','relevance') THEN h.updated_at END DESC,
            CASE WHEN p_sort IN ('updated','created','version','expiring') THEN h.id END DESC,
            h.id
        ) AS pos
        FROM ranked h ORDER BY pos LIMIT window_size
    )
    -- Look up the access only for the hits that are left.
    SELECT w.id,w.terms::text,w.score,w.match_type,w.title_rank=3,levels[a.n],reads[a.n],
           w.page_no::integer,w.extractor,access_us
    FROM winners w CROSS JOIN LATERAL (SELECT array_position(found,w.id) AS n) a
    ORDER BY w.pos;
END;
$$;
GRANT EXECUTE ON FUNCTION context.search_records(
  text, text, text, text, text[], text, integer, text, integer, text, text, integer, text, uuid, boolean, boolean
)
TO myctx_request;

-- Only the owner can supply the live readable set. A word outside the
-- requested filters still counts as correctly spelled if it is readable.
CREATE FUNCTION context._expand_readable(p_word text, readable uuid[]) RETURNS TABLE (word text, weight real)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp SET "pg_trgm.similarity_threshold" = '0.4' AS $$
DECLARE
  v_word  TEXT := left(COALESCE(p_word, ''), 40);
  v_forms TEXT;
BEGIN
  IF v_word !~ '^[[:alnum:]]{3,}$' THEN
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
    FROM context.record_words i
    WHERE i.terms @@ v_forms::pg_catalog.tsquery AND context._read_cost(i.record_id)
      AND (i.record_id IN (SELECT unnest(readable))) IS TRUE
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
    FROM context.record_words i
    WHERE i.terms @@ ('''' || c.cw || '''')::pg_catalog.tsquery AND context._read_cost(i.record_id)
      AND (i.record_id IN (SELECT unnest(readable))) IS TRUE
  )
  ORDER BY c.wt DESC, c.cw
  LIMIT 8;
END;
$$;

-- search_records has already resolved live grants and filters. Keep these inputs private. p_texts are searched by
-- their text, p_titles only by their title, tags and prefix.
CREATE FUNCTION context._rank_keywords(
  p_query text, p_limit integer, p_texts uuid[], p_titles uuid[], p_readable uuid[]
) RETURNS TABLE (id uuid, terms tsquery, score double precision, match_type text)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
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
  v_req   TSQUERY[];  -- every "quoted phrase" must match
  v_neg   TSQUERY;  -- any -excluded term removes the document
  r       RECORD;
BEGIN
  IF v_query IS NULL THEN
    RETURN QUERY
    SELECT
      i.id, NULL::tsquery, 1.0::DOUBLE PRECISION, 'filter'::TEXT
    FROM context.records i
    WHERE i.id IN (SELECT unnest(p_texts || p_titles))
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
      v_req := v_req || v_part;
    END IF;
  END LOOP;

  -- Words outside quotes are matched any-of, which also covers OR between them.
  v_norm := context.search_norm(v_rest);
  IF v_norm = '' THEN
    RETURN;
  END IF;

  -- Phrases and exclusions narrow the records first, because each can match in another part of a text.
  FOREACH v_part IN ARRAY coalesce(v_req, '{}') LOOP
    p_texts := ARRAY(SELECT DISTINCT i.record_id FROM context.record_words i
      WHERE cardinality(p_texts)>0 AND i.terms @@ v_part AND context._read_cost(i.record_id)
        AND (i.record_id IN (SELECT unnest(p_texts))) IS TRUE);
    p_titles := ARRAY(SELECT n.record_id FROM context.record_titles n
      WHERE cardinality(p_titles)>0 AND n.terms @@ v_part AND (n.record_id IN (SELECT unnest(p_titles))) IS TRUE);
  END LOOP;
  IF v_neg IS NOT NULL THEN
    p_texts := ARRAY(SELECT unnest(p_texts)
      EXCEPT SELECT i.record_id FROM context.record_words i
      WHERE cardinality(p_texts)>0 AND i.terms @@ v_neg AND context._read_cost(i.record_id)
        AND (i.record_id IN (SELECT unnest(p_texts))) IS TRUE);
    p_titles := ARRAY(SELECT unnest(p_titles)
      EXCEPT SELECT n.record_id FROM context.record_titles n
      WHERE cardinality(p_titles)>0 AND n.terms @@ v_neg AND (n.record_id IN (SELECT unnest(p_titles))) IS TRUE);
  END IF;
  -- IDF counts all these records, including those without a term hit.
  population := coalesce(cardinality(p_texts), 0) + coalesce(cardinality(p_titles), 0);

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
  -- A long text has a row for each matching part. Its best part counts.
  -- Most callers can read all they find, and others nothing. The first conditions then skip a scan.
  vis AS MATERIALIZED (
    SELECT x.id,d.updated_at,x.tsv
    FROM (
      SELECT i.record_id AS id,i.terms AS tsv FROM context.record_words i CROSS JOIN hq
      WHERE cardinality(p_texts)>0 AND i.terms @@ hq.any_q AND context._read_cost(i.record_id)
        AND (i.record_id IN (SELECT unnest(p_texts))) IS TRUE
      UNION ALL
      SELECT n.record_id,n.terms FROM context.record_titles n CROSS JOIN hq
      WHERE cardinality(p_titles)>0 AND n.terms @@ hq.any_q
        AND (n.record_id IN (SELECT unnest(p_titles))) IS TRUE
    ) x JOIN context.records d ON d.id=x.id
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
      WHEN t.n_direct = hq.n_words AND ts_filter(
        CASE WHEN t.id IN (SELECT unnest(p_titles)) THEN n.terms ELSE x.terms END, '{a,b}') @@ hq.all_q THEN 'title+fts'
      WHEN t.n_direct = hq.n_words THEN 'fts'
      WHEN t.n_any > t.n_direct THEN 'fuzzy'
      ELSE 'partial'
    END
  FROM top_hits t
  JOIN context.records i ON i.id = t.id
  -- The first part has the title and the tags.
  LEFT JOIN context.record_words x ON x.record_id = t.id AND x.part_no = 1
  JOIN context.record_titles n ON n.record_id = t.id
  CROSS JOIN hq
  ORDER BY t.sc DESC, i.updated_at DESC, i.id;
END;
$$;

-- Long values, such as the words of a page or text, are stored outside the table, so a full scan looks almost
-- free to the planner. Always true: the declared cost of reading one
-- makes the index win. PL/pgSQL keeps the call from being inlined.
CREATE FUNCTION context._read_cost(id uuid) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE COST 1000 SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RETURN true;
END;
$$;

-- Whole words keep positions for quoted phrases. Stems only need to exist.
-- shortcut: phrases match in the first 16,383 words of a page, the
-- PostgreSQL position limit. Split long pages if that matters.
CREATE FUNCTION context.page_vector(body text) RETURNS tsvector
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    norm text := context.search_norm(body);
    cfg regconfig;
    result tsvector;
BEGIN
    LOOP
        BEGIN
            result := to_tsvector('simple',norm);
            FOREACH cfg IN ARRAY (SELECT languages FROM context.search_settings) LOOP
                result := result || strip(to_tsvector(cfg,norm));
            END LOOP;
            RETURN result;
        EXCEPTION WHEN program_limit_exceeded THEN
            -- A vector holds at most 1 MB. Index the start of such a page
            -- rather than reject its text.
            norm := left(norm,length(norm)/2);
        END;
    END LOOP;
END;
$$;

-- Every word must be on the page, as written or by its stem in one
-- language. Quoted phrases must match as written.
CREATE FUNCTION context.page_query(q text) RETURNS tsquery
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp SET client_min_messages = 'warning' AS $$
DECLARE
    words text := context.search_norm(regexp_replace(q,'"[^"]*"',' ','g'));
    cfg regconfig;
    phrase text;
    result tsquery := '';
BEGIN
    FOREACH cfg IN ARRAY ARRAY['simple'::regconfig] || (SELECT languages FROM context.search_settings) LOOP
        result := result || plainto_tsquery(cfg,words);
    END LOOP;
    FOR phrase IN SELECT m[1] FROM regexp_matches(q,'"([^"]*)"','g') m LOOP
        result := result && phraseto_tsquery('simple',context.search_norm(phrase));
    END LOOP;
    RETURN result;
END;
$$;
GRANT EXECUTE ON FUNCTION context.page_query(text) TO myctx_request;

CREATE FUNCTION context.page_excerpt(body text, q text, sections tsvector[] DEFAULT NULL) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp SET client_min_messages = 'warning' AS $$
DECLARE
    norm text := context.search_norm(q);
    cfgs regconfig[] := ARRAY['simple'::regconfig] || (SELECT languages FROM context.search_settings);
    words text[] := ARRAY(
        SELECT DISTINCT l.lexeme
        FROM unnest(string_to_array(norm,' ')) w CROSS JOIN unnest(cfgs) cfg
        CROSS JOIN LATERAL unnest(to_tsvector(cfg,w)) l
        WHERE NOT EXISTS (SELECT FROM unnest(cfgs) c WHERE to_tsvector(c,w)=''::tsvector));
    pattern text := nullif(array_to_string(words,'|'),'');
    together tsquery := phraseto_tsquery('simple',norm);
    every tsquery := context.page_query(q);
    part text := body;
    best integer;
    flat text;
    pos integer;
    hit integer;
BEGIN
    IF sections IS NOT NULL THEN
        -- Choose first. Cutting inside this query would read every section.
        SELECT s.n INTO best FROM unnest(sections) WITH ORDINALITY s(terms,n)
        ORDER BY s.terms @@ together DESC,s.terms @@ every DESC,
            tsvector_to_array(s.terms) && words DESC,s.n LIMIT 1;
        part := substr(body,greatest(1,(best-1)*8000-59),8460);
    END IF;
    flat := lower(public.unaccent(part));
    hit := coalesce(
        nullif(regexp_instr(flat,'\m'||replace(norm,' ','[^[:alnum:]]+')||'\M'),0),
        nullif(regexp_instr(flat,'\m('||pattern||')\M'),0),
        regexp_instr(flat,'\m('||pattern||')'),0);
    -- Removing accents can lengthen text, such as one letter becoming two.
    -- Step back by the difference to find the same place in the original.
    pos := least(hit,length(part));
    IF length(flat)<>length(part) THEN
        FOR i IN 1..3 LOOP
            pos := greatest(0,pos-length(public.unaccent(left(part,pos)))+hit);
        END LOOP;
    END IF;
    RETURN btrim(regexp_replace(substr(part,greatest(1,pos-60),200),'\s+',' ','g'));
END;
$$;
GRANT EXECUTE ON FUNCTION context.page_excerpt(text, text, tsvector[]) TO myctx_request;

-- The excerpt of a page that search_records named, read as the caller. NULL if the page no longer matches, for
-- example because the file was replaced meanwhile.
CREATE FUNCTION context.page_match(p_record uuid, p_extractor integer, p_page integer, q text) RETURNS text
LANGUAGE sql STABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
    SELECT context.page_excerpt(p.body,q,p.sections) FROM context.record_pages p
    WHERE p.version_id=(SELECT v.id FROM context.record_versions v WHERE v.record_id=p_record AND v.replaced_at IS NULL)
      AND p.extractor=p_extractor AND p.page_no=p_page AND p.terms @@ context.page_query(q)
$$;
GRANT EXECUTE ON FUNCTION context.page_match(uuid, integer, integer, text) TO myctx_request;

-- context.search_settings
GRANT SELECT ON context.search_settings TO myctx_request;
CREATE POLICY rls_search_settings_select ON context.search_settings FOR SELECT
USING (TRUE);

-- context.search_vocab has row security and no policy, so only its owner can use it.

-- context.record_titles
GRANT SELECT ON context.record_titles TO myctx_request;
CREATE POLICY find ON context.record_titles FOR SELECT
USING (record_id IN (SELECT r.id FROM context.records r));

-- context.record_words
GRANT SELECT ON context.record_words TO myctx_request;
CREATE POLICY read ON context.record_words FOR SELECT
USING (EXISTS (
  SELECT FROM context.record_texts t
  WHERE t.record_id = record_words.record_id
));

-- context.preview_passages
GRANT SELECT ON context.preview_passages TO myctx_request;
CREATE POLICY maintain_passages ON context.preview_passages TO myctx_owner
USING (TRUE);
CREATE POLICY read ON context.preview_passages FOR SELECT
USING (EXISTS (
  SELECT FROM context.record_texts t
  WHERE t.record_id = preview_passages.record_id
));

-- What a record is found by without its text.
CREATE FUNCTION context.title_terms(r context.records) RETURNS tsvector
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT context.search_vector(r.title, r.tags || replace(r.prefix, '/', ' ')::text, '')
$$;
CREATE FUNCTION context.update_record_titles() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO context.record_titles(record_id,normalized,terms)
    VALUES (NEW.id,context.search_norm(NEW.title),context.title_terms(NEW))
    ON CONFLICT (record_id) DO UPDATE SET normalized=excluded.normalized,terms=excluded.terms;
    -- The first part of the text has the title, tags and prefix too.
    PERFORM context.index_text(NEW.id, false);
    RETURN NULL;
END;
$$;
CREATE TRIGGER insert_record_titles AFTER INSERT ON context.records
FOR EACH ROW EXECUTE FUNCTION context.update_record_titles();
CREATE TRIGGER change_record_titles AFTER UPDATE ON context.records
FOR EACH ROW
WHEN ((old.title, old.tags, old.prefix) IS DISTINCT FROM (new.title, new.tags, new.prefix))
EXECUTE FUNCTION context.update_record_titles();

-- The end of the word at this place. A word of more than 200 characters is cut.
CREATE FUNCTION context.word_end(body text, place integer) RETURNS integer
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT place + greatest(0, regexp_instr(substr(body, place, 200), '[^[:alnum:]]') - 1)
$$;

-- Save the words of a text in parts, because a tsvector holds at most 1 MB. A search has at most 2,000
-- characters, and the parts share at least as many, so one part has every phrase whole. Only the first part has
-- the title, the tags, the other spellings and the prefix. Without p_all, only that part is made again.
-- shortcut: a phrase with 2,000 or more characters between two of its words that are no letters or digits can be cut.
-- Measure the overlap in words if such a text matters.
-- shortcut: substr reads the text from its start each time. Cut it into large pieces first if texts of more than
-- 5 million characters matter.
CREATE FUNCTION context.index_text(p_id uuid, p_all boolean) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    title text;
    tags text[];
    body text;
    size integer;
    part integer := 1;
    first integer := 1;
    stop integer;
BEGIN
    -- The empty text makes a copy in memory. Otherwise each step would load the whole text again.
    SELECT r.title, r.tags || t.search_aliases || replace(r.prefix, '/', ' ')::text, t.body || ''
    INTO title, tags, body
    FROM context.record_texts t JOIN context.records r ON r.id = t.record_id WHERE t.record_id = p_id;
    IF NOT FOUND THEN RETURN; END IF;
    size := length(body);
    LOOP
        stop := CASE WHEN size - first < 25000 THEN size + 1 ELSE context.word_end(body, first + 24800) END;
        INSERT INTO context.record_words AS w (record_id, part_no, start_char, terms)
        VALUES (p_id, part, first, context.search_vector(title, tags, substr(body, first, stop - first)))
        ON CONFLICT (record_id, part_no) DO UPDATE SET start_char = excluded.start_char, terms = excluded.terms
        WHERE (w.start_char, w.terms) IS DISTINCT FROM (excluded.start_char, excluded.terms);
        EXIT WHEN stop > size OR NOT p_all;
        first := context.word_end(body, stop - 2200);
        part := part + 1;
        title := '';
        tags := '{}';
    END LOOP;
    IF p_all THEN DELETE FROM context.record_words WHERE record_id = p_id AND part_no > part; END IF;
END;
$$;

CREATE FUNCTION context.index_changed_text() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM context.index_text(NEW.record_id, NEW.body IS DISTINCT FROM OLD.body);
    RETURN NULL;
END;
$$;
CREATE TRIGGER index_new_text AFTER INSERT ON context.record_texts
FOR EACH ROW EXECUTE FUNCTION context.index_changed_text();
CREATE TRIGGER index_changed_text AFTER UPDATE ON context.record_texts
FOR EACH ROW
WHEN ((old.body, old.search_aliases) IS DISTINCT FROM (new.body, new.search_aliases))
EXECUTE FUNCTION context.index_changed_text();

-- Words of a sensitive text are not suggested for typing errors.
CREATE FUNCTION context.add_vocabulary() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, pg_temp AS $$
BEGIN
  INSERT INTO context.search_vocab (word)
  SELECT l.lexeme
  FROM unnest(NEW.terms) AS l
  WHERE length(l.lexeme) BETWEEN 3 AND 40
    -- Only plain words may reach the helper's tsquery casts.
    AND l.lexeme ~ '^[[:alnum:]]+$'
    AND NOT EXISTS (SELECT 1 FROM context.search_vocab v WHERE v.word = l.lexeme)
    AND NOT EXISTS (SELECT FROM context.records r WHERE r.id = NEW.record_id AND r.sensitive);
  RETURN NULL;
END;
$$;
CREATE TRIGGER add_vocabulary AFTER INSERT OR UPDATE ON context.record_words
FOR EACH ROW EXECUTE FUNCTION context.add_vocabulary();

-- Make the list of words exact again: those of all texts that are not sensitive, also of ones in the trash.
-- shortcut: it reads the words of all texts, and can miss a word that another transaction saves meanwhile. The
-- next save with this word adds it. Count the texts of each word if that is ever too slow.
CREATE FUNCTION context.rebuild_vocabulary() RETURNS void
LANGUAGE sql SET search_path = pg_catalog, pg_temp AS $$
  WITH words AS MATERIALIZED (
    SELECT s.word FROM ts_stat('SELECT t.terms FROM context.record_words t
      JOIN context.records r ON r.id = t.record_id WHERE NOT r.sensitive') s
    WHERE length(s.word) BETWEEN 3 AND 40 AND s.word ~ '^[[:alnum:]]+$'
  ), gone AS (
    DELETE FROM context.search_vocab v WHERE NOT EXISTS (SELECT FROM words w WHERE w.word = v.word)
  )
  INSERT INTO context.search_vocab (word)
  SELECT w.word FROM words w WHERE NOT EXISTS (SELECT FROM context.search_vocab v WHERE v.word = w.word)
$$;

-- search_set_languages makes the same data for all texts.
CREATE FUNCTION context.refresh_preview_passages() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    m context.preview_passages;
BEGIN
    m := context.make_preview_passages(NEW.record_id, NEW.body,
        (SELECT languages FROM context.search_settings));
    IF m.record_id IS NOT NULL THEN
        INSERT INTO context.preview_passages VALUES (m.*)
        ON CONFLICT (record_id) DO UPDATE SET
            languages = excluded.languages, starts = excluded.starts, words = excluded.words;
    ELSIF TG_OP = 'UPDATE' THEN
        DELETE FROM context.preview_passages WHERE record_id = NEW.record_id;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER index_preview_passages AFTER INSERT ON context.record_texts
FOR EACH ROW
WHEN (octet_length(new.body) > 6400)
EXECUTE FUNCTION context.refresh_preview_passages();
CREATE TRIGGER update_preview_passages AFTER UPDATE OF body ON context.record_texts
FOR EACH ROW
WHEN (
  greatest(octet_length(old.body), octet_length(new.body)) > 6400
  AND left(old.body, 25000) IS DISTINCT FROM left(new.body, 25000)
)
EXECUTE FUNCTION context.refresh_preview_passages();

-- The jobs of context.file_text_work. A change of a file adds one. A change of who has access only makes a waiting one
-- due (context.enqueue_parents).

-- Whether these contents are a text that the worker reads. A page holds at most 2 MB.
CREATE FUNCTION context.wants_text(r context.records, v context.record_versions) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT r.archived_at IS NULL AND r.deleted_at IS NULL AND NOT r.sensitive AND v.replaced_at IS NULL
      AND v.kind='file' AND v.checksum IS NOT NULL AND coalesce(v.size_bytes,0)<=2097152
      AND context.is_text_type(v.mime_type)
$$;

CREATE FUNCTION context.queue_file_text() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    file uuid;
BEGIN
    IF TG_TABLE_NAME='records' THEN file := NEW.id; ELSE file := NEW.record_id; END IF;
    -- It also cancels a claim, because its worker reads what was there before.
    INSERT INTO context.file_text_work(record_id)
    SELECT r.id FROM context.records r JOIN context.record_versions v ON v.record_id=r.id AND v.replaced_at IS NULL
    WHERE r.id=file AND context.wants_text(r,v)
    ON CONFLICT (record_id) DO UPDATE SET ready_at=excluded.ready_at,lease=NULL,reader=NULL;
    RETURN NULL;
END;
$$;
CREATE TRIGGER queue_text_of_version AFTER INSERT ON context.record_versions
FOR EACH ROW
WHEN (new.checksum IS NOT NULL)
EXECUTE FUNCTION context.queue_file_text();
-- The claim drops the job of a file that is archived, sensitive or in the trash, so it must come back.
CREATE TRIGGER queue_text_of_record AFTER UPDATE ON context.records
FOR EACH ROW
WHEN (
  new.kind = 'file' AND new.archived_at IS NULL AND new.deleted_at IS NULL AND NOT new.sensitive
  AND (
    old.archived_at IS NOT NULL OR old.deleted_at IS NOT NULL OR old.sensitive
    OR old.space IS DISTINCT FROM new.space
    OR 'no-embed' = any(old.tags) AND NOT 'no-embed' = any(new.tags)
  )
)
EXECUTE FUNCTION context.queue_file_text();

-- Whether a text of this file has to be read, and is not there yet.
CREATE FUNCTION context.lacks_text(file uuid, p_extractor integer) RETURNS boolean
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM context.records r JOIN context.record_versions v ON v.record_id=r.id AND v.replaced_at IS NULL
        WHERE r.id=file AND context.wants_text(r,v)
          AND NOT EXISTS (SELECT FROM context.record_pages p WHERE p.version_id=v.id AND p.extractor=p_extractor))
$$;

-- For whom the worker reads a file: somebody who can edit it. The text is saved unencrypted. So the contents of an
-- encrypted store are read only for semantic search, for somebody who enrolled with files.
CREATE FUNCTION context.file_text_reader(file uuid, p_embeddings boolean) RETURNS uuid
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(CASE WHEN p_embeddings THEN context.embedding_writer(file) END, (
        SELECT u.id FROM context.users u
        WHERE u.enabled AND u.id IN (
            SELECT m.user_id FROM context.record_members m WHERE m.record_id=file
            UNION ALL
            SELECT cm.user_id FROM context.record_circles c JOIN context.circle_members cm ON cm.circle=c.circle
            WHERE c.record_id=file
        ) AND context._account_record_access(file,u.id)>=2 AND EXISTS (
            SELECT FROM context.record_versions v JOIN context.blobs b ON b.sha256=v.checksum
            WHERE v.record_id=file AND v.replaced_at IS NULL AND (b.uri IS NULL OR b.uri LIKE 'blob:%')
        )
        ORDER BY u.id LIMIT 1))
$$;

-- When a worker starts: add a job for every file that has no text and no job, for example after an upgrade.
CREATE FUNCTION mcp.queue_missing_file_texts(p_extractor integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    files uuid[];
BEGIN
    -- Lock all of them before the first job, because a save has the record when it wants the job.
    SELECT array_agg(missing.id) INTO files FROM (
        SELECT r.id FROM context.records r JOIN context.record_versions v ON v.record_id=r.id AND v.replaced_at IS NULL
        WHERE r.kind='file' AND context.wants_text(r,v)
          AND NOT EXISTS (SELECT FROM context.record_pages p WHERE p.version_id=v.id AND p.extractor=p_extractor)
          AND NOT EXISTS (SELECT FROM context.file_text_work w WHERE w.record_id=r.id)
        ORDER BY r.id FOR NO KEY UPDATE OF r) missing;
    INSERT INTO context.file_text_work(record_id) SELECT unnest(files) ON CONFLICT DO NOTHING;
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.queue_missing_file_texts(integer) TO myctx_runtime;

-- Take the next job that is due. No row if there is none. Without a ticket, there was nothing to read: look again.
-- The server hears neither the file nor its name here, only for whom to read.
CREATE FUNCTION mcp.claim_file_text_work(
  p_embeddings boolean, p_extractor integer
) RETURNS TABLE (ticket uuid, reader uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    file uuid;
    -- As a variable, because a condition with clock_timestamp() cannot use the index.
    cutoff timestamptz := clock_timestamp();
BEGIN
    SELECT w.record_id INTO file FROM context.file_text_work w WHERE w.ready_at<=cutoff
    ORDER BY w.ready_at,w.record_id LIMIT 1 FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN RETURN; END IF;
    IF context.lacks_text(file,p_extractor) THEN
        reader := context.file_text_reader(file,p_embeddings);
        ticket := CASE WHEN reader IS NOT NULL THEN gen_random_uuid() END;
        -- If nobody may have it read now, a change of access usually makes the job due. The day is for all other cases.
        UPDATE context.file_text_work w SET lease=ticket,reader=claim_file_text_work.reader,
            ready_at=clock_timestamp()+CASE WHEN ticket IS NULL THEN interval '1 day' ELSE interval '5 minutes' END
        WHERE w.record_id=file;
    ELSE
        DELETE FROM context.file_text_work w WHERE w.record_id=file;
    END IF;
    RETURN NEXT;
END;
$$;
GRANT EXECUTE ON FUNCTION mcp.claim_file_text_work(boolean, integer) TO myctx_runtime;

-- Without retry_seconds the text is saved. A job that changed meanwhile has another lease or none, and stays.
CREATE FUNCTION mcp.finish_file_text_work(ticket uuid, retry_seconds integer) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM context.file_text_work WHERE lease=ticket AND retry_seconds IS NULL;
    UPDATE context.file_text_work SET ready_at=clock_timestamp()+make_interval(secs=>retry_seconds),lease=NULL,reader=NULL
    WHERE lease=ticket;
$$;
GRANT EXECUTE ON FUNCTION mcp.finish_file_text_work(uuid, integer) TO myctx_runtime;

-- The file of a claim, only for the worker and the person it reads for. Not if the text may no longer be read since the
-- claim, for example because the file became sensitive.
CREATE FUNCTION context.file_text_work_record(ticket uuid, p_embeddings boolean) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT w.record_id FROM context.file_text_work w
    WHERE w.lease=ticket AND current_setting('myctx.actor',true)='file-worker'
      AND w.reader=context._acting_enabled_user_id() AND context.has_scope('context:read')
      AND context.my_record_access(w.record_id)>=2
      AND EXISTS (SELECT FROM context.records r JOIN context.record_versions v ON v.record_id=r.id AND v.replaced_at IS NULL
        WHERE r.id=w.record_id AND context.wants_text(r,v))
      AND context.file_text_reader(w.record_id,p_embeddings)=w.reader
$$;
GRANT EXECUTE ON FUNCTION context.file_text_work_record(uuid, boolean) TO myctx_request;
