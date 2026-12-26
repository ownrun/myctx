-- What a search can find. It never returns more than its caller can read.

-- Load pg_trgm. Functions with a similarity threshold cannot be created without it.
DO $$ BEGIN PERFORM public.similarity('', ''); END $$;

-- Direct SQL callers still receive fully rendered snippets in rank order.
CREATE FUNCTION context.search(
  p_query text DEFAULT NULL::text, p_space text DEFAULT NULL::text, p_tags text[] DEFAULT NULL::text[],
  p_include_archived boolean DEFAULT FALSE, p_limit integer DEFAULT 10
) RETURNS TABLE (
  id uuid,
  space text,
  title text,
  snippet text,
  tags text[],
  external_key text,
  starts_on timestamp with time zone,
  ends_on timestamp with time zone,
  version integer,
  updated_at timestamp with time zone,
  updated_by text,
  score double precision,
  match_type text
)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT i.id,i.space,i.title,
           CASE WHEN w.query_terms IS NULL THEN left(regexp_replace(i.body,'\s+',' ','g'),240)
                ELSE context.document_headline(i.body,w.query_terms::tsquery,
                    (SELECT languages FROM context.search_settings),b.passages)
           END,i.tags,i.external_key,i.starts_on,i.ends_on,i.version,i.updated_at,
           context.person_name(i.updated_by),w.relevance,w.match_kind
    FROM context.keyword_window(p_query,nullif(lower(btrim(p_space)),''),
        (SELECT array_agg(DISTINCT lower(btrim(t))) FROM unnest(p_tags) t WHERE btrim(t)<>''),
        p_include_archived,coalesce(p_limit,10),NULL,false,false,NULL,NULL,false,1,
        p_query !~* '"|(^|\s)(-|or(\s|$))','relevance') WITH ORDINALITY w
    JOIN context.documents i ON i.id=w.doc_id
    LEFT JOIN LATERAL (
        SELECT m AS passages FROM context.preview_passages m
        WHERE m.document_id=i.id AND w.query_terms IS NOT NULL LIMIT 1
    ) b ON true
    ORDER BY w.ordinality
$$;
GRANT EXECUTE ON FUNCTION context.search(text, text, text[], boolean, integer) TO myctx_user;

CREATE FUNCTION context.search_norm(p_text text) RETURNS text
LANGUAGE sql STABLE PARALLEL SAFE SET search_path = pg_catalog, public, pg_temp AS $$
  SELECT btrim(regexp_replace(lower(public.unaccent(COALESCE(p_text, ''))), '[^[:alnum:]]+', ' ', 'g'));
$$;
GRANT EXECUTE ON FUNCTION context.search_norm(text) TO myctx_user;
COMMENT ON FUNCTION context.search_norm(text) IS
'Changing normalization requires rebuilding context.documents.search_tsv, context.title_terms and vault.file_terms.';

CREATE FUNCTION context.search_set_languages(p_languages regconfig[]) RETURNS bigint
LANGUAGE plpgsql SET search_path = pg_catalog, context, pg_temp AS $$
DECLARE
  v_documents BIGINT;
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
      LOCK TABLE context.documents IN EXCLUSIVE MODE;
      LOCK TABLE vault.file_pages, vault.secrets, context.embedding_work IN EXCLUSIVE MODE NOWAIT;
      EXIT;
    EXCEPTION WHEN lock_not_available THEN
      IF v_limit > '0' AND clock_timestamp() >= v_start + v_limit THEN RAISE; END IF;
    END;
    PERFORM pg_sleep(0.05);
  END LOOP;
  UPDATE context.search_settings SET languages = p_languages;

  -- Rewrites search_tsv only: trg_documents_before_write sees no meaningful change (version,
  -- updated_at and the audit log stay untouched) and trg_documents_search_vocab_update refills the
  -- vocabulary.
  TRUNCATE context.search_vocab;
  UPDATE context.documents SET search_tsv = context.search_vector(title, tags || search_aliases, body);
  GET DIAGNOSTICS v_documents = ROW_COUNT;
  UPDATE vault.file_pages SET terms = context.page_vector(body);
  UPDATE vault.field_terms SET terms = context.page_vector(name);
  UPDATE context.title_terms t SET terms = context.page_vector(d.title) || $t$' ':1$t$
    FROM context.documents d WHERE d.id = t.document_id;
  RETURN v_documents;
END;
$$;

CREATE FUNCTION context.search_vector(p_title text, p_tags text[], p_body text) RETURNS tsvector
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, context, pg_temp AS $$
DECLARE
  v_title TEXT := context.search_norm(p_title);
  v_body  TEXT := context.search_norm(left(p_body, 250000));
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
GRANT EXECUTE ON FUNCTION context.search_vector(text, text[], text) TO myctx_user;

-- A document body is supplied by the caller under document RLS. Stop at
-- the first language with a highlight and evaluate ts_headline only once
-- per language. Keep the original fallback and whitespace handling.
CREATE FUNCTION context.search_headline(body text, terms tsquery, languages regconfig[]) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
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
GRANT EXECUTE ON FUNCTION context.search_headline(text, tsquery, regconfig[]) TO myctx_user;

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
GRANT EXECUTE ON FUNCTION context.preview_window(text, tsquery, regconfig[], context.preview_passages)
TO myctx_user;

CREATE FUNCTION context.document_headline(
  body text, terms tsquery, configs regconfig[], m context.preview_passages
) RETURNS text
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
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
GRANT EXECUTE ON FUNCTION context.document_headline(text, tsquery, regconfig[], context.preview_passages)
TO myctx_user;

-- Resolve the caller's live read grants inside one statement. Only the
-- owner can pass a prefiltered set into the internal target probes.
CREATE FUNCTION context._keyword_targets(
  q text, include_secrets boolean, ver integer, docs uuid[], ordinary boolean
) RETURNS TABLE (doc uuid, kind text, file_id uuid, label text, page integer, extractor integer)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    needle text := context.search_norm(q);
    literal text := lower(btrim(q));
    query tsquery := context.page_query(q);
BEGIN
    IF needle='' OR coalesce(cardinality(docs),0)=0 THEN RETURN; END IF;
    IF literal !~ '^"[^"]+"$' AND literal ~ '(^|[[:space:]])(-[^[:space:]]|or([[:space:]]|$))' THEN RETURN;
    END IF;
    IF include_secrets THEN
        RETURN QUERY SELECT t.doc,t.kind,t.file_id,t.label,t.page,NULL::integer
            FROM context._protected_in_scope(needle,query,ver,docs) t;
    END IF;
    IF ordinary IS NOT TRUE THEN RETURN; END IF;

    RETURN QUERY
    WITH files AS MATERIALIZED (
        SELECT f.id,f.document_id,f.filename,n.filename AS normalized,n.description,f.checksum
        FROM vault.files f JOIN vault.file_terms n ON n.file_id=f.id
        WHERE f.document_id IN (SELECT unnest(docs)) AND f.archived_at IS NULL AND NOT f.is_secret
    ), hits AS (
        SELECT DISTINCT ON (p.file_id) p.file_id,p.page_no,p.extractor
        FROM vault.file_pages p JOIN files f ON f.id=p.file_id AND f.checksum=p.checksum
        WHERE p.terms @@ query AND p.extractor IN (ver,2)
          AND context._page_read_cost(p.file_id)
        ORDER BY p.file_id,p.extractor,p.page_no
    )
    SELECT f.document_id,'file'::text,f.id,f.filename,hit.page_no,hit.extractor
    FROM files f LEFT JOIN hits hit ON hit.file_id=f.id
    WHERE strpos(f.normalized,needle)>0 OR strpos(f.description,needle)>0 OR hit.page_no IS NOT NULL;
END;
$$;

-- This entry point accepts filters only, never a permission list. It
-- returns rank metadata, discoverable protected names and ordinary file
-- references. Body text, ordinary filenames and excerpts stay behind RLS.
CREATE FUNCTION context.keyword_window(
  q text, space_filter text, required_tags text[], archived boolean, requested integer, days integer, overdue
  boolean, console_window boolean, origin text, source_prefix text, include_secrets boolean, ver integer,
  plain boolean, sort_order text
) RETURNS TABLE (
  doc_id uuid,
  query_terms text,
  relevance double precision,
  match_kind text,
  evidence jsonb,
  exact boolean,
  my_level smallint,
  access_us bigint
)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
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
GRANT EXECUTE ON FUNCTION context.keyword_window(
  text, text, text[], boolean, integer, integer, boolean, boolean, text, text, boolean, integer, boolean, text
)
TO myctx_user;

-- Fetch ordinary names and excerpts for the result window only. The
-- caller's role, document access, current file and page policies still
-- apply even if somebody passes invented hints to this invoker function.
-- Extraction can change page text without changing the file checksum
-- between ranking and the deferred read. Omit a stale passage.
CREATE FUNCTION context.keyword_evidence(doc uuid, hints jsonb, q text, ver integer) RETURNS jsonb
LANGUAGE plpgsql STABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    query tsquery;
    needle text := nullif(context.search_norm(q),'');
    matches jsonb;
BEGIN
    IF NOT (hints @> '[{"kind":"file"}]') THEN RETURN hints; END IF;
    IF NOT (has_schema_privilege(current_user,'vault','USAGE') AND
        context.has_scope('vault:read') AND context.has_scope('context:read')) THEN RETURN NULL; END IF;
    query := context.page_query(q);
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
           'excerpt',context.page_excerpt(p.body,q,p.sections)))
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
        SELECT extractor,page_no,body,sections FROM vault.file_pages
        WHERE file_id=f.id AND checksum=f.checksum AND extractor=refs.ext
          AND page_no=refs.pg AND terms @@ query LIMIT 1
    ) p ON true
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
GRANT EXECUTE ON FUNCTION context.keyword_evidence(uuid, jsonb, text, integer) TO myctx_user;

-- Only the owner can supply the live readable set. A word outside the
-- requested filters still counts as correctly spelled if it is readable.
CREATE FUNCTION context._expand_readable(p_word text, readable uuid[]) RETURNS TABLE (word text, weight real)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp SET "pg_trgm.similarity_threshold" = '0.4' AS $$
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
$$;

-- The keyword window has already resolved live grants and filters. Keep these inputs private.
CREATE FUNCTION context._rank_keywords(
  p_query text, p_limit integer, p_eligible uuid[], p_readable uuid[]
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
$$;

-- Resolve all ordinary attachment hints on a page in one invoker query.
-- The transaction flag selects the batch parent policy only inside this
-- function. The IDs are lookup keys, never evidence of authorization.
CREATE FUNCTION context.search_ordinary_files(
  ids uuid[]
) RETURNS TABLE (id uuid, document_id uuid, filename text)
LANGUAGE plpgsql STABLE STRICT SET search_path = pg_catalog, pg_temp AS $$
DECLARE previous text := current_setting('myctx.keyword_search',true);
BEGIN
    IF NOT (has_schema_privilege(current_user,'vault','USAGE')
        AND context.has_scope('context:read') AND context.has_scope('vault:read')) THEN
        RETURN;
    END IF;
    PERFORM set_config('myctx.keyword_search','on',true);
    RETURN QUERY SELECT f.id,f.document_id,f.filename FROM vault.files f
    WHERE f.id=ANY(ids) AND NOT f.is_secret AND f.archived_at IS NULL;
    PERFORM set_config('myctx.keyword_search',coalesce(previous,''),true);
END;
$$;
GRANT EXECUTE ON FUNCTION context.search_ordinary_files(uuid[]) TO myctx_user;

-- Long page text is stored outside the table, so a full scan looks almost
-- free to the planner. Always true: the declared cost of reading a page
-- makes the trigram index win. PL/pgSQL keeps the call from being inlined.
CREATE FUNCTION context._page_read_cost(file_id uuid) RETURNS boolean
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
GRANT EXECUTE ON FUNCTION context.page_query(text) TO myctx_vault;

-- The same without prepared sections.
CREATE FUNCTION context.page_excerpt(body text, q text) RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT context.page_excerpt(body,q,NULL)
$$;
GRANT EXECUTE ON FUNCTION context.page_excerpt(text, text) TO myctx_vault;

CREATE FUNCTION context._protected_in_scope(
  needle text, query tsquery, ver integer, docs uuid[]
) RETURNS TABLE (doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  WITH visible AS MATERIALIZED (
    SELECT i.id FROM context.documents i WHERE i.archived_at IS NULL
      AND i.id IN (SELECT unnest(docs))
  ), protected AS MATERIALIZED (
    SELECT f.document_id,f.id,f.filename,n.filename AS normalized,f.checksum,
      context.search_target_kind(f.document_id,f.id,f.filename,1)='secret_file' AS can_search
    FROM vault.files f JOIN vault.file_terms n ON n.file_id=f.id JOIN visible d ON d.id=f.document_id
    WHERE f.is_secret AND f.archived_at IS NULL
  ), configs AS (
    SELECT 'simple'::regconfig AS cfg UNION SELECT unnest(languages) FROM context.search_settings
  ), asked AS MATERIALIZED (
    -- The name must supply a word that no language ignores.
    SELECT string_agg(DISTINCT quote_literal(l.lexeme),' | ')::tsquery AS any_word
    FROM unnest(string_to_array(needle,' ')) w CROSS JOIN configs
    CROSS JOIN LATERAL unnest(to_tsvector(cfg,w)) l
    WHERE NOT EXISTS (SELECT FROM configs c WHERE to_tsvector(c.cfg,w)=''::tsvector)
  )
  SELECT d.id,'secret_field'::text,NULL::uuid,n.name,NULL::integer,NULL::text
  FROM visible d JOIN vault.field_terms n ON n.document_id=d.id
  JOIN context.title_terms t ON t.document_id=d.id
  WHERE strpos(n.normalized,needle)>0
     OR (n.terms @@ (SELECT any_word FROM asked) AND (t.terms||n.terms) @@ query)
  UNION ALL
  SELECT f.document_id,'secret_file',f.id,f.filename,hit.page,NULL::text
  FROM protected f LEFT JOIN LATERAL (
    SELECT CASE WHEN p.extractor=ver THEN p.page_no END AS page, true AS found
    FROM vault.file_pages p WHERE f.can_search AND p.file_id=f.id AND p.checksum=f.checksum
      AND p.extractor IN (ver,2) AND p.terms @@ query
    ORDER BY p.extractor,p.page_no LIMIT 1
  ) hit ON true
  WHERE hit.found OR strpos(f.normalized,needle)>0
$$;

-- Servers from before this migration keep calling the old form.
CREATE FUNCTION context.page_excerpt(body text, q text, sections tsvector[]) RETURNS text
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
GRANT EXECUTE ON FUNCTION context.page_excerpt(text, text, tsvector[]) TO myctx_vault;

-- context.search_settings
GRANT SELECT ON context.search_settings TO myctx_user;
CREATE POLICY rls_search_settings_select ON context.search_settings FOR SELECT
USING (TRUE);

-- context.search_vocab has row security and no policy, so only its owner can use it.

-- context.title_terms
GRANT SELECT ON context.title_terms TO myctx_user;
CREATE POLICY read_titles ON context.title_terms FOR SELECT
USING (document_id IN (SELECT context.search_readable_documents()));

-- vault.file_terms
GRANT SELECT ON vault.file_terms TO myctx_vault;
CREATE POLICY read_file_terms ON vault.file_terms FOR SELECT
USING (file_id IN (
  SELECT id FROM vault.files
  WHERE NOT is_secret
));

-- vault.field_terms has row security and no policy, so only its owner can use it.

-- context.preview_passages
GRANT SELECT ON context.preview_passages TO myctx_user;
CREATE POLICY maintain_passages ON context.preview_passages TO context
USING (TRUE);
CREATE POLICY read_passages ON context.preview_passages FOR SELECT
USING (EXISTS (
  SELECT FROM context.documents d
  WHERE d.id = preview_passages.document_id
));

CREATE FUNCTION context.trg_documents_search_vocab() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, context, pg_temp AS $$
BEGIN
  INSERT INTO context.search_vocab (word)
  SELECT l.lexeme
  FROM unnest(NEW.search_tsv) AS l
  WHERE length(l.lexeme) BETWEEN 3 AND 40
    -- search_tsv can be written directly by an UPDATE that leaves title, tags and body alone;
    -- only plain words may reach the helper's tsquery casts.
    AND l.lexeme ~ '^[[:alnum:]]+$'
    AND NOT EXISTS (SELECT 1 FROM context.search_vocab v WHERE v.word = l.lexeme);
  RETURN NULL;
END;
$$;
CREATE TRIGGER trg_documents_search_vocab_insert AFTER INSERT ON context.documents
FOR EACH ROW EXECUTE FUNCTION context.trg_documents_search_vocab();
CREATE TRIGGER trg_documents_search_vocab_update AFTER UPDATE ON context.documents
FOR EACH ROW
WHEN (new.search_tsv IS DISTINCT FROM old.search_tsv)
EXECUTE FUNCTION context.trg_documents_search_vocab();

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
CREATE TRIGGER index_preview_passages AFTER INSERT OR UPDATE OF search_tsv ON context.documents
FOR EACH ROW
WHEN (octet_length(new.body) > 6400)
EXECUTE FUNCTION context.refresh_preview_passages();
CREATE TRIGGER update_preview_passages AFTER UPDATE OF body ON context.documents
FOR EACH ROW
WHEN (
  greatest(octet_length(old.body), octet_length(new.body)) > 6400
  AND left(old.body, 25000) IS DISTINCT FROM left(new.body, 25000)
)
EXECUTE FUNCTION context.refresh_preview_passages();

CREATE FUNCTION context.update_title_terms() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO context.title_terms(document_id,normalized,terms)
    VALUES (NEW.id,context.search_norm(NEW.title),context.page_vector(NEW.title)||$t$' ':1$t$)
    ON CONFLICT (document_id) DO UPDATE SET normalized=excluded.normalized,terms=excluded.terms;
    RETURN NULL;
END;
$$;
CREATE TRIGGER insert_title_terms AFTER INSERT ON context.documents
FOR EACH ROW EXECUTE FUNCTION context.update_title_terms();
CREATE TRIGGER change_title_terms AFTER UPDATE ON context.documents
FOR EACH ROW
WHEN (new.title IS DISTINCT FROM old.title)
EXECUTE FUNCTION context.update_title_terms();

CREATE FUNCTION vault.update_file_terms() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO vault.file_terms(file_id,filename,description)
    VALUES (NEW.id,context.search_norm(NEW.filename),context.search_norm(NEW.description))
    ON CONFLICT (file_id) DO UPDATE SET filename=excluded.filename,description=excluded.description;
    RETURN NULL;
END;
$$;
CREATE TRIGGER insert_file_terms AFTER INSERT ON vault.files
FOR EACH ROW EXECUTE FUNCTION vault.update_file_terms();
CREATE TRIGGER change_file_terms AFTER UPDATE ON vault.files
FOR EACH ROW
WHEN (new.filename IS DISTINCT FROM old.filename OR new.description IS DISTINCT FROM old.description)
EXECUTE FUNCTION vault.update_file_terms();

CREATE FUNCTION vault.update_field_terms() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM vault.field_terms WHERE document_id=NEW.document_id AND NOT (NEW.data ? name);
    INSERT INTO vault.field_terms(document_id,name,normalized,terms)
        SELECT NEW.document_id,k,context.search_norm(k),context.page_vector(k)
        FROM jsonb_object_keys(NEW.data) k
        WHERE NOT EXISTS (SELECT FROM vault.field_terms WHERE document_id=NEW.document_id AND name=k);
    RETURN NULL;
END;
$$;
CREATE TRIGGER update_field_terms AFTER INSERT OR UPDATE OF data ON vault.secrets
FOR EACH ROW EXECUTE FUNCTION vault.update_field_terms();
