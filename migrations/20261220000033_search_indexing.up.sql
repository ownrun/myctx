-- Maintain derived text separately. Backfill must not change record versions,
-- audit history or user content. Both tables follow their source's live RLS.
CREATE TABLE context.title_terms (
    document_id uuid PRIMARY KEY REFERENCES context.documents(id) ON DELETE CASCADE,
    normalized text NOT NULL,
    words tsvector GENERATED ALWAYS AS (to_tsvector('simple'::regconfig,normalized)) STORED
);
ALTER TABLE context.title_terms ENABLE ROW LEVEL SECURITY;
CREATE POLICY read_titles ON context.title_terms FOR SELECT USING (
    document_id IN (SELECT context.search_readable_documents())
);
CREATE TABLE vault.file_terms (
    file_id uuid PRIMARY KEY REFERENCES vault.files(id) ON DELETE CASCADE,
    filename text NOT NULL,
    description text NOT NULL
);
ALTER TABLE vault.file_terms ENABLE ROW LEVEL SECURITY;
CREATE POLICY read_file_terms ON vault.file_terms FOR SELECT USING (
    file_id IN (SELECT id FROM vault.files WHERE NOT is_secret)
);

CREATE FUNCTION context.update_title_terms() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    INSERT INTO context.title_terms(document_id,normalized)
    VALUES (NEW.id,context.search_norm(NEW.title))
    ON CONFLICT (document_id) DO UPDATE SET normalized=excluded.normalized;
    RETURN NULL;
END;
$$;
CREATE FUNCTION vault.update_file_terms() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    INSERT INTO vault.file_terms(file_id,filename,description)
    VALUES (NEW.id,context.search_norm(NEW.filename),context.search_norm(NEW.description))
    ON CONFLICT (file_id) DO UPDATE SET filename=excluded.filename,description=excluded.description;
    RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION context.update_title_terms(),vault.update_file_terms() FROM PUBLIC;
CREATE TRIGGER insert_title_terms AFTER INSERT ON context.documents
    FOR EACH ROW EXECUTE FUNCTION context.update_title_terms();
CREATE TRIGGER change_title_terms AFTER UPDATE ON context.documents
    FOR EACH ROW WHEN (NEW.title IS DISTINCT FROM OLD.title)
    EXECUTE FUNCTION context.update_title_terms();
CREATE TRIGGER insert_file_terms AFTER INSERT ON vault.files
    FOR EACH ROW EXECUTE FUNCTION vault.update_file_terms();
CREATE TRIGGER change_file_terms AFTER UPDATE ON vault.files
    FOR EACH ROW WHEN (NEW.filename IS DISTINCT FROM OLD.filename OR NEW.description IS DISTINCT FROM OLD.description)
    EXECUTE FUNCTION vault.update_file_terms();

INSERT INTO context.title_terms(document_id,normalized)
    SELECT id,context.search_norm(title) FROM context.documents;
INSERT INTO vault.file_terms(file_id,filename,description)
    SELECT id,context.search_norm(filename),context.search_norm(description) FROM vault.files;

CREATE OR REPLACE FUNCTION context.search_protected_targets(needle text, literal text, ver integer, docs uuid[])
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH visible AS MATERIALIZED (
    SELECT i.id FROM context.documents i WHERE i.archived_at IS NULL
      AND (docs IS NULL OR i.id=ANY(docs))
      AND i.id IN (SELECT context.search_readable_documents())
  ), protected AS MATERIALIZED (
    SELECT f.document_id,f.id,f.filename,n.filename AS normalized,f.checksum,
      context.search_target_kind(f.document_id,f.id,f.filename,1)='secret_file' AS can_search
    FROM vault.files f JOIN vault.file_terms n ON n.file_id=f.id JOIN visible d ON d.id=f.document_id
    WHERE f.is_secret AND f.archived_at IS NULL
  )
  SELECT d.id,'secret_field'::text,NULL::uuid,k,NULL::integer,NULL::text
  FROM visible d JOIN vault.secrets s ON s.document_id=d.id
  CROSS JOIN LATERAL jsonb_object_keys(s.data) AS k
  WHERE strpos(context.search_norm(k),needle)>0
  UNION ALL
  SELECT f.document_id,'secret_file',f.id,f.filename,hit.page,NULL::text
  FROM protected f LEFT JOIN LATERAL (
    SELECT CASE WHEN p.extractor=ver THEN p.page_no END AS page, true AS found
    FROM vault.file_pages p WHERE f.can_search AND p.file_id=f.id AND p.checksum=f.checksum
      AND p.extractor IN (ver,2) AND strpos(lower(p.body),literal)>0
    ORDER BY p.extractor,p.page_no LIMIT 1
  ) hit ON true
  WHERE hit.found OR strpos(f.normalized,needle)>0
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
      SELECT f.id,f.document_id,f.filename,n.filename AS normalized,n.description,f.checksum
      FROM vault.files f JOIN vault.file_terms n ON n.file_id=f.id JOIN context.documents i ON i.id=f.document_id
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
    WHERE strpos(f.normalized,needle)>0
       OR strpos(f.description,needle)>0 OR hit.excerpt IS NOT NULL;
  END IF;
END;
$$;

-- A supplied list only narrows the scope under RLS. Filter the body
-- candidates before computing ranks and taking the relevance window.
-- A NULL limit lets an explicit sort choose its own winners.
CREATE FUNCTION context.rank_search(p_query text, p_space text, p_tags text[],
                                          p_include_archived boolean, p_limit integer, p_eligible uuid[])
RETURNS TABLE(id uuid, terms tsquery, score double precision, match_type text)
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'context', 'public', 'pg_catalog'
AS $function$
DECLARE
  v_query TEXT := NULLIF(btrim(COALESCE(p_query, '')), '');
  v_space TEXT := NULLIF(lower(btrim(COALESCE(p_space, ''))), '');
  v_tags  TEXT[];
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
  IF p_tags IS NOT NULL AND cardinality(p_tags) > 0 THEN
    v_tags := NULLIF(ARRAY(SELECT DISTINCT lower(btrim(t)) FROM unnest(p_tags) AS t WHERE btrim(t) <> ''), '{}'::TEXT[]);
  END IF;

  IF v_query IS NULL THEN
    RETURN QUERY
    SELECT
      i.id, NULL::tsquery, 1.0::DOUBLE PRECISION, 'filter'::TEXT
    FROM context.documents i
    WHERE (p_eligible IS NULL OR i.id IN (SELECT unnest(p_eligible)))
      AND (p_include_archived OR i.archived_at IS NULL)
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
    WHERE (p_eligible IS NULL OR i.id IN (SELECT unnest(p_eligible)))
      AND (p_include_archived OR i.archived_at IS NULL)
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

REVOKE ALL ON FUNCTION context.rank_search(text,text,text[],boolean,integer,uuid[]) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.search_candidates(p_query text, p_space text, p_tags text[],
    p_include_archived boolean, p_limit integer)
RETURNS TABLE(id uuid, terms tsquery, score double precision, match_type text)
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT * FROM context.rank_search(p_query,p_space,p_tags,p_include_archived,coalesce(p_limit,10),NULL)
$$;

COMMENT ON FUNCTION context.search_norm(text) IS
    'Changing normalization requires rebuilding context.documents.search_tsv, context.title_terms and vault.file_terms.';

-- A job is one dirty parent per profile, regardless of how many pages were
-- uploaded. Only IDs and scheduling metadata are durable. Workers still
-- select the exact missing inputs in the enrolling user's transaction.
CREATE TABLE context.embedding_work (
    profile text NOT NULL,
    document_id uuid NOT NULL REFERENCES context.documents(id) ON DELETE CASCADE,
    ready_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lease uuid UNIQUE,
    writer uuid,
    PRIMARY KEY (profile,document_id)
);
CREATE INDEX embedding_work_ready ON context.embedding_work(profile,ready_at,document_id);
CREATE INDEX embedding_work_parent ON context.embedding_work(document_id);
ALTER TABLE context.embedding_work ENABLE ROW LEVEL SECURITY;

-- Track the shape of each backfill, including the unregistered default.
CREATE TABLE context.embedding_queue_state (
    profile text PRIMARY KEY,
    model text NOT NULL,
    protected boolean NOT NULL,
    extractors integer[] NOT NULL,
    last_seen timestamptz NOT NULL DEFAULT '-infinity'
);
ALTER TABLE context.embedding_queue_state ENABLE ROW LEVEL SECURITY;

-- A batch can touch many pages of one document, or many documents. Always
-- acquire queue rows in the same order as the initial profile backfill.
CREATE FUNCTION context.enqueue_parents(parents uuid[]) RETURNS void
LANGUAGE sql SET search_path=pg_catalog,pg_temp AS $$
    INSERT INTO context.embedding_work(profile,document_id)
    SELECT profile,doc FROM (
        SELECT name AS profile FROM context.embedding_models WHERE state<>'retired'
        UNION ALL SELECT 'default' WHERE NOT EXISTS (SELECT FROM context.embedding_models)
    ) profiles CROSS JOIN (SELECT DISTINCT unnest(parents) AS doc) docs
    WHERE EXISTS (SELECT FROM context.embedding_users)
    ORDER BY profile,doc
    ON CONFLICT (profile,document_id) DO UPDATE
        SET ready_at=excluded.ready_at,lease=NULL,writer=NULL
$$;

CREATE FUNCTION context.queue_embedding() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF TG_TABLE_NAME='secrets' AND TG_OP='UPDATE' THEN
        IF OLD.data ?& ARRAY(SELECT jsonb_object_keys(NEW.data)) THEN RETURN NULL; END IF;
    END IF;
    IF TG_TABLE_NAME='documents' THEN
        PERFORM context.enqueue_parents(ARRAY[NEW.id]);
    ELSIF TG_TABLE_NAME='file_pages' THEN
        PERFORM context.enqueue_parents(ARRAY(
            SELECT DISTINCT f.document_id FROM changed_pages p JOIN vault.files f ON f.id=p.file_id
        ));
    ELSE
        PERFORM context.enqueue_parents(ARRAY[NEW.document_id]);
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER queue_new_document AFTER INSERT ON context.documents
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_changed_document AFTER UPDATE ON context.documents
    FOR EACH ROW WHEN (OLD.title IS DISTINCT FROM NEW.title OR OLD.body IS DISTINCT FROM NEW.body
      OR OLD.space IS DISTINCT FROM NEW.space OR OLD.archived_at IS DISTINCT FROM NEW.archived_at
      OR ('no-embed'=ANY(OLD.tags)) IS DISTINCT FROM ('no-embed'=ANY(NEW.tags)))
    EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_file AFTER INSERT OR UPDATE OF filename,checksum,is_secret,document_id,archived_at ON vault.files
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_page AFTER INSERT ON vault.file_pages
    REFERENCING NEW TABLE AS changed_pages FOR EACH STATEMENT EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_page_update AFTER UPDATE ON vault.file_pages
    REFERENCING NEW TABLE AS changed_pages FOR EACH STATEMENT EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_new_keys AFTER INSERT ON vault.secrets
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_changed_keys AFTER UPDATE ON vault.secrets
    FOR EACH ROW
    EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_document_writer AFTER INSERT OR UPDATE ON context.document_members
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();
CREATE TRIGGER queue_document_circle AFTER INSERT OR UPDATE ON context.document_circles
    FOR EACH ROW EXECUTE FUNCTION context.queue_embedding();

-- Enrollment and membership changes are local to spaces and grant links.
-- A writer can gain document access via a different circle from its space.
CREATE FUNCTION context.reset_embedding_queue() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    member uuid;
    affected text;
BEGIN
    IF TG_TABLE_NAME='embedding_models' THEN
        DELETE FROM context.embedding_queue_state WHERE profile=NEW.name;
        DELETE FROM context.embedding_work w WHERE NOT EXISTS (
            SELECT FROM context.embedding_models m WHERE m.name=w.profile AND m.state<>'retired'
        );
        RETURN NULL;
    ELSIF TG_TABLE_NAME='users' THEN
        member := NEW.id;
    ELSIF TG_TABLE_NAME='embedding_users' THEN
        member := NEW.user_id;
    ELSIF TG_TABLE_NAME='circles' THEN
        affected := NEW.name;
    ELSE
        affected := NEW.circle;
        IF TG_TABLE_NAME='circle_members' THEN
            IF context.role_rank(NEW.role)<2 OR NOT EXISTS (
                SELECT FROM context.embedding_users WHERE user_id=NEW.user_id
            ) THEN RETURN NULL; END IF;
        END IF;
    END IF;
    IF member IS NOT NULL THEN
        PERFORM context.enqueue_parents(ARRAY(
            SELECT d.id FROM context.documents d
            WHERE NOT ('no-embed'=ANY(d.tags)) AND d.space IN (
                SELECT u.username FROM context.users u JOIN context.embedding_users e ON e.user_id=u.id
                  WHERE u.id=member AND u.enabled
                UNION ALL
                SELECT m.circle FROM context.circle_members m JOIN context.embedding_circles e USING(circle)
                  WHERE m.user_id=member AND context.role_rank(m.role)>=2
                    AND EXISTS (SELECT FROM context.embedding_users WHERE user_id=member)
            )
        ));
    ELSE
        PERFORM context.enqueue_parents(ARRAY(
            SELECT d.id FROM context.documents d
            WHERE d.space=affected AND NOT ('no-embed'=ANY(d.tags))
              AND EXISTS (SELECT FROM context.embedding_circles WHERE circle=affected)
            UNION ALL
            SELECT l.document_id FROM context.document_circles l JOIN context.documents d ON d.id=l.document_id
            WHERE TG_TABLE_NAME<>'embedding_circles' AND l.circle=affected AND context.role_rank(l.access)>=2
              AND d.space<>affected AND NOT ('no-embed'=ANY(d.tags))
              AND d.space IN (SELECT circle FROM context.embedding_circles)
        ));
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER queue_model AFTER INSERT ON context.embedding_models
    FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_retirement AFTER UPDATE OF state ON context.embedding_models
    FOR EACH ROW WHEN (OLD.state='retired' OR NEW.state='retired')
    EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_user_enrollment AFTER INSERT OR UPDATE ON context.embedding_users
    FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_circle_enrollment AFTER INSERT OR UPDATE ON context.embedding_circles
    FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_circle_writer AFTER INSERT OR UPDATE ON context.circle_members
    FOR EACH ROW EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_enable_user AFTER UPDATE OF enabled ON context.users
    FOR EACH ROW WHEN (NEW.enabled AND NOT OLD.enabled) EXECUTE FUNCTION context.reset_embedding_queue();
CREATE TRIGGER queue_restore_circle AFTER UPDATE OF archived_at ON context.circles
    FOR EACH ROW WHEN (NEW.archived_at IS NULL AND OLD.archived_at IS NOT NULL)
    EXECUTE FUNCTION context.reset_embedding_queue();

-- Both kinds of input are shared across writers. A file-enabled writer
-- covers the widest set. Charging a different writer cannot change the
-- document's billing account.
CREATE FUNCTION context.embedding_writer(doc uuid) RETURNS uuid
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT u.id FROM context.documents d
    JOIN LATERAL (
        SELECT id AS user_id,true AS files FROM context.users WHERE username=d.space
        UNION ALL
        SELECT cm.user_id,c.include_files FROM context.embedding_circles c
        JOIN context.circles g ON g.name=c.circle AND g.archived_at IS NULL
        JOIN context.circle_members cm ON cm.circle=c.circle AND context.role_rank(cm.role)>=2
        WHERE c.circle=d.space
    ) candidate ON true
    JOIN context.users u ON u.id=candidate.user_id AND u.enabled
    JOIN context.embedding_users e ON e.user_id=u.id
    WHERE d.id=doc AND NOT ('no-embed'=ANY(d.tags))
      AND context._account_document_access(d.id,u.id)>=2
    ORDER BY (candidate.files AND e.include_files) DESC,u.id LIMIT 1
$$;
REVOKE ALL ON FUNCTION context.enqueue_parents(uuid[]),context.embedding_writer(uuid) FROM PUBLIC;

-- The login receives an opaque lease and eligible worker identities only.
-- Neither a document ID nor any content leaves the capability transaction.
CREATE FUNCTION mcp.claim_embedding_work(p_profile text,p_model text,p_local boolean,
    p_protected boolean,p_extractors integer[])
RETURNS TABLE(ticket uuid,writers uuid[]) LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    doc uuid;
    chosen uuid;
    cutoff timestamptz := clock_timestamp();
BEGIN
    IF to_regtype('public.vector') IS NULL
        OR NOT mcp.embedding_worker_enabled(p_profile,p_model,p_local) THEN RETURN; END IF;
    IF NOT EXISTS (SELECT FROM context.embedding_queue_state s WHERE s.profile=p_profile
        AND s.model=p_model AND s.protected=p_protected AND s.extractors=p_extractors) THEN
        -- A competing configuration must wait for the previous one to go
        -- idle. Repeated switches would cancel outstanding claims on every poll.
        INSERT INTO context.embedding_queue_state AS s VALUES (p_profile,p_model,p_protected,p_extractors,cutoff)
        ON CONFLICT (profile) DO UPDATE SET model=excluded.model,protected=excluded.protected,
            extractors=excluded.extractors,last_seen=cutoff
        WHERE s.last_seen<cutoff-interval '1 minute';
        IF NOT FOUND THEN RETURN; END IF;
        INSERT INTO context.embedding_work(profile,document_id)
        SELECT p_profile,d.id FROM context.documents d WHERE NOT ('no-embed'=ANY(d.tags))
          AND (d.space IN (SELECT u.username FROM context.users u JOIN context.embedding_users e ON e.user_id=u.id)
            OR d.space IN (SELECT circle FROM context.embedding_circles))
        ORDER BY d.id
        ON CONFLICT (profile,document_id) DO UPDATE SET ready_at=excluded.ready_at,lease=NULL,writer=NULL;
    ELSE
        UPDATE context.embedding_queue_state SET last_seen=cutoff WHERE profile=p_profile
          AND model=p_model AND protected=p_protected AND extractors=p_extractors
          AND last_seen<cutoff-interval '15 seconds';
    END IF;
    cutoff := clock_timestamp();
    SELECT w.document_id INTO doc FROM context.embedding_work w
    WHERE w.profile=p_profile AND w.ready_at<=cutoff
    ORDER BY w.ready_at,w.document_id LIMIT 1 FOR UPDATE SKIP LOCKED;
    IF NOT FOUND THEN RETURN; END IF;
    ticket := gen_random_uuid();
    chosen := context.embedding_writer(doc);
    UPDATE context.embedding_work SET lease=ticket,writer=chosen,ready_at=clock_timestamp()+interval '5 minutes'
    WHERE profile=p_profile AND document_id=doc;
    -- Retain the existing result type for workers in a rolling upgrade.
    writers := CASE WHEN chosen IS NULL THEN '{}'::uuid[] ELSE ARRAY[chosen] END;
    RETURN NEXT;
END;
$$;

CREATE FUNCTION mcp.finish_embedding_work(ticket uuid, retry_seconds integer) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF retry_seconds IS NULL THEN
        -- Losing enrollment between claim and source reads can look like
        -- completion. Let the next eligible writer take over in that case.
        DELETE FROM context.embedding_work WHERE lease=ticket
            AND writer IS NOT DISTINCT FROM context.embedding_writer(document_id);
        IF FOUND THEN RETURN; END IF;
    END IF;
    UPDATE context.embedding_work SET ready_at=clock_timestamp()+make_interval(secs=>coalesce(retry_seconds,0)),
        lease=NULL,writer=NULL WHERE lease=ticket;
END;
$$;

CREATE FUNCTION context.embedding_work_document(ticket uuid) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT w.document_id FROM context.embedding_work w
    WHERE w.lease=ticket AND current_setting('myctx.actor',true)='embedding-worker'
      AND context.has_scope('context:read') AND context.my_document_access(w.document_id)>=2
$$;

CREATE OR REPLACE FUNCTION context.visible_embedding_targets()
RETURNS TABLE(doc uuid, attachment uuid, name text, passage boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH request AS MATERIALIZED (
    SELECT nullif(current_setting('myctx.embedding_search',true),'')::jsonb AS opts,
           context.has_scope('vault:read') AS can_read, context.has_scope('console:full') AS console
  ), job AS MATERIALIZED (
    SELECT nullif(current_setting('myctx.embedding_ticket',true),'')::uuid AS ticket
  ), sources AS MATERIALIZED (
    SELECT DISTINCT e.document_id,e.file_id,e.label,e.page_no>0 AS passage
    FROM context.target_embeddings e JOIN context.embedding_search_documents(true) d(id) ON d.id=e.document_id
    CROSS JOIN request r
    WHERE (SELECT ticket FROM job) IS NULL
      AND (r.opts IS NULL OR (e.model=r.opts->>'model' AND (r.opts->'extractors') @> to_jsonb(e.extractor)))
    UNION ALL
    -- The worker only needs existing targets on its leased parent. Check
    -- current writer access and enrollment before the usual source rules.
    SELECT DISTINCT e.document_id,e.file_id,e.label,e.page_no>0
    FROM context.target_embeddings e JOIN context.documents d ON d.id=e.document_id
    WHERE e.document_id=(SELECT context.embedding_work_document(ticket) FROM job WHERE ticket IS NOT NULL)
      AND d.archived_at IS NULL AND NOT ('no-embed'=ANY(d.tags))
      AND context.file_embedding_access(d.space)>=2 AND context.has_scope('console:full')
      AND nullif(current_setting('myctx.agent_id',true),'') IS NULL
  ), approved AS (
    SELECT a.document_id,a.file_id FROM vault.secret_approvals a JOIN vault.agents g USING (user_id,agent_id)
    WHERE a.user_id=(SELECT context._acting_enabled_user_id())
      AND a.agent_id=nullif(current_setting('myctx.agent_id',true),'')
      AND a.decision='always' AND g.client_id<>'external-as'
  )
  SELECT s.document_id,s.file_id,s.label,s.passage
  FROM sources s JOIN vault.files f ON f.id=s.file_id AND f.document_id=s.document_id AND f.filename=s.label
  CROSS JOIN request r
  WHERE f.archived_at IS NULL AND (
    (NOT f.is_secret AND r.can_read) OR
    (f.is_secret AND coalesce((r.opts->>'protected')::boolean,true) AND
      (NOT s.passage OR r.console OR (s.document_id,s.file_id) IN (SELECT document_id,file_id FROM approved)))
  )
  UNION ALL
  SELECT s.document_id,s.file_id,s.label,s.passage
  FROM sources s JOIN vault.secrets v ON v.document_id=s.document_id CROSS JOIN request r
  WHERE s.file_id IS NULL AND NOT s.passage AND v.data ? s.label AND coalesce((r.opts->>'protected')::boolean,true)
$$;

-- Extraction can replace a page without changing the file checksum. Wait
-- out a concurrent replacement before the worker's final lease check.
CREATE FUNCTION context.lock_embedding_page(ticket uuid, attachment uuid, ver integer, page integer)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    IF NOT context.has_scope('console:full') OR nullif(current_setting('myctx.agent_id',true),'') IS NOT NULL
        THEN RETURN false; END IF;
    PERFORM 1 FROM vault.file_pages p
    JOIN vault.files f ON f.id=p.file_id AND f.checksum=p.checksum
    JOIN context.documents d ON d.id=f.document_id
    WHERE d.id=context.embedding_work_document(ticket) AND d.archived_at IS NULL AND f.archived_at IS NULL
      AND context.file_embedding_access(d.space)>=2 AND NOT ('no-embed'=ANY(d.tags))
      AND f.id=attachment AND p.extractor=ver AND p.page_no=page
    FOR SHARE OF p;
    RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION context.lock_embedding_page(uuid,uuid,integer,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION context.queue_embedding(),context.reset_embedding_queue(),
    context.embedding_work_document(uuid),mcp.claim_embedding_work(text,text,boolean,boolean,integer[]),
    mcp.finish_embedding_work(uuid,integer) FROM PUBLIC;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_search_indexing;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_search_indexing();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT SELECT ON context.title_terms TO myctx_user;
        GRANT EXECUTE ON FUNCTION context.rank_search(text,text,text[],boolean,integer,uuid[]) TO myctx_user;
        GRANT EXECUTE ON FUNCTION context.embedding_work_document(uuid) TO myctx_user;
    END IF;
    IF to_regrole('myctx_vault') IS NOT NULL THEN
        GRANT SELECT ON vault.file_terms TO myctx_vault;
        GRANT EXECUTE ON FUNCTION context.lock_embedding_page(uuid,uuid,integer,integer) TO myctx_vault;
    END IF;
    IF to_regrole('myctx_mcp') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION mcp.claim_embedding_work(text,text,boolean,boolean,integer[]),
            mcp.finish_embedding_work(uuid,integer) TO myctx_mcp;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
