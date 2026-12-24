-- Restore the previous functions. Bodies can refer to one another in any order.
SET LOCAL check_function_bodies = off;
CREATE OR REPLACE FUNCTION context.my_search_expansions(p_word text)
 RETURNS TABLE(word text, weight real)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
    SELECT word,weight FROM context.search_spelling(ARRAY[p_word])
$function$
;
REVOKE ALL ON FUNCTION context.my_search_expansions(text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.search_basic_targets(q text, include_secrets boolean, extractor_version integer)
 RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
DECLARE
  literal text := lower(btrim(q));
  needle text := context.search_norm(q);
BEGIN
  IF needle IS NULL OR needle = '' OR NOT context.has_scope('context:read') THEN RETURN; END IF;
  IF literal ~ '^"[^"]+"$' THEN
    literal := btrim(literal, '"');
  ELSIF literal ~ '(^|[[:space:]])(-[^[:space:]]|or([[:space:]]|$))' THEN
    -- Leave compound syntax to the document query parser.
    RETURN;
  END IF;
  IF include_secrets THEN
    RETURN QUERY SELECT h.document_id, CASE WHEN h.file_id IS NULL THEN 'secret_field' ELSE 'secret_file' END,
                        h.file_id, h.label, NULL::integer, NULL::text
                 FROM context.search_secret_labels(needle) h;
  END IF;
  IF has_schema_privilege(current_user,'vault','USAGE') AND context.has_scope('vault:read') THEN
    RETURN QUERY
      SELECT f.document_id, 'file'::text, f.id, f.filename, hit.page_no,
             substr(hit.body, greatest(1, hit.pos - 60), 200)
      FROM vault.files f
      JOIN context.documents i ON i.id = f.document_id
      LEFT JOIN LATERAL (
        SELECT p.page_no, p.body, strpos(lower(p.body), literal) AS pos
        FROM vault.file_pages p
        WHERE p.file_id = f.id AND p.checksum = f.checksum AND p.extractor = extractor_version
          AND NOT f.is_secret AND strpos(lower(p.body), literal) > 0
        ORDER BY p.page_no LIMIT 1
      ) hit ON true
      WHERE i.archived_at IS NULL AND f.archived_at IS NULL AND NOT f.is_secret
        AND (strpos(context.search_norm(f.filename), needle) > 0
          OR strpos(context.search_norm(f.description), needle) > 0 OR hit.page_no IS NOT NULL);
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.search_basic_targets(text,boolean,integer) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.protected_page_matches(needle text, version integer)
 RETURNS TABLE(doc uuid, file_id uuid, label text, page integer)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
  WITH allowed AS MATERIALIZED (
    SELECT f.document_id,f.id,f.filename,f.checksum FROM vault.files f
    WHERE f.is_secret AND f.archived_at IS NULL AND needle <> ''
      AND context.search_target_kind(f.document_id,f.id,f.filename,1)='secret_file'
  )
  SELECT f.document_id,f.id,f.filename,min(p.page_no) FROM allowed f
  JOIN vault.file_pages p ON p.file_id=f.id AND p.checksum=f.checksum AND p.extractor=version
  WHERE strpos(lower(p.body),needle)>0 GROUP BY f.document_id,f.id,f.filename
$function$
;
REVOKE ALL ON FUNCTION context.protected_page_matches(text,integer) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.search_before_coverage(q text, include_secrets boolean, extractor_version integer)
 RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
  WITH protected AS (
    SELECT * FROM context.protected_page_matches(lower(btrim(q,' "')),extractor_version)
    WHERE include_secrets AND context.search_norm(q) <> ''
      AND lower(q) !~ '(^|[[:space:]])(-[^[:space:]]|or([[:space:]]|$))'
  )
  SELECT t.* FROM context.search_basic_targets(q,include_secrets,extractor_version) t
  WHERE NOT EXISTS (SELECT FROM protected p WHERE p.file_id=t.file_id)
  UNION ALL
  SELECT p.doc,'secret_file',p.file_id,p.label,p.page,NULL::text FROM protected p
$function$
;
REVOKE ALL ON FUNCTION context.search_before_coverage(text,boolean,integer) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.search_protected_targets(needle text, literal text, ver integer, docs uuid[])
 RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
    SELECT * FROM context._protected_in_scope(needle,literal,ver,ARRAY(
        SELECT id FROM context.search_readable_documents() d(id)
        WHERE docs IS NULL OR id=ANY(docs)
    ))
$function$
;
REVOKE ALL ON FUNCTION context.search_protected_targets(text,text,integer,uuid[]) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.search_targets(q text, include_secrets boolean, extractor_version integer, docs uuid[])
 RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
$function$
;
REVOKE ALL ON FUNCTION context.search_targets(text,boolean,integer,uuid[]) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.search_targets(q text, include_secrets boolean, extractor_version integer)
 RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
  SELECT * FROM context.search_targets(q,include_secrets,extractor_version,NULL)
$function$
;
REVOKE ALL ON FUNCTION context.search_targets(text,boolean,integer) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.search_secret_labels(needle text)
 RETURNS TABLE(document_id uuid, file_id uuid, label text)
 LANGUAGE sql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
  WITH visible AS MATERIALIZED (
    SELECT i.id FROM context.documents i
    JOIN (SELECT s.document_id FROM vault.secrets s
          UNION SELECT f.document_id FROM vault.files f WHERE f.is_secret AND f.archived_at IS NULL
    ) candidates ON candidates.document_id = i.id
    WHERE needle <> '' AND i.archived_at IS NULL
      AND context.has_scope('context:read') AND context.my_is_enabled()
      AND context._document_access_for_user(i.id,context.acting_user_id()) >= 1
  )
  SELECT v.id, NULL::uuid, k
  FROM visible v JOIN vault.secrets s ON s.document_id = v.id
  CROSS JOIN LATERAL jsonb_object_keys(s.data) AS k
  WHERE strpos(context.search_norm(k), needle) > 0
  UNION ALL
  SELECT v.id, f.id, f.filename
  FROM visible v JOIN vault.files f ON f.document_id = v.id
  WHERE f.is_secret AND f.archived_at IS NULL AND strpos(context.search_norm(f.filename), needle) > 0
$function$
;
REVOKE ALL ON FUNCTION context.search_secret_labels(text) FROM PUBLIC;
CREATE OR REPLACE FUNCTION vault.keyword_page_candidates(literal text, ver integer)
 RETURNS uuid[]
 LANGUAGE plpgsql
 STABLE SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
$function$
;
REVOKE ALL ON FUNCTION vault.keyword_page_candidates(text,integer) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.search_candidates(p_query text, p_space text, p_tags text[], p_include_archived boolean, p_limit integer)
 RETURNS TABLE(id uuid, terms tsquery, score double precision, match_type text)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
    SELECT * FROM context.rank_search(p_query,p_space,p_tags,p_include_archived,coalesce(p_limit,10),NULL)
$function$
;
REVOKE ALL ON FUNCTION context.search_candidates(text,text,text[],boolean,integer) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.rank_search(p_query text, p_space text, p_tags text[], p_include_archived boolean, p_limit integer, p_eligible uuid[])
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
      FROM context.search_spelling(ARRAY(SELECT w FROM u)) e JOIN u ON u.w=e.input_word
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
$function$
;
REVOKE ALL ON FUNCTION context.rank_search(text,text,text[],boolean,integer,uuid[]) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.search_spelling(inputs text[])
 RETURNS TABLE(input_word text, word text, weight real)
 LANGUAGE plpgsql
 STABLE STRICT SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
$function$
;
REVOKE ALL ON FUNCTION context.search_spelling(text[]) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_approvals()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'context', 'vault', 'mcp', 'ingest'
AS $function$
BEGIN
  -- 1. Runtime proxy role: myctx_mcp (ZERO USAGE on context and vault!)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'myctx_mcp') THEN
    REVOKE ALL ON SCHEMA context, vault FROM myctx_mcp;
    REVOKE ALL ON FUNCTION context.assert_upload_publishable(UUID, TEXT) FROM myctx_mcp;

    GRANT USAGE ON SCHEMA mcp, ingest TO myctx_mcp;

    REVOKE ALL ON TABLE mcp.users_ro, mcp.user_identities, mcp.user_invites FROM myctx_mcp;
    GRANT SELECT ON mcp.users_ro, mcp.user_identities, mcp.user_invites TO myctx_mcp;

    REVOKE ALL ON TABLE
      mcp.web_sessions,
      mcp.auth_transactions,
      mcp.logout_token_jtis,
      mcp.blob_uploads,
      mcp.blob_upload_parts
    FROM myctx_mcp;
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      mcp.web_sessions,
      mcp.auth_transactions,
      mcp.logout_token_jtis,
      mcp.blob_uploads,
      mcp.blob_upload_parts
    TO myctx_mcp;

    REVOKE ALL ON TABLE mcp.auth_audit_log FROM myctx_mcp;
    GRANT SELECT, INSERT ON mcp.auth_audit_log TO myctx_mcp;
    GRANT USAGE, SELECT ON SEQUENCE mcp.auth_audit_log_id_seq TO myctx_mcp;

    GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sources, ingest.imap_cursors TO myctx_mcp;

    REVOKE ALL ON TABLE ingest.audit_log FROM myctx_mcp;
    GRANT SELECT, INSERT ON ingest.audit_log TO myctx_mcp;

    REVOKE ALL ON TABLE ingest.email_triage FROM myctx_mcp;
    GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO myctx_mcp;

    GRANT EXECUTE ON FUNCTION
      mcp.touch_identity_login(TEXT, TEXT),
      mcp.advance_identity_tokens_valid_after(TEXT, TEXT),
      mcp.redeem_invite(BYTEA, TEXT, TEXT, TEXT, BOOLEAN),
      mcp.provision_oidc_user(TEXT, TEXT, TEXT, TEXT, TEXT, BOOLEAN, TEXT[]),
      mcp.link_oidc_identity(UUID, TEXT, TEXT, TEXT, BOOLEAN),
      mcp.unlink_oidc_identity(UUID, TEXT, TEXT),
      mcp.check_file_published(UUID, TEXT)
    TO myctx_mcp;
  END IF;

  -- 2. Base user capability role: myctx_user (ZERO USAGE on vault, mcp, ingest; ZERO grants on context.users)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'myctx_user') THEN
    REVOKE ALL ON SCHEMA vault, mcp, ingest FROM myctx_user;
    REVOKE ALL ON TABLE context.users FROM myctx_user;
    REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM myctx_user;
    REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM myctx_user;
    REVOKE ALL ON FUNCTION context.vault_parent_document_meta(UUID, BOOLEAN) FROM myctx_user;

    GRANT USAGE ON SCHEMA context TO myctx_user;
    GRANT SELECT, INSERT ON context.document_embeddings TO myctx_user;
    GRANT EXECUTE ON FUNCTION context.embedding_access(TEXT),
      context.reserve_embedding_bytes(BIGINT, UUID) TO myctx_user;

    REVOKE ALL ON TABLE context.documents, context.circles, context.audit_log, context.user_directory FROM myctx_user;
    GRANT SELECT, INSERT, UPDATE ON context.documents, context.circles TO myctx_user;
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      context.circle_members,
      context.document_members,
      context.document_circles,
      context.document_links
    TO myctx_user;
    GRANT SELECT ON
      context.audit_log,
      context.active_documents,
      context.catalog,
      context.expiring_soon,
      context.recent_changes,
      context.document_versions,
      context.user_directory,
      context.search_settings
    TO myctx_user;

    GRANT EXECUTE ON FUNCTION
      context.acting_user_id(),
      context.acting_user(),
      context.acting_role(),
      context.acting_scopes(),
      context.has_scope(TEXT),
      context.my_is_enabled(),
      context.user_exists(TEXT),
      context.resolve_user_id(TEXT),
      context.document_has_secret(UUID),
      context.revoke_my_sessions(),
      context.whoami(),
      context.my_circles(),
      context.search(TEXT, TEXT, TEXT[], BOOLEAN, INTEGER),
      context.search_norm(TEXT),
      context.search_vector(TEXT, TEXT[], TEXT),
      context.my_search_expansions(TEXT),
      context.role_rank(TEXT),
      context.my_circle_access(TEXT),
      context.my_circle_access_any(TEXT),
      context.my_circle_role(TEXT),
      context.my_circle_member_exists(TEXT),
      context.my_document_access(UUID),
      context.my_document_access_name(UUID),
      context.my_document_from_version(UUID),
      context.my_secret_from_version(UUID),
      context.my_document_added_at(UUID),
      context.document_current_space(UUID),
      context.assert_upload_publishable(UUID, TEXT)
    TO myctx_user;
  END IF;

  -- 3. Vault capability role: myctx_vault (inherits myctx_user + vault.* + vault_parent_document_meta)
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'myctx_vault') THEN
    REVOKE ALL ON SCHEMA mcp, ingest FROM myctx_vault;
    REVOKE ALL ON TABLE context.users FROM myctx_vault;
    REVOKE ALL ON TABLE mcp.blob_uploads, mcp.blob_upload_parts FROM myctx_vault;
    REVOKE ALL ON FUNCTION mcp.check_file_published(UUID, TEXT) FROM myctx_vault;

    GRANT USAGE ON SCHEMA vault TO myctx_vault;
    GRANT SELECT, INSERT ON vault.file_pages TO myctx_vault;
    GRANT EXECUTE ON FUNCTION context.upload_budget(BOOLEAN, UUID) TO myctx_vault;

    REVOKE ALL ON TABLE vault.secrets, vault.files, vault.secret_versions FROM myctx_vault;
    GRANT SELECT, INSERT, UPDATE ON vault.secrets, vault.files TO myctx_vault;
    GRANT SELECT ON vault.active_files, vault.secret_versions TO myctx_vault;
    GRANT EXECUTE ON FUNCTION
      vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]),
      context.vault_parent_document_meta(UUID, BOOLEAN),
      context.assert_upload_publishable(UUID, TEXT)
    TO myctx_vault;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_approvals() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_agents()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_approvals();
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    GRANT SELECT ON vault.secret_approvals TO myctx_vault;
    GRANT EXECUTE ON FUNCTION vault.request_secret_key(uuid,text,uuid),
      vault.decide_secret_request(uuid,text) TO myctx_vault;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_agents() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_approval_lifecycle()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_agents();
  IF to_regrole('myctx_mcp') IS NOT NULL THEN
    GRANT SELECT ON mcp.approval_binding_key TO myctx_mcp;
  END IF;
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    GRANT SELECT, UPDATE (custom_name) ON vault.agents TO myctx_vault;
    REVOKE EXECUTE ON FUNCTION vault.legacy_agent_id(uuid,jsonb) FROM myctx_vault;
    GRANT EXECUTE ON FUNCTION vault.secret_agent_id(uuid,jsonb), vault.forget_agent(text) TO myctx_vault;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_approval_lifecycle() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_agent_access()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_approval_lifecycle();
  IF to_regrole('myctx_mcp') IS NOT NULL THEN
    GRANT SELECT ON mcp.approval_audit_corrections TO myctx_mcp;
  END IF;
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION vault.remember_agent_name(text) TO myctx_vault;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_agent_access() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_secret_files()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_agent_access();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    REVOKE EXECUTE ON FUNCTION context.token_scopes() FROM myctx_user;
    GRANT EXECUTE ON FUNCTION context.observe_agent(jsonb,bigint),context.name_agent(text),
      context.agent_allows_circle(text) TO myctx_user;
  END IF;
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    REVOKE EXECUTE ON FUNCTION vault.forget_inactive_agent(text) FROM myctx_vault;
    GRANT SELECT ON vault.agent_scopes,vault.agent_documents,vault.agent_circles TO myctx_vault;
    GRANT EXECUTE ON FUNCTION vault.agent_includes(text,uuid),context.agent_scope_subset(text[],boolean,boolean),
      vault.set_agent_access(text,bigint,boolean,boolean,uuid[],text[]) TO myctx_vault;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_secret_files() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_file_history()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_secret_files();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.secret_file_names(uuid) TO myctx_user;
  END IF;
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION vault.request_secret_target(uuid,text,uuid,uuid),
      vault.redeem_secret_file(uuid,uuid) TO myctx_vault;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_file_history() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_search()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_file_history();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.file_history_visible(uuid) TO myctx_user;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_search() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_targets()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_search();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.search_secret_labels(text),
      context.search_targets(text,boolean,integer) TO myctx_user;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_targets() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_coverage()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_targets();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT SELECT ON context.target_embeddings TO myctx_user;
    GRANT EXECUTE ON FUNCTION context.search_target_kind(uuid,uuid,text,integer),
      context.protected_page_matches(text,integer),context.search_basic_targets(text,boolean,integer),
      context.search_targets(text,boolean,integer) TO myctx_user;
  END IF;
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    GRANT INSERT ON context.target_embeddings TO myctx_vault;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_coverage() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_embedding_visibility()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_coverage();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.file_embedding_access(text),
      context.search_protected_targets(text,text,integer,uuid[]),
      context.search_targets(text,boolean,integer,uuid[]) TO myctx_user;
    REVOKE EXECUTE ON FUNCTION context.search_before_coverage(text,boolean,integer),
      context.search_basic_targets(text,boolean,integer),context.protected_page_matches(text,integer),
      context.search_secret_labels(text) FROM myctx_user;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_embedding_visibility() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_search_scope()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_embedding_visibility();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.visible_embedding_targets() TO myctx_user;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_search_scope() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_keyword_search()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_search_scope();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.embedding_search_documents(boolean) TO myctx_user;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_keyword_search() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_search_execution()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
  PERFORM context.grant_roles_before_keyword_search();
  IF to_regrole('myctx_user') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION context.search_readable_documents() TO myctx_user;
  END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_search_execution() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_embedding_models()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_embedding_models() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_search_indexing()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
    PERFORM context.grant_roles_before_embedding_models();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.active_embedding_model() TO myctx_user;
    END IF;
    IF to_regrole('myctx_mcp') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION mcp.embedding_worker_enabled(text,text,boolean),
            mcp.embedding_worker_failed(text) TO myctx_mcp;
    END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_search_indexing() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_keyword_window()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_keyword_window() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_embedding_publication()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
    PERFORM context.grant_roles_before_keyword_window();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION
            context.keyword_window(text,text,text[],boolean,integer,integer,boolean,boolean,text,text,boolean,integer,boolean,text),
            context.keyword_evidence(uuid,jsonb,text,integer) TO myctx_user;
    END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_embedding_publication() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_stateless()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
    PERFORM context.grant_roles_before_embedding_publication();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.lock_embedding_claim(uuid,uuid,text) TO myctx_user;
    END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_stateless() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_search_spelling()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
    PERFORM context.grant_roles_before_stateless();
    IF to_regrole('myctx_mcp') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION mcp.issue_file_link(bytea,uuid,text,uuid,jsonb,bigint,bigint),
            mcp.issue_setup_draft(bytea,uuid,jsonb), mcp.take_setup_draft(bytea,uuid),
            mcp.file_link(bytea,text), mcp.activate_download(bytea,bytea),
            mcp.claim_upload(bytea), mcp.renew_upload(uuid), mcp.release_upload(uuid,boolean),
            mcp.spend_multipart_link(bytea,uuid,uuid), mcp.prune_links() TO myctx_mcp;
    END IF;
    IF to_regrole('myctx_vault') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.lock_sync_source(uuid,timestamptz,text,bigint,bigint),
            context.spend_file_link(uuid,uuid,bytea) TO myctx_vault;
    END IF;
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.lock_sync_source(uuid,timestamptz,text,bigint,bigint),
            context.spend_file_link(uuid,uuid,bytea) TO myctx_user;
    END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_search_spelling() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_roles_before_semantic_search()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
    PERFORM context.grant_roles_before_search_spelling();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.search_spelling(text[]) TO myctx_user;
    END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_roles_before_semantic_search() FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.search(p_query text DEFAULT NULL::text, p_space text DEFAULT NULL::text, p_tags text[] DEFAULT NULL::text[], p_include_archived boolean DEFAULT false, p_limit integer DEFAULT 10)
 RETURNS TABLE(id uuid, space text, title text, snippet text, tags text[], external_key text, starts_on timestamp with time zone, ends_on timestamp with time zone, version integer, updated_at timestamp with time zone, updated_by text, score double precision, match_type text)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
$function$
;
REVOKE ALL ON FUNCTION context.search(text,text,text[],boolean,integer) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context.grant_static_roles()
 RETURNS void
 LANGUAGE plpgsql
 SECURITY DEFINER
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
BEGIN
    PERFORM context.grant_roles_before_semantic_search();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.search_document_levels(),
            context.search_ordinary_files(uuid[]) TO myctx_user;
    END IF;
END;
$function$
;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
