-- Share the live read threshold of _document_access_for_user between
-- keyword and embedding search. Never accept a caller-supplied grant list.
-- Enrollment, archive state and query filters are separate from this ACL.
CREATE FUNCTION context._search_access()
RETURNS TABLE(doc uuid, access_level smallint) LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH request AS MATERIALIZED (
    SELECT context._acting_enabled_user_id() AS uid,
           nullif(current_setting('myctx.agent_id',true),'') AS aid
    WHERE context.has_scope('context:read')
  ), caller AS MATERIALIZED (
    SELECT r.uid,r.aid,coalesce(g.selected_only,false) AS limited
    FROM request r LEFT JOIN vault.agents g ON g.user_id=r.uid AND g.agent_id=r.aid
    WHERE r.uid IS NOT NULL AND (r.aid IS NULL OR g.agent_id IS NOT NULL)
  ), grants AS (
    SELECT m.document_id,context.role_rank(m.role) AS level FROM caller u JOIN context.document_members m ON m.user_id=u.uid
    WHERE context.role_rank(m.role)>=1
    UNION ALL
    SELECT l.document_id,least(context.role_rank(m.role),context.role_rank(l.access))
    FROM caller u JOIN context.circle_members m ON m.user_id=u.uid
    JOIN context.circles c ON c.name=m.circle AND c.archived_at IS NULL
    JOIN context.document_circles l ON l.circle=c.name
    WHERE context.role_rank(m.role)>=1 AND context.role_rank(l.access)>=1
  ), selected AS (
    SELECT a.document_id FROM caller u JOIN vault.agent_documents a ON a.user_id=u.uid AND a.agent_id=u.aid
    UNION ALL
    SELECT l.document_id FROM caller u JOIN vault.agent_circles a ON a.user_id=u.uid AND a.agent_id=u.aid
    JOIN context.circles c ON c.name=a.circle AND c.archived_at IS NULL
    JOIN context.document_circles l ON l.circle=c.name
  )
  SELECT p.document_id,max(p.level) FROM grants p CROSS JOIN caller u
  WHERE NOT u.limited OR p.document_id IN (SELECT document_id FROM selected)
  GROUP BY p.document_id
$$;
REVOKE ALL ON FUNCTION context._search_access() FROM PUBLIC;

CREATE OR REPLACE FUNCTION context.search_readable_documents()
RETURNS SETOF uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT doc FROM context._search_access()
$$;

CREATE FUNCTION context._protected_in_scope(needle text, literal text, ver integer, docs uuid[])
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  WITH visible AS MATERIALIZED (
    SELECT i.id FROM context.documents i WHERE i.archived_at IS NULL
      AND i.id IN (SELECT unnest(docs))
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

CREATE OR REPLACE FUNCTION context.search_protected_targets(needle text, literal text, ver integer, docs uuid[])
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT * FROM context._protected_in_scope(needle,literal,ver,ARRAY(
        SELECT id FROM context.search_readable_documents() d(id)
        WHERE docs IS NULL OR id=ANY(docs)
    ))
$$;

-- Resolve the caller's live read grants inside one statement. Only the
-- owner can pass a prefiltered set into the internal target probes.
CREATE FUNCTION context._keyword_targets(q text, include_secrets boolean, ver integer,
    docs uuid[], ordinary boolean)
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, extractor integer)
LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    needle text := context.search_norm(q);
    literal text := lower(btrim(q));
    candidates uuid[];
    probe_limit CONSTANT integer := 64;
    pattern text;
BEGIN
    IF needle='' OR coalesce(cardinality(docs),0)=0 THEN RETURN; END IF;
    IF literal ~ '^"[^"]+"$' THEN
        literal := btrim(literal,'"');
    ELSIF literal ~ '(^|[[:space:]])(-[^[:space:]]|or([[:space:]]|$))' THEN RETURN;
    END IF;
    IF include_secrets THEN
        RETURN QUERY SELECT t.doc,t.kind,t.file_id,t.label,t.page,NULL::integer
            FROM context._protected_in_scope(needle,literal,ver,docs) t;
    END IF;
    IF ordinary IS NOT TRUE THEN RETURN; END IF;

    -- A complete trigram probe can skip ordered page reads for misses.
    -- Use the current authorized parent set, including on a generic plan.
    IF cardinality(docs)>probe_limit AND literal ~ '[[:alnum:]]{3}' THEN
        pattern := '%' || replace(replace(replace(literal,'!','!!'),'%','!%'),'_','!_') || '%';
        candidates := ARRAY(
            SELECT p.file_id FROM vault.file_pages p
            WHERE lower(p.body) LIKE pattern ESCAPE '!' AND p.extractor IN (ver,2)
              AND ((p.file_id,p.checksum) IN (
                SELECT f.id,f.checksum FROM vault.files f
                WHERE f.archived_at IS NULL AND NOT f.is_secret
                  AND f.document_id IN (SELECT unnest(docs))
              )) IS TRUE
            LIMIT probe_limit
        );
        IF cardinality(candidates)=probe_limit THEN candidates := NULL; END IF;
    END IF;
    RETURN QUERY
    WITH files AS MATERIALIZED (
        SELECT f.id,f.document_id,f.filename,n.filename AS normalized,n.description,f.checksum
        FROM vault.files f JOIN vault.file_terms n ON n.file_id=f.id
        WHERE f.document_id IN (SELECT unnest(docs)) AND f.archived_at IS NULL AND NOT f.is_secret
    )
    SELECT f.document_id,'file'::text,f.id,f.filename,hit.page_no,hit.extractor
    FROM files f LEFT JOIN LATERAL (
        SELECT p.page_no,p.extractor FROM vault.file_pages p
        WHERE (candidates IS NULL OR f.id=ANY(candidates))
          AND p.file_id=f.id AND p.checksum=f.checksum
          AND p.extractor IN (ver,2) AND strpos(lower(p.body),literal)>0
        ORDER BY p.extractor,p.page_no LIMIT 1
    ) hit ON true
    WHERE strpos(f.normalized,needle)>0 OR strpos(f.description,needle)>0 OR hit.page_no IS NOT NULL;
END;
$$;

-- This entry point accepts filters only, never a permission list. It
-- returns rank metadata, discoverable protected names and ordinary file
-- references. Body text, ordinary filenames and excerpts stay behind RLS.
CREATE FUNCTION context.keyword_window(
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

-- Fetch ordinary names and excerpts for the result window only. The
-- caller's role, document access, current file and page policies still
-- apply even if somebody passes invented hints to this invoker function.
CREATE FUNCTION context.keyword_evidence(doc uuid, hints jsonb, q text, ver integer)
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

REVOKE ALL ON FUNCTION context._protected_in_scope(text,text,integer,uuid[]),
    context._keyword_targets(text,boolean,integer,uuid[],boolean),
    context.keyword_window(text,text,text[],boolean,integer,integer,boolean,boolean,text,text,boolean,integer,boolean,text),
    context.keyword_evidence(uuid,jsonb,text,integer) FROM PUBLIC;
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_keyword_window;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_keyword_window();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION
            context.keyword_window(text,text,text[],boolean,integer,integer,boolean,boolean,text,text,boolean,integer,boolean,text),
            context.keyword_evidence(uuid,jsonb,text,integer) TO myctx_user;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
