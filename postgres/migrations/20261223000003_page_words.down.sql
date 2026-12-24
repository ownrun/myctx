DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_page_words() RENAME TO grant_static_roles;

DROP FUNCTION context._protected_in_scope(text,tsquery,integer,uuid[]);
CREATE OR REPLACE FUNCTION context._protected_in_scope(needle text, literal text, ver integer, docs uuid[])
 RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
 LANGUAGE sql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
$function$;
REVOKE ALL ON FUNCTION context._protected_in_scope(text,text,integer,uuid[]) FROM PUBLIC;
CREATE OR REPLACE FUNCTION context._keyword_targets(q text, include_secrets boolean, ver integer, docs uuid[], ordinary boolean)
 RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, extractor integer)
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
              AND context._page_read_cost(p.file_id)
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
$function$;
CREATE OR REPLACE FUNCTION context.keyword_evidence(doc uuid, hints jsonb, q text, ver integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE STRICT
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
$function$;
CREATE OR REPLACE FUNCTION context.search_set_languages(p_languages regconfig[])
 RETURNS bigint
 LANGUAGE plpgsql
 SET search_path TO 'pg_catalog', 'context', 'pg_temp'
AS $function$
DECLARE
  v_documents BIGINT;
BEGIN
  IF p_languages IS NULL
     OR cardinality(p_languages) > 8
     OR EXISTS (SELECT 1 FROM unnest(p_languages) AS c WHERE c IS NULL OR c::OID = 'simple'::REGCONFIG::OID)
     OR cardinality(p_languages) <> (SELECT count(DISTINCT c::OID) FROM unnest(p_languages) AS c) THEN
    RAISE EXCEPTION 'search languages must be at most 8 distinct text search configurations other than simple'
      USING ERRCODE = '22023';
  END IF;

  UPDATE context.search_settings SET languages = p_languages;

  -- Rewrites search_tsv only: trg_documents_before_write sees no meaningful change (version,
  -- updated_at and the audit log stay untouched) and trg_documents_search_vocab_update refills the
  -- vocabulary.
  TRUNCATE context.search_vocab;
  UPDATE context.documents SET search_tsv = context.search_vector(title, tags || search_aliases, body);
  GET DIAGNOSTICS v_documents = ROW_COUNT;
  RETURN v_documents;
END;
$function$;

DROP TRIGGER set_page_terms ON vault.file_pages;
DROP TRIGGER clear_page_targets ON vault.file_pages;
CREATE TRIGGER clear_page_targets AFTER DELETE OR UPDATE ON vault.file_pages
    FOR EACH ROW EXECUTE FUNCTION context.clear_target_embeddings();
ALTER TABLE vault.file_pages DROP COLUMN terms;
CREATE INDEX file_pages_body_trgm ON vault.file_pages USING gin(lower(body) public.gin_trgm_ops);
DROP FUNCTION vault.set_page_terms();
DROP FUNCTION context.page_excerpt(text,text);
DROP FUNCTION context.page_query(text);
DROP FUNCTION context.page_vector(text);
