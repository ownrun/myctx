-- Match attachment pages by words, like notes, instead of exact text.
-- The vector lives on the page, so it shares the page's policies and purge.

-- Whole words keep positions for quoted phrases. Stems only need to exist.
-- shortcut: phrases match in the first 16,383 words of a page, the
-- PostgreSQL position limit. Split long pages if that matters.
CREATE FUNCTION context.page_vector(body text) RETURNS tsvector
LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $$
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
LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp SET client_min_messages=warning AS $$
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

-- Show the page around the words in order, else around the first word
-- that no language ignores.
CREATE FUNCTION context.page_excerpt(body text,q text) RETURNS text
LANGUAGE plpgsql STABLE SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    norm text := context.search_norm(q);
    flat text := lower(public.unaccent(body));
    cfgs regconfig[] := ARRAY['simple'::regconfig] || (SELECT languages FROM context.search_settings);
    words text;
    pos integer;
    hit integer := regexp_instr(flat,'\m'||replace(norm,' ','[^[:alnum:]]+')||'\M');
BEGIN
    IF hit=0 THEN
        SELECT string_agg(DISTINCT l.lexeme,'|') INTO words
        FROM unnest(string_to_array(norm,' ')) w CROSS JOIN unnest(cfgs) cfg
        CROSS JOIN LATERAL unnest(to_tsvector(cfg,w)) l
        WHERE NOT EXISTS (SELECT FROM unnest(cfgs) c WHERE to_tsvector(c,w)=''::tsvector);
        hit := coalesce(regexp_instr(flat,'\m('||words||')'),0);
    END IF;
    -- Removing accents can lengthen text, such as one letter becoming two.
    -- Step back by the difference to find the same place in the original.
    pos := least(hit,length(body));
    IF length(flat)<>length(body) THEN
        FOR i IN 1..3 LOOP
            pos := greatest(0,pos-length(public.unaccent(left(body,pos)))+hit);
        END LOOP;
    END IF;
    RETURN btrim(regexp_replace(substr(body,greatest(1,pos-60),200),'\s+',' ','g'));
END;
$$;

CREATE FUNCTION vault.set_page_terms() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    NEW.terms := context.page_vector(NEW.body);
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION context.page_vector(text),context.page_query(text),
    context.page_excerpt(text,text),vault.set_page_terms() FROM PUBLIC;

-- Filling in terms leaves the text alone, so keep the page's embeddings.
DROP TRIGGER clear_page_targets ON vault.file_pages;
CREATE TRIGGER clear_page_targets AFTER DELETE OR UPDATE OF file_id,checksum,extractor,page_no,body
    ON vault.file_pages FOR EACH ROW EXECUTE FUNCTION context.clear_target_embeddings();
ALTER TABLE vault.file_pages ADD COLUMN terms tsvector NOT NULL DEFAULT '';
UPDATE vault.file_pages SET terms=context.page_vector(body);
CREATE TRIGGER set_page_terms BEFORE INSERT OR UPDATE OF body ON vault.file_pages
    FOR EACH ROW EXECUTE FUNCTION vault.set_page_terms();
DROP INDEX vault.file_pages_body_trgm;
CREATE INDEX file_pages_terms ON vault.file_pages USING gin(terms);

DROP FUNCTION context._protected_in_scope(text,text,integer,uuid[]);
CREATE FUNCTION context._protected_in_scope(needle text, query tsquery, ver integer, docs uuid[])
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
      AND p.extractor IN (ver,2) AND p.terms @@ query
    ORDER BY p.extractor,p.page_no LIMIT 1
  ) hit ON true
  WHERE hit.found OR strpos(f.normalized,needle)>0
$function$;
REVOKE ALL ON FUNCTION context._protected_in_scope(text,tsquery,integer,uuid[]) FROM PUBLIC;

CREATE OR REPLACE FUNCTION context._keyword_targets(q text, include_secrets boolean, ver integer, docs uuid[], ordinary boolean)
 RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, extractor integer)
 LANGUAGE plpgsql
 STABLE
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
$function$;

CREATE OR REPLACE FUNCTION context.keyword_evidence(doc uuid, hints jsonb, q text, ver integer)
 RETURNS jsonb
 LANGUAGE plpgsql
 STABLE STRICT
 SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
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
           'excerpt',context.page_excerpt(p.body,q)))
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
        SELECT extractor,page_no,body FROM vault.file_pages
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
  UPDATE vault.file_pages SET terms = context.page_vector(body);
  RETURN v_documents;
END;
$function$;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_page_words;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_page_words();
    IF to_regrole('myctx_vault') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.page_query(text),
            context.page_excerpt(text,text) TO myctx_vault;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
