-- Long page text is stored outside the table, so a full scan looks almost
-- free to the planner. Always true: the declared cost of reading a page
-- makes the trigram index win. PL/pgSQL keeps the call from being inlined.
CREATE FUNCTION context._page_read_cost(file_id uuid) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE COST 1000 SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION context._page_read_cost(uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION context._keyword_targets(q text, include_secrets boolean, ver integer,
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
$$;
