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
REVOKE ALL ON FUNCTION vault.keyword_page_candidates(text,integer) FROM PUBLIC;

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

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_page_candidates;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_page_candidates();
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION vault.keyword_page_candidates(text,integer) TO myctx_vault;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
