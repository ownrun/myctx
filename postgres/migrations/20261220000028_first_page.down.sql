CREATE OR REPLACE FUNCTION context.search_targets(q text, include_secrets boolean, extractor_version integer, docs uuid[])
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  literal text := lower(btrim(q));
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
    RETURN QUERY
    WITH files AS MATERIALIZED (
      SELECT f.id,f.document_id,f.filename,f.description,f.checksum
      FROM vault.files f JOIN context.documents i ON i.id=f.document_id
      WHERE (docs IS NULL OR f.document_id=ANY(docs)) AND i.archived_at IS NULL
        AND f.archived_at IS NULL AND NOT f.is_secret
    ), page_matches AS (
      -- Keep the first matching page per current file, preferring physical
      -- pages to imported OCR. Only the winning page needs an excerpt.
      SELECT DISTINCT ON (p.file_id,p.checksum) p.file_id,p.checksum,
        CASE WHEN p.extractor=extractor_version THEN p.page_no END AS page,
        substr(p.body,greatest(1,strpos(lower(p.body),literal)-60),200) AS excerpt
      FROM files f JOIN vault.file_pages p ON p.file_id=f.id AND p.checksum=f.checksum
      WHERE p.extractor IN (extractor_version,2) AND strpos(lower(p.body),literal)>0
      ORDER BY p.file_id,p.checksum,p.extractor,p.page_no
    )
    SELECT f.document_id,'file'::text,f.id,f.filename,hit.page,hit.excerpt
    FROM files f LEFT JOIN page_matches hit ON hit.file_id=f.id AND hit.checksum=f.checksum
    WHERE strpos(context.search_norm(f.filename),needle)>0
       OR strpos(context.search_norm(f.description),needle)>0 OR hit.excerpt IS NOT NULL;
  END IF;
END;
$$;
