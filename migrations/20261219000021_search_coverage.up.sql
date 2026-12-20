-- Existing enrollments covered document text only. New CLI enrollments
-- explicitly include files. Old clients inserting just the ID stay opt-out.
ALTER TABLE context.embedding_users ADD COLUMN include_files boolean NOT NULL DEFAULT false;
ALTER TABLE context.embedding_circles ADD COLUMN include_files boolean NOT NULL DEFAULT false;

CREATE FUNCTION context.file_embedding_access(target_space text)
RETURNS smallint LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE WHEN EXISTS (
    SELECT FROM context.embedding_users u WHERE u.user_id=context._acting_enabled_user_id()
      AND u.include_files
  ) AND (target_space=context.acting_user() OR EXISTS (
    SELECT FROM context.embedding_circles c WHERE c.circle=target_space AND c.include_files
  )) THEN context.embedding_access(target_space) ELSE 0::smallint END
$$;
CREATE POLICY file_enrollment ON context.target_embeddings AS RESTRICTIVE FOR ALL
  USING (EXISTS (SELECT FROM context.items i WHERE i.id=item_id AND context.file_embedding_access(i.space)>=1))
  WITH CHECK (EXISTS (SELECT FROM context.items i WHERE i.id=item_id AND context.file_embedding_access(i.space)>=2));

-- Extractor 2 stores unpaginated Paperless OCR. Actual PDF extraction
-- replaces the fallback atomically, including any cached OCR vectors.
CREATE FUNCTION vault.retire_imported_ocr() RETURNS trigger LANGUAGE plpgsql
SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  DELETE FROM vault.file_pages WHERE file_id=NEW.file_id AND checksum=NEW.checksum AND extractor=2;
  RETURN NULL;
END;
$$;
CREATE TRIGGER retire_imported_ocr AFTER INSERT ON vault.file_pages
  FOR EACH ROW WHEN (NEW.extractor=1 AND NEW.page_no=1)
  EXECUTE FUNCTION vault.retire_imported_ocr();

-- Filter the caller's document set before touching page text. Protected
-- matches expose only the name and (if available) physical page number.
CREATE FUNCTION context.search_protected_targets(needle text, literal text, ver integer, docs uuid[])
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH visible AS MATERIALIZED (
    SELECT i.id FROM context.items i WHERE i.archived_at IS NULL
      AND (docs IS NULL OR i.id=ANY(docs))
      AND context.has_scope('context:read') AND context.my_is_enabled()
      AND context._item_access_for_user(i.id,context.acting_user_id())>=1
  ), protected AS MATERIALIZED (
    SELECT f.item_id,f.id,f.filename,f.checksum,
      context.search_target_kind(f.item_id,f.id,f.filename,1)='secret_file' AS can_search
    FROM vault.files f JOIN visible d ON d.id=f.item_id
    WHERE f.is_secret AND f.archived_at IS NULL
  )
  SELECT d.id,'secret_field'::text,NULL::uuid,k,NULL::integer,NULL::text
  FROM visible d JOIN vault.secrets s ON s.item_id=d.id
  CROSS JOIN LATERAL jsonb_object_keys(s.data) AS k
  WHERE strpos(context.search_norm(k),needle)>0
  UNION ALL
  SELECT f.item_id,'secret_file',f.id,f.filename,hit.page,NULL::text
  FROM protected f LEFT JOIN LATERAL (
    SELECT CASE WHEN p.extractor=ver THEN p.page_no END AS page, true AS found
    FROM vault.file_pages p WHERE f.can_search AND p.file_id=f.id AND p.checksum=f.checksum
      AND p.extractor IN (ver,2) AND strpos(lower(p.body),literal)>0
    ORDER BY p.extractor,p.page_no LIMIT 1
  ) hit ON true
  WHERE hit.found OR strpos(context.search_norm(f.filename),needle)>0
$$;

CREATE FUNCTION context.search_targets(q text, include_secrets boolean, extractor_version integer, docs uuid[])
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
      SELECT f.id,f.item_id,f.filename,f.description,f.checksum
      FROM vault.files f JOIN context.items i ON i.id=f.item_id
      WHERE (docs IS NULL OR f.item_id=ANY(docs)) AND i.archived_at IS NULL
        AND f.archived_at IS NULL AND NOT f.is_secret
    )
    SELECT f.item_id,'file'::text,f.id,f.filename,hit.page,hit.excerpt
    FROM files f LEFT JOIN LATERAL (
      SELECT CASE WHEN p.extractor=extractor_version THEN p.page_no END AS page,
        substr(p.body,greatest(1,strpos(lower(p.body),literal)-60),200) AS excerpt
      FROM vault.file_pages p WHERE p.file_id=f.id AND p.checksum=f.checksum
        AND p.extractor IN (extractor_version,2) AND strpos(lower(p.body),literal)>0
      ORDER BY p.extractor,p.page_no LIMIT 1
    ) hit ON true
    WHERE strpos(context.search_norm(f.filename),needle)>0
       OR strpos(context.search_norm(f.description),needle)>0 OR hit.excerpt IS NOT NULL;
  END IF;
END;
$$;
ALTER FUNCTION context.search_targets(text,boolean,integer) RENAME TO search_before_coverage;
CREATE FUNCTION context.search_targets(q text, include_secrets boolean, extractor_version integer)
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT * FROM context.search_targets(q,include_secrets,extractor_version,NULL)
$$;

REVOKE ALL ON FUNCTION context.file_embedding_access(text),vault.retire_imported_ocr(),
  context.search_protected_targets(text,text,integer,uuid[]),
  context.search_targets(text,boolean,integer,uuid[]),context.search_targets(text,boolean,integer) FROM PUBLIC;
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_coverage;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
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
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
