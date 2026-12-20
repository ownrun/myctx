-- The source is a top-level key (no file), a filename (page 0) or a
-- passage on an extracted page. Only documents have title/body vectors.
CREATE TABLE context.target_embeddings (
  LIKE context.item_embeddings INCLUDING CONSTRAINTS,
  file_id uuid REFERENCES vault.files(id) ON DELETE CASCADE,
  label text NOT NULL,
  page_no integer NOT NULL CHECK (page_no BETWEEN 0 AND 100),
  extractor integer NOT NULL,
  CHECK ((page_no = 0 AND extractor = 0) OR (file_id IS NOT NULL AND extractor > 0)),
  FOREIGN KEY (item_id) REFERENCES context.items(id) ON DELETE CASCADE,
  UNIQUE NULLS NOT DISTINCT (item_id, model, file_id, label, extractor, page_no, chunk_no)
);
CREATE INDEX target_embeddings_file ON context.target_embeddings(file_id);
ALTER TABLE context.target_embeddings ENABLE ROW LEVEL SECURITY;

-- The agent ID is bound by with_user_tx to the authenticated account and
-- registration. An unidentifiable client cannot hold a persistent approval.
-- This predicate grants search only. Download and reveal still use get_secret.
CREATE FUNCTION context.search_target_kind(doc uuid, attachment uuid, name text, page integer)
RETURNS text LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  protected boolean;
BEGIN
  IF uid IS NULL OR NOT context.has_scope('context:read')
     OR NOT coalesce(context._item_access_for_user(doc,uid) >= 1,false)
     OR NOT EXISTS (SELECT FROM context.items WHERE id=doc AND archived_at IS NULL)
  THEN RETURN NULL; END IF;
  IF attachment IS NULL THEN
    IF page=0 AND EXISTS (SELECT FROM vault.secrets WHERE item_id=doc AND data ? name)
    THEN RETURN 'secret_field'; END IF;
    RETURN NULL;
  END IF;
  SELECT f.is_secret INTO protected FROM vault.files f
    WHERE f.id=attachment AND f.item_id=doc AND f.filename=name AND f.archived_at IS NULL;
  IF NOT FOUND THEN RETURN NULL; END IF;
  IF NOT protected THEN
    IF context.has_scope('vault:read') THEN RETURN 'file'; END IF;
  ELSIF page=0 OR context.has_scope('console:full') OR EXISTS (
    SELECT FROM vault.secret_approvals a JOIN vault.agents g USING (user_id,agent_id)
    WHERE a.user_id=uid AND a.agent_id=nullif(current_setting('myctx.agent_id',true),'')
      AND a.item_id=doc AND a.file_id=attachment AND a.decision='always'
      AND g.client_id <> 'external-as'
  ) THEN RETURN 'secret_file';
  END IF;
  RETURN NULL;
END;
$$;

CREATE POLICY target_read ON context.target_embeddings FOR SELECT USING (
  context.has_scope('context:read') AND EXISTS (
    SELECT FROM context.items i WHERE i.id=item_id AND i.archived_at IS NULL
      AND context.embedding_access(i.space)>=1 AND NOT ('no-embed'=ANY(i.tags))
  ) AND context.search_target_kind(item_id,file_id,label,page_no) IS NOT NULL
);
CREATE POLICY target_insert ON context.target_embeddings FOR INSERT WITH CHECK (
  context.has_scope('console:full') AND current_setting('myctx.actor',true)='embedding-worker'
  AND EXISTS (SELECT FROM context.items i WHERE i.id=item_id AND i.archived_at IS NULL
    AND context.embedding_access(i.space)>=2 AND context.my_item_access(i.id)>=2
    AND NOT ('no-embed'=ANY(i.tags)))
  AND context.search_target_kind(item_id,file_id,label,page_no) IS NOT NULL
  AND (page_no=0 OR EXISTS (
    SELECT FROM vault.file_pages p JOIN vault.files f ON f.id=p.file_id AND f.checksum=p.checksum
    WHERE p.file_id=target_embeddings.file_id AND p.page_no=target_embeddings.page_no
      AND p.extractor=target_embeddings.extractor AND end_char<=length(p.body)
  ))
);

-- Membership, grants and protection are live predicates. Only changes to
-- indexed inputs or their lifecycle require invalidating cached vectors.
CREATE FUNCTION context.clear_target_embeddings() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP='TRUNCATE' THEN
    DELETE FROM context.target_embeddings WHERE page_no>0;
  ELSIF TG_TABLE_NAME='items' THEN
    DELETE FROM context.target_embeddings WHERE item_id=OLD.id;
  ELSIF TG_TABLE_NAME='files' THEN
    DELETE FROM context.target_embeddings WHERE file_id=OLD.id;
  ELSIF TG_TABLE_NAME='file_pages' THEN
    DELETE FROM context.target_embeddings WHERE file_id=OLD.file_id
      AND page_no=OLD.page_no AND extractor=OLD.extractor;
  ELSE
    DELETE FROM context.target_embeddings WHERE item_id=OLD.item_id AND file_id IS NULL
      AND (TG_OP='DELETE' OR NOT (NEW.data ? label));
  END IF;
  RETURN NULL;
END;
$$;
CREATE TRIGGER clear_item_targets AFTER UPDATE ON context.items FOR EACH ROW WHEN (
  OLD.space IS DISTINCT FROM NEW.space OR OLD.archived_at IS DISTINCT FROM NEW.archived_at
  OR ('no-embed'=ANY(OLD.tags)) IS DISTINCT FROM ('no-embed'=ANY(NEW.tags)))
  EXECUTE FUNCTION context.clear_target_embeddings();
CREATE TRIGGER clear_file_targets AFTER UPDATE ON vault.files FOR EACH ROW WHEN (
  OLD.checksum IS DISTINCT FROM NEW.checksum OR OLD.filename IS DISTINCT FROM NEW.filename
  OR OLD.archived_at IS DISTINCT FROM NEW.archived_at OR OLD.item_id IS DISTINCT FROM NEW.item_id)
  EXECUTE FUNCTION context.clear_target_embeddings();
CREATE TRIGGER clear_page_targets AFTER DELETE OR UPDATE ON vault.file_pages
  FOR EACH ROW EXECUTE FUNCTION context.clear_target_embeddings();
CREATE TRIGGER purge_page_targets AFTER TRUNCATE ON vault.file_pages
  FOR EACH STATEMENT EXECUTE FUNCTION context.clear_target_embeddings();
CREATE TRIGGER clear_field_targets AFTER DELETE OR UPDATE ON vault.secrets
  FOR EACH ROW EXECUTE FUNCTION context.clear_target_embeddings();

-- Local text extraction uses the same checksum-bound page store as PDF OCR.
CREATE POLICY text_pages_insert ON vault.file_pages FOR INSERT WITH CHECK (EXISTS (
  SELECT FROM vault.active_files f CROSS JOIN LATERAL context.vault_parent_item_meta(f.item_id,true) m
  WHERE f.id=file_pages.file_id AND f.checksum=file_pages.checksum AND m.archived_at IS NULL
    AND (f.mime_type LIKE 'text/%' OR f.mime_type='application/json')
));

-- Expose a file and page number, never protected page text. Only check
-- content after establishing the live grant. One-time grants are untouched.
CREATE FUNCTION context.protected_page_matches(needle text, version integer)
RETURNS TABLE(doc uuid, file_id uuid, label text, page integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  WITH allowed AS MATERIALIZED (
    SELECT f.item_id,f.id,f.filename,f.checksum FROM vault.files f
    WHERE f.is_secret AND f.archived_at IS NULL AND needle <> ''
      AND context.search_target_kind(f.item_id,f.id,f.filename,1)='secret_file'
  )
  SELECT f.item_id,f.id,f.filename,min(p.page_no) FROM allowed f
  JOIN vault.file_pages p ON p.file_id=f.id AND p.checksum=f.checksum AND p.extractor=version
  WHERE strpos(lower(p.body),needle)>0 GROUP BY f.item_id,f.id,f.filename
$$;
ALTER FUNCTION context.search_targets(text,boolean,integer) RENAME TO search_basic_targets;
CREATE FUNCTION context.search_targets(q text, include_secrets boolean, extractor_version integer)
RETURNS TABLE(doc uuid, kind text, file_id uuid, label text, page integer, excerpt text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  WITH protected AS (
    SELECT * FROM context.protected_page_matches(lower(btrim(q,' "')),extractor_version)
    WHERE include_secrets AND context.search_norm(q) <> ''
      AND lower(q) !~ '(^|[[:space:]])(-[^[:space:]]|or([[:space:]]|$))'
  )
  SELECT t.* FROM context.search_basic_targets(q,include_secrets,extractor_version) t
  WHERE NOT EXISTS (SELECT FROM protected p WHERE p.file_id=t.file_id)
  UNION ALL
  SELECT p.doc,'secret_file',p.file_id,p.label,p.page,NULL::text FROM protected p
$$;

REVOKE ALL ON FUNCTION context.search_target_kind(uuid,uuid,text,integer),
  context.clear_target_embeddings(),context.protected_page_matches(text,integer),
  context.search_targets(text,boolean,integer) FROM PUBLIC;
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_targets;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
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
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
