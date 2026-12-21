-- Like search_readable_documents(), resolve only the current caller's
-- live grants. Return the effective level as well for result metadata.
CREATE FUNCTION context.search_document_levels()
RETURNS TABLE(doc uuid,access_level smallint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT doc,access_level FROM context._search_access()
$$;

-- Resolve all ordinary attachment hints on a page in one invoker query.
-- The transaction flag selects the batch parent policy only inside this
-- function. The IDs are lookup keys, never evidence of authorization.
CREATE FUNCTION context.search_ordinary_files(ids uuid[])
RETURNS TABLE(id uuid,document_id uuid,filename text)
LANGUAGE plpgsql STABLE STRICT SET search_path=pg_catalog,pg_temp
AS $$
DECLARE previous text := current_setting('myctx.keyword_search',true);
BEGIN
    IF NOT (has_schema_privilege(current_user,'vault','USAGE')
        AND context.has_scope('context:read') AND context.has_scope('vault:read')) THEN
        RETURN;
    END IF;
    PERFORM set_config('myctx.keyword_search','on',true);
    RETURN QUERY SELECT f.id,f.document_id,f.filename FROM vault.files f
    WHERE f.id=ANY(ids) AND NOT f.is_secret AND f.archived_at IS NULL;
    PERFORM set_config('myctx.keyword_search',coalesce(previous,''),true);
END;
$$;

REVOKE ALL ON FUNCTION context.search_document_levels(),context.search_ordinary_files(uuid[]) FROM PUBLIC;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_semantic_search;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_semantic_search();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.search_document_levels(),
            context.search_ordinary_files(uuid[]) TO myctx_user;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
