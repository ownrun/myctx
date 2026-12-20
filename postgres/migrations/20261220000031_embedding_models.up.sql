-- The owner controls the lifecycle. No service URLs, credentials or inputs.
CREATE TABLE context.embedding_models (
    name text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]{0,62}$'),
    model text NOT NULL UNIQUE CHECK (length(model) BETWEEN 1 AND 128),
    dimensions integer NOT NULL CHECK (dimensions BETWEEN 2 AND 4096),
    modality text NOT NULL DEFAULT 'text' CHECK (modality = 'text'),
    trusted_local boolean NOT NULL,
    state text NOT NULL CHECK (state IN ('indexing','active','standby','retired')),
    failed_passes bigint NOT NULL DEFAULT 0,
    last_failure_at timestamptz,
    purged_at timestamptz CHECK (purged_at IS NULL OR state = 'retired')
);
CREATE UNIQUE INDEX embedding_models_one_active ON context.embedding_models(state)
    WHERE state = 'active';
REVOKE ALL ON context.embedding_models FROM PUBLIC;

-- Empty registry preserves the existing single-provider deployment. Once
-- managed, a missing active profile must never select a different encoder.
CREATE FUNCTION context.active_embedding_model()
RETURNS TABLE(name text, model text, trusted_local boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.name,m.model,m.trusted_local FROM context.embedding_models m WHERE m.state='active'
    UNION ALL
    SELECT 'default',NULL,NULL WHERE NOT EXISTS (SELECT FROM context.embedding_models)
$$;

CREATE FUNCTION mcp.embedding_worker_enabled(profile text, model_key text, local_only boolean)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT FROM context.embedding_models
        WHERE name=profile AND model=model_key AND trusted_local=local_only AND state<>'retired')
        OR (profile='default' AND NOT EXISTS (SELECT FROM context.embedding_models))
$$;

CREATE FUNCTION mcp.embedding_worker_failed(model_key text)
RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    UPDATE context.embedding_models SET failed_passes=failed_passes+1,last_failure_at=now()
    WHERE model=model_key AND state<>'retired'
$$;

-- A worker may have been encoding when retirement began. Lock until commit,
-- so a purge either sees the entire publication or fences it out.
CREATE FUNCTION context.guard_embedding_publication() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM FROM context.embedding_models WHERE model=NEW.model AND state<>'retired' FOR SHARE;
    IF FOUND OR NOT EXISTS (SELECT FROM context.embedding_models) THEN
        RETURN NEW;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER guard_embedding_publication BEFORE INSERT ON context.document_embeddings
    FOR EACH ROW EXECUTE FUNCTION context.guard_embedding_publication();
CREATE TRIGGER guard_embedding_publication BEFORE INSERT ON context.target_embeddings
    FOR EACH ROW EXECUTE FUNCTION context.guard_embedding_publication();

REVOKE ALL ON FUNCTION context.active_embedding_model(),context.guard_embedding_publication(),
    mcp.embedding_worker_enabled(text,text,boolean),mcp.embedding_worker_failed(text) FROM PUBLIC;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_embedding_models;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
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
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
