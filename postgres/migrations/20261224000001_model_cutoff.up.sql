-- Distances are not comparable between embedding models. Let the owner set
-- how far a match may be for each model. NULL uses the default.
ALTER TABLE context.embedding_models ADD COLUMN max_distance double precision
    CHECK (max_distance > 0 AND max_distance <= 2);

CREATE FUNCTION context.embedding_cutoff(model_key text) RETURNS double precision
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
    SELECT coalesce((SELECT m.max_distance FROM context.embedding_models m WHERE m.model=model_key),0.5)
$$;
REVOKE ALL ON FUNCTION context.embedding_cutoff(text) FROM PUBLIC;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_model_cutoff;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_model_cutoff();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.embedding_cutoff(text) TO myctx_user;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
