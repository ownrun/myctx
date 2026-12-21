-- Call after locking the source and before inserting the first vector.
-- Queue rows remain private. A worker can lock only its own current job.
CREATE FUNCTION context.lock_embedding_claim(ticket uuid, doc uuid, model_key text)
RETURNS boolean LANGUAGE plpgsql VOLATILE STRICT SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE
    profile_name text;
    deadline timestamptz;
BEGIN
    IF NOT context.has_scope('context:write')
       OR nullif(current_setting('myctx.agent_id',true),'') IS NOT NULL
       OR context.embedding_work_document(ticket) IS DISTINCT FROM doc
    THEN RETURN false; END IF;

    -- Retirement locks the model before deleting its jobs. Take these
    -- locks in the same order, ahead of the model guard on vector inserts.
    SELECT m.name INTO profile_name FROM context.embedding_models m
    WHERE m.model=model_key AND m.state<>'retired' FOR SHARE;
    IF NOT FOUND THEN
        IF EXISTS (SELECT FROM context.embedding_models) THEN RETURN false; END IF;
        profile_name := 'default';
    END IF;

    -- A concurrent takeover changes the ticket. PostgreSQL rechecks the
    -- locked row after waiting. Check the deadline after any wait as well.
    SELECT w.ready_at INTO deadline FROM context.embedding_work w
    JOIN context.embedding_queue_state s ON s.profile=w.profile
    WHERE w.profile=profile_name AND s.model=model_key AND w.document_id=doc
      AND w.lease=ticket AND w.writer=context._acting_enabled_user_id()
    FOR UPDATE OF w;
    RETURN FOUND AND deadline>clock_timestamp();
END;
$$;
REVOKE ALL ON FUNCTION context.lock_embedding_claim(uuid,uuid,text) FROM PUBLIC;

ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_embedding_publication;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
    PERFORM context.grant_roles_before_embedding_publication();
    IF to_regrole('myctx_user') IS NOT NULL THEN
        GRANT EXECUTE ON FUNCTION context.lock_embedding_claim(uuid,uuid,text) TO myctx_user;
    END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
