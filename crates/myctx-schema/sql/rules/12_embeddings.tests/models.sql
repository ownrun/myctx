BEGIN;
DO $$
BEGIN
    IF NOT (SELECT relrowsecurity FROM pg_class WHERE oid='context.embedding_models'::regclass) THEN
        RAISE EXCEPTION 'Registry requires row-level security';
    END IF;
    IF NOT mcp.embedding_worker_enabled('default','v1',true)
       OR mcp.embedding_worker_enabled('green','v2',false) THEN
        RAISE EXCEPTION 'Only the original provider should run before registration';
    END IF;
    INSERT INTO context.embedding_models(name,model,dimensions,trusted_local,state)
        VALUES ('default','v1',1024,true,'active'),('green','v2',1024,false,'indexing');
    UPDATE context.embedding_models SET max_distance=0.8 WHERE name='green';
    BEGIN
        UPDATE context.embedding_models SET max_distance=0 WHERE name='green';
        RAISE EXCEPTION 'A cutoff rejected every match';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    BEGIN
        UPDATE context.embedding_models SET state='active' WHERE name='green';
        RAISE EXCEPTION 'Two models became active';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    BEGIN
        UPDATE context.embedding_models SET modality='image' WHERE name='green';
        RAISE EXCEPTION 'Registered an unsupported modality';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    SET LOCAL ROLE myctx_runtime;
    IF NOT mcp.embedding_worker_enabled('green','v2',false)
       OR mcp.embedding_worker_enabled('green','v1',false)
       OR mcp.embedding_worker_enabled('green','v2',true)
       OR mcp.embedding_worker_enabled('default','v2',true) THEN
        RAISE EXCEPTION 'Profile identity and trust must match';
    END IF;
    PERFORM mcp.embedding_worker_failed('v2');
    RESET ROLE;
    IF (SELECT failed_passes FROM context.embedding_models WHERE name='green')<>1 THEN
        RAISE EXCEPTION 'Missing worker failure';
    END IF;
    SET LOCAL ROLE myctx_request;
    IF ARRAY[context.embedding_cutoff('v1'),context.embedding_cutoff('v2'),
             context.embedding_cutoff('unregistered')] IS DISTINCT FROM ARRAY[0.5,0.8,0.5]::float8[] THEN
        RAISE EXCEPTION 'Each model needs its own cutoff';
    END IF;
    IF (SELECT model FROM context.active_embedding_model()) IS DISTINCT FROM 'v1' THEN
        RAISE EXCEPTION 'Unexpected serving model';
    END IF;
    BEGIN
        UPDATE context.embedding_models SET state='retired';
        RAISE EXCEPTION 'Runtime role could retire a model';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    RESET ROLE;
    UPDATE context.embedding_models SET state='retired';
    IF EXISTS (SELECT FROM context.active_embedding_model())
       OR mcp.embedding_worker_enabled('default','v1',true) THEN
        RAISE EXCEPTION 'A managed installation fell back to a retired provider';
    END IF;
END;
$$;
ROLLBACK;
