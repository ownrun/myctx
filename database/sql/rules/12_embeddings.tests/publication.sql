-- Exercise the worker boundary with and without a model registry. No
-- vector extension or inference service is needed to validate a lease.
BEGIN;
INSERT INTO context.users (username) VALUES ('lease_writer'), ('lease_other');
DO $$
DECLARE
    uid uuid := context.resolve_user_id('lease_writer');
    other_id uuid := context.resolve_user_id('lease_other');
    doc uuid;
    ticket uuid := gen_random_uuid();
BEGIN
    INSERT INTO context.embedding_users(user_id) VALUES (uid);
    SET LOCAL ROLE myctx_user;
    SET LOCAL myctx.scopes='context:read,context:write';
    PERFORM set_config('myctx.user_id',uid::text,true);
    INSERT INTO context.documents(space,title) VALUES ('lease_writer','Queued') RETURNING id INTO doc;
    RESET ROLE;
    INSERT INTO context.embedding_queue_state(profile,model,protected,extractors)
        VALUES ('default','fixture',false,ARRAY[1]);
    UPDATE context.embedding_work SET lease=ticket,writer=uid,ready_at='infinity' WHERE document_id=doc;

    SET LOCAL ROLE myctx_user;
    SET LOCAL myctx.actor='console';
    IF context.lock_embedding_claim(ticket,doc,'fixture') THEN RAISE EXCEPTION 'non-worker locked job'; END IF;
    SET LOCAL myctx.actor='embedding-worker';
    SET LOCAL myctx.scopes='context:read';
    IF context.lock_embedding_claim(ticket,doc,'fixture') THEN RAISE EXCEPTION 'read-only worker locked job'; END IF;
    SET LOCAL myctx.scopes='context:read,context:write';
    IF context.lock_embedding_claim(ticket,doc,'other')
       OR context.lock_embedding_claim(ticket,gen_random_uuid(),'fixture')
       OR context.lock_embedding_claim(gen_random_uuid(),doc,'fixture')
       OR NOT context.lock_embedding_claim(ticket,doc,'fixture')
    THEN RAISE EXCEPTION 'wrong job, document or model'; END IF;

    RESET ROLE;
    UPDATE context.embedding_work SET ready_at='-infinity' WHERE lease=ticket;
    SET LOCAL ROLE myctx_user;
    IF context.lock_embedding_claim(ticket,doc,'fixture') THEN RAISE EXCEPTION 'expired claim'; END IF;
    RESET ROLE;
    UPDATE context.embedding_work SET ready_at='infinity',writer=other_id WHERE lease=ticket;
    SET LOCAL ROLE myctx_user;
    IF context.lock_embedding_claim(ticket,doc,'fixture') THEN RAISE EXCEPTION 'wrong writer'; END IF;

    RESET ROLE;
    INSERT INTO context.embedding_models(name,model,dimensions,trusted_local,state)
        VALUES ('default','fixture',3,false,'indexing');
    INSERT INTO context.embedding_queue_state(profile,model,protected,extractors)
        VALUES ('default','fixture',false,ARRAY[1]);
    UPDATE context.embedding_work SET writer=uid WHERE lease=ticket;
    SET LOCAL ROLE myctx_vault;
    SET LOCAL myctx.scopes='console:full';
    IF NOT context.lock_embedding_claim(ticket,doc,'fixture') THEN RAISE EXCEPTION 'registered model rejected'; END IF;
    RESET ROLE;
    UPDATE context.embedding_models SET state='retired' WHERE name='default';
    SET LOCAL ROLE myctx_user;
    IF context.lock_embedding_claim(ticket,doc,'fixture') THEN RAISE EXCEPTION 'retired model'; END IF;
END;
$$;
ROLLBACK;
