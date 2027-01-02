-- Exercise the durable queue even on installations without pgvector.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
INSERT INTO context.users (username) VALUES ('queue_owner'), ('queue_writer');
INSERT INTO context.embedding_users (user_id, include_files)
SELECT
  id,
  username = 'queue_writer'
FROM context.users
WHERE username IN ('queue_owner', 'queue_writer');

CREATE FUNCTION pg_temp.take_jobs(expected uuid[], profiles integer DEFAULT 1)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    actual uuid[];
BEGIN
    SELECT ARRAY(SELECT record_id FROM context.embedding_work ORDER BY record_id) INTO actual;
    IF actual IS DISTINCT FROM ARRAY(SELECT id FROM unnest(expected) id,generate_series(1,profiles) ORDER BY id)
        THEN RAISE EXCEPTION 'Wrong queue, expected % in % profiles, got %',expected,profiles,actual;
    END IF;
    DELETE FROM context.embedding_work;
END;
$$;

DO $$
DECLARE
    owner_id uuid := context.resolve_user_id('queue_owner');
    other_id uuid := context.resolve_user_id('queue_writer');
    personal uuid;
    shared uuid;
    other_doc uuid;
    attachment uuid;
    before_count bigint;
    old_ticket uuid := gen_random_uuid();
    aid text;
BEGIN
    SET LOCAL ROLE myctx_request;
    SET LOCAL myctx.actor='embedding-worker';
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    INSERT INTO context.circles(name) VALUES ('queue_team'),('queue_other'),('queue_link');
    personal := context.add_record('document', 'queue_owner', 'Private', 'repo review');
    shared := context.add_record('document', 'queue_team', 'Team', 'repo review');
    other_doc := context.add_record('document', 'queue_other', 'Other');
    RESET ROLE;
    PERFORM pg_temp.take_jobs(ARRAY[personal,shared,other_doc]);
    INSERT INTO context.embedding_circles(circle,include_files) VALUES ('queue_team',true);
    PERFORM pg_temp.take_jobs(ARRAY[shared]);
    INSERT INTO context.embedding_circles(circle,include_files) VALUES ('queue_other',true);
    PERFORM pg_temp.take_jobs(ARRAY[other_doc]);
    -- To archive or restore a document, or to keep it out of the index or not any more, is work.
    UPDATE context.records SET archived_at=now() WHERE id=personal;
    PERFORM pg_temp.take_jobs(ARRAY[personal]);
    UPDATE context.records SET archived_at=NULL WHERE id=personal;
    PERFORM pg_temp.take_jobs(ARRAY[personal]);
    UPDATE context.records SET tags='{no-embed}' WHERE id=personal;
    PERFORM pg_temp.take_jobs(ARRAY[personal]);
    UPDATE context.records SET tags='{}' WHERE id=personal;
    PERFORM pg_temp.take_jobs(ARRAY[personal]);
    INSERT INTO context.embedding_queue_state(profile,model,protected,extractors) VALUES ('default','v1',false,ARRAY[1]);
    SET LOCAL ROLE myctx_request;
    INSERT INTO context.circle_members(circle,user_id,role) VALUES ('queue_link',other_id,'write');
    RESET ROLE;
    PERFORM pg_temp.take_jobs('{}');
    SET LOCAL ROLE myctx_request;
    INSERT INTO context.circle_members(circle,user_id,role) VALUES ('queue_team',other_id,'write');
    RESET ROLE;
    PERFORM pg_temp.take_jobs(ARRAY[shared]);
    SET LOCAL ROLE myctx_request;
    INSERT INTO context.record_members(record_id,user_id,role) VALUES (shared,other_id,'write');
    RESET ROLE;
    PERFORM pg_temp.take_jobs(ARRAY[shared]);
    IF context.embedding_writer(shared) IS DISTINCT FROM other_id THEN
        RAISE EXCEPTION 'Expected writer with file enrollment';
    END IF;
    -- A revocation after claim must allow another writer to finish.
    INSERT INTO context.embedding_work(profile,record_id,lease,writer) VALUES ('default',shared,old_ticket,other_id);
    UPDATE context.users SET enabled=false WHERE id=other_id;
    PERFORM mcp.finish_embedding_work(old_ticket,NULL);
    IF NOT EXISTS (SELECT FROM context.embedding_work WHERE record_id=shared AND lease IS NULL)
       OR context.embedding_writer(shared) IS DISTINCT FROM owner_id THEN
        RAISE EXCEPTION 'Writer change lost work';
    END IF;
    PERFORM pg_temp.take_jobs(ARRAY[shared]);
    UPDATE context.users SET enabled=true WHERE id=other_id;
    PERFORM pg_temp.take_jobs(ARRAY[shared]);
    SET LOCAL ROLE myctx_request;
    INSERT INTO context.record_circles(record_id,circle,access) VALUES (shared,'queue_link','write');
    RESET ROLE;
    PERFORM pg_temp.take_jobs(ARRAY[shared]);
    SET LOCAL ROLE myctx_request;
    UPDATE context.circles SET archived_at=now() WHERE name='queue_link';
    UPDATE context.circles SET archived_at=NULL WHERE name='queue_link';
    RESET ROLE;
    PERFORM pg_temp.take_jobs(ARRAY[shared]);
    IF NOT EXISTS (SELECT FROM context.embedding_queue_state WHERE profile='default') THEN
        RAISE EXCEPTION 'Membership invalidated global backfill';
    END IF;

    -- Without files in the index of the space, a file and its pages make no work.
    SET LOCAL ROLE myctx_request;
    attachment := context.add_record('file','queue_owner','multi.pdf',p_mime=>'application/pdf',p_checksum=>pg_temp.blob('fixture'));
    PERFORM pg_temp.page(attachment,1,'page');
    RESET ROLE;
    PERFORM pg_temp.take_jobs('{}');
    IF context.embedding_writer(attachment) IS NOT NULL THEN RAISE EXCEPTION 'Writer for a file without file enrollment'; END IF;
    UPDATE context.embedding_users SET include_files=true WHERE user_id=owner_id;
    PERFORM pg_temp.take_jobs(ARRAY[personal,shared,other_doc,attachment]);
    IF context.embedding_writer(attachment) IS DISTINCT FROM owner_id THEN RAISE EXCEPTION 'No writer for a file'; END IF;
    UPDATE context.records SET deleted_at=now(),purge_at=now() WHERE id=attachment;
    IF context.embedding_writer(attachment) IS NOT NULL THEN RAISE EXCEPTION 'Writer for the trash'; END IF;
    -- Neither a change of the space nor a new configuration queues what is in the trash.
    UPDATE context.embedding_users SET include_files=true WHERE user_id=owner_id;
    PERFORM pg_temp.take_jobs(ARRAY[personal,shared,other_doc]);
    DELETE FROM context.embedding_queue_state;
    CREATE DOMAIN public.vector AS text; -- A backfill needs a type of this name.
    SET LOCAL ROLE myctx_runtime;
    PERFORM mcp.claim_embedding_work('default','v1',true,true,'{1,2}');
    RESET ROLE;
    IF EXISTS (SELECT FROM context.embedding_work WHERE record_id=attachment) THEN RAISE EXCEPTION 'A backfill queued the trash'; END IF;
    DELETE FROM context.embedding_work;
    UPDATE context.records SET deleted_at=NULL,purge_at=NULL WHERE id=attachment;
    -- Nor what is sensitive.
    SET LOCAL ROLE myctx_request;
    PERFORM pg_temp.sensitive(other_doc);
    RESET ROLE;
    DELETE FROM context.embedding_work;
    DELETE FROM context.embedding_queue_state;
    SET LOCAL ROLE myctx_runtime;
    PERFORM mcp.claim_embedding_work('default','v1',true,true,'{1,2}');
    RESET ROLE;
    IF NOT EXISTS (SELECT FROM context.embedding_work WHERE record_id=shared)
       OR EXISTS (SELECT FROM context.embedding_work WHERE record_id=other_doc) THEN
        RAISE EXCEPTION 'A backfill queued a sensitive text';
    END IF;
    SET LOCAL ROLE myctx_request;
    PERFORM pg_temp.sensitive(other_doc,false);
    RESET ROLE;
    DELETE FROM context.embedding_work;
    INSERT INTO context.embedding_work(profile,record_id) VALUES ('default',attachment);
    PERFORM pg_temp.take_jobs(ARRAY[attachment]);

    INSERT INTO context.embedding_models(name,model,dimensions,trusted_local,state)
        VALUES ('default','v1',1024,true,'active'),('green','v2',1024,false,'indexing');
    IF EXISTS (SELECT FROM context.embedding_queue_state) THEN RAISE EXCEPTION 'Stale model state'; END IF;
    DELETE FROM context.record_pages;
    SET LOCAL ROLE myctx_request;
    PERFORM pg_temp.save(attachment, p_body => 'A description');
    RESET ROLE;
    PERFORM pg_temp.take_jobs(ARRAY[attachment],2);
    before_count := pg_stat_get_xact_tuples_inserted('context.embedding_work'::regclass)
                  + pg_stat_get_xact_tuples_updated('context.embedding_work'::regclass);
    SET LOCAL ROLE myctx_request;
    INSERT INTO context.record_pages(version_id,record_id,extractor,page_no,body)
        SELECT pg_temp.current_version(attachment),attachment,1,n,'page '||n FROM generate_series(1,100) n;
    RESET ROLE;
    IF pg_stat_get_xact_tuples_inserted('context.embedding_work'::regclass)
       + pg_stat_get_xact_tuples_updated('context.embedding_work'::regclass)-before_count<>2 THEN
        RAISE EXCEPTION 'Expected one queue write per profile for the whole PDF';
    END IF;
    PERFORM pg_temp.take_jobs(ARRAY[attachment],2);
    UPDATE context.record_pages SET body='replacement' WHERE record_id=attachment;
    UPDATE context.embedding_models SET state='retired' WHERE name='green';
    IF EXISTS (SELECT FROM context.embedding_work WHERE profile='green') THEN RAISE EXCEPTION 'Retired job'; END IF;
    PERFORM pg_temp.take_jobs(ARRAY[attachment]);

    -- Precomputed names cannot expand the requesting agent's selection.
    SET LOCAL ROLE myctx_request;
    SET LOCAL myctx.scopes='context:read';
    SELECT id INTO STRICT aid FROM context.observe_agent(
        '{"client_id":"queue","issuer":"https://example.test","subject":"reader"}',
        extract(epoch FROM now())::bigint+600);
    SET LOCAL myctx.scopes='console:full';
    IF NOT context.set_agent_access(aid,0,true,'read',ARRAY[shared],'{}') THEN RAISE EXCEPTION 'Selection failed'; END IF;
    PERFORM set_config('myctx.agent_id',aid,true);
    SET LOCAL myctx.scopes='context:read,vault:read';
    SET LOCAL myctx.keyword_search='on';
    IF ARRAY(SELECT id FROM context.search('repo review'))
        IS DISTINCT FROM ARRAY[shared]
        OR EXISTS (SELECT FROM context.record_titles WHERE record_id IN (personal,attachment)) THEN
        RAISE EXCEPTION 'Agent selection lost during filtered search';
    END IF;
END;
$$;
ROLLBACK;
