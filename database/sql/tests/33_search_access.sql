-- Check both access plans against the independent point policy. Measure
-- grant rows read, including sequential scans and index entries, so a
-- small selection cannot silently regress to walking the entire account.
BEGIN;
SET LOCAL plan_cache_mode = force_generic_plan;
INSERT INTO context.users (username) VALUES ('batch_owner'), ('batch_reader');

CREATE FUNCTION pg_temp.grant_rows(tbl regclass) RETURNS bigint LANGUAGE sql AS $$
    SELECT pg_stat_get_xact_tuples_returned(tbl)
         + coalesce(sum(pg_stat_get_xact_tuples_returned(indexrelid)),0)::bigint
    FROM pg_index WHERE indrelid=tbl
$$;

CREATE FUNCTION pg_temp.check_access(expected integer, narrow boolean DEFAULT NULL) RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    actual jsonb;
    reference jsonb;
    direct_rows bigint := pg_temp.grant_rows('context.document_members');
    circle_rows bigint := pg_temp.grant_rows('context.document_circles');
BEGIN
    -- Exercise the result-level lookup as the restricted search role.
    SET LOCAL ROLE myctx_user;
    SELECT jsonb_agg(jsonb_build_array(doc,access_level) ORDER BY doc)
    INTO actual FROM context.search_document_levels();
    RESET ROLE;
    -- Measure only the batch, before the independent per-document checks.
    -- Each probe touches a handful of tuples. The bulk plan reads grants
    -- for at least 509 documents on each side of this fixture.
    direct_rows := pg_temp.grant_rows('context.document_members')-direct_rows;
    circle_rows := pg_temp.grant_rows('context.document_circles')-circle_rows;
    IF narrow AND (direct_rows>3*expected OR circle_rows>3*expected) THEN
        RAISE EXCEPTION 'Expected probes for % documents, read % direct and % circle links',
            expected,direct_rows,circle_rows;
    ELSIF NOT narrow AND (direct_rows<509 OR circle_rows<509) THEN
        RAISE EXCEPTION 'Expected bulk grants for % documents, read % direct and % circle links',
            expected,direct_rows,circle_rows;
    END IF;
    SELECT jsonb_agg(jsonb_build_array(id,level) ORDER BY id)
    INTO reference FROM (
        SELECT id,context.my_document_access(id) AS level FROM context.documents OFFSET 0
    ) d WHERE level>0;
    IF coalesce(jsonb_array_length(actual),0)<>expected OR actual IS DISTINCT FROM reference THEN
        RAISE EXCEPTION 'Wrong grant set, expected % documents, got %',expected,jsonb_array_length(actual);
    END IF;
END;
$$;

DO $$
DECLARE
    owner_id uuid := context.resolve_user_id('batch_owner');
    reader uuid := context.resolve_user_id('batch_reader');
    direct uuid;
    shared uuid;
    combined uuid;
    aid text;
    revision bigint := 2;
    n integer;
BEGIN
    SET LOCAL ROLE myctx_vault;
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    INSERT INTO context.circles(name) VALUES ('batch_small'),('batch_large');
    INSERT INTO context.documents(space,title)
        SELECT 'batch_owner','Note '||i FROM generate_series(1,512) i;
    SELECT id INTO STRICT direct FROM context.documents WHERE title='Note 1';
    SELECT id INTO STRICT shared FROM context.documents WHERE title='Note 2';
    SELECT id INTO STRICT combined FROM context.documents WHERE title='Note 3';
    INSERT INTO context.document_circles(document_id,circle,access)
        VALUES (shared,'batch_small','read'),(combined,'batch_small','write');
    INSERT INTO context.document_circles(document_id,circle,access)
        SELECT id,'batch_large','read' FROM context.documents WHERE id NOT IN (direct,shared,combined);
    INSERT INTO context.circle_members(circle,user_id,role)
        VALUES ('batch_small',reader,'write'),('batch_large',reader,'read');
    INSERT INTO context.document_members(document_id,user_id,role)
        SELECT id,reader,'read' FROM context.documents WHERE id<>shared;
    RESET ROLE;
    ANALYZE context.document_members,context.document_circles;
    SET LOCAL ROLE myctx_vault;
    PERFORM set_config('myctx.user_id',reader::text,true);
    SET LOCAL myctx.scopes='context:read';
    SELECT id INTO STRICT aid FROM context.observe_agent(
        '{"client_id":"batch","issuer":"https://example.test","subject":"reader"}',
        extract(epoch FROM now())::bigint+600);
    SET LOCAL myctx.scopes='console:full';
    IF NOT vault.set_agent_access(aid,0,true,false,ARRAY[direct,combined],ARRAY['batch_small'])
        THEN RAISE EXCEPTION 'Small selection failed'; END IF;
    SET LOCAL myctx.scopes='context:read';
    PERFORM set_config('myctx.agent_id',aid,true);
    RESET ROLE;
    PERFORM pg_temp.check_access(3,true);
    IF (SELECT access_level FROM context._search_access() WHERE doc=combined) IS DISTINCT FROM 2
        THEN RAISE EXCEPTION 'Lost stronger circle grant'; END IF;

    UPDATE context.circles SET archived_at=now() WHERE name='batch_small';
    PERFORM pg_temp.check_access(2);
    UPDATE context.circles SET archived_at=NULL WHERE name='batch_small';
    DELETE FROM context.circle_members WHERE user_id=reader AND circle='batch_small';
    PERFORM pg_temp.check_access(2);
    DELETE FROM context.document_members WHERE user_id=reader AND document_id=direct;
    PERFORM pg_temp.check_access(1);

    SET LOCAL myctx.agent_id='';
    SET LOCAL myctx.scopes='console:full';
    SET LOCAL ROLE myctx_vault;
    IF NOT vault.set_agent_access(aid,1,true,false,'{}',ARRAY['batch_large'])
        THEN RAISE EXCEPTION 'Large circle selection failed'; END IF;
    RESET ROLE;
    PERFORM set_config('myctx.agent_id',aid,true);
    SET LOCAL myctx.scopes='context:read';
    PERFORM pg_temp.check_access(509);
    -- Exercise the last small selection and the first bulk one.
    FOREACH n IN ARRAY ARRAY[128,129] LOOP
        SET LOCAL myctx.agent_id='';
        SET LOCAL myctx.scopes='console:full';
        SET LOCAL ROLE myctx_vault;
        IF NOT vault.set_agent_access(aid,revision,true,false,
            ARRAY(SELECT id FROM context.documents ORDER BY id LIMIT n),'{}')
            THEN RAISE EXCEPTION 'Selection failed at %',n; END IF;
        RESET ROLE;
        PERFORM set_config('myctx.agent_id',aid,true);
        SET LOCAL myctx.scopes='context:read';
        PERFORM pg_temp.check_access(n,n=128);
        revision := revision+1;
    END LOOP;
    SET LOCAL myctx.scopes='vault:read';
    IF EXISTS (SELECT FROM context._search_access())
       OR EXISTS (SELECT FROM context.search_document_levels()) THEN RAISE EXCEPTION 'Missing read scope'; END IF;
    SET LOCAL myctx.scopes='context:read';
    SET LOCAL myctx.agent_id='unknown';
    PERFORM pg_temp.check_access(0);
    SET LOCAL myctx.agent_id='';
    PERFORM pg_temp.check_access(510);
    UPDATE context.users SET enabled=false WHERE id=reader;
    IF EXISTS (SELECT FROM context._search_access())
       OR EXISTS (SELECT FROM context.search_document_levels()) THEN RAISE EXCEPTION 'Disabled user'; END IF;
END;
$$;
ROLLBACK;
