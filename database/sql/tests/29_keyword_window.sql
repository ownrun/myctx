-- Reuse a generic plan as identities, selections and source permissions change.
BEGIN;
SET LOCAL plan_cache_mode = force_generic_plan;
INSERT INTO context.users (username) VALUES ('window_owner'), ('window_reader');

CREATE FUNCTION pg_temp.keyword(q text, space_filter text DEFAULT NULL)
RETURNS TABLE (id uuid, level smallint, matched jsonb) LANGUAGE sql STABLE AS $$
    SELECT w.doc_id,w.my_level,context.keyword_evidence(w.doc_id,w.evidence,q,1)
    FROM context.keyword_window(q,space_filter,NULL,false,10,NULL,true,false,NULL,NULL,true,1,true,'relevance') w
$$;

DO $$
DECLARE
    owner_id uuid := context.resolve_user_id('window_owner');
    reader uuid := context.resolve_user_id('window_reader');
    selected uuid;
    hidden uuid;
    attachment uuid;
    secret uuid;
    aid text;
    hint jsonb;
    hit record;
BEGIN
    SET LOCAL ROLE myctx_vault;
    IF has_function_privilege('context._search_access()','EXECUTE')
       OR has_function_privilege('context._protected_in_scope(text,tsquery,integer,uuid[])','EXECUTE')
       OR has_function_privilege('context._keyword_targets(text,boolean,integer,uuid[],boolean)','EXECUTE')
       THEN RAISE EXCEPTION 'Untrusted caller may supply grant set'; END IF;
    SET LOCAL myctx.scopes='console:full';
    SET LOCAL myctx.actor='embedding-worker';
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    INSERT INTO context.circles(name) VALUES ('window_circle'),('window_unselected');
    INSERT INTO context.documents(space,title,body) VALUES ('window_owner','First','repo review') RETURNING id INTO selected;
    INSERT INTO context.documents(space,title,body) VALUES ('window_owner','Second','repo review') RETURNING id INTO hidden;
    INSERT INTO context.document_circles(document_id,circle,access) VALUES
        (selected,'window_circle','write'),(selected,'window_unselected','read');
    INSERT INTO context.circle_members(circle,user_id,role) VALUES ('window_circle',reader,'write');
    INSERT INTO context.document_members(document_id,user_id,role) VALUES (selected,reader,'read');
    INSERT INTO vault.files(document_id,filename,description,mime_type,data)
        VALUES (selected,'Report.pdf','receipt','application/pdf','file') RETURNING id INTO attachment;
    INSERT INTO vault.files(document_id,filename,mime_type,data,is_secret)
        VALUES (selected,'protected.pdf','application/pdf','private',true) RETURNING id INTO secret;
    INSERT INTO vault.file_pages(file_id,checksum,extractor,page_no,body)
        SELECT f.id,f.checksum,1,n,CASE WHEN f.id=secret THEN 'protectedwords' ELSE 'needle '||n END
        FROM vault.files f CROSS JOIN generate_series(1,2) n WHERE f.id IN (secret,attachment);
    INSERT INTO vault.secrets(document_id,data) VALUES (selected,'{"fieldname":"v1:0000000000000000:valueonly"}');
    -- Ensure the page probe runs, including with the forced generic plan.
    INSERT INTO context.documents(space,title)
        SELECT 'window_owner','Memo '||n FROM generate_series(1,80) n;
    SELECT * INTO STRICT hit FROM pg_temp.keyword('needle');
    IF hit.matched->0->>'excerpt' IS DISTINCT FROM 'needle 1' OR (hit.matched->0->>'page')::int IS DISTINCT FROM 1
       OR hit.matched->0->>'filename' IS DISTINCT FROM 'Report.pdf' THEN RAISE EXCEPTION 'wrong first page'; END IF;
    SELECT * INTO STRICT hit FROM pg_temp.keyword('protectedwords');
    IF hit.matched->0 ? 'excerpt' OR hit.matched->0->>'kind' IS DISTINCT FROM 'secret_file'
        THEN RAISE EXCEPTION 'protected content in evidence'; END IF;
    SELECT evidence INTO STRICT hint FROM context.keyword_window('needle',NULL,NULL,false,1,NULL,true,false,
        NULL,NULL,true,1,true,'relevance');
    IF hint->0 ? 'excerpt' OR hint->0 ? 'filename' THEN RAISE EXCEPTION 'early file content'; END IF;
    IF context.keyword_evidence(hidden,hint,'needle',1) IS NOT NULL
        THEN RAISE EXCEPTION 'evidence from another readable parent'; END IF;
    SET LOCAL myctx.scopes='context:read';
    SELECT id INTO STRICT aid FROM context.observe_agent(
        '{"client_id":"window","issuer":"https://example.test","subject":"reader"}',
        extract(epoch FROM now())::bigint+600);
    SET LOCAL myctx.scopes='console:full';
    IF NOT vault.set_agent_access(aid,0,true,false,ARRAY[selected],'{}')
        THEN RAISE EXCEPTION 'selection failed'; END IF;
    PERFORM set_config('myctx.agent_id',aid,true);
    SET LOCAL myctx.scopes='context:read,vault:read';
    IF EXISTS (SELECT FROM pg_temp.keyword('receipt')) OR EXISTS (SELECT FROM pg_temp.keyword('needle'))
       OR EXISTS (SELECT FROM context.search_ordinary_files(ARRAY[attachment]))
        THEN RAISE EXCEPTION 'agent file ceiling ignored'; END IF;
    SET LOCAL myctx.agent_id='';
    SET LOCAL myctx.scopes='console:full';
    IF NOT vault.set_agent_access(aid,1,true,true,ARRAY[selected],'{}')
        THEN RAISE EXCEPTION 'file selection failed'; END IF;
    PERFORM set_config('myctx.agent_id',aid,true);
    SET LOCAL myctx.scopes='context:read,vault:read';
    -- The semantic page shares the same live grants, but classifies only
    -- ordinary attachments in the batch. Protected matches have separate rules.
    IF ARRAY(SELECT doc FROM context.search_document_levels()) IS DISTINCT FROM ARRAY[selected]
       OR ARRAY(SELECT id FROM context.search_ordinary_files(ARRAY[attachment,secret]))
          IS DISTINCT FROM ARRAY[attachment]
       THEN RAISE EXCEPTION 'wrong semantic selection or attachment kind'; END IF;
    IF ARRAY(SELECT id FROM pg_temp.keyword('repo review')) IS DISTINCT FROM ARRAY[selected]
       OR EXISTS (SELECT FROM pg_temp.keyword('repo review','window_unselected'))
       OR EXISTS (SELECT FROM pg_temp.keyword('protectedwords'))
       OR EXISTS (SELECT FROM pg_temp.keyword('valueonly'))
       OR NOT EXISTS (SELECT FROM pg_temp.keyword('fieldname') WHERE matched->0->>'key'='fieldname')
       OR NOT EXISTS (SELECT FROM pg_temp.keyword('protected.pdf'))
       OR NOT EXISTS (SELECT FROM pg_temp.keyword('receipt') WHERE matched->0->>'filename'='Report.pdf')
       THEN RAISE EXCEPTION 'selection, labels or protected match changed'; END IF;
    SET LOCAL ROLE myctx_user;
    IF EXISTS (SELECT FROM pg_temp.keyword('receipt')) OR EXISTS (SELECT FROM pg_temp.keyword('needle'))
       OR EXISTS (SELECT FROM context.search_ordinary_files(ARRAY[attachment]))
        THEN RAISE EXCEPTION 'ordinary match without vault role'; END IF;
    SET LOCAL ROLE myctx_vault;
    SET LOCAL myctx.scopes='context:read';
    IF EXISTS (SELECT FROM pg_temp.keyword('needle')) OR context.keyword_evidence(selected,hint,'needle',1) IS NOT NULL
       OR EXISTS (SELECT FROM context.search_ordinary_files(ARRAY[attachment]))
        THEN RAISE EXCEPTION 'ordinary match without vault scope'; END IF;
    SET LOCAL myctx.agent_id='';
    SET LOCAL myctx.scopes='context:read,vault:read';
    PERFORM set_config('myctx.user_id',reader::text,true);
    SELECT * INTO STRICT hit FROM pg_temp.keyword('repo review');
    IF hit.level IS DISTINCT FROM (SELECT access_level FROM context.search_document_levels() WHERE doc=selected)
       OR hit.level<>2 OR hit.level IS DISTINCT FROM context.my_document_access(selected)
        THEN RAISE EXCEPTION 'combined access level mismatch'; END IF;
    RESET ROLE;
    DELETE FROM context.circle_members WHERE circle='window_circle' AND user_id=reader;
    SET LOCAL ROLE myctx_vault;
    SELECT * INTO STRICT hit FROM pg_temp.keyword('repo review');
    IF hit.level<>1 THEN RAISE EXCEPTION 'stale write access'; END IF;
    RESET ROLE;
    DELETE FROM context.document_members WHERE document_id=selected AND user_id=reader;
    SET LOCAL ROLE myctx_vault;
    IF EXISTS (SELECT FROM pg_temp.keyword('repo review'))
       OR EXISTS (SELECT FROM pg_temp.keyword('needle'))
       OR context.keyword_evidence(selected,hint,'needle',1) IS NOT NULL
       OR EXISTS (SELECT FROM context.search_document_levels() WHERE doc=selected)
       OR EXISTS (SELECT FROM context.search_ordinary_files(ARRAY[attachment]))
       THEN RAISE EXCEPTION 'stale grant or evidence after revocation'; END IF;
END;
$$;
-- Each near miss violates exactly one filter. Even a matching attachment
-- cannot bring back an excluded parent or an archived file source.
CREATE FUNCTION pg_temp.filtered(q text, archived boolean, tags text[] DEFAULT ARRAY['red', 'blue'])
RETURNS SETOF uuid LANGUAGE sql STABLE AS $$
    SELECT doc_id FROM context.keyword_window(q,'filter_circle',tags,archived,10,3,false,false,
        NULL,NULL,false,1,true,'title')
$$;

DO $$
DECLARE
    active_id uuid;
    archived_id uuid;
BEGIN
    SET LOCAL ROLE myctx_vault;
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',context.resolve_user_id('window_owner')::text,true);
    INSERT INTO context.circles(name) VALUES ('filter_circle');
    INSERT INTO context.documents(space,title,body,tags,ends_on)
    SELECT 'window_owner',label,'prism',
           CASE WHEN label='Tag' THEN ARRAY['red'] ELSE ARRAY['red','blue'] END,
           now()+make_interval(days=>days)
    FROM (VALUES ('Active',1),('Archived',1),('Space',1),('Tag',1),
                 ('Later',7),('Overdue',-1),('Undated',NULL)) f(label,days);
    INSERT INTO context.document_circles(document_id,circle,access)
        SELECT id,'filter_circle','read' FROM context.documents WHERE body='prism' AND title<>'Space';
    INSERT INTO vault.files(document_id,filename,mime_type,data)
        SELECT id,'sapphire.txt','text/plain','sample' FROM context.documents WHERE body='prism';
    SELECT id INTO STRICT active_id FROM context.documents WHERE title='Active';
    UPDATE context.documents SET archived_at=now() WHERE title='Archived' RETURNING id INTO STRICT archived_id;
    IF ARRAY(SELECT * FROM pg_temp.filtered('prism',false)) IS DISTINCT FROM ARRAY[active_id]
       OR ARRAY(SELECT * FROM pg_temp.filtered('prism',true)) IS DISTINCT FROM ARRAY[active_id,archived_id]
       OR ARRAY(SELECT * FROM pg_temp.filtered('sapphire',true)) IS DISTINCT FROM ARRAY[active_id]
       OR EXISTS (SELECT FROM pg_temp.filtered('prism',true,ARRAY['absent']))
       OR EXISTS (SELECT FROM pg_temp.filtered('sapphire',true,ARRAY['absent']))
       THEN RAISE EXCEPTION 'space, tags, expiry or archive filter widened the search'; END IF;
END;
$$;
ROLLBACK;
