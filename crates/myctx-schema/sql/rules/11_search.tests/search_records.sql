-- Reuse a generic plan as identities, selections and source permissions change.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_hits.sql
SET LOCAL plan_cache_mode = force_generic_plan;
INSERT INTO context.users (username) VALUES ('window_owner'), ('window_reader');

DO $$
DECLARE
    owner_id uuid := context.resolve_user_id('window_owner');
    reader uuid := context.resolve_user_id('window_reader');
    selected uuid;
    hidden uuid;
    report uuid;
    private uuid;
    aid text;
    hit record;
BEGIN
    SET LOCAL ROLE myctx_request;
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    INSERT INTO context.circles(name) VALUES ('window_circle'),('window_unselected');
    selected := context.add_record('document', 'window_owner', 'First', 'repo review');
    hidden := context.add_record('document', 'window_owner', 'Second', 'repo review');
    report := context.add_record('file', 'window_owner', 'Report.pdf', 'receipt', p_mime=>'application/pdf',
        p_checksum=>pg_temp.blob('file'));
    private := context.add_record('file', 'window_owner', 'protected.pdf', p_mime=>'application/pdf',
        p_checksum=>pg_temp.blob('private'), p_sensitive=>true, p_sealed=>pg_temp.seal('protectedwords'));
    INSERT INTO context.record_circles(record_id,circle,access) VALUES
        (selected,'window_circle','write'),(selected,'window_unselected','read'),(report,'window_circle','write');
    INSERT INTO context.circle_members(circle,user_id,role) VALUES ('window_circle',reader,'write');
    INSERT INTO context.record_members(record_id,user_id,role) VALUES (selected,reader,'read');
    PERFORM pg_temp.page(report,n,'needle '||n) FROM generate_series(1,2) n;
    -- Ensure the page probe runs, including with the forced generic plan.
    PERFORM context.add_record('document','window_owner','Memo '||n) FROM generate_series(1,80) n;
    SELECT * INTO STRICT hit FROM pg_temp.hits('needle');
    IF hit.id IS DISTINCT FROM report OR hit.page IS DISTINCT FROM 1 OR hit.excerpt IS DISTINCT FROM 'needle 1'
        THEN RAISE EXCEPTION 'wrong first page: %',hit; END IF;
    -- PostgreSQL cannot read a sensitive text, so a person finds it by its name.
    IF EXISTS (SELECT FROM pg_temp.hits('protectedwords')) OR NOT EXISTS (SELECT FROM pg_temp.hits('protected.pdf') WHERE id=private)
        THEN RAISE EXCEPTION 'a person finds a sensitive file by its name only'; END IF;

    SET LOCAL myctx.scopes='context:read,vault:read';
    SELECT id INTO STRICT aid FROM context.observe_agent(
        '{"client_id":"window","issuer":"https://example.test","subject":"reader"}',
        extract(epoch FROM now())::bigint+600);
    SET LOCAL myctx.scopes='console:full';
    -- The assistant can find the files but not read them.
    IF NOT context.set_agent_access(aid,0,true,'find',ARRAY[selected,report,private],'{}')
        THEN RAISE EXCEPTION 'selection failed'; END IF;
    PERFORM set_config('myctx.agent_id',aid,true);
    SET LOCAL myctx.scopes='context:read,vault:read';
    IF EXISTS (SELECT FROM pg_temp.hits('receipt')) OR EXISTS (SELECT FROM pg_temp.hits('needle'))
       OR context.page_match(report,1,1,'needle') IS NOT NULL
       OR NOT EXISTS (SELECT FROM pg_temp.hits('report') WHERE id=report AND NOT can_read)
        THEN RAISE EXCEPTION 'agent file ceiling ignored'; END IF;
    SET LOCAL myctx.agent_id='';
    SET LOCAL myctx.scopes='console:full';
    IF NOT context.set_agent_access(aid,1,true,'read',ARRAY[selected,report,private],'{}')
        THEN RAISE EXCEPTION 'file selection failed'; END IF;
    PERFORM set_config('myctx.agent_id',aid,true);
    SET LOCAL myctx.scopes='context:read,vault:read';
    IF ARRAY(SELECT id FROM pg_temp.hits('repo review')) IS DISTINCT FROM ARRAY[selected]
       OR EXISTS (SELECT FROM context.search_records('repo review','window_unselected'))
       OR EXISTS (SELECT FROM pg_temp.hits('protectedwords'))
       OR NOT EXISTS (SELECT FROM pg_temp.hits('protected.pdf') WHERE id=private AND NOT can_read)
       OR NOT EXISTS (SELECT FROM pg_temp.hits('receipt') WHERE id=report AND can_read)
       THEN RAISE EXCEPTION 'selection, names or protected match changed'; END IF;
    -- Without vault:read, files can be found but not read.
    SET LOCAL myctx.scopes='context:read';
    IF EXISTS (SELECT FROM pg_temp.hits('receipt')) OR EXISTS (SELECT FROM pg_temp.hits('needle'))
       OR context.page_match(report,1,1,'needle') IS NOT NULL
        THEN RAISE EXCEPTION 'ordinary match without vault scope'; END IF;

    SET LOCAL myctx.agent_id='';
    SET LOCAL myctx.scopes='context:read,vault:read';
    PERFORM set_config('myctx.user_id',reader::text,true);
    SELECT * INTO STRICT hit FROM context.search_records('repo review');
    IF hit.access_level<>2 OR hit.access_level IS DISTINCT FROM context.my_record_access(selected)
        THEN RAISE EXCEPTION 'combined access level mismatch'; END IF;
    RESET ROLE;
    DELETE FROM context.circle_members WHERE circle='window_circle' AND user_id=reader;
    SET LOCAL ROLE myctx_request;
    SELECT * INTO STRICT hit FROM context.search_records('repo review');
    IF hit.access_level<>1 THEN RAISE EXCEPTION 'stale write access'; END IF;
    RESET ROLE;
    DELETE FROM context.record_members WHERE record_id=selected AND user_id=reader;
    SET LOCAL ROLE myctx_request;
    IF EXISTS (SELECT FROM pg_temp.hits('repo review')) OR EXISTS (SELECT FROM pg_temp.hits('needle'))
       OR context.page_match(report,1,1,'needle') IS NOT NULL
       THEN RAISE EXCEPTION 'stale grant or page after revocation'; END IF;
END;
$$;

-- Each near miss violates exactly one filter.
CREATE FUNCTION pg_temp.filtered(q text, archived text, tags text[] DEFAULT ARRAY['red', 'blue'])
RETURNS SETOF text LANGUAGE sql STABLE AS $$
    SELECT r.title FROM context.search_records(q,'filter_circle',p_tags=>tags,p_archived=>archived,p_sort=>'title',p_days=>3)
    JOIN context.records r ON r.id=record_id ORDER BY r.title
$$;
CREATE FUNCTION pg_temp.below(p text, k text DEFAULT NULL) RETURNS SETOF text LANGUAGE sql STABLE AS $$
    SELECT r.title FROM context.search_records('prism',p_prefix=>p,p_kind=>k,p_limit=>100) JOIN context.records r ON r.id=record_id
    WHERE r.prefix<>'' ORDER BY r.title
$$;

-- What is left with one more filter.
CREATE FUNCTION pg_temp.fits(filter text, q text DEFAULT 'scan') RETURNS text LANGUAGE plpgsql STABLE AS $$
DECLARE names text;
BEGIN
    EXECUTE format('SELECT string_agg(r.title, '','' ORDER BY r.title) FROM context.search_records($1, %s) JOIN context.records r ON r.id=record_id',
        filter) INTO names USING q;
    RETURN names;
END;
$$;

DO $$
DECLARE
    archived_id uuid;
BEGIN
    SET LOCAL ROLE myctx_request;
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',context.resolve_user_id('window_owner')::text,true);
    INSERT INTO context.circles(name) VALUES ('filter_circle');
    PERFORM context.add_record('document','window_owner',label,'prism',
           p_tags=>CASE label WHEN 'Tag' THEN ARRAY['red'] WHEN 'Trip' THEN ARRAY['red','blue','travel'] ELSE ARRAY['red','blue'] END,
           p_ends=>now()+make_interval(days=>days))
    FROM (VALUES ('Active',1),('Archived',1),('Space',1),('Tag',1),
                 ('Later',7),('Overdue',-1),('Trip',-1),('Undated',NULL)) f(label,days);
    INSERT INTO context.record_circles(record_id,circle,access)
        SELECT id,'filter_circle','read' FROM context.records JOIN context.record_texts ON record_id=id
        WHERE body='prism' AND title<>'Space';
    UPDATE context.records SET archived_at=now() WHERE title='Archived' RETURNING id INTO STRICT archived_id;
    IF ARRAY(SELECT * FROM pg_temp.filtered('prism','exclude')) IS DISTINCT FROM ARRAY['Active','Overdue']
       OR ARRAY(SELECT * FROM pg_temp.filtered('prism','include')) IS DISTINCT FROM ARRAY['Active','Archived','Overdue']
       OR ARRAY(SELECT * FROM pg_temp.filtered('prism','only')) IS DISTINCT FROM ARRAY['Archived']
       OR EXISTS (SELECT FROM pg_temp.filtered('prism','include',ARRAY['absent']))
       THEN RAISE EXCEPTION 'space, tags, expiry or archive filter widened the search'; END IF;

    -- A prefix is whole parts of the path. Signs of LIKE mean nothing in it.
    PERFORM context.add_record('document','window_owner',label,'prism',p_prefix=>path)
        FROM (VALUES ('P1','trips'),('P2','trips/2026'),('P3','tripsy'),('P4','a_b'),('P5','axb/c')) f(label,path);
    PERFORM context.add_record('file','window_owner','P6.txt','prism',p_mime=>'text/plain',p_checksum=>pg_temp.blob('p'),p_prefix=>'trips/2026');
    IF ARRAY(SELECT * FROM pg_temp.below('Trips/')) IS DISTINCT FROM '{P1,P2,P6.txt}'
       OR ARRAY(SELECT * FROM pg_temp.below('trips/2026','file')) IS DISTINCT FROM '{P6.txt}'
       OR ARRAY(SELECT * FROM pg_temp.below('a_b')) IS DISTINCT FROM '{P4}'
       OR EXISTS (SELECT FROM pg_temp.below('trip'))
       THEN RAISE EXCEPTION 'prefix or kind filter is wrong'; END IF;
    -- The words of the path are words of the record.
    IF ARRAY(SELECT r.title FROM context.search_records('2026 trips') JOIN context.records r ON r.id=record_id
              WHERE match_type<>'partial' ORDER BY 1)
       IS DISTINCT FROM '{P2,P6.txt}' THEN RAISE EXCEPTION 'the words of the prefix do not match'; END IF;
    -- The same through the function that also shows the hits.
    IF ARRAY(SELECT title FROM context.search('prism',p_prefix=>'trips',p_kind=>'file')) IS DISTINCT FROM '{P6.txt}'
       OR (SELECT kind||' '||prefix FROM context.search('p6')) IS DISTINCT FROM 'file trips/2026'
       THEN RAISE EXCEPTION 'search dropped the filters'; END IF;
END;
$$;

-- The filters for files. They must not tell what kind of file it is that somebody has to ask for, and not that a file
-- is on a document that they cannot find.
DO $$
DECLARE
    owner_id uuid := context.resolve_user_id('window_owner');
    trip uuid;
    closed uuid;
    aid text;
    problems text;
BEGIN
    SET LOCAL ROLE myctx_request;
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    trip := context.add_record('document','window_owner','scan trip');
    closed := context.add_record('document','window_owner','scan closed');
    PERFORM context.add_record('file','window_owner','scan loose.png',p_mime=>'image/png',p_checksum=>pg_temp.blob('l')),
        context.add_record('file','window_owner','scan pass.pdf',p_mime=>'application/pdf',p_checksum=>pg_temp.blob('s'),
            p_sensitive=>true,p_sealed=>pg_temp.seal(''),p_attach_to=>trip),
        context.add_record('file','window_owner','scan ticket.pdf',p_mime=>'application/pdf',p_checksum=>pg_temp.blob('t'),p_attach_to=>trip),
        context.add_record('file','window_owner','scan notes.txt',p_mime=>'text/plain',p_checksum=>pg_temp.blob('n'),p_attach_to=>closed),
        context.add_record('file','window_owner','scan data.bin',p_mime=>'application/zip',p_checksum=>pg_temp.blob('d'),p_attach_to=>closed);
    SELECT string_agg(f||' found '||coalesce(pg_temp.fits(f),'nothing'),E'\n') INTO problems FROM (VALUES
        ('p_file_type=>''pdf''','scan pass.pdf,scan ticket.pdf'),('p_file_type=>''image''','scan loose.png'),
        ('p_file_type=>''text''','scan notes.txt'),('p_file_type=>''other''','scan data.bin'),
        ('p_file_type=>''pdf'',p_kind=>''document''',NULL),
        ('p_origin=>''note''','scan closed,scan trip'),('p_origin=>''note'',p_kind=>''file''',NULL),('p_origin=>''email''',NULL),
        (format('p_document=>%L',trip),'scan pass.pdf,scan ticket.pdf'),(format('p_document=>%L',gen_random_uuid()),NULL),
        ('p_attached=>true','scan data.bin,scan notes.txt,scan pass.pdf,scan ticket.pdf'),('p_attached=>false','scan loose.png'),
        ('p_sensitive=>true','scan pass.pdf'),('p_sensitive=>false,p_kind=>''document''','scan closed,scan trip')
    ) c(f,wanted) WHERE pg_temp.fits(f) IS DISTINCT FROM wanted;
    IF problems IS NOT NULL THEN RAISE EXCEPTION 'wrong files: %',problems; END IF;

    INSERT INTO context.record_circles(record_id,circle,access)
        SELECT id,'filter_circle','read' FROM context.records WHERE title='scan loose.png';
    IF pg_temp.fits('p_space=>''filter_circle''') IS DISTINCT FROM 'scan loose.png' THEN RAISE EXCEPTION 'the circle lost its file'; END IF;

    -- An assistant with a selection that leaves out one document.
    SET LOCAL myctx.scopes='context:read,vault:read';
    SELECT id INTO STRICT aid FROM context.observe_agent(
        '{"client_id":"files","issuer":"https://example.test","subject":"reader"}',extract(epoch FROM now())::bigint+600);
    SET LOCAL myctx.scopes='console:full';
    IF NOT context.set_agent_access(aid,0,true,'read',
        ARRAY(SELECT id FROM context.records WHERE title LIKE 'scan %' AND id<>closed),'{filter_circle}') THEN RAISE EXCEPTION 'selection failed'; END IF;
    PERFORM set_config('myctx.agent_id',aid,true);
    SET LOCAL myctx.scopes='context:read,vault:read';
    SELECT string_agg(f||' found '||coalesce(pg_temp.fits(f),'nothing'),E'\n') INTO problems FROM (VALUES
        ('p_file_type=>''image''','scan loose.png'),('p_file_type=>''pdf''','scan ticket.pdf'),('p_file_type=>''hidden''','scan pass.pdf'),
        -- The first by name is the one of unknown type. It takes no place from the others.
        ('p_limit=>1,p_kind=>''file'',p_sort=>''title'',p_attached=>true','scan pass.pdf'),
        ('p_limit=>1,p_file_type=>''pdf'',p_sort=>''title''','scan ticket.pdf'),
        ('p_space=>''filter_circle''','scan loose.png'),
        (format('p_document=>%L',closed),NULL),('p_attached=>false','scan data.bin,scan loose.png,scan notes.txt')
    ) c(f,wanted) WHERE pg_temp.fits(f) IS DISTINCT FROM wanted;
    IF problems IS NOT NULL THEN RAISE EXCEPTION 'wrong files for an assistant: %',problems; END IF;
    -- Without the scope for documents, no document has files.
    SET LOCAL myctx.scopes='vault:read';
    IF pg_temp.fits(format('p_document=>%L',trip)) IS NOT NULL OR pg_temp.fits('p_kind=>''document''') IS NOT NULL
       OR pg_temp.fits('p_file_type=>''text''') IS DISTINCT FROM 'scan notes.txt'
        THEN RAISE EXCEPTION 'an assistant for files found something of a document'; END IF;
    -- And no file is in a circle, only in its own space.
    IF pg_temp.fits('p_space=>''filter_circle''') IS NOT NULL
       OR pg_temp.fits('p_space=>''window_owner'',p_file_type=>''image''') IS DISTINCT FROM 'scan loose.png'
        THEN RAISE EXCEPTION 'an assistant for files learned that a file is in a circle'; END IF;
    SET LOCAL myctx.agent_id='';
END;
$$;
ROLLBACK;
