-- Exercise the same positive term expansion, permissions and fallback as both clients.
BEGIN;
\ir ../../helpers/records.sql
SET LOCAL plan_cache_mode = force_generic_plan;
SET LOCAL track_functions = 'all';
SELECT context.search_set_languages(ARRAY['english', 'russian']::regconfig[]);
CREATE TEXT SEARCH CONFIGURATION public.preview_custom (COPY = pg_catalog.english);
INSERT INTO context.users (username) VALUES ('map_alice'), ('map_bob');
INSERT INTO context.circles (name, created_by) VALUES ('map_family', context.resolve_user_id('map_alice'));
INSERT INTO context.circle_members (circle, user_id, role, invited_by)
VALUES ('map_family', context.resolve_user_id('map_bob'), 'read', context.resolve_user_id('map_alice'));

DO $$
DECLARE
    alice uuid := context.resolve_user_id('map_alice');
    bob uuid := context.resolve_user_id('map_bob');
    langs regconfig[] := (SELECT languages FROM context.search_settings);
    doc uuid;
    shared uuid;
    agent text;
    m context.preview_passages;
    original text;
    sample text;
    part text;
    q text;
    terms tsquery;
    expected text;
    actual text;
    tuple_id tid;
    calls bigint;
    headline oid := 'context.search_headline(text,tsquery,regconfig[])'::regprocedure;
    v integer;
BEGIN
    SET LOCAL ROLE myctx_request;
    PERFORM set_config('myctx.user_id',alice::text,true);
    SET LOCAL myctx.scopes = 'console:full';
    -- A multibyte body, with the space in the quoted phrase on a block boundary.
    original := repeat('тест ',319) || 'repo review. Running runners, книги, café and a wheelbarrow. '
        || repeat('quiet garden path ',900);
    doc := context.add_record('document', 'map_alice', 'Thunderstorm', original, p_tags => ARRAY['no-embed']);
    shared := context.add_record('document', 'map_family', 'Shared note', original);
    SELECT * INTO STRICT m FROM context.preview_passages WHERE record_id=doc;
    SELECT ctid INTO STRICT tuple_id FROM context.preview_passages WHERE record_id=doc;
    IF m.starts[2] <> 1601 THEN RAISE EXCEPTION 'fixture lost phrase boundary'; END IF;
    FOREACH q IN ARRAY ARRAY['"repo review"','running','книга','cafe','wheelbarow','thunderstorm'] LOOP
        SELECT w.terms::tsquery INTO STRICT terms FROM context.search_records(q) w WHERE record_id=doc;
        expected := context.search_headline(original,terms,langs);
        SELECT snippet INTO STRICT actual FROM context.search(q) WHERE id=doc;
        IF actual IS DISTINCT FROM expected THEN
            RAISE EXCEPTION 'headline for % changed: % vs %',q,actual,expected;
        END IF;
        IF q='"repo review"' THEN
            part := context.preview_window(original,terms,langs,m);
            IF part IS NULL OR length(part) >= length(original)/2 OR part NOT LIKE '%repo review%'
               OR actual NOT LIKE E'%\x02repo\x03 \x02review\x03%' THEN
                RAISE EXCEPTION 'unbounded or incomplete phrase window: %',actual;
            END IF;
        END IF;
    END LOOP;

    -- Bold text is no match, and does not hide one that only a later language finds.
    actual := context.search_headline('Some **bold** text about книги', to_tsquery('russian','книга'), langs);
    IF actual IS DISTINCT FROM E'Some **bold** text about \x02книги\x03' THEN
        RAISE EXCEPTION 'bold text changed the highlight: %',actual;
    END IF;

    -- Check database work, including the title-only shortcut.
    calls := pg_stat_get_xact_function_calls(headline);
    SELECT snippet INTO STRICT actual FROM context.search('thunderstorm') WHERE id=doc;
    IF actual IS DISTINCT FROM regexp_replace(left(original,240),'\s+',' ','g')
       OR pg_stat_get_xact_function_calls(headline) <> calls THEN
        RAISE EXCEPTION 'title-only hit ran the body highlighter';
    END IF;
    IF context.preview_window(original,'repo'::tsquery,'{}',m) IS NOT NULL THEN
        RAISE EXCEPTION 'mismatched configuration used the shortcut';
    END IF;
    PERFORM pg_temp.save(doc, p_title => 'Revised', p_tags => ARRAY['notes']);
    IF (SELECT ctid FROM context.preview_passages WHERE record_id=doc) IS DISTINCT FROM tuple_id THEN
        RAISE EXCEPTION 'metadata edit rewrote passage map';
    END IF;

    -- A later, stronger match must not disappear behind the first word.
    sample := 'review ' || original || ' repo review';
    PERFORM pg_temp.save(doc, p_body => sample);
    SELECT * INTO STRICT m FROM context.preview_passages WHERE record_id=doc;
    IF context.preview_window(sample,'repo | review'::tsquery,langs,m) IS NOT NULL OR
       context.record_headline(sample,'repo | review',langs,m) IS DISTINCT FROM
       context.search_headline(sample,'repo | review',langs) THEN
        RAISE EXCEPTION 'distant highlights did not use original input';
    END IF;
    FOREACH sample IN ARRAY ARRAY['short',repeat(repeat('x',1900)||' ',6),repeat(E'\x02odd\x03 ',1000),
        repeat('note ',319)||'<tag name="repo review">'||original] LOOP
        PERFORM pg_temp.save(doc, p_body => sample);
        IF EXISTS (SELECT FROM context.preview_passages WHERE record_id=doc) OR
           context.record_headline(sample,'repo',langs,NULL) IS DISTINCT FROM
           context.search_headline(sample,'repo',langs) THEN
            RAISE EXCEPTION 'unsafe or short input did not fall back';
        END IF;
    END LOOP;
    sample := repeat('quiet notes ',2200)||'lightning';
    PERFORM pg_temp.save(doc, p_body => sample);
    SELECT ctid INTO STRICT tuple_id FROM context.preview_passages WHERE record_id=doc;
    SELECT snippet INTO STRICT actual FROM context.search('lightning') WHERE id=doc;
    IF actual NOT LIKE E'%\x02lightning\x03' THEN
        RAISE EXCEPTION 'a word after the first part is not shown: %',actual;
    END IF;
    v := pg_temp.save(doc, p_body => sample||' tail');
    IF (SELECT ctid FROM context.preview_passages WHERE record_id=doc) IS DISTINCT FROM tuple_id THEN
        RAISE EXCEPTION 'tail edit rewrote passage map';
    END IF;
    RESET ROLE;
    PERFORM context.search_set_languages(ARRAY['public.preview_custom']::regconfig[]);
    IF EXISTS (SELECT FROM context.preview_passages WHERE record_id=doc) THEN
        RAISE EXCEPTION 'custom configuration retained an unsafe map';
    END IF;
    PERFORM context.search_set_languages('{}'::regconfig[]);
    SET LOCAL ROLE myctx_request;
    IF NOT EXISTS (SELECT FROM context.preview_passages WHERE record_id=doc AND languages='{}')
       OR (SELECT revision FROM context.records WHERE id=doc) <> v THEN
        RAISE EXCEPTION 'language rebuild missed map or changed version';
    END IF;

    IF has_table_privilege(current_user,'context.preview_passages','INSERT,UPDATE,DELETE')
       OR has_table_privilege('myctx_runtime','context.preview_passages','SELECT') THEN
        RAISE EXCEPTION 'unexpected passage grants';
    END IF;
    PERFORM set_config('myctx.user_id',bob::text,true);
    IF EXISTS (SELECT FROM context.preview_passages WHERE record_id=doc)
       OR NOT EXISTS (SELECT FROM context.preview_passages WHERE record_id=shared) THEN
        RAISE EXCEPTION 'passage visibility differs from parent';
    END IF;
    RESET ROLE;
    DELETE FROM context.circle_members WHERE circle='map_family' AND user_id=bob;
    SET LOCAL ROLE myctx_request;
    IF EXISTS (SELECT FROM context.preview_passages WHERE record_id=shared) THEN
        RAISE EXCEPTION 'revoked circle member retained passage access';
    END IF;
    PERFORM set_config('myctx.user_id',alice::text,true);
    SET LOCAL myctx.scopes = 'vault:read';
    IF EXISTS (SELECT FROM context.preview_passages) THEN RAISE EXCEPTION 'vault-only read'; END IF;
    SET LOCAL myctx.scopes = 'context:read';
    SELECT id INTO agent FROM context.observe_agent(
        '{"client_id":"app","issuer":"https://example.test","subject":"user"}',
        extract(epoch FROM now())::bigint+600);
    SET LOCAL myctx.scopes = 'console:full';
    IF NOT context.set_agent_access(agent,0,true,'read',ARRAY[doc],'{}') THEN
        RAISE EXCEPTION 'agent setup failed';
    END IF;
    PERFORM set_config('myctx.agent_id',agent,true);
    SET LOCAL myctx.scopes = 'context:read,vault:read';
    IF EXISTS (SELECT FROM context.preview_passages WHERE record_id=shared)
       OR NOT EXISTS (SELECT FROM context.preview_passages WHERE record_id=doc) THEN
        RAISE EXCEPTION 'agent saw the wrong maps';
    END IF;
    RESET ROLE;
    -- Ordinary deletion is blocked by the last-owner guard.
    IF NOT EXISTS (SELECT FROM pg_constraint WHERE conrelid='context.preview_passages'::regclass
        AND confrelid='context.records'::regclass AND confdeltype='c') THEN
        RAISE EXCEPTION 'passage data must be removed with the document';
    END IF;
END;
$$;
ROLLBACK;
