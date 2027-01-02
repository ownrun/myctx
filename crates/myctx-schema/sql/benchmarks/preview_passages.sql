-- On a disposable migrated database as test administrator. Compare the same
-- ranked page, including ordinary and deliberately scattered matches.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL myctx.caller = 'background';
SET LOCAL track_functions = 'all';
SELECT context.search_set_languages(ARRAY['english']::regconfig[]);
INSERT INTO context.users(username) VALUES ('passage_reader') RETURNING id AS reader \gset
SET LOCAL ROLE myctx_request;
SET LOCAL myctx.user_id = :'reader';
SET LOCAL myctx.scopes = 'context:read,context:write';
DO $$
DECLARE
    started timestamptz := clock_timestamp();
    build oid := 'context.refresh_preview_passages()'::regprocedure;
    size_bytes bigint;
    actual text[];
    baseline text[];
    elapsed numeric;
    windows integer;
    misses integer;
    wide integer;
    q text;
BEGIN
    PERFORM context.add_record('document','passage_reader','Engineering notes '||n,
        CASE WHEN n%2=0 THEN 'Repo review. ' ELSE '' END ||
        repeat('The team tested a change in a small, independent project. ',320) ||
        CASE WHEN n%2=1 THEN 'Repo review. ' ELSE '' END)
    FROM generate_series(1,80) n;
    elapsed := extract(epoch FROM clock_timestamp()-started)*1000;
    SELECT sum(pg_column_size(m)) INTO size_bytes FROM context.preview_passages m;
    RAISE NOTICE 'Insert ms %, trigger ms %, map row bytes %',
        round(elapsed,2),pg_stat_get_xact_function_total_time(build),size_bytes;
    started := clock_timestamp();
    PERFORM context.save_record(r.id,r.revision,r.starts_on,r.ends_on,p_body=>'Updated notes. '||t.body)
        FROM context.records r JOIN context.record_texts t ON t.record_id=r.id;
    RAISE NOTICE 'Edit ms %, cumulative trigger ms %',
        round(extract(epoch FROM clock_timestamp()-started)*1000,2),
        pg_stat_get_xact_function_total_time(build);
    SET LOCAL myctx.scopes = 'context:read';
    SET LOCAL myctx.keyword_search = 'on';
    FOREACH q IN ARRAY ARRAY['repo review','project','engineering'] LOOP
        SELECT count(*) FILTER (WHERE w <> ''), count(*) FILTER (WHERE w = ''),
               count(*) FILTER (WHERE w IS NULL)
        INTO windows,misses,wide FROM (
            SELECT context.preview_window(d.body,c.terms,s.languages,m) AS w
            FROM (SELECT record_id,terms::tsquery AS terms FROM context.search_records(q,p_limit=>100)) c
            JOIN context.record_texts d USING (record_id)
            JOIN context.preview_passages m USING (record_id)
            CROSS JOIN context.search_settings s
        ) x;
        RAISE NOTICE 'Query %, windows %, prefix only %, fallback %',q,windows,misses,wide;
        FOR sample IN 0..5 LOOP
            started := clock_timestamp();
            SELECT array_agg(context.search_headline(d.body,c.terms,
                (SELECT languages FROM context.search_settings)) ORDER BY c.ordinality)
            INTO baseline FROM (SELECT record_id,terms::tsquery AS terms,ordinality
                FROM context.search_records(q) WITH ORDINALITY) c
            JOIN context.record_texts d USING (record_id);
            elapsed := extract(epoch FROM clock_timestamp()-started)*1000;
            started := clock_timestamp();
            SELECT array_agg(snippet ORDER BY ordinality) INTO actual
            FROM context.search(q,NULL,NULL,false,10) WITH ORDINALITY;
            IF actual IS DISTINCT FROM baseline OR cardinality(actual) IS DISTINCT FROM 10 THEN
                RAISE EXCEPTION 'Preview difference for %',q;
            END IF;
            IF sample > 0 THEN
                RAISE NOTICE 'Query %, baseline ms %, map ms %',q,round(elapsed,2),
                    round(extract(epoch FROM clock_timestamp()-started)*1000,2);
            END IF;
        END LOOP;
    END LOOP;
END;
$$;
ROLLBACK;
