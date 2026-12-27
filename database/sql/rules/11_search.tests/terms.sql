-- Derived terms must follow edits, grants and file protection in the same transaction.
BEGIN;
\ir ../../helpers/records.sql
\ir ../../helpers/blob.sql
\ir ../../helpers/search_targets.sql
INSERT INTO context.users (username) VALUES ('term_owner'), ('term_reader');
DO $$
DECLARE
    owner_id uuid := context.resolve_user_id('term_owner');
    reader_id uuid := context.resolve_user_id('term_reader');
    doc uuid;
    attachment uuid;
BEGIN
    SET LOCAL ROLE myctx_user;
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    doc := context.add_record('document', 'term_owner', 'Café notes');
    attachment := pg_temp.file(doc, 'Résumé.txt', 'text/plain', pg_temp.blob('test'), p_description => 'Café notes');
    IF NOT EXISTS (SELECT FROM context.record_titles WHERE record_id=doc
                   AND normalized='cafe notes' AND words @@ to_tsquery('simple','cafe & notes'))
       OR NOT EXISTS (SELECT FROM pg_temp.search_targets('resume',false,1) WHERE file_id=attachment)
       OR NOT EXISTS (SELECT FROM pg_temp.search_targets('cafe',false,1) WHERE file_id=attachment) THEN
        RAISE EXCEPTION 'missing normalized terms';
    END IF;
    PERFORM pg_temp.save(doc, p_title => 'Other title');
    attachment := pg_temp.replace_file(attachment, 'text/plain', pg_temp.blob('test'));
    IF NOT EXISTS (SELECT FROM context.record_titles WHERE record_id=doc AND normalized='other title')
       OR EXISTS (SELECT FROM pg_temp.search_targets('resume',false,1))
       OR EXISTS (SELECT FROM pg_temp.search_targets('cafe',false,1))
       OR NOT EXISTS (SELECT FROM pg_temp.search_targets('summary',false,1)) THEN
        RAISE EXCEPTION 'stale terms after edit';
    END IF;
    INSERT INTO context.record_members(record_id,user_id,role) VALUES(doc,reader_id,'read');
    PERFORM set_config('myctx.user_id',reader_id::text,true);
    IF NOT EXISTS (SELECT FROM context.record_titles WHERE record_id=doc)
       OR NOT EXISTS (SELECT FROM context.file_terms WHERE file_id=attachment) THEN
        RAISE EXCEPTION 'grant did not expose ordinary terms';
    END IF;
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    DELETE FROM context.record_members WHERE record_id=doc AND user_id=reader_id;
    PERFORM set_config('myctx.user_id',reader_id::text,true);
    IF EXISTS (SELECT FROM context.record_titles WHERE record_id=doc)
       OR EXISTS (SELECT FROM context.file_terms WHERE file_id=attachment) THEN
        RAISE EXCEPTION 'terms remained visible after revocation';
    END IF;
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    PERFORM pg_temp.sensitive(attachment, true);
    IF EXISTS (SELECT FROM context.file_terms WHERE file_id=attachment)
       OR EXISTS (SELECT FROM pg_temp.search_targets('summary',true,1))
       OR NOT EXISTS (SELECT FROM pg_temp.search_targets('other',true,1)
                      WHERE file_id=attachment AND kind='secret_file') THEN
        RAISE EXCEPTION 'protected file search must use only allowed sources';
    END IF;
END;
$$;

-- Field names follow the secret, its document's title and the search languages.
RESET ROLE;
SELECT context.search_set_languages(ARRAY['english']::regconfig[]);
DO $$
DECLARE
    doc uuid;
    found text;
BEGIN
    SET LOCAL ROLE myctx_user;
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',context.resolve_user_id('term_owner')::text,true);
    doc := context.add_record('document', 'term_owner', 'Garage');
    PERFORM pg_temp.field(doc,'door_codes','1'), pg_temp.field(doc,'spare','2'), pg_temp.field(doc,repeat('x',64),'3');
    BEGIN
        PERFORM FROM context.field_terms;
        RAISE EXCEPTION 'a server role can read the field terms';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    RESET ROLE;
    SET LOCAL ROLE myctx_user;
    PERFORM pg_temp.field(doc,'door_codes','changed'), pg_temp.field(doc,'gate_pin','4');
    UPDATE context.entries SET archived_at=now() WHERE record_id=doc AND name NOT IN ('door_codes','gate_pin') AND archived_at IS NULL;
    RESET ROLE;
    IF (SELECT array_agg(e.name ORDER BY e.name) FROM context.entries e JOIN context.field_terms t ON t.record_id=e.id
        WHERE e.record_id=doc AND e.archived_at IS NULL) IS DISTINCT FROM '{door_codes,gate_pin}' THEN
        RAISE EXCEPTION 'field terms do not match the saved names';
    END IF;
    SET LOCAL ROLE myctx_user;
    PERFORM pg_temp.save(doc, p_title => 'Sheds');
    SELECT string_agg(q,', ') INTO found FROM unnest(ARRAY['garage door code','spare shed']) q
        WHERE EXISTS (SELECT FROM pg_temp.search_targets(q,true,1));
    IF found IS NOT NULL THEN RAISE EXCEPTION 'stale names or title for: %',found; END IF;
    IF NOT EXISTS (SELECT FROM pg_temp.search_targets('shed door code',true,1) WHERE label='door_codes') THEN
        RAISE EXCEPTION 'word forms do not match';
    END IF;
    RESET ROLE;
    PERFORM context.search_set_languages('{}');
    SET LOCAL ROLE myctx_user;
    IF EXISTS (SELECT FROM pg_temp.search_targets('sheds door code',true,1))
       OR EXISTS (SELECT FROM pg_temp.search_targets('shed door codes',true,1))
       OR NOT EXISTS (SELECT FROM pg_temp.search_targets('sheds codes door',true,1)) THEN
        RAISE EXCEPTION 'a language change did not rebuild the names and titles';
    END IF;
    RESET ROLE;
    DELETE FROM context.field_versions;
    DELETE FROM context.entries WHERE record_id=doc;
    IF EXISTS (SELECT FROM context.field_terms) THEN RAISE EXCEPTION 'terms outlived the secret'; END IF;
END;
$$;
ROLLBACK;
