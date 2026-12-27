-- Derived terms must follow edits, grants and file protection in the same transaction.
BEGIN;
\ir ../../helpers/field.sql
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
    INSERT INTO context.documents(space,title) VALUES ('term_owner','Café notes') RETURNING id INTO doc;
    attachment := vault.save_file(doc, 'Résumé.txt', 'text/plain', pg_temp.blob('test'), p_description => 'Café notes');
    IF NOT EXISTS (SELECT FROM context.title_terms WHERE document_id=doc
                   AND normalized='cafe notes' AND words @@ to_tsquery('simple','cafe & notes'))
       OR NOT EXISTS (SELECT FROM pg_temp.search_targets('resume',false,1) WHERE file_id=attachment)
       OR NOT EXISTS (SELECT FROM pg_temp.search_targets('cafe',false,1) WHERE file_id=attachment) THEN
        RAISE EXCEPTION 'missing normalized terms';
    END IF;
    UPDATE context.documents SET title='Other title' WHERE id=doc;
    attachment := vault.save_file(doc,'other.txt','text/plain',pg_temp.blob('test'),p_description=>'Revised summary',
        p_replaces=>attachment);
    IF NOT EXISTS (SELECT FROM context.title_terms WHERE document_id=doc AND normalized='other title')
       OR EXISTS (SELECT FROM pg_temp.search_targets('resume',false,1))
       OR EXISTS (SELECT FROM pg_temp.search_targets('cafe',false,1))
       OR NOT EXISTS (SELECT FROM pg_temp.search_targets('summary',false,1)) THEN
        RAISE EXCEPTION 'stale terms after edit';
    END IF;
    INSERT INTO context.document_members(document_id,user_id,role) VALUES(doc,reader_id,'read');
    PERFORM set_config('myctx.user_id',reader_id::text,true);
    IF NOT EXISTS (SELECT FROM context.title_terms WHERE document_id=doc)
       OR NOT EXISTS (SELECT FROM vault.file_terms WHERE file_id=attachment) THEN
        RAISE EXCEPTION 'grant did not expose ordinary terms';
    END IF;
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    DELETE FROM context.document_members WHERE document_id=doc AND user_id=reader_id;
    PERFORM set_config('myctx.user_id',reader_id::text,true);
    IF EXISTS (SELECT FROM context.title_terms WHERE document_id=doc)
       OR EXISTS (SELECT FROM vault.file_terms WHERE file_id=attachment) THEN
        RAISE EXCEPTION 'terms remained visible after revocation';
    END IF;
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    UPDATE vault.entries SET is_secret=true WHERE id = (SELECT entry_id FROM vault.file_versions WHERE id = attachment);
    IF EXISTS (SELECT FROM vault.file_terms WHERE file_id=attachment)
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
    INSERT INTO context.documents(space,title) VALUES ('term_owner','Garage') RETURNING id INTO doc;
    PERFORM pg_temp.field(doc,'door_codes','1'), pg_temp.field(doc,'spare','2'), pg_temp.field(doc,repeat('x',64),'3');
    BEGIN
        PERFORM FROM vault.field_terms;
        RAISE EXCEPTION 'a server role can read the field terms';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    RESET ROLE;
    SET LOCAL ROLE myctx_user;
    PERFORM pg_temp.field(doc,'door_codes','changed'), pg_temp.field(doc,'gate_pin','4');
    UPDATE vault.entries SET archived_at=now() WHERE document_id=doc AND name NOT IN ('door_codes','gate_pin') AND archived_at IS NULL;
    RESET ROLE;
    IF (SELECT array_agg(e.name ORDER BY e.name) FROM vault.entries e JOIN vault.field_terms t ON t.entry_id=e.id
        WHERE e.document_id=doc AND e.archived_at IS NULL) IS DISTINCT FROM '{door_codes,gate_pin}' THEN
        RAISE EXCEPTION 'field terms do not match the saved names';
    END IF;
    SET LOCAL ROLE myctx_user;
    UPDATE context.documents SET title='Sheds' WHERE id=doc;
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
    DELETE FROM vault.field_versions;
    DELETE FROM vault.entries WHERE document_id=doc;
    IF EXISTS (SELECT FROM vault.field_terms) THEN RAISE EXCEPTION 'terms outlived the secret'; END IF;
END;
$$;
ROLLBACK;
