-- Derived terms must follow edits, grants and file protection in the same transaction.
BEGIN;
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
    INSERT INTO vault.files(document_id,filename,description,mime_type,checksum)
        VALUES (doc,'Résumé.txt','Café notes','text/plain',pg_temp.blob('test')) RETURNING id INTO attachment;
    IF NOT EXISTS (SELECT FROM context.title_terms WHERE document_id=doc
                   AND normalized='cafe notes' AND words @@ to_tsquery('simple','cafe & notes'))
       OR NOT EXISTS (SELECT FROM pg_temp.search_targets('resume',false,1) WHERE file_id=attachment)
       OR NOT EXISTS (SELECT FROM pg_temp.search_targets('cafe',false,1) WHERE file_id=attachment) THEN
        RAISE EXCEPTION 'missing normalized terms';
    END IF;
    UPDATE context.documents SET title='Other title' WHERE id=doc;
    UPDATE vault.files SET filename='other.txt',description='Revised summary' WHERE id=attachment;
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
    UPDATE vault.files SET is_secret=true WHERE id=attachment;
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
    kept tid;
    found text;
BEGIN
    SET LOCAL ROLE myctx_user;
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',context.resolve_user_id('term_owner')::text,true);
    INSERT INTO context.documents(space,title) VALUES ('term_owner','Garage') RETURNING id INTO doc;
    INSERT INTO vault.secrets(document_id,data) VALUES (doc,jsonb_build_object('door_codes','v1:0000000000000000:1','spare','v1:0000000000000000:2',repeat('long ',2000),'v1:0000000000000000:3'));
    BEGIN
        PERFORM FROM vault.field_terms;
        RAISE EXCEPTION 'a server role can read the field terms';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    RESET ROLE;
    SELECT ctid INTO STRICT kept FROM vault.field_terms WHERE document_id=doc AND name='door_codes';
    SET LOCAL ROLE myctx_user;
    UPDATE vault.secrets SET data='{"door_codes":"v1:0000000000000000:changed","gate_pin":"v1:0000000000000000:4"}' WHERE document_id=doc;
    RESET ROLE;
    IF (SELECT array_agg(name ORDER BY name) FROM vault.field_terms WHERE document_id=doc) IS DISTINCT FROM '{door_codes,gate_pin}'
       OR NOT EXISTS (SELECT FROM vault.field_terms WHERE ctid=kept AND document_id=doc AND name='door_codes') THEN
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
    DELETE FROM vault.secrets WHERE document_id=doc;
    IF EXISTS (SELECT FROM vault.field_terms WHERE document_id=doc) THEN RAISE EXCEPTION 'terms outlived the secret'; END IF;
END;
$$;
ROLLBACK;
