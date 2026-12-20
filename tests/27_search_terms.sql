-- Derived terms must follow edits, grants and file protection in the same transaction.
BEGIN;
INSERT INTO context.users(username) VALUES ('term_owner'),('term_reader');
DO $$
DECLARE
    owner_id uuid := context.resolve_user_id('term_owner');
    reader_id uuid := context.resolve_user_id('term_reader');
    doc uuid;
    attachment uuid;
BEGIN
    SET LOCAL ROLE myctx_vault;
    SET LOCAL myctx.scopes='console:full';
    PERFORM set_config('myctx.user_id',owner_id::text,true);
    INSERT INTO context.documents(space,title) VALUES ('term_owner','Café notes') RETURNING id INTO doc;
    INSERT INTO vault.files(document_id,filename,description,mime_type,data)
        VALUES (doc,'Résumé.txt','Café notes','text/plain','test') RETURNING id INTO attachment;
    IF NOT EXISTS (SELECT FROM context.title_terms WHERE document_id=doc
                   AND normalized='cafe notes' AND words @@ to_tsquery('simple','cafe & notes'))
       OR NOT EXISTS (SELECT FROM context.search_targets('resume',false,1,NULL) WHERE file_id=attachment)
       OR NOT EXISTS (SELECT FROM context.search_targets('cafe',false,1,NULL) WHERE file_id=attachment) THEN
        RAISE EXCEPTION 'missing normalized terms';
    END IF;
    UPDATE context.documents SET title='Other title' WHERE id=doc;
    UPDATE vault.files SET filename='other.txt',description='Revised summary' WHERE id=attachment;
    IF NOT EXISTS (SELECT FROM context.title_terms WHERE document_id=doc AND normalized='other title')
       OR EXISTS (SELECT FROM context.search_targets('resume',false,1,NULL))
       OR EXISTS (SELECT FROM context.search_targets('cafe',false,1,NULL))
       OR NOT EXISTS (SELECT FROM context.search_targets('summary',false,1,NULL)) THEN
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
       OR EXISTS (SELECT FROM context.search_targets('summary',true,1,NULL))
       OR NOT EXISTS (SELECT FROM context.search_targets('other',true,1,NULL)
                      WHERE file_id=attachment AND kind='secret_file') THEN
        RAISE EXCEPTION 'protected file search must use only allowed sources';
    END IF;
END;
$$;
ROLLBACK;
