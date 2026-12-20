-- Run before and after an upgrade or container recreation on a disposable database.
\set ON_ERROR_STOP on
BEGIN;
\if :seed
INSERT INTO context.users (username, display_name, enabled)
VALUES ('ci_alice', 'Alice', true), ('ci_bob', 'Bob', true);
\endif
SELECT context.resolve_user_id('ci_alice') AS alice, context.resolve_user_id('ci_bob') AS bob \gset
SET LOCAL ROLE myctx_user;
SELECT set_config('myctx.user_id', :'alice', true),
       set_config('myctx.scopes', 'console:full', true),
       set_config('myctx.actor', 'ci-fixture', true);
\if :seed
INSERT INTO context.documents (space, title, body)
VALUES ('ci_alice', 'Packing list', 'Pack the tent') RETURNING id AS doc \gset
SET LOCAL ROLE myctx_vault;
INSERT INTO vault.files (document_id, filename, mime_type, data)
VALUES (:'doc', 'items.txt', 'text/plain', convert_to('Tent and poles', 'UTF8'));
\endif
SET LOCAL ROLE myctx_vault;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM context.documents d JOIN vault.files f ON f.document_id = d.id
        WHERE d.space = 'ci_alice' AND d.title = 'Packing list' AND d.body = 'Pack the tent'
        AND f.filename = 'items.txt' AND f.data = convert_to('Tent and poles', 'UTF8')
    ) THEN
        RAISE EXCEPTION 'Owner lost the document or attachment';
    END IF;
END $$;
SELECT set_config('myctx.user_id', :'bob', true);
DO $$
BEGIN
    IF EXISTS (SELECT FROM context.documents WHERE space = 'ci_alice')
       OR EXISTS (SELECT FROM vault.files WHERE filename = 'items.txt') THEN
        RAISE EXCEPTION 'Private fixture visible to another user';
    END IF;
END $$;
COMMIT;
