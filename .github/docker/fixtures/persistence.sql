-- Run before and after an upgrade or container recreation on a disposable database.
\set ON_ERROR_STOP on
BEGIN;
\if :{?blob}
SELECT set_config('fixture.blob', :'blob', true);
\endif
\if :seed
INSERT INTO context.users (username, display_name, enabled)
VALUES ('ci_alice', 'Alice', true), ('ci_bob', 'Bob', true);
\endif
-- Up to v0.1.10 files needed their own role.
SELECT CASE WHEN has_schema_privilege('myctx_user', 'vault', 'USAGE') THEN 'myctx_user' ELSE 'myctx_vault' END AS files_role \gset
SELECT context.resolve_user_id('ci_alice') AS alice, context.resolve_user_id('ci_bob') AS bob \gset
SET LOCAL ROLE myctx_user;
SELECT set_config('myctx.user_id', :'alice', true),
       set_config('myctx.scopes', 'console:full', true),
       set_config('myctx.actor', 'ci-fixture', true);
\if :seed
INSERT INTO context.documents (space, title, body)
VALUES ('ci_alice', 'Packing list', 'Pack the tent') RETURNING id AS doc \gset
SET LOCAL ROLE :files_role;
INSERT INTO vault.files (document_id, filename, mime_type, data)
VALUES (:'doc', 'items.txt', 'text/plain', convert_to('Tent and poles', 'UTF8'));
\if :{?blob}
INSERT INTO vault.files (document_id, filename, mime_type, external_uri, checksum, external_size_bytes)
VALUES (:'doc', 'poles.txt', 'text/plain', 'blob:sha256/' || :'blob', :'blob', octet_length('Spare poles'));
\endif
\endif
SET LOCAL ROLE :files_role;
DO $$
DECLARE
    blob_hash text := current_setting('fixture.blob', true);
BEGIN
    IF NOT EXISTS (
        SELECT FROM context.documents d JOIN vault.files f ON f.document_id = d.id
        WHERE d.space = 'ci_alice' AND d.title = 'Packing list' AND d.body = 'Pack the tent'
        AND f.filename = 'items.txt' AND f.data = convert_to('Tent and poles', 'UTF8')
    ) THEN
        RAISE EXCEPTION 'Owner lost the document or attachment';
    END IF;
    IF blob_hash IS NOT NULL AND NOT EXISTS (
        SELECT FROM context.documents d JOIN vault.files f ON f.document_id = d.id
        WHERE d.space = 'ci_alice' AND f.filename = 'poles.txt'
          AND f.external_uri = 'blob:sha256/' || blob_hash
          AND f.checksum = blob_hash
    ) THEN
        RAISE EXCEPTION 'Missing external attachment reference';
    END IF;
END $$;
SELECT set_config('myctx.user_id', :'bob', true);
DO $$
BEGIN
    IF EXISTS (SELECT FROM context.documents WHERE space = 'ci_alice')
       OR EXISTS (SELECT FROM vault.files WHERE filename IN ('items.txt', 'poles.txt')) THEN
        RAISE EXCEPTION 'Private fixture visible to another user';
    END IF;
END $$;
COMMIT;
