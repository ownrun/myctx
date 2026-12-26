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
SELECT to_regclass('vault.blobs') IS NOT NULL AS shared \gset
SELECT context.resolve_user_id('ci_alice') AS alice, context.resolve_user_id('ci_bob') AS bob \gset
SET LOCAL ROLE myctx_user;
SELECT set_config('myctx.user_id', :'alice', true),
       set_config('myctx.scopes', 'console:full', true),
       set_config('myctx.actor', 'ci-fixture', true);
\if :seed
INSERT INTO context.documents (space, title, body)
VALUES ('ci_alice', 'Packing list', 'Pack the tent') RETURNING id AS doc \gset
\if :shared
RESET ROLE;
INSERT INTO vault.blobs (sha256, size_bytes, data)
VALUES (encode(sha256('Tent and poles'), 'hex'), octet_length('Tent and poles'), 'Tent and poles');
\if :{?blob}
INSERT INTO vault.blobs (sha256, size_bytes, uri)
VALUES (:'blob', octet_length('Spare poles'), 'blob:sha256/' || :'blob');
\endif
SET LOCAL ROLE :files_role;
INSERT INTO vault.files (document_id, filename, mime_type, checksum)
VALUES (:'doc', 'items.txt', 'text/plain', encode(sha256('Tent and poles'), 'hex'));
\if :{?blob}
INSERT INTO vault.files (document_id, filename, mime_type, checksum)
VALUES (:'doc', 'poles.txt', 'text/plain', :'blob');
\endif
\else
SET LOCAL ROLE :files_role;
-- The last release kept the contents in the file row.
INSERT INTO vault.files (document_id, filename, mime_type, data)
VALUES (:'doc', 'items.txt', 'text/plain', convert_to('Tent and poles', 'UTF8'));
\if :{?blob}
INSERT INTO vault.files (document_id, filename, mime_type, external_uri, checksum, external_size_bytes)
VALUES (:'doc', 'poles.txt', 'text/plain', 'blob:sha256/' || :'blob', :'blob', octet_length('Spare poles'));
\endif
\endif
\endif
RESET ROLE;
\if :shared
CREATE TEMP VIEW stored WITH (security_invoker) AS
SELECT f.document_id, f.filename, f.checksum, b.data, b.uri
FROM vault.files f JOIN vault.blobs b ON b.sha256 = f.blob_sha256;
\else
CREATE TEMP VIEW stored WITH (security_invoker) AS
SELECT document_id, filename, checksum, data, external_uri AS uri FROM vault.files;
\endif
GRANT SELECT ON stored TO :files_role;
SET LOCAL ROLE :files_role;
DO $$
DECLARE
    blob_hash text := current_setting('fixture.blob', true);
BEGIN
    IF NOT EXISTS (
        SELECT FROM context.documents d JOIN stored f ON f.document_id = d.id
        WHERE d.space = 'ci_alice' AND d.title = 'Packing list' AND d.body = 'Pack the tent'
        AND f.filename = 'items.txt' AND f.data = convert_to('Tent and poles', 'UTF8')
    ) THEN
        RAISE EXCEPTION 'Owner lost the document or attachment';
    END IF;
    IF blob_hash IS NOT NULL AND NOT EXISTS (
        SELECT FROM context.documents d JOIN stored f ON f.document_id = d.id
        WHERE d.space = 'ci_alice' AND f.filename = 'poles.txt'
          AND f.uri = 'blob:sha256/' || blob_hash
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
