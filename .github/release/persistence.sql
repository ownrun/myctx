-- Run before and after an upgrade or container recreation on a disposable database.
\set ON_ERROR_STOP on
BEGIN;
\if :seed
INSERT INTO context.users (username, display_name, enabled)
VALUES ('ci_alice', 'Alice', true), ('ci_bob', 'Bob', true);
\endif
-- v0.1.10 has other tables, a role of its own for files, and secret fields. The upgrade makes a sensitive document of
-- them. The value is encrypted for this document ID, with the public key of the demo.
SELECT to_regclass('context.records') IS NOT NULL AS records \gset
SELECT context.resolve_user_id('ci_alice') AS alice, context.resolve_user_id('ci_bob') AS bob \gset
SET LOCAL ROLE myctx_user;
SELECT set_config('myctx.user_id', :'alice', true),
       set_config('myctx.scopes', 'console:full', true),
       set_config('myctx.actor', 'ci-fixture', true);
\if :seed
\if :records
SELECT context.add_record('document', 'ci_alice', 'Packing list', 'Pack the tent') AS doc \gset
RESET ROLE;
INSERT INTO context.blobs (sha256, size_bytes, data)
VALUES (encode(sha256('Tent and poles'), 'hex'), octet_length('Tent and poles'), 'Tent and poles');
SET LOCAL ROLE myctx_user;
SELECT context.add_record('file', 'ci_alice', 'items.txt', p_mime => 'text/plain',
  p_checksum => encode(sha256('Tent and poles'), 'hex'), p_attach_to => :'doc');
SELECT context.add_record('document', 'ci_alice', 'Packing list (secret fields)', 'DEMO-maple-42', p_sensitive => true);
\else
INSERT INTO context.documents (id, space, title, body)
VALUES ('01a2d000-0000-7000-8000-000000000042', 'ci_alice', 'Packing list', 'Pack the tent') RETURNING id AS doc \gset
SET LOCAL ROLE myctx_vault;
INSERT INTO vault.files (document_id, filename, mime_type, data)
VALUES (:'doc', 'items.txt', 'text/plain', convert_to('Tent and poles', 'UTF8'));
INSERT INTO vault.secrets (document_id, data) VALUES (:'doc',
  '{"wifi_password": "v1:9b3738f3e41c42d4:TipvQSNOwr09WNrdWuqgKxzk4bBWzhlknG4MveESNhotl1OvAbWIMiukdw"}');
\endif
\endif
RESET ROLE;
\if :records
CREATE TEMP VIEW stored WITH (security_invoker) AS
SELECT d.space, d.title, t.body, f.title AS filename, b.data
FROM context.records d JOIN context.record_texts t ON t.record_id = d.id
JOIN context.record_links l ON l.from_id = d.id AND l.relation = 'attachment'
JOIN context.records f ON f.id = l.to_id
JOIN context.record_versions v ON v.record_id = f.id AND v.replaced_at IS NULL
JOIN context.blobs b ON b.sha256 = v.checksum;
CREATE TEMP VIEW secret WITH (security_invoker) AS
SELECT FROM context.records r JOIN context.record_texts t ON t.record_id = r.id
WHERE r.title = 'Packing list (secret fields)' AND r.sensitive AND strpos(t.body, 'DEMO-maple-42') > 0;
\else
CREATE TEMP VIEW stored WITH (security_invoker) AS
SELECT d.space, d.title, d.body, f.filename, f.data
FROM context.documents d JOIN vault.files f ON f.document_id = d.id;
CREATE TEMP VIEW secret WITH (security_invoker) AS
SELECT FROM vault.secrets WHERE data ? 'wifi_password';
\endif
SELECT CASE WHEN :'records' THEN 'myctx_user' ELSE 'myctx_vault' END AS files_role \gset
GRANT SELECT ON stored, secret TO :files_role;
SET LOCAL ROLE :files_role;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM stored
        WHERE space = 'ci_alice' AND title = 'Packing list' AND body = 'Pack the tent'
        AND filename = 'items.txt' AND data = convert_to('Tent and poles', 'UTF8')
    ) THEN
        RAISE EXCEPTION 'Owner lost the document or attachment';
    END IF;
    IF NOT EXISTS (SELECT FROM secret) THEN
        RAISE EXCEPTION 'Owner lost the secret field';
    END IF;
END $$;
SELECT set_config('myctx.user_id', :'bob', true);
DO $$
BEGIN
    IF EXISTS (SELECT FROM stored) OR EXISTS (SELECT FROM secret) THEN
        RAISE EXCEPTION 'Private fixture visible to another user';
    END IF;
END $$;
COMMIT;
