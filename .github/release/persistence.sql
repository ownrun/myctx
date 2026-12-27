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
-- Has the form of an encrypted text. Nothing here opens it.
SELECT context.add_record('document', 'ci_alice', 'Packing list', '', p_sensitive => true,
  p_sealed => '\x02' || decode(repeat('00', 48), 'hex')) AS doc \gset
RESET ROLE;
INSERT INTO context.blobs (sha256, size_bytes, data)
VALUES (encode(sha256('Tent and poles'), 'hex'), octet_length('Tent and poles'), 'Tent and poles');
SET LOCAL ROLE myctx_user;
SELECT context.add_record('file', 'ci_alice', 'items.txt', p_mime => 'text/plain',
  p_checksum => encode(sha256('Tent and poles'), 'hex'), p_attach_to => :'doc');
\endif
RESET ROLE;
CREATE TEMP VIEW stored WITH (security_invoker) AS
SELECT d.space, d.title, f.title AS filename, b.data
FROM context.records d JOIN context.record_texts t ON t.record_id = d.id
JOIN context.record_links l ON l.from_id = d.id AND l.relation = 'attachment'
JOIN context.records f ON f.id = l.to_id
JOIN context.record_versions v ON v.record_id = f.id AND v.replaced_at IS NULL
JOIN context.blobs b ON b.sha256 = v.checksum;
CREATE TEMP VIEW secret WITH (security_invoker) AS
SELECT FROM context.records r JOIN context.record_texts t ON t.record_id = r.id
WHERE r.title = 'Packing list' AND r.sensitive AND t.sealed IS NOT NULL AND t.body = '';
GRANT SELECT ON stored, secret TO myctx_user;
SET LOCAL ROLE myctx_user;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM stored
        WHERE space = 'ci_alice' AND title = 'Packing list'
        AND filename = 'items.txt' AND data = convert_to('Tent and poles', 'UTF8')
    ) THEN
        RAISE EXCEPTION 'Owner lost the document or attachment';
    END IF;
    IF NOT EXISTS (SELECT FROM secret) THEN
        RAISE EXCEPTION 'Owner lost the sensitive text';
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
