-- Run only in the temporary cluster created by run.sh.
BEGIN;
\ir ../stories.sql
RESET ROLE;
SELECT context.resolve_user_id('demo_mom') AS mom, context.resolve_user_id('demo_dad') AS dad,
       context.resolve_user_id('demo_lee') AS lee, context.resolve_user_id('demo_harvey') AS harvey \gset
SET LOCAL ROLE myctx_user;
SET LOCAL myctx.scopes = 'console:full';
PREPARE snapshot(text) AS
SELECT json_build_object('account', $1, 'docs', json_agg(json_build_object(
    'title', i.title, 'space', i.space, 'body', i.body, 'aliases', i.search_aliases,
    'files', ARRAY(SELECT f.filename FROM vault.entries e JOIN vault.file_versions f ON f.entry_id = e.id
                   WHERE e.document_id = i.id AND e.archived_at IS NULL AND f.replaced_at IS NULL ORDER BY f.filename),
    'history', ARRAY(SELECT body FROM context.document_versions v WHERE v.document_id = i.id ORDER BY version),
    'evidence', ARRAY(SELECT a.title FROM context.document_links l JOIN context.documents a ON l.from_id = a.id
                      WHERE l.to_id = i.id AND l.relation = 'evidence_for')
  ) ORDER BY i.title))
FROM context.documents i;
SET LOCAL myctx.user_id = :'mom';
EXECUTE snapshot('Mom');
SET LOCAL myctx.user_id = :'dad';
EXECUTE snapshot('Dad');
SET LOCAL myctx.user_id = :'lee';
EXECUTE snapshot('Lee');
SET LOCAL myctx.user_id = :'harvey';
EXECUTE snapshot('Harvey');
SET LOCAL myctx.user_id = :'mom';
INSERT INTO context.document_members (document_id, user_id, role)
SELECT id, :'dad'::uuid, 'read' FROM context.documents WHERE title = 'Kitchen filter test';
SET LOCAL myctx.user_id = :'dad';
EXECUTE snapshot('Dad after sharing');

-- Only export the single fictional field released by an approved retry.
\set seed_wifi on
\ir ../approval.sql
SET LOCAL myctx.agent_id = '';
SET LOCAL myctx.scopes = 'console:full';
SELECT vault.decide_secret_request((:'response'::jsonb->>'review_id')::uuid, 'once') AS allowed \gset
SET LOCAL myctx.agent_id = :'agent_id';
SET LOCAL myctx.scopes = 'vault:read';
SELECT (:'response'::jsonb->>'request_id')::uuid AS retry_id \gset
SELECT vault.request_secret_key(:'wifi_document', 'wifi_password', :'retry_id') AS answer \gset
SELECT json_build_object(
    'pending', :'response'::jsonb->>'status' = 'pending' AND NOT (:'response'::jsonb ? 'value'),
    'allowed', :'allowed'::boolean,
    'answer', :'answer'::jsonb,
    'replay', vault.request_secret_key(:'wifi_document', 'wifi_password', :'retry_id')
);
ROLLBACK;
