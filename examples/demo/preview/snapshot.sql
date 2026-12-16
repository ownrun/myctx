-- Run only in the temporary cluster created by run.sh.
BEGIN;
\ir ../stories.sql
RESET ROLE;
SELECT context.resolve_user_id('demo_mom') AS mom, context.resolve_user_id('demo_dad') AS dad,
       context.resolve_user_id('demo_lee') AS lee, context.resolve_user_id('demo_harvey') AS harvey \gset
SET LOCAL ROLE lifecontext_vault;
SET LOCAL lifecontext.scopes = 'console:full';
PREPARE snapshot(text) AS
SELECT json_build_object('account', $1, 'docs', json_agg(json_build_object(
    'title', i.title, 'space', i.space, 'body', i.body, 'aliases', i.search_aliases,
    'files', ARRAY(SELECT filename FROM vault.active_files f WHERE f.item_id = i.id ORDER BY filename),
    'history', ARRAY(SELECT body FROM context.item_versions v WHERE v.item_id = i.id ORDER BY version),
    'evidence', ARRAY(SELECT a.title FROM context.item_links l JOIN context.items a ON l.from_id = a.id
                      WHERE l.to_id = i.id AND l.relation = 'evidence_for')
  ) ORDER BY i.title))
FROM context.items i;
SET LOCAL lifecontext.user_id = :'mom';
EXECUTE snapshot('Mom');
SET LOCAL lifecontext.user_id = :'dad';
EXECUTE snapshot('Dad');
SET LOCAL lifecontext.user_id = :'lee';
EXECUTE snapshot('Lee');
SET LOCAL lifecontext.user_id = :'harvey';
EXECUTE snapshot('Harvey');
SET LOCAL lifecontext.user_id = :'mom';
INSERT INTO context.item_members (item_id, user_id, role)
SELECT id, :'dad'::uuid, 'read' FROM context.items WHERE title = 'Kitchen filter test';
SET LOCAL lifecontext.user_id = :'dad';
EXECUTE snapshot('Dad after sharing');
ROLLBACK;
