-- Run only in the temporary cluster created by run.sh.
BEGIN;
\ir ../stories.sql
RESET ROLE;
SELECT context.resolve_user_id('demo_mom') AS mom, context.resolve_user_id('demo_dad') AS dad,
       context.resolve_user_id('demo_lee') AS lee, context.resolve_user_id('demo_harvey') AS harvey \gset
SET LOCAL ROLE myctx_request;
SET LOCAL myctx.scopes = 'console:full';
PREPARE snapshot(text) AS
SELECT json_build_object('account', $1, 'docs', json_agg(json_build_object(
    'title', i.title, 'space', i.space, 'body', i.body, 'aliases', t.search_aliases,
    'files', ARRAY(SELECT f.title FROM context.record_links l JOIN context.records f ON f.id = l.to_id
                   WHERE l.from_id = i.id AND l.relation = 'attachment' ORDER BY f.title),
    'history', ARRAY(SELECT v.body FROM context.record_versions v WHERE v.record_id = i.id ORDER BY v.version),
    'evidence', ARRAY(SELECT a.title FROM context.record_links l JOIN context.records a ON l.from_id = a.id
                      WHERE l.to_id = i.id AND l.relation = 'evidence_for')
  ) ORDER BY i.title))
FROM context.active_documents i JOIN context.record_texts t ON t.record_id = i.id;
SET LOCAL myctx.user_id = :'mom';
EXECUTE snapshot('Mom');
SET LOCAL myctx.user_id = :'dad';
EXECUTE snapshot('Dad');
SET LOCAL myctx.user_id = :'lee';
EXECUTE snapshot('Lee');
SET LOCAL myctx.user_id = :'harvey';
EXECUTE snapshot('Harvey');
SET LOCAL myctx.user_id = :'mom';
INSERT INTO context.record_members (record_id, user_id, role)
SELECT id, :'dad'::uuid, 'read' FROM context.records WHERE title = 'Kitchen filter test';
SET LOCAL myctx.user_id = :'dad';
EXECUTE snapshot('Dad after sharing');

-- Dad's home agent asks for a sensitive document. Check that the agent can read it after Dad
-- allows it, and that this ends. The value stands for the encrypted text.
SET LOCAL myctx.actor = 'demo-console';
SELECT context.add_record('document', 'demo_dad', 'Home Wi-Fi', '', p_sensitive => true,
  p_sealed => '\x02' || decode(repeat('00', 48), 'hex')) AS wifi \gset
SET LOCAL myctx.actor = 'home-agent';
SET LOCAL myctx.scopes = 'context:read';
SELECT id AS agent_id FROM context.observe_agent(
  '{"issuer":"https://id.example.com","subject":"dad","client_id":"home-agent"}',
  extract(epoch FROM now() + interval '1 hour')::bigint) \gset
SET LOCAL myctx.agent_id = :'agent_id';
SELECT status, question_id AS question FROM context.ask_access(ARRAY[:'wifi'::uuid], NULL, 'To set up a new speaker') \gset
SELECT count(*) = 0 AS unread FROM context.read_approved(:'wifi') \gset
SET LOCAL myctx.agent_id = '';
SET LOCAL myctx.scopes = 'console:full';
SELECT context.answer_question(:'question', ARRAY[:'wifi'::uuid], '{read}', '{until_ended}') = ARRAY[:'wifi'::uuid] AS allowed \gset
SET LOCAL myctx.agent_id = :'agent_id';
SET LOCAL myctx.scopes = 'context:read';
SELECT count(sealed) = 1 AS read FROM context.read_approved(:'wifi') \gset
SET LOCAL myctx.agent_id = '';
SET LOCAL myctx.scopes = 'console:full';
SELECT context.end_approvals(ARRAY(SELECT id FROM context.record_grants WHERE record_id = :'wifi')) AS ended \gset
SET LOCAL myctx.agent_id = :'agent_id';
SET LOCAL myctx.scopes = 'context:read';
SELECT json_build_object(
    'pending', :'status' = 'pending' AND :'unread'::boolean,
    'allowed', :'allowed'::boolean,
    'read', :'read'::boolean,
    'ended', :'ended' = '1' AND NOT EXISTS (SELECT FROM context.read_approved(:'wifi'))
);
ROLLBACK;
