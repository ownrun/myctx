-- Run in a transaction in the disposable demo only. Simulate Dad's home agent, which asks for a sensitive
-- document and reads it once Dad has allowed that.
RESET ROLE;
SELECT context.resolve_user_id('demo_dad') AS dad \gset
SET LOCAL ROLE myctx_user;
SET LOCAL myctx.user_id = :'dad';
SET LOCAL myctx.scopes = 'console:full';
SET LOCAL myctx.actor = 'demo-console';
\if :{?seed_wifi}
  SELECT context.add_record('document', 'demo_dad', 'Home Wi-Fi', 'The guest network is Maple. Password: DEMO-maple-42',
    p_sensitive => true) AS wifi \gset
\else
  SELECT id AS wifi FROM context.records WHERE space = 'demo_dad' AND title = 'Home Wi-Fi' \gset
\endif

SET LOCAL myctx.actor = 'home-agent';
SET LOCAL myctx.scopes = 'context:read';
SELECT id AS agent_id FROM context.observe_agent(
  '{"issuer":"http://127.0.0.1:5556","subject":"CgNkYWQSBWxvY2Fs","client_id":"home-agent"}',
  extract(epoch FROM now() + interval '1 hour')::bigint) \gset
SET LOCAL myctx.agent_id = :'agent_id';
SELECT status, question_id AS question FROM context.ask_access(ARRAY[:'wifi'::uuid], NULL, 'To set up a new speaker') \gset
\if :{?seed_wifi}
  -- Only the caller goes on with the question.
\else
  SELECT :'status' AS status, (SELECT body FROM context.read_approved(:'wifi')) AS document;
\endif
