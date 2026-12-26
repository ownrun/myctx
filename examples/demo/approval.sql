-- Run in a transaction in the disposable demo only. Simulate Dad's home agent.
RESET ROLE;
SELECT context.resolve_user_id('demo_dad') AS dad \gset
SET LOCAL ROLE myctx_user;
SET LOCAL myctx.user_id = :'dad';
SET LOCAL myctx.scopes = 'console:full';
SET LOCAL myctx.actor = 'demo-console';
\if :{?seed_wifi}
  INSERT INTO context.documents(id, space, title, body)
  VALUES ('01a2d000-0000-7000-8000-000000000042', 'demo_dad', 'Home Wi-Fi', 'The guest network is Maple.')
  RETURNING id AS wifi_document \gset
  -- DEMO-maple-42 and DEMO-private, encrypted for this document with the key in compose.yaml.
  SELECT
    vault.save_field('01a2d000-0000-7000-8000-000000000042', 'wifi_password', 'v1:9b3738f3e41c42d4:TipvQSNOwr09WNrdWuqgKxzk4bBWzhlknG4MveESNhotl1OvAbWIMiukdw') AS wifi_field,
    vault.save_field('01a2d000-0000-7000-8000-000000000042', 'router_pin', 'v1:9b3738f3e41c42d4:XQBI7VvfrpWMfRZpKq1JWpgjSchixZxHNvCcGjSE4KrWl9uIziAQlSx4') AS pin_field \gset
\else
  SELECT id AS wifi_document FROM context.documents
  WHERE space = 'demo_dad' AND title = 'Home Wi-Fi' \gset
\endif

-- Simulate the same OAuth client with a short-lived access token.
SELECT coalesce((
  SELECT jsonb_build_object('issuer',g.issuer,'subject',g.subject,'client_id',g.client_id,
    'binding',a.binding,'connection_until',a.connection_until)
  FROM vault.secret_approvals a JOIN vault.agents g USING (user_id,agent_id)
  WHERE document_id = :'wifi_document' AND binding = 'demo-token' AND request_until > now()
  ORDER BY requested_at DESC LIMIT 1
), '{"issuer":"http://127.0.0.1:5556","subject":"CgNkYWQSBWxvY2Fs","client_id":"home-agent","binding":"demo-token"}'::jsonb ||
   jsonb_build_object('connection_until',extract(epoch FROM now() + interval '1 hour')::bigint)
)::text AS agent_identity \gset
SET LOCAL myctx.secret_client = :'agent_identity';

-- The simulated client can retry its latest request after a Console decision.
\if :{?retry}
  SELECT coalesce((
    SELECT request_id FROM vault.secret_approvals
    WHERE document_id = :'wifi_document' AND key_name = 'wifi_password'
      AND agent_id = vault.secret_agent_id(:'dad', :'agent_identity'::jsonb) AND binding = 'demo-token'
    ORDER BY requested_at DESC LIMIT 1
  ), gen_random_uuid()) AS nonce \gset
\else
  \set nonce ''
\endif
SET LOCAL myctx.actor = 'home-agent';
SET LOCAL myctx.scopes = 'vault:read';
SELECT id AS agent_id FROM context.observe_agent(:'agent_identity'::jsonb - 'binding' - 'connection_until',
  extract(epoch FROM now() + interval '1 hour')::bigint) \gset
SET LOCAL myctx.agent_id = :'agent_id';
SELECT vault.request_secret_key(:'wifi_document', 'wifi_password', nullif(:'nonce','')::uuid) AS response \gset
\if :{?seed_wifi}
  -- Keep the request private to the caller.
\else
  SELECT :'response'::jsonb - 'request_id' - 'review_id' AS agent_result;
\endif
