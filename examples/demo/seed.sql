-- Only used inside the disposable Compose database. Compose can run it again.
SELECT EXISTS (SELECT FROM context.users WHERE username = 'demo_mom') AS seeded \gset
\if :seeded
  \quit
\endif
\ir stories.sql
RESET ROLE;

-- Stable subjects for the local connector in the pinned Dex image.
INSERT INTO mcp.user_identities (issuer, subject, user_id, email)
SELECT 'http://127.0.0.1:5556', subject, context.resolve_user_id('demo_' || account),
       account || '@example.test'
FROM (VALUES
  ('mom',    'CgNtb20SBWxvY2Fs'),
  ('dad',    'CgNkYWQSBWxvY2Fs'),
  ('lee',    'CgNsZWUSBWxvY2Fs'),
  ('harvey', 'CgZoYXJ2ZXkSBWxvY2Fs')
) AS demo(account, subject);

-- Enroll only the fictional accounts and circles in this disposable database.
INSERT INTO context.embedding_users (user_id)
SELECT id FROM context.users WHERE username IN
  ('demo_mom', 'demo_dad', 'demo_harvey', 'demo_gilbert', 'demo_lee');
INSERT INTO context.embedding_circles (circle) VALUES ('demo_home'), ('demo_billing');

\set seed_wifi on
\ir approval.sql
