-- Only used inside the disposable Compose database.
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
