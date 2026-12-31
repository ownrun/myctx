-- Each connected account gets a setting for assistants instead of two switches for each assistant.
CREATE DOMAIN context.account_access AS text CHECK (value IN ('allow', 'ask', 'deny'));
ALTER TABLE ingest.connected_accounts
ADD COLUMN assistant_access context.account_access DEFAULT 'ask' NOT NULL;
UPDATE ingest.connected_accounts SET assistant_access = 'allow'
WHERE kind IN ('imap', 'paperless');

CREATE TABLE context.agent_accounts (
  user_id uuid NOT NULL,
  agent_id context.agent_id NOT NULL,
  connected_account_id uuid NOT NULL REFERENCES ingest.connected_accounts (id) ON DELETE CASCADE,
  access context.account_access NOT NULL,
  PRIMARY KEY (user_id, agent_id, connected_account_id),
  CONSTRAINT agent_accounts_user_id_agent_id_fkey FOREIGN KEY (user_id, agent_id)
  REFERENCES context.agents (user_id, agent_id) ON UPDATE CASCADE ON DELETE CASCADE
);
CREATE INDEX agent_accounts_connected_account ON context.agent_accounts (connected_account_id);
ALTER TABLE context.agent_accounts ENABLE ROW LEVEL SECURITY;

-- No assistant that is there now gets more than before. An app that cannot be identified never uses an account.
INSERT INTO context.agent_accounts (user_id, agent_id, connected_account_id, access)
SELECT
  a.user_id,
  a.agent_id,
  c.id,
  CASE
    WHEN CASE c.kind WHEN 'bitwarden' THEN a.use_passwords ELSE a.use_connected_accounts END THEN 'allow'
    ELSE 'ask'
  END
FROM context.agents a JOIN ingest.connected_accounts c ON c.owner_user_id = a.user_id
WHERE a.client_id IS DISTINCT FROM 'external-as';

-- An open question for a switch ends. A denial stays, and so does an answer, without the switches.
DELETE FROM context.action_requests
WHERE action -> 'limits' ?| ARRAY['use_connected_accounts', 'use_passwords'] AND denied_at IS NULL AND done_at IS NULL;
UPDATE context.action_requests
SET action = jsonb_set(action, '{limits}', (action -> 'limits') - ARRAY['use_connected_accounts', 'use_passwords'])
WHERE action -> 'limits' ?| ARRAY['use_connected_accounts', 'use_passwords'];
ALTER TABLE context.agents DROP COLUMN use_connected_accounts, DROP COLUMN use_passwords;
