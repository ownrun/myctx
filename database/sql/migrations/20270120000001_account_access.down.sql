-- The older server has only a switch for all accounts of a kind. It goes on if the assistant could use every one of
-- them, so that no assistant gets more than before. The settings are lost.
ALTER TABLE context.agents
ADD COLUMN use_connected_accounts boolean DEFAULT false NOT NULL,
ADD COLUMN use_passwords boolean DEFAULT false NOT NULL;

UPDATE context.agents a SET
  use_connected_accounts = coalesce(could.use_others, false),
  use_passwords = coalesce(could.use_passwords, false)
FROM (
  SELECT
    g.user_id,
    g.agent_id,
    bool_and(coalesce(o.access, c.assistant_access) = 'allow') FILTER (WHERE c.kind <> 'bitwarden') AS use_others,
    bool_and(coalesce(o.access, c.assistant_access) = 'allow') FILTER (WHERE c.kind = 'bitwarden') AS use_passwords
  FROM context.agents g JOIN ingest.connected_accounts c ON c.owner_user_id = g.user_id
  LEFT JOIN context.agent_accounts o
    ON o.user_id = g.user_id AND o.agent_id = g.agent_id AND o.connected_account_id = c.id
  WHERE NOT g.selected_only AND g.client_id IS DISTINCT FROM 'external-as'
  GROUP BY g.user_id, g.agent_id
) could
WHERE a.user_id = could.user_id AND a.agent_id = could.agent_id;

ALTER TABLE context.agents
ADD CONSTRAINT agents_use_connected_accounts CHECK (
  NOT use_connected_accounts OR NOT selected_only AND client_id IS DISTINCT FROM 'external-as'
),
ADD CONSTRAINT agents_use_passwords CHECK (
  NOT use_passwords OR NOT selected_only AND client_id IS DISTINCT FROM 'external-as'
);

-- The older server cannot read these requests.
DELETE FROM context.action_requests
WHERE action ->> 'do' = 'use_account';
DROP TABLE context.agent_accounts;
ALTER TABLE ingest.connected_accounts DROP COLUMN assistant_access;
DROP DOMAIN context.account_access;
