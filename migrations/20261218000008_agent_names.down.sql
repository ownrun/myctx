-- Rolling back the preference feature removes names but never changes a grant.
DROP TRIGGER name_requesting_agent ON vault.secret_approvals;
DROP FUNCTION vault.name_requesting_agent();
DROP FUNCTION vault.ensure_agent_name(vault.secret_approvals);
DROP FUNCTION vault.secret_agent_id(uuid,jsonb);
DROP TABLE vault.agent_names;
