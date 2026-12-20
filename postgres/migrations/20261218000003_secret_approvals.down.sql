DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_approvals() RENAME TO grant_static_roles;
DROP FUNCTION vault.decide_secret_request(uuid,text), vault.request_secret_key(uuid,text,uuid);
DROP TABLE vault.secret_approvals;
DROP POLICY secret_audit_console ON context.audit_log;
DROP POLICY history_console ON vault.secret_versions;
DROP POLICY secrets_console ON vault.secrets;
