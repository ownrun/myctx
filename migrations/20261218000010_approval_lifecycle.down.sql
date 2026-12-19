DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_approval_lifecycle() RENAME TO grant_static_roles;
DROP TRIGGER forget_agent_hints ON vault.agents;
DROP FUNCTION vault.forget_agent_hints();
ALTER TABLE vault.secret_approvals ALTER COLUMN reported_name
  SET DEFAULT nullif(current_setting('myctx.reported_name', true), '');
DROP FUNCTION vault.request_reported_name();
DROP FUNCTION vault.remember_agent_name(text);
DROP FUNCTION vault.agent_label(uuid,text,text,text);
DROP TABLE vault.agent_hints;
ALTER TABLE vault.agents DROP COLUMN fallback_name;

CREATE OR REPLACE FUNCTION vault.ensure_agent(uid uuid, client jsonb, hint text) RETURNS text
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  aid text := vault.secret_agent_id(uid, client);
  cid text := client->>'client_id';
  base text;
  label text;
  n integer := 1;
BEGIN
  IF EXISTS (SELECT FROM vault.agents WHERE user_id = uid AND agent_id = aid) THEN
    RETURN aid;
  END IF;
  IF cid <> 'external-as' THEN
    UPDATE vault.agents SET agent_id = aid, issuer = client->>'issuer',
      subject = client->>'subject', client_id = cid
      WHERE user_id = uid AND agent_id = vault.legacy_agent_id(uid,client) AND issuer IS NULL;
    IF FOUND THEN RETURN aid; END IF;
    base := CASE lower(hint)
      WHEN 'pi' THEN 'Pi'
      WHEN 'codex-mcp-client' THEN 'Codex'
      ELSE coalesce(hint, CASE WHEN cid LIKE 'dyn$%' OR length(cid) > 64
        THEN 'Registered app' ELSE cid END)
    END;
    label := base;
    WHILE EXISTS (SELECT FROM vault.agents WHERE user_id = uid
                  AND (lower(default_name) = lower(label) OR lower(custom_name) = lower(label))) LOOP
      n := n + 1;
      label := left(base, 79 - length(n::text)) || ' ' || n;
    END LOOP;
  END IF;
  INSERT INTO vault.agents(user_id,agent_id,issuer,subject,client_id,default_name)
    VALUES(uid,aid,client->>'issuer',client->>'subject',cid,label);
  RETURN aid;
END;
$$;

DROP TRIGGER close_pending_siblings ON vault.secret_approvals;
DROP FUNCTION vault.close_pending_siblings();
ALTER TABLE vault.secret_approvals RENAME CONSTRAINT approval_requires_version TO secret_approvals_check;
DROP TRIGGER retire_deleted_secret_access ON vault.secrets;
DROP TRIGGER retire_secret_access ON vault.secrets;
CREATE TRIGGER retire_secret_access AFTER UPDATE OR DELETE ON vault.secrets
  FOR EACH ROW EXECUTE FUNCTION vault.retire_secret_access();
DROP TABLE mcp.approval_audit_corrections;
