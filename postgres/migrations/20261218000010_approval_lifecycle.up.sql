-- Migration 9 logged its transient grant cleanup as Console actions. Keep
-- the original append-only events. Only relabel events from the transaction
-- that created the binding key, never infer an actor from a time window.
CREATE TABLE mcp.approval_audit_corrections (
  event_id bigint PRIMARY KEY REFERENCES mcp.auth_audit_log(id) ON DELETE CASCADE
);
-- A logical restore can give unrelated events the same transaction ID.
-- Skip ambiguous batches rather than reattribute real user decisions.
WITH batch AS MATERIALIZED (
  SELECT e.id,e.actor,e.action,e.details FROM mcp.auth_audit_log e
  JOIN mcp.approval_binding_key k ON e.xmin = k.xmin
  WHERE e.xmin NOT IN ('0','1','2')
)
INSERT INTO mcp.approval_audit_corrections(event_id)
SELECT id FROM batch WHERE actor = 'console' AND action IN ('secret.deny','secret.revoke')
  AND NOT details ? 'audit_id'
  AND NOT EXISTS (SELECT FROM batch WHERE action NOT IN ('secret.deny','secret.revoke','secret.invalidate'));

-- Secret saves can perform a real UPDATE without changing the data.
DROP TRIGGER retire_secret_access ON vault.secrets;
CREATE TRIGGER retire_secret_access AFTER UPDATE ON vault.secrets
  FOR EACH ROW WHEN (OLD.version IS DISTINCT FROM NEW.version)
  EXECUTE FUNCTION vault.retire_secret_access();
CREATE TRIGGER retire_deleted_secret_access AFTER DELETE ON vault.secrets
  FOR EACH ROW EXECUTE FUNCTION vault.retire_secret_access();

-- Remove any duplicate checks left behind by previous down/up cycles.
DO $$
DECLARE c record;
BEGIN
  FOR c IN SELECT conname FROM pg_constraint
    WHERE conrelid = 'vault.secret_approvals'::regclass AND contype = 'c'
      AND conname <> 'secret_approvals_check'
      AND pg_get_expr(conbin,conrelid) = (SELECT pg_get_expr(conbin,conrelid) FROM pg_constraint
                    WHERE conrelid = 'vault.secret_approvals'::regclass
                      AND conname = 'secret_approvals_check')
  LOOP
    EXECUTE format('ALTER TABLE vault.secret_approvals DROP CONSTRAINT %I', c.conname);
  END LOOP;
END;
$$;
ALTER TABLE vault.secret_approvals RENAME CONSTRAINT secret_approvals_check TO approval_requires_version;

-- A persistent decision resolves pending requests from other tokens of
-- this exact account and client. Their nonces must fail, never redeem it.
CREATE FUNCTION vault.close_pending_siblings() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN DELETE FROM vault.secret_approvals p
    WHERE p.decision = 'pending' AND p.user_id = NEW.user_id AND p.agent_id = NEW.agent_id
      AND p.item_id = NEW.item_id AND p.key_name = NEW.key_name
      AND p.secret_version = NEW.secret_version
    RETURNING *
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
  RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION vault.close_pending_siblings() FROM PUBLIC;
CREATE TRIGGER close_pending_siblings AFTER UPDATE OF decision ON vault.secret_approvals
  FOR EACH ROW WHEN (NEW.decision = 'always') EXECUTE FUNCTION vault.close_pending_siblings();

-- Resolve requests already stranded before the upgrade.
DO $$
DECLARE a vault.secret_approvals;
BEGIN
  FOR a IN DELETE FROM vault.secret_approvals p USING vault.secret_approvals g
    WHERE p.decision = 'pending' AND g.decision = 'always'
      AND (p.user_id,p.agent_id,p.item_id,p.key_name,p.secret_version) =
          (g.user_id,g.agent_id,g.item_id,g.key_name,g.secret_version)
    RETURNING p.*
  LOOP
    PERFORM vault.audit_secret_access(a,'invalidate');
  END LOOP;
END;
$$;

-- Bounded, private initialization hints. No secret request or visible
-- registration is created just because an MCP client initialized.
CREATE TABLE vault.agent_hints (
  user_id uuid NOT NULL REFERENCES context.users(id) ON DELETE CASCADE,
  agent_id text NOT NULL,
  binding text NOT NULL,
  reported_name text NOT NULL CHECK (octet_length(reported_name) BETWEEN 1 AND 80),
  seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(user_id,agent_id,binding)
);
ALTER TABLE vault.agent_hints ENABLE ROW LEVEL SECURITY;
CREATE INDEX agent_hints_recent ON vault.agent_hints(user_id,seen_at DESC);

ALTER TABLE vault.agents ADD COLUMN fallback_name boolean NOT NULL DEFAULT false;
-- Existing generic defaults can improve on a later initialize. Preserve
-- all user-selected aliases and names already obtained from clientInfo.
UPDATE vault.agents g SET fallback_name = true
WHERE g.client_id IS NOT NULL AND g.client_id <> 'external-as'
  AND (g.default_name = g.client_id OR g.default_name ~ '^Registered app( [0-9]+)?$')
  AND NOT EXISTS (SELECT FROM vault.secret_approvals a
    WHERE (a.user_id,a.agent_id) = (g.user_id,g.agent_id) AND a.reported_name IS NOT NULL);

-- Calls are serialized by the same per-user lock as renames and requests.
CREATE FUNCTION vault.agent_label(uid uuid, aid text, cid text, hint text) RETURNS text
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  base text;
  label text;
  n integer := 1;
BEGIN
  base := CASE lower(hint)
    WHEN 'pi' THEN 'Pi'
    WHEN 'codex-mcp-client' THEN 'Codex'
    ELSE coalesce(hint, CASE WHEN cid LIKE 'dyn$%' OR length(cid) > 64
      THEN 'Registered app' ELSE cid END)
  END;
  label := base;
  WHILE EXISTS (SELECT FROM vault.agents WHERE user_id = uid AND agent_id <> aid
                AND (lower(default_name) = lower(label) OR lower(custom_name) = lower(label))) LOOP
    n := n + 1;
    label := left(base, 79 - length(n::text)) || ' ' || n;
  END LOOP;
  RETURN label;
END;
$$;

CREATE FUNCTION vault.remember_agent_name(hint text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  uid uuid := context._acting_enabled_user_id();
  client jsonb := nullif(current_setting('myctx.secret_client',true),'')::jsonb;
  aid text := vault.secret_agent_id(uid,client);
BEGIN
  IF uid IS NULL OR NOT context.has_scope('vault:read') OR aid IS NULL
     OR coalesce(client->>'issuer','') = '' OR coalesce(client->>'subject','') = ''
     OR coalesce(client->>'client_id','') = '' OR coalesce(client->>'binding','') = ''
     OR hint IS NULL OR octet_length(hint) NOT BETWEEN 1 AND 80 OR hint ~ '[[:cntrl:]]'
     THEN RETURN; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(uid::text,507));
  INSERT INTO vault.agent_hints(user_id,agent_id,binding,reported_name)
    VALUES(uid,aid,client->>'binding',hint)
    ON CONFLICT (user_id,agent_id,binding) DO UPDATE SET seen_at = clock_timestamp();
  DELETE FROM vault.agent_hints h WHERE h.user_id = uid AND
    (h.seen_at < clock_timestamp() - interval '1 day' OR h.ctid IN (
       SELECT ctid FROM vault.agent_hints WHERE user_id = uid ORDER BY seen_at DESC OFFSET 512));
  UPDATE vault.agents SET default_name = vault.agent_label(uid,aid,client_id,hint), fallback_name = false
    WHERE user_id = uid AND agent_id = aid AND fallback_name;
END;
$$;

-- Only the same bearer may supply a request's reported-name snapshot.
-- A refreshed token may reuse the account's display label, never its nonce.
CREATE FUNCTION vault.request_reported_name() RETURNS text
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT coalesce(nullif(current_setting('myctx.reported_name',true),''),
    (SELECT h.reported_name FROM vault.agent_hints h,
      (SELECT nullif(current_setting('myctx.secret_client',true),'')::jsonb AS client) c
     WHERE h.user_id = context.acting_user_id() AND h.agent_id = vault.secret_agent_id(h.user_id,c.client)
       AND h.binding = c.client->>'binding' AND h.seen_at > now() - interval '1 day'))
$$;
ALTER TABLE vault.secret_approvals ALTER COLUMN reported_name SET DEFAULT vault.request_reported_name();

CREATE OR REPLACE FUNCTION vault.ensure_agent(uid uuid, client jsonb, hint text) RETURNS text
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  aid text := vault.secret_agent_id(uid, client);
  cid text := client->>'client_id';
  label text;
BEGIN
  IF EXISTS (SELECT FROM vault.agents WHERE user_id = uid AND agent_id = aid) THEN
    RETURN aid;
  END IF;
  IF cid <> 'external-as' THEN
    UPDATE vault.agents SET agent_id = aid, issuer = client->>'issuer',
      subject = client->>'subject', client_id = cid
      WHERE user_id = uid AND agent_id = vault.legacy_agent_id(uid,client) AND issuer IS NULL;
    IF FOUND THEN RETURN aid; END IF;
    IF hint IS NULL THEN
      SELECT reported_name INTO hint FROM vault.agent_hints WHERE user_id = uid AND agent_id = aid
        AND seen_at > now() - interval '1 day'
        ORDER BY (binding = client->>'binding') DESC,seen_at DESC LIMIT 1;
    END IF;
    label := vault.agent_label(uid,aid,cid,hint);
  END IF;
  INSERT INTO vault.agents(user_id,agent_id,issuer,subject,client_id,default_name,fallback_name)
    VALUES(uid,aid,client->>'issuer',client->>'subject',cid,label,cid <> 'external-as' AND hint IS NULL);
  RETURN aid;
END;
$$;

CREATE FUNCTION vault.forget_agent_hints() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  DELETE FROM vault.agent_hints WHERE user_id = OLD.user_id AND agent_id = OLD.agent_id;
  RETURN NULL;
END;
$$;
CREATE TRIGGER forget_agent_hints AFTER DELETE ON vault.agents
  FOR EACH ROW EXECUTE FUNCTION vault.forget_agent_hints();

REVOKE ALL ON FUNCTION vault.remember_agent_name(text), vault.request_reported_name(),
  vault.agent_label(uuid,text,text,text), vault.forget_agent_hints() FROM PUBLIC;
ALTER FUNCTION context.grant_static_roles() RENAME TO grant_roles_before_approval_lifecycle;
CREATE FUNCTION context.grant_static_roles() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM context.grant_roles_before_approval_lifecycle();
  IF to_regrole('myctx_mcp') IS NOT NULL THEN
    GRANT SELECT ON mcp.approval_audit_corrections TO myctx_mcp;
  END IF;
  IF to_regrole('myctx_vault') IS NOT NULL THEN
    GRANT EXECUTE ON FUNCTION vault.remember_agent_name(text) TO myctx_vault;
  END IF;
END;
$$;
REVOKE ALL ON FUNCTION context.grant_static_roles() FROM PUBLIC;
SELECT context.grant_static_roles();
