-- Downgrading with live restrictions would silently broaden access.
DO $$
BEGIN
  IF EXISTS (SELECT FROM vault.agents WHERE selected_only OR NOT files_enabled) THEN
    RAISE EXCEPTION 'Remove active agent restrictions before downgrade' USING ERRCODE = '55000';
  END IF;
END;
$$;
DROP FUNCTION context.grant_static_roles();
ALTER FUNCTION context.grant_roles_before_agent_access() RENAME TO grant_static_roles;
DROP FUNCTION vault.forget_agent(text);
ALTER FUNCTION vault.forget_inactive_agent(text) RENAME TO forget_agent;
DROP FUNCTION vault.agent_includes(text,uuid);
DROP FUNCTION vault.set_agent_access(text,bigint,boolean,boolean,uuid[],text[]);
DO $$
BEGIN
  EXECUTE replace(pg_get_functiondef('vault.retire_secret_access()'::regprocedure),
    'vault.agent_lost_item(r.user_id,r.agent_id,r.item_id)','context._item_access_for_user(r.item_id,r.user_id) < 1');
  EXECUTE replace(pg_get_functiondef('context.has_scope(text)'::regprocedure),
    $body$IF p_required = 'secrets:read' THEN
    RETURN context.acting_scopes() && ARRAY['console:full','secrets:read','vault:read'];
  END IF;
  $body$,'');
  EXECUTE replace(replace(pg_get_functiondef('vault.request_secret_key(uuid,text,uuid)'::regprocedure),
    'context.has_scope(''secrets:read'')','context.has_scope(''vault:read'')'),
    'g.client_id = ''external-as'' AND g.last_seen IS NULL','g.client_id = ''external-as''');
  EXECUTE replace(pg_get_functiondef('vault.log_secret_read(uuid,integer,text,text[])'::regprocedure),
    'context.has_scope(''secrets:read'')','context.has_scope(''vault:read'')');
  EXECUTE replace(pg_get_functiondef('vault.remember_agent_name(text)'::regprocedure),
    'context.has_scope(''secrets:read'')','context.has_scope(''vault:read'')');
END;
$$;
DROP FUNCTION vault.agent_lost_item(uuid,text,uuid);
DROP POLICY agent_create ON context.items;
DROP POLICY agent_links ON context.item_circles;
DROP POLICY agent_members ON context.circle_members;
DROP POLICY agent_circles ON context.circles;
DROP FUNCTION context.agent_allows_circle(text);
DROP FUNCTION context._item_access_for_user(uuid,uuid);
ALTER FUNCTION context._account_item_access(uuid,uuid) RENAME TO _item_access_for_user;
DROP FUNCTION context.agent_allows_item(uuid,text,uuid);
DROP FUNCTION context.acting_scopes();
ALTER FUNCTION context.token_scopes() RENAME TO acting_scopes;
DROP FUNCTION context.name_agent(text);
DROP FUNCTION context.observe_agent(jsonb,bigint);
DROP FUNCTION context.agent_scope_subset(text[],boolean,boolean);
DROP TABLE vault.agent_scopes,vault.agent_circles,vault.agent_items;
ALTER TABLE mcp.blob_uploads DROP COLUMN agent_id;
ALTER TABLE vault.agents DROP COLUMN last_seen,DROP COLUMN selected_only,
  DROP COLUMN files_enabled,DROP COLUMN access_revision;
SELECT context.grant_static_roles();
