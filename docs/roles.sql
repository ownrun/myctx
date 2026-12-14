-- Reference bootstrap for PostgreSQL login roles, SQL-managed circles, and proxy role.
-- Run as superuser `postgres` AFTER `lifecontext migrate`, replacing placeholder names & passwords:
--
--   psql -d context -f docs/roles.sql

-- 1. Login roles (uncomment & replace names/passwords; store credentials in your password manager)
-- CREATE ROLE alice LOGIN PASSWORD '<PASSWORD_ALICE>';
-- CREATE ROLE bob   LOGIN PASSWORD '<PASSWORD_BOB>';

-- 2. Safe defaults & query timeouts (protects shared hosts from runaway agent queries)
ALTER ROLE alice SET search_path = context, public;
ALTER ROLE bob   SET search_path = context, public;

ALTER ROLE alice SET statement_timeout = '10s';
ALTER ROLE alice SET lock_timeout = '2s';
ALTER ROLE alice SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE bob   SET statement_timeout = '10s';
ALTER ROLE bob   SET lock_timeout = '2s';
ALTER ROLE bob   SET idle_in_transaction_session_timeout = '30s';

-- 3. Database & schema grants (no hard DELETE on items/circles; no TRUNCATE / DROP for app roles)
GRANT CONNECT ON DATABASE context TO alice, bob;

GRANT USAGE ON SCHEMA context TO alice, bob;
GRANT SELECT, INSERT, UPDATE ON context.items, context.circles TO alice, bob;
GRANT SELECT, INSERT, UPDATE, DELETE ON
  context.circle_members,
  context.item_members,
  context.item_circles,
  context.item_links
TO alice, bob;

-- Append-only audit log: SELECT ONLY (populated automatically by SECURITY DEFINER triggers)
GRANT SELECT ON context.audit_log TO alice, bob;

-- Agent-friendly views (all security_invoker = true, so RLS is always enforced)
GRANT SELECT ON
  context.active_items,
  context.catalog,
  context.expiring_soon,
  context.recent_changes,
  context.item_versions
TO alice, bob;

-- Caller-scoped ACL & discovery helpers (internal *_for_role helpers remain REVOKE ALL FROM PUBLIC)
GRANT EXECUTE ON FUNCTION
  context.role_rank(TEXT),
  context.my_circle_access(TEXT),
  context.my_circle_access_any(TEXT),
  context.my_circle_role(TEXT),
  context.my_circle_member_exists(TEXT),
  context.my_item_access(UUID),
  context.my_item_access_name(UUID),
  context.my_item_from_version(UUID),
  context.my_secret_from_version(UUID),
  context.my_item_added_at(UUID),
  context.item_current_space(UUID),
  context.my_circles()
TO alice, bob;

-- Vault schema (raw secrets & scans; RLS driven by item_members + item_circles)
GRANT USAGE ON SCHEMA vault TO alice, bob;
GRANT SELECT, INSERT, UPDATE ON vault.secrets, vault.files TO alice, bob;
GRANT SELECT ON vault.active_files, vault.secret_versions TO alice, bob;
GRANT EXECUTE ON FUNCTION vault.log_secret_read(UUID, INTEGER, TEXT, TEXT[]) TO alice, bob;

-- 4. Bootstrap starter shared `family` circle (additional circles need zero superuser DDL!)
INSERT INTO context.circles (name, description, auto_co_own, created_by)
VALUES ('family', 'Shared family circle', FALSE, 'alice')
ON CONFLICT (name) DO NOTHING;

INSERT INTO context.circle_members (circle, member, role, invited_by)
VALUES
  ('family', 'alice', 'owner', 'alice'),
  ('family', 'bob',   'owner', 'alice')
ON CONFLICT (circle, member) DO NOTHING;

-- 6. Remote MCP Server proxy login role (`lifecontext_mcp`)
--    Fail-closed design: NOINHERIT, ZERO grants on `context` or `vault` schemas,
--    and explicit per-user role-switch grants (`WITH INHERIT FALSE, SET TRUE, ADMIN FALSE`).
--    Per-user roles (`alice`, `bob`, `space_*`) receive ZERO grants on schema `mcp`.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lifecontext_mcp') THEN
    CREATE ROLE lifecontext_mcp
      LOGIN
      NOINHERIT
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      NOBYPASSRLS
      CONNECTION LIMIT 20;
  END IF;
END $$;
-- Set a strong random password in production (never commit real passwords):
-- ALTER ROLE lifecontext_mcp PASSWORD '<STRONG_RANDOM_PASSWORD>';

GRANT CONNECT ON DATABASE context TO lifecontext_mcp;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Isolated OAuth refresh-token/DCR store, SELECT-only user mapping, & encrypted source store
-- (ZERO grants on context.* or vault.*!)
GRANT USAGE ON SCHEMA mcp TO lifecontext_mcp;
GRANT SELECT, INSERT, UPDATE, DELETE ON mcp.refresh_tokens, mcp.oauth_clients TO lifecontext_mcp;
GRANT SELECT ON mcp.users TO lifecontext_mcp;

GRANT USAGE ON SCHEMA ingest TO lifecontext_mcp;
GRANT SELECT, INSERT, UPDATE, DELETE ON ingest.sources, ingest.imap_cursors TO lifecontext_mcp;
GRANT SELECT, INSERT ON ingest.audit_log TO lifecontext_mcp;
GRANT SELECT, INSERT, DELETE ON ingest.email_triage TO lifecontext_mcp;

-- Explicit per-user role-switch grants (NEVER grant postgres, context, or space_* roles!)
GRANT alice TO lifecontext_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;
GRANT bob   TO lifecontext_mcp WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;

-- Session defaults on proxy role (ALTER ROLE <user> SET does NOT fire on SET LOCAL ROLE)
ALTER ROLE lifecontext_mcp SET search_path = pg_catalog, context, public;
ALTER ROLE lifecontext_mcp SET statement_timeout = '10s';
ALTER ROLE lifecontext_mcp SET lock_timeout = '2s';
ALTER ROLE lifecontext_mcp SET idle_in_transaction_session_timeout = '30s';
