-- Lists what is wrong with the roles and rights in this database. No rows means all is well.
-- `myctx db check` runs it as the owner, the server as its own login. That login cannot use the
-- schema `context`, so this only reads the catalog and never casts names to objects.
WITH role AS (
  SELECT * FROM pg_roles
  WHERE rolname IN ('myctx_owner', 'myctx_runtime', 'myctx_request')
),

request_role AS (
  SELECT * FROM role
  WHERE rolname <> 'myctx_owner'
),

relation AS (
  SELECT
    c.oid,
    c.relkind,
    c.relrowsecurity,
    n.nspname AS schema_name,
    n.nspname || '.' || c.relname AS name
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname IN ('context', 'mcp', 'ingest') AND c.relkind IN ('r', 'p', 'v')
),

expected_table (role_name, name, rights) AS (
  VALUES
    ('myctx_runtime', 'mcp.auth_audit_log', 'SELECT, INSERT'),
    ('myctx_runtime', 'mcp.auth_transactions', 'SELECT, INSERT, UPDATE, DELETE'),
    ('myctx_runtime', 'mcp.blob_upload_parts', 'SELECT, INSERT, UPDATE, DELETE'),
    ('myctx_runtime', 'mcp.blob_uploads', 'SELECT, INSERT, UPDATE, DELETE'),
    ('myctx_runtime', 'mcp.logout_token_jtis', 'SELECT, INSERT, UPDATE, DELETE'),
    ('myctx_runtime', 'mcp.user_identities', 'SELECT'),
    ('myctx_runtime', 'mcp.user_invites', 'SELECT'),
    ('myctx_runtime', 'mcp.users_ro', 'SELECT'),
    ('myctx_runtime', 'mcp.web_sessions', 'SELECT, INSERT, UPDATE, DELETE'),
    ('myctx_request', 'context.audit_log', 'SELECT'),
    ('myctx_request', 'context.circle_members', 'SELECT, INSERT, UPDATE, DELETE'),
    ('myctx_request', 'context.circles', 'SELECT, INSERT, UPDATE'),
    ('myctx_request', 'context.record_circles', 'SELECT, INSERT, UPDATE, DELETE'),
    ('myctx_request', 'context.record_links', 'SELECT, INSERT, UPDATE, DELETE'),
    ('myctx_request', 'context.record_members', 'SELECT, INSERT, UPDATE, DELETE'),
    ('myctx_request', 'context.record_texts', 'SELECT'),
    ('myctx_request', 'context.record_versions', 'SELECT'),
    ('myctx_request', 'context.records', 'SELECT, UPDATE'),
    ('myctx_request', 'context.user_directory', 'SELECT'),
    ('myctx_request', 'ingest.connected_accounts', 'SELECT, INSERT, UPDATE, DELETE')
),

expected_function (role_name, name, allowed) AS (
  VALUES
    ('myctx_runtime', 'mcp.database_key_status(bytea)', true),
    ('myctx_runtime', 'mcp.require_database_key(bytea)', false),
    ('myctx_request', 'mcp.database_key_status(bytea)', false),
    ('myctx_runtime', 'mcp.maintenance_step(text, uuid, jsonb)', true),
    ('myctx_runtime', 'mcp.overdue()', true),
    ('myctx_runtime', 'mcp.purge_due(uuid)', true),
    ('myctx_runtime', 'mcp.refresh_search(uuid, boolean)', true),
    ('myctx_runtime', 'mcp.live_copies(uuid)', true),
    ('myctx_request', 'mcp.maintenance_step(text, uuid, jsonb)', false),
    ('myctx_request', 'mcp.overdue()', false),
    ('myctx_request', 'mcp.purge_due(uuid)', false),
    ('myctx_request', 'mcp.refresh_search(uuid, boolean)', false),
    ('myctx_request', 'mcp.live_copies(uuid)', false),
    ('myctx_runtime', 'context.assert_upload_publishable(uuid, text)', false),
    ('myctx_runtime', 'context.note_upload_published(uuid, uuid)', false),
    ('myctx_runtime', 'ingest.claim_sync(integer, uuid)', true),
    ('myctx_runtime', 'ingest.connected_accounts_to_sync()', true),
    ('myctx_runtime', 'ingest.release_sync(uuid, integer)', true),
    ('myctx_runtime', 'mcp.check_file_published(uuid)', true),
    ('myctx_request', 'context.assert_upload_publishable(uuid, text)', true),
    ('myctx_request', 'context.note_upload_published(uuid, uuid)', true),
    ('myctx_request', 'mcp.check_file_published(uuid)', false)
),

found_function AS (
  SELECT
    p.oid,
    format('%s.%s(%s)', n.nspname, p.proname, oidvectortypes(p.proargtypes)) AS name
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname IN ('context', 'mcp', 'ingest')
),

wrong_role AS (
  SELECT
    rolname,
    concat_ws(
      ', ',
      CASE WHEN rolsuper THEN 'SUPERUSER' END,
      CASE WHEN rolcreatedb THEN 'CREATEDB' END,
      CASE WHEN rolcreaterole THEN 'CREATEROLE' END,
      CASE WHEN rolreplication THEN 'REPLICATION' END,
      CASE WHEN rolbypassrls THEN 'BYPASSRLS' END,
      CASE WHEN rolcanlogin AND rolname = 'myctx_request' THEN 'LOGIN' END,
      CASE WHEN rolinherit AND rolname <> 'myctx_owner' THEN 'INHERIT' END
    ) AS attributes
  FROM role
),

schema_usage AS (
  SELECT
    r.rolname,
    n.nspname,
    has_schema_privilege(r.oid, n.oid, 'USAGE') AS actual,
    CASE r.rolname
      WHEN 'myctx_runtime' THEN n.nspname IN ('mcp', 'ingest')
      ELSE n.nspname IN ('context', 'ingest')
    END AS expected
  FROM request_role r CROSS JOIN pg_namespace n
  WHERE n.nspname IN ('context', 'mcp', 'ingest')
)

SELECT 'the role ' || name || ' is missing' AS problem
FROM unnest(ARRAY['myctx_owner', 'myctx_runtime', 'myctx_request']) AS name
WHERE name NOT IN (SELECT rolname FROM role)

UNION ALL
SELECT 'old role ' || rolname || ' still exists. Follow the role upgrade in decision 0026 section 6.2'
FROM pg_roles
WHERE rolname IN ('context', 'myctx_mcp', 'myctx_user')

-- Its tables moved to `context`. No rule guards a copy that stayed behind.
UNION ALL
SELECT 'the schema vault is left over'
FROM pg_namespace
WHERE nspname = 'vault'

UNION ALL
SELECT rolname || ' must not have ' || attributes
FROM wrong_role
WHERE attributes <> ''

-- Check the membership itself. NOINHERIT on the role is only a default for new grants.
UNION ALL
SELECT membership.problem
FROM request_role login JOIN request_role target ON target.rolname = 'myctx_request'
CROSS JOIN
  LATERAL (
    VALUES
      (NOT pg_has_role(login.oid, target.oid, 'SET'), 'myctx_runtime cannot switch to myctx_request'),
      (pg_has_role(login.oid, target.oid, 'USAGE'), 'myctx_runtime must not inherit myctx_request'),
      (pg_has_role(login.oid, target.oid, 'MEMBER WITH ADMIN OPTION'), 'myctx_runtime must not grant myctx_request')
  ) AS membership (wrong, problem)
WHERE login.rolname = 'myctx_runtime' AND membership.wrong

-- `myctx_vault` is left over from versions up to v0.1.10. It can do no more than `myctx_request`.
UNION ALL
SELECT r.rolname || ' must not be a member of ' || other.rolname
FROM request_role r JOIN pg_roles other ON pg_has_role(r.oid, other.oid, 'MEMBER')
WHERE
  NOT r.rolsuper AND other.oid <> r.oid
  AND (other.rolname <> 'myctx_vault' OR other.rolsuper OR other.rolbypassrls)
  AND (r.rolname, other.rolname) <> ('myctx_runtime', 'myctx_request')

UNION ALL
SELECT 'the database must belong to myctx_owner, not ' || pg_get_userbyid(datdba)
FROM pg_database
WHERE datname = current_database() AND pg_get_userbyid(datdba) <> 'myctx_owner'

-- Objects of their own could shadow built-in ones inside functions with owner rights.
UNION ALL
SELECT r.rolname || ' must not have ' || p || ' on the database'
FROM request_role r CROSS JOIN unnest(ARRAY['CREATE', 'TEMPORARY']) p
WHERE has_database_privilege(r.oid, current_database(), p)

UNION ALL
SELECT r.rolname || ' must not have CREATE on the schema ' || n.nspname
FROM request_role r CROSS JOIN pg_namespace n
WHERE n.nspname IN ('public', 'context', 'mcp', 'ingest') AND has_schema_privilege(r.oid, n.oid, 'CREATE')

UNION ALL
SELECT 'PUBLIC must not have USAGE on the schema ' || nspname
FROM pg_namespace
WHERE nspname IN ('context', 'mcp', 'ingest') AND has_schema_privilege('public', oid, 'USAGE')

UNION ALL
SELECT rolname || CASE WHEN expected THEN ' lacks' ELSE ' must not have' END || ' USAGE on the schema ' || nspname
FROM schema_usage
WHERE actual <> expected

UNION ALL
SELECT r.rolname || ' must not have direct access to ' || t.name
FROM request_role r JOIN relation t
  ON
    CASE r.rolname
      WHEN 'myctx_runtime'
        THEN
          t.schema_name <> 'mcp' OR t.name IN (
            'mcp.maintenance', 'mcp.maintenance_decisions', 'mcp.database_key', 'mcp.database_key_id'
          )
      ELSE t.schema_name = 'mcp' OR t.name = 'context.users'
    END
WHERE
  has_any_column_privilege(r.oid, t.oid, 'SELECT, INSERT, UPDATE')
  OR has_table_privilege(r.oid, t.oid, 'DELETE, TRUNCATE')

UNION ALL
SELECT
  CASE
    WHEN t.oid IS null THEN e.name || ' is missing'
    ELSE
      e.role_name || ' has ' || coalesce(actual.rights, 'no rights') || ' on ' || e.name || ' instead of ' || e.rights
  END
FROM expected_table e
LEFT JOIN relation t ON t.name = e.name
LEFT JOIN request_role r ON r.rolname = e.role_name
CROSS JOIN
  LATERAL (
    SELECT string_agg(p, ', ' ORDER BY position) AS rights
    FROM unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE']) WITH ORDINALITY AS privilege (p, position)
    WHERE
      CASE
        WHEN p IN ('DELETE', 'TRUNCATE') THEN has_table_privilege(r.oid, t.oid, p)
        ELSE has_any_column_privilege(r.oid, t.oid, p)
      END
  ) actual
WHERE actual.rights IS DISTINCT FROM e.rights

-- Which assistant did what is only for the person whose assistant it is, so only a function reads it.
UNION ALL
SELECT r.rolname || ' must not read ' || c.attname || ' of ' || t.name
FROM request_role r CROSS JOIN relation t JOIN pg_attribute c ON c.attrelid = t.oid
WHERE
  t.name = 'context.audit_log' AND c.attname IN ('agent_id', 'call_id', 'call_action', 'allowed')
  AND has_column_privilege(r.oid, t.oid, c.attnum, 'SELECT')

UNION ALL
SELECT
  CASE
    WHEN f.oid IS null THEN e.name || ' is missing'
    ELSE e.role_name || CASE WHEN e.allowed THEN ' cannot' ELSE ' must not' END || ' run ' || e.name
  END
FROM expected_function e
LEFT JOIN request_role r ON r.rolname = e.role_name
LEFT JOIN found_function f ON f.name = e.name
WHERE has_function_privilege(r.oid, f.oid, 'EXECUTE') IS DISTINCT FROM e.allowed

-- No request role reads `context.users`, so it has no row rules.
UNION ALL
SELECT 'row-level security is off for ' || name
FROM relation
WHERE relkind IN ('r', 'p') AND schema_name <> 'mcp' AND name <> 'context.users' AND NOT relrowsecurity

UNION ALL
SELECT r.rolname || ' has wrong MAINTAIN rights on ' || n.nspname || '.' || c.relname
FROM request_role r CROSS JOIN pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE
  c.relkind IN ('r', 'p', 'm', 'v', 'f')
  AND has_table_privilege(r.oid, c.oid, 'MAINTAIN') IS DISTINCT FROM (
    r.rolname = 'myctx_runtime' AND c.relkind IN ('r', 'p') AND n.nspname IN ('context', 'ingest', 'mcp')
    AND c.relowner = (
      SELECT oid FROM role
      WHERE rolname = 'myctx_owner'
    )
  )
